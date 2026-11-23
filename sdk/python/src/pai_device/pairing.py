"""Pairing objects and their checks (spec 7.3, 7.4, 8.2), as a device needs them."""
from __future__ import annotations

import re
from typing import Any

from . import crypto
from .base32 import base32_encode, normalize_typed
from .message import WIRE_VERSION, parse_timestamp
from .relay import DROP_MAX_BYTES
from .schema import WireFormatError, matches, parse_json
from .signed import covered_bytes, public_key_from, verify_object
from .taxonomy import filter_covers, rank

INVITE_PREFIX = "pai-pair:"
_CODE_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{12}\Z")
_REQUEST_UNSIGNED = ("mac", "sig")
_DECLINE_UNSIGNED = ("mac",)
_NONCE_BYTES = 24


class PairingError(ValueError):
    """An invitation or a pairing code that cannot be used. The message can be shown to a person."""


def fingerprint_of(identity_pk: bytes) -> str:
    """The identity fingerprint: the first 10 bytes of BLAKE2b-256 over the identity public key, as 16 characters (spec 7.1)."""
    return base32_encode(crypto.blake2b(identity_pk)[:10])


# ---- node certificate (spec 7.3) -----------------------------------------------------


def verify_node_cert(cert: Any) -> bool:
    """Whether a node certificate is well formed, names the user its identity key belongs to, and is signed by that key.

    This does not say the identity is the right one: the caller compares the
    fingerprint or the key with what it already trusts.
    """
    if not matches("nodeCert", cert):
        return False
    identity_pk = public_key_from(cert["identity_pk"])
    if identity_pk is None or cert["user_id"] != f"usr_{fingerprint_of(identity_pk)}":
        return False
    node_enc_pk = public_key_from(cert["node_enc_pk"])
    if node_enc_pk is None or not crypto.usable_encryption_key(node_enc_pk) or public_key_from(cert["node_sign_pk"]) is None:
        return False
    return verify_object(cert, identity_pk)


# ---- invitation -----------------------------------------------------------------------


def _check_invitation(text: str, now_ms: int) -> dict[str, Any]:
    try:
        invite = parse_json(text)
    except WireFormatError:
        # Not chained to the parser's error, which carries the whole text and with it the invitation secret.
        raise PairingError("The pairing code is damaged.") from None
    if not matches("pairInvite", invite):
        raise PairingError("The pairing code is damaged.")
    if invite["v"] != WIRE_VERSION:
        raise PairingError("This pairing code is for another version of the protocol.")
    try:
        expires = parse_timestamp(invite["exp"])
    except ValueError as err:
        raise PairingError("The pairing code is damaged.") from err
    if not expires > now_ms:
        raise PairingError("This pairing code has expired. Ask for a new one.")
    node_enc_pk = public_key_from(invite["node_enc_pk"])
    # The secret has the right length by the schema; it must also be the one encoding of 32 bytes.
    if node_enc_pk is None or not crypto.usable_encryption_key(node_enc_pk) or public_key_from(invite["secret"]) is None:
        raise PairingError("The pairing code is damaged.")
    return invite


def decode_invitation(text: str, now_ms: int) -> dict[str, Any]:
    """Reads a scanned `pai-pair:` string. Raises PairingError if it is not a valid, unexpired invitation."""
    # Only plain spaces and line ends around a scanned or pasted code are ignored.
    trimmed = text.strip(" \t\r\n")
    if not trimmed.startswith(INVITE_PREFIX):
        raise PairingError("This is not a PAI pairing code.")
    try:
        decoded = crypto.from_b64u(trimmed[len(INVITE_PREFIX):]).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as err:
        raise PairingError("The pairing code is damaged.") from err
    return _check_invitation(decoded, now_ms)


# ---- the 12-character pairing code and its drop (spec 7.4, 8.2) -------------------------


def parse_pairing_code(text: str) -> str:
    """Reads a typed pairing code. Raises PairingError unless it is 12 allowed characters."""
    try:
        code = normalize_typed(text)
    except ValueError as err:
        raise PairingError("A pairing code has 12 letters and digits.") from err
    if not _CODE_RE.match(code):
        raise PairingError("A pairing code has 12 letters and digits.")
    return code


def derive_from_code(code: str) -> tuple[str, bytes, bytes]:
    """The three values both sides derive from a pairing code: (lookup id, drop key, invitation secret).

    The derivation is deliberately slow (Argon2id): the relay holds the drop
    and its address, and with a fast hash it could try codes offline or build
    a table for every code in advance.
    """
    if not _CODE_RE.match(code):
        raise PairingError("A pairing code has 12 letters and digits.")
    root = crypto.argon2id(code.encode("ascii"), b"PAI-DROP-SALT-01", 3, 2097152)
    lookup_id = base32_encode(crypto.blake2b(b"PAI-DROP-ID" + root, 16))
    return lookup_id, crypto.blake2b(b"PAI-DROP-KEY" + root), crypto.blake2b(b"PAI-PAIR-SECRET" + root)


def open_drop(body: bytes, lookup_id: str, drop_key: bytes, secret: bytes, now_ms: int) -> dict[str, Any]:
    """Opens a fetched drop and returns its invitation. The invitation's secret must be the one the code derives."""
    if len(body) <= _NONCE_BYTES or len(body) > DROP_MAX_BYTES:
        raise PairingError("No invitation was found for this code.")
    try:
        plaintext = crypto.aead_decrypt(body[_NONCE_BYTES:], f"pai-drop/0.1{lookup_id}".encode("ascii"), body[:_NONCE_BYTES], drop_key).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as err:
        raise PairingError("No invitation was found for this code.") from err
    invite = _check_invitation(plaintext, now_ms)
    if invite["secret"] != crypto.b64u(secret):
        raise PairingError("The invitation does not belong to this code.")
    return invite


# ---- request, confirmation, decline (spec 7.4) ------------------------------------------


def access_within(granted: list[dict[str, Any]], requested: list[dict[str, Any]]) -> bool:
    """Whether everything in `granted` was asked for in `requested`.

    The owner approves all, some or none of a request (spec 6.4), never more.
    A device refuses a confirmation that goes beyond what it asked for.
    """
    # "More" is a category or an action that was not requested, or a ceiling above the requested one
    # (spec 7.4). An expiry or an auto-accept level never counts.
    return all(
        any(
            action in r["actions"] and filter_covers(r["category"], g["category"])
            and rank(g.get("max_sensitivity") or "medium") <= rank(r.get("max_sensitivity") or "medium")
            for r in requested
        )
        for g in granted
        for action in g["actions"]
    )


def build_pair_request(fields: dict[str, Any], sign_sk: bytes, secret: bytes) -> dict[str, Any]:
    """Builds a pairing request: a MAC under the invitation secret and the device's signature, over the same bytes."""
    if len(secret) != 32:
        raise ValueError("An invitation secret is 32 bytes")
    unsigned = {"type": "pair_request", "v": WIRE_VERSION, **fields}
    data = covered_bytes(unsigned, _REQUEST_UNSIGNED)
    return {**unsigned, "mac": crypto.b64u(crypto.auth(data, secret)), "sig": crypto.b64u(crypto.sign(data, sign_sk))}


def request_hash(request: dict[str, Any]) -> str:
    """What binds a confirmation or a decline to the request it answers: BLAKE2b-256 over the request without mac and sig, canonicalized."""
    return crypto.b64u(crypto.blake2b(covered_bytes(request, _REQUEST_UNSIGNED)))


def verify_pair_confirm(confirm: Any, invite_fingerprint: str, own_request_hash: str) -> bool:
    """The checks a device makes on a confirmation (spec 7.4, step 5).

    The identity key signed the certificate, the identity is the one named in
    the invitation, the node key in the certificate signed the confirmation,
    and the confirmation answers this device's own request.
    """
    if not matches("pairConfirm", confirm) or confirm["v"] != WIRE_VERSION:
        return False
    cert = confirm["node_cert"]
    if not verify_node_cert(cert):
        return False
    if fingerprint_of(public_key_from(cert["identity_pk"])) != invite_fingerprint:  # type: ignore[arg-type]
        return False
    node_sign_pk = public_key_from(cert["node_sign_pk"])
    if node_sign_pk is None or not verify_object(confirm, node_sign_pk):
        return False
    return confirm["request"] == own_request_hash


def verify_pair_decline(decline: Any, secret: bytes, own_request_hash: str) -> bool:
    """A device accepts a decline only if its MAC verifies under the invitation secret and it names the device's own request."""
    if not matches("pairDecline", decline) or len(secret) != 32:
        return False
    if decline["v"] != WIRE_VERSION or decline["request"] != own_request_hash:
        return False
    try:
        tag = crypto.from_b64u(decline["mac"])
        data = covered_bytes(decline, _DECLINE_UNSIGNED)
    except ValueError:
        return False
    return crypto.auth_verify(tag, data, secret)
