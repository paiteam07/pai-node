"""Signed JSON objects (spec 7.1).

The signature covers the object without its signature members, canonicalized with RFC 8785.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from . import crypto
from .jcs import CanonicalizationError, canonicalize

_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def covered_bytes(obj: dict[str, Any], without: Iterable[str]) -> bytes:
    """The bytes a signature or MAC covers: the object without the named members, in canonical form."""
    skip = set(without)
    return canonicalize({k: v for k, v in obj.items() if k not in skip}).encode("utf-8")


def sign_object(obj: dict[str, Any], sign_sk: bytes) -> dict[str, Any]:
    """Returns the object with `sig` added. The object must not carry a `sig` yet."""
    if "sig" in obj:
        raise ValueError("The object is already signed")
    return {**obj, "sig": crypto.b64u(crypto.sign(covered_bytes(obj, ["sig"]), sign_sk))}


def verify_bytes(data: bytes, signature: Any, sign_pk: bytes) -> bool:
    """True only for a well-formed signature that verifies. Never raises."""
    if not isinstance(signature, str) or not _SIG_RE.match(signature):
        return False
    try:
        return crypto.verify(crypto.from_b64u(signature), data, sign_pk)
    except ValueError:
        return False


def verify_object(obj: Any, sign_pk: bytes) -> bool:
    """Verifies `sig` over the object without `sig`. Never raises."""
    if not isinstance(obj, dict):
        return False
    try:
        data = covered_bytes(obj, ["sig"])
    except CanonicalizationError:
        return False
    return verify_bytes(data, obj.get("sig"), sign_pk)


def public_key_from(text: Any) -> bytes | None:
    """A 32-byte public key from its base64url form, or None if it is not one."""
    if not isinstance(text, str) or not _KEY_RE.match(text):
        return None
    try:
        data = crypto.from_b64u(text)
    except ValueError:
        return None
    return data if len(data) == 32 else None
