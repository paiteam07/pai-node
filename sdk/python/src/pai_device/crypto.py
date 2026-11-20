"""The cryptographic primitives the protocol names (spec 7.1), from libsodium through PyNaCl.

Nothing here is invented: each function is one libsodium call, or, for
``crypto_auth``, the standard construction libsodium itself uses.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re

import nacl.bindings as sodium
import nacl.exceptions
import nacl.public
import nacl.pwhash
import nacl.signing

_B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def b64u(data: bytes) -> str:
    """base64url without padding (spec 7.1)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_b64u(text: str) -> bytes:
    """Decodes base64url without padding. Refuses anything that is not the one canonical encoding of its bytes."""
    if not isinstance(text, str) or not _B64U_RE.match(text):
        raise ValueError("Not base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u(data) != text:
        raise ValueError("Not canonical base64url")
    return data


def blake2b(data: bytes, size: int = 32) -> bytes:
    """Unkeyed BLAKE2b, as libsodium's crypto_generichash (spec 7.1)."""
    return hashlib.blake2b(data, digest_size=size).digest()


def auth(message: bytes, key: bytes) -> bytes:
    """crypto_auth: HMAC-SHA-512 truncated to 32 bytes."""
    return hmac.new(key, message, hashlib.sha512).digest()[:32]


def auth_verify(tag: bytes, message: bytes, key: bytes) -> bool:
    return len(tag) == 32 and hmac.compare_digest(tag, auth(message, key))


def new_signing_key() -> tuple[bytes, bytes]:
    """A new Ed25519 key pair: (public key, 64-byte secret key as libsodium stores it)."""
    key = nacl.signing.SigningKey.generate()
    public = bytes(key.verify_key)
    return public, bytes(key) + public


def new_encryption_key() -> tuple[bytes, bytes]:
    """A new X25519 key pair: (public key, secret key)."""
    key = nacl.public.PrivateKey.generate()
    return bytes(key.public_key), bytes(key)


def sign(message: bytes, sign_sk: bytes) -> bytes:
    """A detached Ed25519 signature. `sign_sk` is the 64-byte secret key; its first 32 bytes are the seed."""
    return nacl.signing.SigningKey(sign_sk[:32]).sign(message).signature


def verify(signature: bytes, message: bytes, sign_pk: bytes) -> bool:
    """True only for a signature that verifies. Never raises."""
    if len(signature) != 64 or len(sign_pk) != 32:
        return False
    try:
        nacl.signing.VerifyKey(sign_pk).verify(message, signature)
        return True
    except (nacl.exceptions.BadSignatureError, nacl.exceptions.CryptoError, ValueError, TypeError):
        return False


def seal(message: bytes, enc_pk: bytes) -> bytes:
    """crypto_box_seal."""
    return nacl.public.SealedBox(nacl.public.PublicKey(enc_pk)).encrypt(message)


def seal_open(box: bytes, enc_sk: bytes) -> bytes:
    """crypto_box_seal_open. Raises ValueError if the box does not open."""
    try:
        return nacl.public.SealedBox(nacl.public.PrivateKey(enc_sk)).decrypt(box)
    except (nacl.exceptions.CryptoError, ValueError, TypeError) as err:
        raise ValueError("The box could not be opened") from err


def usable_encryption_key(enc_pk: bytes) -> bool:
    """Whether a message can be sealed to this X25519 key.

    A key of small order (all zeros, for example) has the right length but
    makes sealing fail, so a key taken from someone else is checked before
    anything depends on it.
    """
    if len(enc_pk) != 32:
        return False
    try:
        seal(b"\x00", enc_pk)
        return True
    except Exception:  # noqa: BLE001 - whatever libsodium raises, the key is not usable
        return False


def pad(data: bytes, block: int) -> bytes:
    """sodium_pad."""
    return sodium.sodium_pad(data, block)


def unpad(data: bytes, block: int) -> bytes:
    """sodium_unpad. Raises ValueError for invalid padding."""
    try:
        return sodium.sodium_unpad(data, block)
    except (nacl.exceptions.CryptoError, ValueError, TypeError) as err:
        raise ValueError("Invalid padding") from err


def argon2id(password: bytes, salt: bytes, opslimit: int, memlimit: int, size: int = 32) -> bytes:
    """crypto_pwhash with Argon2id (version 1.3)."""
    return nacl.pwhash.argon2id.kdf(size, password, salt, opslimit=opslimit, memlimit=memlimit)


def aead_decrypt(ciphertext: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
    """crypto_aead_xchacha20poly1305_ietf_decrypt. Raises ValueError if it does not verify."""
    try:
        return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)
    except (nacl.exceptions.CryptoError, ValueError, TypeError) as err:
        raise ValueError("The ciphertext did not verify") from err


def aead_encrypt(message: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
    """crypto_aead_xchacha20poly1305_ietf_encrypt."""
    return sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(message, aad, nonce, key)
