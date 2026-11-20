"""Inbox envelopes (spec 8.3).

    envelope = crypto_box_seal(sodium_pad(plaintext), recipient_encryption_key)

The plaintext is padded up to the smallest of four block sizes, so a relay
learns only which of four lengths a message has.
"""
from __future__ import annotations

from . import crypto

BLOCK_SIZES = (1024, 4096, 16384, 65536)
_SEAL_BYTES = 48
ENVELOPE_SIZES = tuple(b + _SEAL_BYTES for b in BLOCK_SIZES)
#: sodium_pad always adds at least one byte, so a block of 65,536 holds 65,535 bytes of content.
MAX_PLAINTEXT_BYTES = BLOCK_SIZES[-1] - 1


class EnvelopeError(ValueError):
    pass


def is_envelope_size(length: int) -> bool:
    return length in ENVELOPE_SIZES


def seal_envelope(plaintext: str, recipient_enc_pk: bytes) -> bytes:
    """Seals one inbox object, given as its JSON text, to the recipient's encryption key."""
    data = plaintext.encode("utf-8")
    block = next((b for b in BLOCK_SIZES if len(data) < b), None)
    if block is None:
        raise EnvelopeError(f"The message is too large for one envelope ({len(data)} bytes, at most {MAX_PLAINTEXT_BYTES})")
    padded = crypto.pad(data, block)
    if len(padded) != block:
        raise EnvelopeError("Padding produced an unexpected length")
    return crypto.seal(padded, recipient_enc_pk)


def open_envelope(envelope: bytes, enc_sk: bytes) -> str:
    """Opens an envelope and returns the JSON text. Raises EnvelopeError for a wrong length, a failed decryption or bad padding."""
    if not is_envelope_size(len(envelope)):
        raise EnvelopeError("The envelope does not have one of the four allowed lengths")
    try:
        padded = crypto.seal_open(envelope, enc_sk)
        data = crypto.unpad(padded, len(padded))
        return data.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as err:
        raise EnvelopeError("The envelope could not be opened") from err
