"""Crockford base32 as the protocol uses it (spec 7.1).

Bits most significant first, the last character zero-padded, no "=" and no check character.
"""
from __future__ import annotations

import re
import secrets

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
INBOX_ID_RE = re.compile(r"^ibx_[0-9A-HJKMNP-TV-Z]{26}$")


def base32_encode(data: bytes) -> str:
    """Encodes any number of bytes. A final partial group is padded with zero bits."""
    out = []
    buffer = 0
    bits = 0
    for byte in data:
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= 5:
            out.append(CROCKFORD[(buffer >> (bits - 5)) & 31])
            bits -= 5
        buffer &= (1 << bits) - 1
    if bits > 0:
        out.append(CROCKFORD[(buffer << (5 - bits)) & 31])
    return "".join(out)


def normalize_typed(text: str) -> str:
    """Reads what a person typed (spec 7.1).

    Case, hyphens and spaces are ignored, O is read as 0, I and L as 1, and any
    other character is refused with ValueError.
    """
    # Only the 26 ASCII letters change case. A general upper-casing would turn "ı" into "I" and "ſ" into "S".
    clean = re.sub(r"[a-z]", lambda m: m.group(0).upper(), re.sub(r"[ \t\r\n-]", "", text)).replace("O", "0").replace("I", "1").replace("L", "1")
    for ch in clean:
        if ch not in CROCKFORD:
            raise ValueError("The code contains a character that is not allowed.")
    return clean


def new_inbox_id() -> str:
    """A new inbox id: 128 random bits as 26 characters (spec 8.1). Never derived from any identity."""
    return "ibx_" + base32_encode(secrets.token_bytes(16))
