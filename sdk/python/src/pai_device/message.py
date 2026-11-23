"""Stream messages (spec 8.4) and the ordering rule every receiver follows (spec 8.5)."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from .base32 import CROCKFORD
from .signed import sign_object, verify_object

WIRE_VERSION = "0.1"
UPLINK_TYPES = ("propose", "forget", "ack", "resync")


def timestamp(ms: int) -> str:
    """RFC 3339 in UTC with milliseconds, as the node writes its own timestamps."""
    moment = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def parse_timestamp(text: str) -> float:
    """Milliseconds since the epoch for an RFC 3339 date-time with an offset. Raises ValueError."""
    return datetime.fromisoformat(text.replace("Z", "+00:00") if text.endswith("Z") else text).timestamp() * 1000


def new_message_id(now_ms: int) -> str:
    """`msg_` followed by a ULID: 48 bits of time and 80 random bits, in Crockford base32."""
    value = (now_ms << 80) | int.from_bytes(secrets.token_bytes(10), "big")
    return "msg_" + "".join(CROCKFORD[(value >> (5 * i)) & 31] for i in range(25, -1, -1))


def build_message(*, type: str, sender: str, to: str, seq: int, body: dict[str, Any], sign_sk: bytes, now_ms: int, id: str | None = None, sent_at: str | None = None) -> dict[str, Any]:
    unsigned = {"type": type, "v": WIRE_VERSION, "from": sender, "to": to, "id": id or new_message_id(now_ms), "seq": seq, "sent_at": sent_at or timestamp(now_ms), "body": body}
    return sign_object(unsigned, sign_sk)


def verify_message(message: dict[str, Any], sender_sign_pk: bytes) -> bool:
    return verify_object(message, sender_sign_pk)


def place_in_stream(seq: int, last: int) -> str:
    """Where a message stands against a stream's position: `last` is the highest seq processed in order."""
    if seq <= last:
        return "duplicate"
    return "next" if seq == last + 1 else "ahead"
