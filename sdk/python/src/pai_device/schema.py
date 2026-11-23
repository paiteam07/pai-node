"""Checks inbox objects against the protocol's own schemas.

Nothing that arrives through an inbox is used before it has passed here. The
schema files are copies from the protocol repository (see protocol/SOURCE.json);
they are never retyped.
"""
from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

_FILES = ["memory.schema.json", "slots.schema.json", "grant.schema.json", "identity.schema.json", "inbox.schema.json"]


def _load(name: str) -> Any:
    return json.loads(resources.files("pai_device.protocol").joinpath(name).read_text(encoding="utf-8"))


# What ECMAScript's \s matches, written out: Python's own \s is a slightly different set.
_JS_SPACE = "\\t\\n\\x0b\\x0c\\r \\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"


def _ecmascript_pattern(pattern: str) -> str:
    """Rewrites a schema pattern so that Python's `re` reads it as ECMAScript does.

    JSON Schema patterns are ECMAScript regular expressions. Three things the
    protocol's schemas use mean something else in Python: `$` also matches
    before a final newline, `\\d` matches every Unicode digit, and `\\s` is a
    different set of characters. Without this, a value the node refuses could
    pass here.
    """
    out = []
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt == "d":
                out.append("0-9" if in_class else "[0-9]")
            elif nxt == "s":
                out.append(_JS_SPACE if in_class else f"[{_JS_SPACE}]")
            elif nxt in "wWDSbB":
                raise ValueError(f"A schema pattern uses \\{nxt}, which this SDK does not translate")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "$" and not in_class:
            out.append("\\Z")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _with_ecmascript_patterns(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: (_ecmascript_pattern(v) if k == "pattern" and isinstance(v, str) else _with_ecmascript_patterns(v)) for k, v in node.items()}
    if isinstance(node, list):
        return [_with_ecmascript_patterns(v) for v in node]
    return node


_SCHEMAS = {name: _with_ecmascript_patterns(_load(name)) for name in _FILES}
_REGISTRY = Registry().with_resources([(schema["$id"], Resource.from_contents(schema)) for schema in _SCHEMAS.values()])


_DATE_TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[tT\s](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[zZ]|([+-])(\d{2})(?::?(\d{2}))?)\Z", re.ASCII)
_DAYS = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def is_date_time(value: Any) -> bool:
    """Whether a string is a real RFC 3339 date-time with an offset.

    The schemas mark timestamps `format: date-time`, and the reference node
    checks that format. A shape check alone would let through the 30th of
    February or hour 25, and this SDK would then apply a message the node's
    own implementation refuses. The rules are those of the node's validator:
    a real calendar date, a real time of day, an offset of at most 23:59, and
    a second of 60 only as a leap second, at 23:59:60 UTC.
    """
    if not isinstance(value, str):
        return True
    match = _DATE_TIME_RE.match(value)
    if not match:
        return False
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    leap_year = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    if not 1 <= month <= 12 or not 1 <= day <= (29 if month == 2 and leap_year else _DAYS[month]):
        return False
    offset_hours = int(match.group(8) or 0)
    offset_minutes = int(match.group(9) or 0)
    if offset_hours > 23 or offset_minutes > 59:
        return False
    if hour <= 23 and minute <= 59 and second < 60:
        return True
    # What is left is accepted only as a leap second: 23:59:60 once the offset is taken away. This follows
    # the node's validator step by step, so that the two agree on every string.
    sign = -1 if match.group(7) == "-" else 1
    utc_minute = minute - sign * offset_minutes
    utc_hour = hour - sign * offset_hours - (1 if utc_minute < 0 else 0)
    return (utc_hour == 23 or utc_hour == -1) and (utc_minute == 59 or utc_minute == -1) and second < 61


_FORMATS = FormatChecker(formats=())
_FORMATS.checks("date-time")(is_date_time)


def _validator(ref: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": ref}, registry=_REGISTRY, format_checker=_FORMATS)


_VALIDATORS = {
    "inbox": _validator("inbox.schema.json"),
    "pairInvite": _validator("identity.schema.json#/$defs/pairInvite"),
    "pairRequest": _validator("identity.schema.json#/$defs/pairRequest"),
    "pairConfirm": _validator("identity.schema.json#/$defs/pairConfirm"),
    "pairDecline": _validator("identity.schema.json#/$defs/pairDecline"),
    "nodeCert": _validator("identity.schema.json#/$defs/nodeCert"),
}

#: The notice that opens every result carrying memories (spec 5.2.3), read from the tool definition.
NOTICE: str = _load("memory_get.json")["outputSchema"]["$defs"]["notice"]["const"]

#: Top-level categories whose memories are restricted (spec 4.4), read from the spec's own table.
RESTRICTED: frozenset[str] = frozenset(c["category"] for c in _load("taxonomy.json")["categories"] if c["restricted"])

#: The protocol commit these files were copied from.
PROTOCOL_COMMIT: str = _load("SOURCE.json")["commit"]


#: The deepest nesting accepted in an inbox object. Real ones are a handful of levels deep.
MAX_DEPTH = 32


def _too_deep(value: Any, left: int) -> bool:
    if not isinstance(value, (dict, list)):
        return False
    if left == 0:
        return True
    return any(_too_deep(v, left - 1) for v in (value.values() if isinstance(value, dict) else value))


def matches(schema: str, value: Any) -> bool:
    """Whether a value is valid under one of the named schemas."""
    # Refused before validation: every implementation must agree on what is too deep, whatever its own limits.
    return not _too_deep(value, MAX_DEPTH) and _VALIDATORS[schema].is_valid(value)


class WireFormatError(ValueError):
    """Text from an inbox that is not JSON, or not the object it should be."""


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _js_float(text: str) -> int | float:
    """A JSON number with a fraction or exponent, as ECMAScript holds it: `1.0` is the integer 1."""
    value = float(text)
    return int(value) if value.is_integer() and abs(value) < 2**63 else value


def _js_int(text: str) -> int | float:
    """A JSON integer as ECMAScript holds it: a double, so anything beyond 2^53 is rounded to the nearest one."""
    value = int(text)
    if -(2**53) <= value <= 2**53:
        return value
    rounded = float(value)
    return int(rounded) if abs(rounded) < 2**63 else rounded


def parse_json(text: str) -> Any:
    """Parses JSON as the reference implementation's language does.

    Numbers come out as the values ECMAScript would hold, so that a sequence
    number written `2.0`, or one beyond 2^53, means the same here as on the
    node. NaN and Infinity, which Python's parser accepts, are refused, and so
    is a byte order mark.
    """
    try:
        return json.loads(text, parse_constant=_no_constants, parse_float=_js_float, parse_int=_js_int)
    except (ValueError, RecursionError, OverflowError) as err:
        raise WireFormatError("Not JSON") from None
