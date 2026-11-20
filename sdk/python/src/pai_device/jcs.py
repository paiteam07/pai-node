"""JSON Canonicalization Scheme (RFC 8785).

Every signature and MAC in the protocol covers an object in this form (spec 7.1).
RFC 8785 serializes numbers and strings the way ECMAScript does. Python's own
``repr`` of a float differs from that in several ranges (``1e-07`` against
``1e-7``, ``1e+20`` against ``100000000000000000000``), so numbers are formatted
here by the ECMAScript rules.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Any


class CanonicalizationError(ValueError):
    """The value has no canonical form."""


def _number(value: int | float) -> str:
    try:
        x = float(value)
    except OverflowError as err:
        raise CanonicalizationError("A number outside the range of a double has no canonical form") from err
    if x != x or x in (float("inf"), float("-inf")):
        raise CanonicalizationError("A number that is not finite has no canonical form")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    # repr gives the shortest digits that read back as the same double, which is what ECMAScript uses.
    parts = Decimal(repr(abs(x))).as_tuple()
    digits = list(parts.digits)
    exponent = int(parts.exponent)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exponent += 1
    text = "".join(str(d) for d in digits)
    k = len(text)
    n = k + exponent  # the value is 0.<text> times ten to the n
    if k <= n <= 21:
        return sign + text + "0" * (n - k)
    if 0 < n <= 21:
        return sign + text[:n] + "." + text[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + text
    e = n - 1
    mantissa = text if k == 1 else text[0] + "." + text[1:]
    return f"{sign}{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"


_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _string(text: str) -> str:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as err:
        raise CanonicalizationError("A string with a lone surrogate has no canonical form") from err
    out = ['"']
    for ch in text:
        code = ord(ch)
        if code in _ESCAPES:
            out.append(_ESCAPES[code])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonicalize(value: Any) -> str:
    """Returns the canonical JSON text of a value, or raises CanonicalizationError."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError("Member names must be strings")
        # RFC 8785 orders member names by UTF-16 code units.
        keys = sorted(value, key=lambda k: _string(k) and k.encode("utf-16-be"))
        return "{" + ",".join(f"{_string(k)}:{canonicalize(value[k])}" for k in keys) + "}"
    raise CanonicalizationError(f"A value of type {type(value).__name__} has no canonical form")
