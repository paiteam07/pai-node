"""Checks inbox objects against the protocol's own schemas.

Nothing that arrives through an inbox is used before it has passed here. The
schema files are copies from the protocol repository (see protocol/SOURCE.json);
they are never retyped.
"""
from __future__ import annotations

import json
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator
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


def _validator(ref: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": ref}, registry=_REGISTRY)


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


def matches(schema: str, value: Any) -> bool:
    """Whether a value is valid under one of the named schemas."""
    return _VALIDATORS[schema].is_valid(value)


class WireFormatError(ValueError):
    """Text from an inbox that is not JSON, or not the object it should be."""


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def parse_json(text: str) -> Any:
    """Parses JSON strictly: NaN and Infinity, which Python's parser accepts, are refused."""
    try:
        return json.loads(text, parse_constant=_no_constants)
    except (ValueError, RecursionError) as err:
        raise WireFormatError("Not JSON") from err
