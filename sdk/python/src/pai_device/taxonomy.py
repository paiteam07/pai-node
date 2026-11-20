"""Category filters and sensitivity levels (spec 4.1, 4.3, 4.4, 6.2)."""
from __future__ import annotations

from .schema import RESTRICTED

_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "restricted": 4}


def rank(level: str) -> int:
    return _RANK[level]


def top_segment(path: str) -> str:
    return path.split(".", 1)[0]


def is_restricted_category(category: str) -> bool:
    return top_segment(category) in RESTRICTED


def _at_or_below(category: str, path: str) -> bool:
    return category == path or category.startswith(path + ".")


def filter_matches(flt: str, category: str) -> bool:
    """Whether a filter matches a category.

    - "*" matches every category except the restricted ones.
    - "p.*" matches p and every path below it.
    - "p" matches exactly p.
    A restricted category is therefore matched only by a filter whose first segment names it.
    """
    if flt == "*":
        return not is_restricted_category(category)
    if flt.endswith(".*"):
        return _at_or_below(category, flt[:-2])
    return category == flt


def filter_covers(outer: str, inner: str) -> bool:
    """Whether every category `inner` matches is also matched by `outer`."""
    if inner == "*":
        return outer == "*"
    inner_path = inner[:-2] if inner.endswith(".*") else inner
    if outer == "*":
        return not is_restricted_category(inner_path)
    if outer.endswith(".*"):
        return _at_or_below(inner_path, outer[:-2])
    return not inner.endswith(".*") and inner == outer
