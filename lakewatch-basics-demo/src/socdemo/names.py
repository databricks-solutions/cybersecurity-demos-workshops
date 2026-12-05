"""Lakewatch "ghosts": a create that fails with a server error can keep the name without the object (the
name is taken, the object is not listed and cannot be read or deleted; only dropping the schema frees it).
The demo then creates the object under the name with a short suffix (_r2, _r3, ...) and goes on; every
lookup by name accepts the suffix (canonical)."""
from __future__ import annotations

import re

RENAMED = re.compile(r"_r\d+(?=__|$)")
MAX_RENAMES = 5


def canonical(name: str | None) -> str:
    """The name in the demo's files: without the _r<n> of a renamed rule or datasource."""
    return RENAMED.sub("", name or "", count=1)


def renamed(name: str, n: int) -> str:
    """name with _r<n>: before the __<source> of a rule (so the base rule and the source still parse),
    else at the end (datasources)."""
    base, sep, source = name.partition("__")
    return f"{base}_r{n}{sep}{source}"


def ghost(exc: Exception) -> bool:
    return "already exists" in str(exc)
