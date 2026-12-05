"""Create-or-update calls to Lakewatch, retried: the one retry loop of the parsers, datasources and rules.

Lakewatch fails some calls under load with a server error ("Please try again later") or a rate limit;
those are retried. A create that failed that way can still have made the object, so a retry looks it up
first. And a create can fail and keep the name without the object (a "ghost", socdemo/names.py): the
name is taken, the object is not listed. The object is then created under a suffixed name (_r2, ...).

A ghost and an object that is not listed *yet* look the same: a create that just failed with a server
error may still show up in the listing a while later. So after such a failure, the lookup is repeated
for SETTLE_DELAYS (about two minutes) before the name counts as a ghost; renaming too early would make
a second object over the same data (two datasources over one folder: every row twice).
"""
from __future__ import annotations

import time
from typing import Callable, TypeVar

from socdemo.names import MAX_RENAMES, ghost, renamed

T = TypeVar("T")

# Lakewatch answers some calls with a 500 "Please try again later" or a rate limit; those are retried.
TRANSIENT = ("Please try again later", "TEMPORARILY_UNAVAILABLE", "RESOURCE_EXHAUSTED", "REQUEST_LIMIT_EXCEEDED",
             "Too Many Requests", "429", "503", "DeadlineExceeded", "DEADLINE_EXCEEDED", "timed out")
RETRY_DELAYS = (5, 15, 30)
# After a create of this name failed: how long to look for it before taking the name for a ghost.
SETTLE_DELAYS = (5, 10, 15, 30, 60)


def transient(exc: Exception) -> bool:
    return any(k in f"{type(exc).__name__}: {exc}" for k in TRANSIENT)


def settled_lookup(lookup: Callable[[], T | None], sleep=None) -> T | None:
    """lookup(), again for SETTLE_DELAYS while it finds nothing (a new object can take a while to be listed)."""
    sleep = sleep or time.sleep
    found = lookup()
    for delay in SETTLE_DELAYS:
        if found is not None:
            break
        sleep(delay)
        found = lookup()
    return found


def ensure(attempt: Callable[[str, T | None], object], lookup: Callable[[], T | None], name: str, *, what: str,
           found: T | None = None, ghost_message: str | None = None, sleep=None):
    """attempt(name, found): create the object as `name` (found is None) or update `found`; retried.

    lookup(): the object as listed (under any of its names), or None. On a transient error: wait, look it
    up again, attempt again. On "already exists" without an object: look it up (patiently when a create
    of this name failed before), and when it is still not listed, a ghost: attempt as name_r2, _r3, ...
    up to MAX_RENAMES, then raise RuntimeError(ghost_message). Without ghost_message the error is raised
    instead of renaming."""
    sleep = sleep or time.sleep   # looked up at the call: tests patch time.sleep
    delays, n, current, create_failed = list(RETRY_DELAYS), 1, name, False
    while True:
        try:
            return attempt(current, found)
        except Exception as exc:  # noqa: BLE001 - retried, or raised
            if found is None and ghost(exc):
                found = settled_lookup(lookup, sleep) if create_failed else lookup()
                if found is not None:   # it exists after all: update it instead
                    continue
                if ghost_message is None:
                    raise
                n += 1
                if n > MAX_RENAMES:
                    raise RuntimeError(ghost_message) from exc
                current, create_failed = renamed(name, n), False
                print(f"{what}: the name is a ghost, created as {current}")
                continue
            if not delays or not transient(exc):
                raise
            create_failed = create_failed or found is None
            delay = delays.pop(0)
            print(f"{what}: {type(exc).__name__}, again in {delay}s")
            sleep(delay)
            found = lookup()   # a create that failed can still have made it
