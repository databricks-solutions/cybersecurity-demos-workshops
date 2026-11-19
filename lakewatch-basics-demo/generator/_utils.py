"""Shared helpers for the demo data generators.

Time formatters, file writers (uncompressed — gzip is non-splittable for Spark),
randomness helpers, and small data-shape conveniences.
"""
from __future__ import annotations

import json
import random
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence


# ─── Time formatting ───────────────────────────────────────────────────────

def iso8601(ts: datetime) -> str:
    """Format a timestamp as ISO-8601 UTC with trailing 'Z' (Azure Monitor style).

    Examples:
        2026-04-21T13:09:18.4275356Z
    """
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    # Use 7-digit fractional seconds to match Azure samples (.NET DateTime)
    micros = ts.microsecond
    fractional = f"{micros:06d}0"  # 7 digits
    return ts.strftime("%Y-%m-%dT%H:%M:%S") + "." + fractional + "Z"


def epoch_seconds_str(ts: datetime) -> str:
    """Format a timestamp as 'seconds.millis' string (CrowdStrike style).

    Examples:
        1660434667.610
    """
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    epoch = ts.timestamp()
    # CrowdStrike samples truncate to 3 decimal places.
    return f"{epoch:.3f}"


def epoch_millis(ts: datetime) -> int:
    """Format a timestamp as epoch milliseconds (some CrowdStrike fields)."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return int(ts.timestamp() * 1000)


def run_id(t0: datetime) -> str:
    """Per-run identifier used in filenames to avoid collisions across runs.

    Derived from `t0` so the value is stable within a single run and unique
    across runs (resolution: 1 second). When gen_all.py passes the same `t0`
    to all 5 generators, they all get the same run_id — useful for grouping.
    """
    if t0.tzinfo is None:
        t0 = t0.replace(tzinfo=timezone.utc)
    else:
        t0 = t0.astimezone(timezone.utc)
    return t0.strftime("%Y%m%dT%H%M%SZ")


# ─── Randomness helpers ────────────────────────────────────────────────────

def make_rng(seed: int) -> random.Random:
    """Return an isolated Random instance — generators should never use
    the global `random` module so runs are deterministic."""
    return random.Random(seed)


def random_jitter(base: datetime, max_minutes: int, rng: random.Random) -> datetime:
    """Add a uniform random offset between 0 and max_minutes to `base`."""
    offset_seconds = rng.uniform(0, max_minutes * 60)
    return base + timedelta(seconds=offset_seconds)


def uuid_hex(rng: random.Random) -> str:
    """Generate a 32-character lowercase hex UUID using the provided RNG.

    Standard uuid.uuid4() uses os.urandom and ignores random.Random, so we
    fabricate hex digits manually for determinism.
    """
    return "".join(f"{rng.randrange(16):x}" for _ in range(32))


# ─── File writers (uncompressed; gzip is non-splittable for Spark) ─────────

def write_jsonl(events: Iterable[dict[str, Any]], path: str) -> None:
    """Write events as JSON Lines (one record per line, UTF-8, no compression)."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, separators=(",", ":")))
            f.write("\n")


def write_xml(elements: Iterable[ET.Element], path: str) -> None:
    """Write Event elements wrapped in <Events> root as XML (uncompressed)."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    root = ET.Element("Events")
    for el in elements:
        root.append(el)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    with open(path, "wb") as f:
        f.write(xml_bytes)


def write_xml_chunked(elements: Sequence[ET.Element], dir_path: str,
                       prefix: str, chunk_size: int = 1000) -> list[str]:
    """Split `elements` into files of `chunk_size` records each.

    Files are named `<dir_path>/<prefix>-NNNN.xml` (4-digit zero-padded
    chunk index, starting at 0). Returns the list of paths written.
    """
    Path(dir_path).mkdir(parents=True, exist_ok=True)
    paths: list[str] = []
    for idx in range(0, len(elements), chunk_size):
        chunk = elements[idx:idx + chunk_size]
        out_path = str(Path(dir_path) / f"{prefix}-{idx // chunk_size:04d}.xml")
        write_xml(chunk, out_path)
        paths.append(out_path)
    return paths
