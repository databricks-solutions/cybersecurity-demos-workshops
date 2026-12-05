"""Shared helpers for the demo data generators.

Time formatters, file writers (uncompressed — gzip is non-splittable for Spark),
randomness helpers, and small data-shape conveniences.
"""
from __future__ import annotations

import gzip
import json
import random
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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


# ─── Fan-out: one job task per source and shard ───────────────────────────

def first_shard() -> bool:
    """True in the task that writes a source's scripted incidents and its files without chunks."""
    import config
    return config.SHARD == 0


def shard_of(specs: Sequence) -> list:
    """The background chunk specs of this task: every config.SHARDS-th, from config.SHARD. A chunk's events
    depend only on its spec (its RNG is seeded by the chunk index), so the files are the same whatever the
    number of shards."""
    import config
    return [spec for i, spec in enumerate(specs) if i % config.SHARDS == config.SHARD]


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

_PENDING: list | None = None   # the writes of the open parallel_writes(), or None
_POOL: ThreadPoolExecutor | None = None


@contextmanager
def parallel_writes(workers: int = 16):
    """Inside (also as a decorator), write_file only queues the file; the files are written by `workers`
    threads, all of them done (or the first error raised) on the way out. On a UC volume each file costs
    about half a second (the upload on close), whatever its size: a seed task wrote 130 files in 80 s one
    by one. The files and their contents are the same. Nested: the outer one waits."""
    global _PENDING, _POOL
    if _PENDING is not None:
        yield
        return
    _PENDING, _POOL = [], ThreadPoolExecutor(max_workers=workers)
    try:
        yield
        for future in _PENDING:
            future.result()
    finally:
        _POOL.shutdown(wait=True)
        _PENDING = _POOL = None


def _write_bytes(p: Path, payload: bytes) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "wb") as f:
        f.write(payload)


def write_file(path: str, payload: bytes, compress: bool | None = None) -> str:
    """Write one raw file in one call; with config.COMPRESS_RAW as <path>.gz (gzip level 1). Returns the path.

    The seed run's tasks share the write throughput of the volume (about 25 MB/s for one writer, less with
    many): gzip writes about 8x fewer bytes for under a second of CPU per 100 MB. Auto Loader reads .gz files
    by the file extension. Not for XML (compress=False): Spark plans the read by the bytes on disk, so gzipped
    XML gets few tasks, and parsing XML is slow; the raw stage of the Windows events took 3x as long."""
    import config
    p = Path(path)
    if config.COMPRESS_RAW if compress is None else compress:
        payload, p = gzip.compress(payload, compresslevel=1, mtime=0), p.with_name(p.name + ".gz")
    if _PENDING is not None:
        _PENDING.append(_POOL.submit(_write_bytes, p, payload))
    else:
        _write_bytes(p, payload)
    return str(p)


def write_jsonl(events: Iterable[dict[str, Any]], path: str) -> str:
    """Write events as JSON Lines (one record per line, UTF-8). Returns the path (write_file)."""
    return write_file(path, "".join(json.dumps(ev, separators=(",", ":")) + "\n" for ev in events).encode("utf-8"))


def write_xml(elements: Iterable[ET.Element], path: str) -> str:
    """Write Event elements wrapped in <Events> root as XML, never compressed. Returns the path (write_file)."""
    root = ET.Element("Events")
    for el in elements:
        root.append(el)
    return write_file(path, ET.tostring(root, encoding="utf-8", xml_declaration=True), compress=False)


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
        paths.append(write_xml(chunk, out_path))
    return paths
