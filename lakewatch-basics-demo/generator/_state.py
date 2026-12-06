"""The time of the last generator run, kept in the raw volume, so that stream runs do not overlap.

A seed run writes history up to its t0. The next stream run (the daily job) writes only the time since
then, capped at STREAM_WINDOW_HOURS (24). Without this, the first daily run after a seed wrote the last
24 hours again: two copies of every event, and beacon gaps that no longer look regular.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import config

STATE_FILE = "_generator_state.json"
# A daily run that starts up to this much earlier than a full window after the last run still plants the scripted
# incidents (2026-12-06: the job often starts seconds or minutes early, and such runs planted nothing). The largest
# fixed incident offset is 21 h before t0 (incident A, plus 1 h of follow-up), so it stays inside the window.
PLANT_TOLERANCE_HOURS = 1.0


def aware(t: datetime) -> datetime:
    """t with a time zone: a time without one is UTC (the demo's times are UTC)."""
    return t if t.tzinfo is not None else t.replace(tzinfo=timezone.utc)


def resolve_t0(t0_param: str, start_ms: str) -> datetime:
    """The run's "now": the t0 parameter (ISO; UTC unless it says otherwise), else the job run's start
    (the same in every task), else now. Always with a time zone: the state file is compared with it."""
    if t0_param.strip():
        return aware(datetime.fromisoformat(t0_param.strip().replace("Z", "+00:00")))
    if start_ms.strip():
        return datetime.fromtimestamp(int(start_ms) / 1000, tz=timezone.utc)
    return datetime.now(tz=timezone.utc)


def stream_window_hours(volume_base, t0: datetime) -> float:
    """Hours since the last run's t0, in (0, STREAM_WINDOW_HOURS]; STREAM_WINDOW_HOURS without a state."""
    cap = config.STREAM_WINDOW_HOURS
    try:
        last = aware(datetime.fromisoformat(json.loads((Path(volume_base) / STATE_FILE).read_text())["t0"]))
    except (OSError, ValueError, KeyError, TypeError):
        return cap
    hours = (aware(t0) - last).total_seconds() / 3600
    return round(hours, 4) if 0 < hours < cap else cap


def write_state(volume_base, t0: datetime) -> None:
    (Path(volume_base) / STATE_FILE).write_text(json.dumps({"t0": aware(t0).isoformat()}))


def prepare_window(mode: str, volume_base, t0: datetime) -> float | None:
    """For a stream run, set config.STREAM_WINDOW_HOURS to the time since the last run and
    config.PLANT_INCIDENTS (False for a run shorter than a full window); return the window."""
    if mode != "stream":
        config.PLANT_INCIDENTS = True
        return None
    cap = config.STREAM_WINDOW_HOURS
    config.STREAM_WINDOW_HOURS = stream_window_hours(volume_base, t0)
    # A short catch-up run (clearly less than a full window since the last run) plants no scripted incidents.
    config.PLANT_INCIDENTS = config.STREAM_WINDOW_HOURS >= cap - PLANT_TOLERANCE_HOURS
    return config.STREAM_WINDOW_HOURS
