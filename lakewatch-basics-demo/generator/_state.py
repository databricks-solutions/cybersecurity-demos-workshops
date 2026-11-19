"""The time of the last generator run, kept in the raw volume, so that stream runs do not overlap.

A seed run writes history up to its t0. The next stream run (the daily job) writes only the time since
then, capped at STREAM_WINDOW_HOURS (24). Without this, the first daily run after a seed wrote the last
24 hours again: two copies of every event, and beacon gaps that no longer look regular.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import config

STATE_FILE = "_generator_state.json"


def stream_window_hours(volume_base, t0: datetime) -> float:
    """Hours since the last run's t0, in (0, STREAM_WINDOW_HOURS]; STREAM_WINDOW_HOURS without a state."""
    cap = config.STREAM_WINDOW_HOURS
    try:
        last = datetime.fromisoformat(json.loads((Path(volume_base) / STATE_FILE).read_text())["t0"])
    except (OSError, ValueError, KeyError, TypeError):
        return cap
    hours = (t0 - last).total_seconds() / 3600
    return round(hours, 4) if 0 < hours < cap else cap


def write_state(volume_base, t0: datetime) -> None:
    (Path(volume_base) / STATE_FILE).write_text(json.dumps({"t0": t0.isoformat()}))


def prepare_window(mode: str, volume_base, t0: datetime) -> float | None:
    """For a stream run, set config.STREAM_WINDOW_HOURS to the time since the last run and
    config.PLANT_INCIDENTS (False for a run shorter than a full window); return the window."""
    if mode != "stream":
        config.PLANT_INCIDENTS = True
        return None
    cap = config.STREAM_WINDOW_HOURS
    config.STREAM_WINDOW_HOURS = stream_window_hours(volume_base, t0)
    # A short catch-up run (less than a full window since the last run) plants no scripted incidents.
    config.PLANT_INCIDENTS = config.STREAM_WINDOW_HOURS >= cap
    return config.STREAM_WINDOW_HOURS
