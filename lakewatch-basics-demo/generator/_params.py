"""Apply the job parameters of gen_all.py to config (the generators read config at call time)."""
from __future__ import annotations

import config


def apply_params(params: dict[str, str]) -> None:
    """Keys: catalog, schema, volume (the raw volume), events_per_day, history_days."""
    config.VOLUME_BASE = f"/Volumes/{params['catalog']}/{params['schema']}/{params['volume']}"
    config.EVENTS_PER_DAY_TARGET = int(params["events_per_day"])
    config.SEED_HISTORY_DAYS = int(params["history_days"])
