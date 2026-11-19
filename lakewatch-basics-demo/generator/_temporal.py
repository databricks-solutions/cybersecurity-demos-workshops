"""Temporal weighting for the demo data generators.

Two effects layered on top of uniform sampling:

1. **Diurnal curve** — events cluster in business hours. The morning ramp
   peaks 09:00–11:00 and 13:00–16:00; nights are quiet. Weekends have a
   flatter, lower-amplitude curve.

2. **Per-day jitter** — each day gets a multiplicative factor in roughly
   [0.75, 1.25] on weekdays and [0.5, 1.0] on weekends, plus ~5% chance
   of a "spike day" at 1.3–1.6. The factor is deterministic for a given
   (date, base_seed) so all 5 generators agree on which days are busy.

Combined, samplers produce non-uniform timestamps so the generated data
no longer looks identical day-to-day or hour-to-hour.
"""
from __future__ import annotations

import bisect
import random
from datetime import datetime, timedelta
from functools import lru_cache


# Weekday hour weights (0..23). Mean ≈ 1.0; ratio peak/trough ≈ 20×.
HOUR_WEIGHTS_WEEKDAY: tuple[float, ...] = (
    0.15, 0.10, 0.10, 0.10, 0.10, 0.15,   # 00–05 night
    0.40, 0.80, 1.60, 2.10, 2.20, 1.90,   # 06–11 ramp + late-morning peak
    1.30, 1.70, 2.00, 1.90, 1.60, 1.20,   # 12–17 lunch dip + afternoon peak
    0.80, 0.55, 0.40, 0.30, 0.22, 0.18,   # 18–23 evening / late night
)

# Weekend curve: flatter, lower amplitude, later peak (people sleep in).
HOUR_WEIGHTS_WEEKEND: tuple[float, ...] = (
    0.18, 0.12, 0.10, 0.10, 0.10, 0.12,
    0.20, 0.30, 0.45, 0.65, 0.80, 0.90,
    0.95, 0.95, 0.85, 0.80, 0.70, 0.60,
    0.55, 0.50, 0.45, 0.35, 0.25, 0.20,
)


def hour_weight(ts: datetime) -> float:
    """Return the diurnal weight for the hour-of-day of `ts`. Weekend-aware."""
    table = HOUR_WEIGHTS_WEEKEND if ts.weekday() >= 5 else HOUR_WEIGHTS_WEEKDAY
    return table[ts.hour]


@lru_cache(maxsize=4096)
def day_factor(day_ordinal: int, base_seed: int) -> float:
    """Multiplicative per-day variation. Deterministic for (date, base_seed).

    Uses XOR seeding so we don't depend on Python's hash randomization
    (`PYTHONHASHSEED`). Cached so the sampler doesn't recompute per hour.
    """
    rng = random.Random(base_seed ^ (day_ordinal * 73856093))
    # weekday() on a datetime returns 0=Mon..6=Sun; reconstruct from ordinal:
    #   ordinal 1 = Jan 1 of year 1 = Monday, so (ordinal - 1) % 7 = 0 for Mon.
    weekday = (day_ordinal - 1) % 7
    is_weekend = weekday >= 5
    if is_weekend:
        return rng.uniform(0.5, 1.0)
    if rng.random() < 0.05:
        return rng.uniform(1.3, 1.6)   # ~5% spike days
    return rng.uniform(0.75, 1.25)


class TimestampSampler:
    """Inverse-CDF sampler for diurnally-weighted timestamps in a window.

    Pre-computes per-hour cumulative weights at construction; each
    `sample()` call is O(log N) via bisect. Build cost is tiny
    (24 × N_days entries — ≤ 720 for a 30-day window).
    """

    def __init__(self, window_start: datetime, window_end: datetime,
                 base_seed: int = 0):
        self.window_start = window_start
        self.window_end = window_end
        self.hour_starts: list[datetime] = []
        self.hour_ends: list[datetime] = []
        weights: list[float] = []
        t = window_start.replace(minute=0, second=0, microsecond=0)
        while t < window_end:
            hs = max(t, window_start)
            he = min(t + timedelta(hours=1), window_end)
            if he > hs:
                coverage = (he - hs).total_seconds() / 3600.0
                w = hour_weight(t) * day_factor(t.toordinal(), base_seed) * coverage
                self.hour_starts.append(hs)
                self.hour_ends.append(he)
                weights.append(w)
            t += timedelta(hours=1)
        cum = 0.0
        self.cum_weights: list[float] = []
        for w in weights:
            cum += w
            self.cum_weights.append(cum)
        self.total = cum

    def sample(self, rng: random.Random) -> datetime:
        """Return a timestamp sampled from the diurnal distribution."""
        if not self.cum_weights or self.total <= 0:
            # Degenerate (empty window or all-zero weights) → uniform fallback.
            span = (self.window_end - self.window_start).total_seconds()
            return self.window_start + timedelta(seconds=rng.uniform(0, span))
        r = rng.uniform(0, self.total)
        idx = bisect.bisect_left(self.cum_weights, r)
        if idx >= len(self.hour_starts):
            idx = len(self.hour_starts) - 1
        hs, he = self.hour_starts[idx], self.hour_ends[idx]
        return hs + timedelta(seconds=rng.uniform(0, (he - hs).total_seconds()))


def sampler_for(window_start: datetime, window_end: datetime,
                base_seed: int | None = None) -> TimestampSampler:
    """Factory: build a sampler using `base_seed` (defaults to config.RANDOM_SEED).

    Passing the same `base_seed` from every generator (gen_all.py does this
    implicitly via the shared `seed` param) makes them agree on which days
    are busy — useful for cross-source correlation.
    """
    if base_seed is None:
        import config
        base_seed = config.RANDOM_SEED
    return TimestampSampler(window_start, window_end, base_seed=base_seed)


def beacon_schedule(active_start: datetime, active_end: datetime,
                    interval_s: float, jitter_frac: float,
                    rng: random.Random) -> list[datetime]:
    """Regular C2-beacon callbacks from active_start up to active_end.

    One tick per ~interval_s, each step perturbed by ±jitter_frac (uniform),
    modelling a sleep+jitter beacon: inter-arrival CV ≈ jitter_frac/√3 — low but
    non-zero (machine-like, not perfect). Returns ascending timestamps in
    [active_start, active_end). Empty if active_start >= active_end.
    """
    # Guard: jitter_frac >= 1.0 would make step <= 0, hanging the loop.
    jitter_frac = min(max(jitter_frac, 0.0), 0.99)
    out: list[datetime] = []
    t = active_start
    while t < active_end:
        out.append(t)
        step = interval_s * (1.0 + rng.uniform(-jitter_frac, jitter_frac))
        t = t + timedelta(seconds=step)
    return out
