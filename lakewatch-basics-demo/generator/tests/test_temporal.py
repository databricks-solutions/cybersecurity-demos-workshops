"""Tests for _temporal: diurnal weighting and per-day jitter."""
from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import _temporal as t


def _ts(year, month, day, hour=12):
    return datetime(year, month, day, hour, 0, 0, tzinfo=timezone.utc)


def test_business_hours_outweigh_night():
    """09:00 weight should dwarf 03:00 weight on a weekday."""
    assert t.hour_weight(_ts(2026, 5, 13, 9)) > 10 * t.hour_weight(_ts(2026, 5, 13, 3))


def test_weekend_curve_lower_than_weekday():
    """Saturday 12:00 should be lower than Tuesday 12:00."""
    sat = _ts(2026, 5, 16, 12)   # Saturday
    tue = _ts(2026, 5, 12, 12)   # Tuesday
    assert sat.weekday() == 5 and tue.weekday() == 1
    assert t.hour_weight(sat) < t.hour_weight(tue)


def test_day_factor_deterministic_same_inputs():
    """Same (date, seed) → identical day_factor."""
    a = t.day_factor(739000, 1337)
    b = t.day_factor(739000, 1337)
    assert a == b


def test_day_factor_varies_across_dates():
    """Adjacent dates should produce different factors."""
    a = t.day_factor(739000, 1337)
    b = t.day_factor(739001, 1337)
    assert a != b


def test_sampler_clusters_in_business_hours():
    """Drawing many samples from a weekday window should put far more
    samples in 09:00-17:00 than in 00:00-06:00."""
    window_start = _ts(2026, 5, 12, 0)   # Tuesday 00:00
    window_end = _ts(2026, 5, 12, 23)    # Tuesday 23:00
    sampler = t.TimestampSampler(window_start, window_end, base_seed=1337)
    rng = random.Random(42)
    business = 0
    night = 0
    for _ in range(5_000):
        ts = sampler.sample(rng)
        if 9 <= ts.hour < 17:
            business += 1
        elif 0 <= ts.hour < 6:
            night += 1
    # 8 hours business vs 6 hours night; weight ratio should overpower the
    # hour-count asymmetry. Expect business count >> night count.
    assert business > 5 * night, f"business={business}, night={night}"


def test_sampler_handles_short_window():
    """Sub-hour window should still produce timestamps inside the window."""
    window_start = _ts(2026, 5, 12, 10)
    window_end = window_start + timedelta(minutes=30)
    sampler = t.TimestampSampler(window_start, window_end, base_seed=1337)
    rng = random.Random(42)
    for _ in range(100):
        ts = sampler.sample(rng)
        assert window_start <= ts <= window_end


def test_sampler_deterministic_for_seeded_rng():
    """Same window + same RNG seed → identical sample sequence."""
    window_start = _ts(2026, 5, 12, 0)
    window_end = _ts(2026, 5, 14, 0)
    s1 = t.TimestampSampler(window_start, window_end, base_seed=1337)
    s2 = t.TimestampSampler(window_start, window_end, base_seed=1337)
    r1 = random.Random(42)
    r2 = random.Random(42)
    seq1 = [s1.sample(r1) for _ in range(50)]
    seq2 = [s2.sample(r2) for _ in range(50)]
    assert seq1 == seq2


def test_beacon_schedule_regular_low_cv():
    """Beacon ticks are ~interval apart with low-but-nonzero variance."""
    import statistics
    start = _ts(2026, 5, 12, 0)
    end = start + timedelta(hours=6)
    rng = random.Random(7)
    ticks = t.beacon_schedule(start, end, interval_s=300, jitter_frac=0.15, rng=rng)
    assert len(ticks) > 50
    assert ticks == sorted(ticks)
    assert all(start <= x < end for x in ticks)
    gaps = [(ticks[i + 1] - ticks[i]).total_seconds() for i in range(len(ticks) - 1)]
    mean = statistics.mean(gaps)
    cv = statistics.pstdev(gaps) / mean
    assert 250 < mean < 350           # ~300s cadence
    assert 0 < cv < 0.3               # machine-like, but not perfect
    assert all(300 * 0.85 <= g <= 300 * 1.15 for g in gaps)  # within jitter bound


def test_beacon_schedule_empty_when_start_after_end():
    rng = random.Random(1)
    start = _ts(2026, 5, 12, 12)
    end = start - timedelta(hours=1)
    assert t.beacon_schedule(start, end, interval_s=60, jitter_frac=0.1, rng=rng) == []
