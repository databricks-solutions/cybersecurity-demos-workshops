"""A stream run writes only the time since the last run, so runs do not overlap."""
from datetime import datetime, timedelta, timezone

import _state

T0 = datetime(2026, 11, 10, 16, 50, tzinfo=timezone.utc)


def test_no_state_means_24_hours(tmp_path):
    assert _state.stream_window_hours(tmp_path, T0) == 24


def test_window_is_time_since_last_run(tmp_path):
    _state.write_state(tmp_path, T0 - timedelta(minutes=48))
    assert _state.stream_window_hours(tmp_path, T0) == 0.8


def test_window_is_capped_at_24_hours(tmp_path):
    _state.write_state(tmp_path, T0 - timedelta(days=3))
    assert _state.stream_window_hours(tmp_path, T0) == 24


def test_state_in_the_future_means_24_hours(tmp_path):
    _state.write_state(tmp_path, T0 + timedelta(hours=1))
    assert _state.stream_window_hours(tmp_path, T0) == 24


def test_corrupt_state_means_24_hours(tmp_path):
    (tmp_path / _state.STATE_FILE).write_text("not json")
    assert _state.stream_window_hours(tmp_path, T0) == 24


def test_prepare_window_sets_config_for_stream(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 24)
    _state.write_state(tmp_path, T0 - timedelta(hours=2))
    assert _state.prepare_window("stream", tmp_path, T0) == 2
    assert config.STREAM_WINDOW_HOURS == 2
    assert _state.prepare_window("seed", tmp_path, T0) is None


def test_run_all_uses_the_state():
    import ast
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "gen_all.py").read_text()
    run_all = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "run_all")
    calls = {ast.unparse(n.func): n.lineno for n in ast.walk(run_all) if isinstance(n, ast.Call)}
    assert calls["_state.prepare_window"] < calls["compute_target"]
    assert calls["_state.write_state"] > max(v for k, v in calls.items() if k == "runner")


def test_short_catch_up_run_plants_no_incidents(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 24)
    monkeypatch.setattr(config, "PLANT_INCIDENTS", True)
    _state.write_state(tmp_path, T0 - timedelta(minutes=48))
    _state.prepare_window("stream", tmp_path, T0)
    assert config.PLANT_INCIDENTS is False


def test_daily_and_seed_runs_plant_incidents(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 24)
    monkeypatch.setattr(config, "PLANT_INCIDENTS", False)
    _state.write_state(tmp_path, T0 - timedelta(hours=24))
    _state.prepare_window("stream", tmp_path, T0)
    assert config.PLANT_INCIDENTS is True
    monkeypatch.setattr(config, "PLANT_INCIDENTS", False)
    _state.prepare_window("seed", tmp_path, T0)
    assert config.PLANT_INCIDENTS is True


def test_generator_skips_incidents_when_told(tmp_path, monkeypatch):
    import _scenario
    import _windows_events_xml as win
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 1)
    cast = _scenario.build_cast(seed=1337)

    def text(sub):
        return " ".join(p.read_text() for p in (tmp_path / sub).rglob("*.xml"))

    monkeypatch.setattr(config, "PLANT_INCIDENTS", False)
    win.generate(mode="stream", t0=T0, cast=cast, target_events=200, seed=1337)
    assert "Rubeus" not in text("")
    for p in tmp_path.rglob("*.xml"):
        p.unlink()
    monkeypatch.setattr(config, "PLANT_INCIDENTS", True)
    win.generate(mode="stream", t0=T0, cast=cast, target_events=200, seed=1337)
    assert "Rubeus" in text("")


def test_t0_without_a_time_zone_is_utc():
    t0 = _state.resolve_t0("2026-12-04T20:00:00", "")
    assert t0 == datetime(2026, 12, 4, 20, 0, tzinfo=timezone.utc)
    assert _state.resolve_t0("2026-12-04T20:00:00Z", "") == t0
    assert _state.resolve_t0("", "1796414400000").tzinfo is not None


def test_naive_state_does_not_break_the_next_stream_run(tmp_path):
    """A state written by an earlier version from a t0 without a time zone: read as UTC."""
    (tmp_path / _state.STATE_FILE).write_text('{"t0": "2026-12-04T20:00:00"}')
    t0 = datetime(2026, 12, 5, 2, 0, tzinfo=timezone.utc)
    assert _state.stream_window_hours(tmp_path, t0) == 6.0


def test_state_is_written_with_a_time_zone(tmp_path):
    _state.write_state(tmp_path, datetime(2026, 12, 4, 20, 0))
    assert "+00:00" in (tmp_path / _state.STATE_FILE).read_text()


def test_finalize_and_the_generator_tasks_resolve_t0_the_same_way():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for notebook in ("gen_all.py", "finalize.py"):
        assert "_state.resolve_t0(" in (root / notebook).read_text(), notebook


def test_a_daily_run_that_starts_a_little_early_still_plants_incidents(tmp_path, monkeypatch):
    """2026-12-06: the daily job often starts seconds or minutes earlier than the day before, so its window was
    a little under 24 h and it planted no incidents (6 of 10 runs). Within PLANT_TOLERANCE_HOURS of a full window
    the run plants them; the window itself stays exact (no duplicate events)."""
    import config
    for gap, plants in ((timedelta(hours=24), True), (timedelta(hours=23, minutes=59, seconds=30), True),
                        (timedelta(hours=23, minutes=5), True), (timedelta(hours=22, minutes=50), False),
                        (timedelta(hours=2), False)):
        monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 24)
        _state.write_state(tmp_path, T0 - gap)
        hours = _state.prepare_window("stream", tmp_path, T0)
        assert config.PLANT_INCIDENTS is plants, gap
        assert hours == round(gap.total_seconds() / 3600, 4)
    # the largest fixed incident offset (A: 21 h before T0, 1 h of follow-up) stays inside the shortest planted window
    from _scenario import INCIDENT_OFFSETS
    assert max(v for v in INCIDENT_OFFSETS.values() if v is not None) + 1 <= 24 - _state.PLANT_TOLERANCE_HOURS
