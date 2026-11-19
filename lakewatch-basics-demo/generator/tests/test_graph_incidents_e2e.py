from datetime import datetime, timezone
import _scenario as s


def test_all_generators_run_with_new_incidents(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 24)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)

    import _windows_events_xml as win
    import _azure_entra as entra
    import _crowdstrike_fdr as cs
    import _defender_xdr as dxr
    import _azure_activity as act

    assert win.generate(mode="stream", t0=t0, cast=cast, target_events=300, seed=1337)
    assert entra.generate(mode="stream", t0=t0, cast=cast, target_events=300, seed=1337)
    assert cs.generate(mode="stream", t0=t0, cast=cast, target_events=300, seed=1337)
    assert dxr.generate(mode="stream", t0=t0, cast=cast, target_events=300, seed=1337,
                        cve_ids=["CVE-2025-0001"] * 14)
    assert act.generate(mode="stream", t0=t0, cast=cast, target_events=300, seed=1337,
                        cve_ids=["CVE-2025-0001"] * 14)


def test_determinism_same_seed_same_lateral_path():
    c1 = s.build_cast(seed=1337)
    c2 = s.build_cast(seed=1337)
    assert [n.hostname for n in c1.lateral_path] == [n.hostname for n in c2.lateral_path]
