import copy
from datetime import datetime, timezone

import _exposure as ex
import _inventory as inv
import _scenario as s
import config


def _build(small_fixture, scenario=None):
    cast = s.build_cast(seed=1337)
    return cast, *inv.build(cast, small_fixture, seed=1337, scenario=scenario)


def _exploited(f, fixture):
    return any((fixture["cves"].get(c) or {}).get("ssvc") == "active" for c in f.cves)


def test_deterministic(small_fixture):
    _, i1, f1 = _build(small_fixture)
    _, i2, f2 = _build(small_fixture)
    assert i1 == i2 and f1 == f2


def test_every_hop_has_an_exploitable_plant(small_fixture):
    cast, _, findings = _build(small_fixture)
    for host in ex.exposure_path(cast):
        mine = [f for f in findings if f.host == host and f.kind == "plant"]
        assert mine and all(_exploited(f, small_fixture) for f in mine), host.hostname


def test_only_plant_and_isolated_hosts_are_exploitable(small_fixture):
    cast, _, findings = _build(small_fixture)
    allowed = {h.hostname for h in ex.exposure_path(cast)}
    allowed |= {h.hostname for h, _ in ex.isolated_hosts(cast)}
    bad = {f.host.hostname for f in findings if _exploited(f, small_fixture)} - allowed
    assert not bad


def test_isolated_findings_on_isolated_hosts(small_fixture):
    cast, _, findings = _build(small_fixture)
    iso = [f for f in findings if f.kind == "isolated"]
    assert {f.host.hostname for f in iso} == {"srv-web-01", "srv-monitor-01"}
    assert all(_exploited(f, small_fixture) for f in iso)


def test_plants_and_isolated_never_patched(small_fixture):
    _, _, findings = _build(small_fixture)
    assert all(f.patched_day is None for f in findings if f.kind != "background")


def test_some_background_findings_are_patched(small_fixture):
    _, _, findings = _build(small_fixture)
    bg = [f for f in findings if f.kind == "background"]
    patched = [f for f in bg if f.patched_day is not None]
    assert 0 < len(patched) < len(bg)
    assert all(1 <= f.patched_day <= inv.n_days() - 1 for f in patched)


def test_patched_finding_absent_from_later_snapshots(small_fixture):
    _, _, findings = _build(small_fixture)
    f = next(f for f in findings if f.patched_day is not None)
    assert f in inv.present(findings, f.patched_day - 1)
    for day in range(f.patched_day, inv.n_days()):
        assert f not in inv.present(findings, day)


def test_plant_host_runs_vulnerable_tvm_version_others_patched(small_fixture):
    cast, installs, _ = _build(small_fixture)
    ws22 = [i for i in installs if i.item["key"] == "microsoft:windows_server_2022"]
    by_host = {i.host.hostname: i.version for i in ws22}
    assert by_host["srv-fileshare-01"] == "10.0.20348.2582"
    assert by_host["srv-exchange-01"] == "10.0.20348.2762"


def test_each_host_has_exactly_one_os(small_fixture):
    cast, installs, _ = _build(small_fixture)
    for host in ex.all_hosts(cast):
        assert inv.os_item(host, installs)["os"]


def test_trivy_vuln_ids_prefer_cve(small_fixture):
    _, _, findings = _build(small_fixture)
    lodash = [f for f in findings if f.source == "trivy" and f.item["key"] == "npm:lodash"]
    ids = {f.vuln_id for f in lodash}
    assert "CVE-2024-0002" in ids and "GHSA-no-cve-0000" in ids


def test_stream_snapshot_equals_last_seed_snapshot(small_fixture):
    _, _, findings = _build(small_fixture)
    assert inv.snapshot_days("stream") == [inv.snapshot_days("seed")[-1]]


def test_day_time_last_day_is_t0():
    t0 = datetime(2026, 10, 6, 3, 30, tzinfo=timezone.utc)
    assert inv.day_time(t0, inv.n_days() - 1) == t0
    assert inv.day_time(t0, 0).date().isoformat() == "2026-09-06"


def test_other_entry_host_moves_entry_plant(small_fixture):
    other = copy.deepcopy(config.EXPOSURE_SCENARIO)
    other["entry_host"] = "WIN-EP10"
    cast = s.build_cast(seed=1337)
    _, findings = inv.build(cast, dict(small_fixture, fingerprint=None), seed=1337, scenario=other)
    entry = [f.host.hostname for f in findings if f.kind == "plant" and f.source == "tvm"
             and f.item["key"] == "microsoft:outlook_2016"]
    assert entry == ["WIN-EP10"]
