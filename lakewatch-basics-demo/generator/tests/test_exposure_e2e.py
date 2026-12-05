import json
from datetime import datetime, timezone
from pathlib import Path

import _defender_tvm as tvm
import _exposure as ex
import _scenario as s
import _trivy as tr
import config

T0 = datetime(2026, 10, 6, 12, 0, tzinfo=timezone.utc)


def test_enabled_by_default():
    assert config.EXPOSURE_ENABLED is True


def test_real_fixture_matches_config():
    tvm.load_checked_fixture()


def test_real_fixture_plants_every_hop(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    fx = tvm.load_checked_fixture()
    rows = [json.loads(l) for p in tvm.generate("stream", T0, cast, 1337)
            for l in Path(p).read_text().splitlines()]
    reports = [json.loads(Path(p).read_text()) for p in tr.generate("stream", T0, cast, 1337)]
    exploited = {c for c, i in fx["cves"].items() if i["ssvc"] == "active" and i["reach"] >= 1}
    per_host = {}
    for r in rows:
        per_host.setdefault(r["DeviceName"], set()).add(r["CveId"])
    for rep in reports:
        for res in rep["Results"]:
            for v in res.get("Vulnerabilities", []):
                per_host.setdefault(rep["ArtifactName"], set()).add(v["VulnerabilityID"])
    for host in ex.exposure_path(cast):
        assert per_host.get(host.fqdn, set()) & exploited, host.hostname
    allowed = {h.fqdn for h in ex.exposure_path(cast)} | {h.fqdn for h, _ in ex.isolated_hosts(cast)}
    assert {h for h, ids in per_host.items() if ids & exploited} <= allowed


def test_real_fixture_isolated_hosts_are_exploitable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    fx = tvm.load_checked_fixture()
    exploited = {c for c, i in fx["cves"].items() if i["ssvc"] == "active" and i["reach"] >= 1}
    reports = {r["ArtifactName"]: r for r in
               (json.loads(Path(p).read_text()) for p in tr.generate("stream", T0, cast, 1337))}
    for host, _iso in ex.isolated_hosts(cast):
        ids = {v["VulnerabilityID"] for res in reports[host.fqdn]["Results"]
               for v in res.get("Vulnerabilities", [])}
        assert ids & exploited, host.hostname


def test_gen_all_checks_fixture_before_any_generator_runs():
    import ast
    src = (Path(__file__).resolve().parents[1] / "gen_all.py").read_text()
    run_all = next(n for n in ast.walk(ast.parse(src))
                   if isinstance(n, ast.FunctionDef) and n.name == "run_all")
    preflight = [n.lineno for n in ast.walk(run_all) if isinstance(n, ast.Call)
                 and getattr(n.func, "attr", "") == "preflight"]
    loop = [n.lineno for n in ast.walk(run_all) if isinstance(n, ast.For)]
    assert preflight and loop and min(preflight) < min(loop)


def test_preflight_raises_on_stale_fixture(monkeypatch):
    def stale():
        raise ValueError("inventory fixture was built from a different config")
    monkeypatch.setattr(tvm, "load_checked_fixture", stale)
    import pytest
    with pytest.raises(ValueError, match="different config"):
        tvm.preflight()
