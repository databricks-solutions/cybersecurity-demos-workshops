import json
from datetime import datetime, timezone
from pathlib import Path

import _trivy as tr
import _inventory as inv
import _scenario as s
import config

T0 = datetime(2026, 10, 6, 12, 0, tzinfo=timezone.utc)


def _reports(paths):
    return [json.loads(Path(p).read_text()) for p in paths]


def test_one_report_per_server_with_trivy_items(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    paths = tr.generate("stream", T0, cast, 1337, fixture=small_fixture)
    reps = _reports(paths)
    names = sorted(r["ArtifactName"] for r in reps)
    assert "srv-sql-01.lab.local" in names and "srv-web-01.lab.local" in names
    assert len(names) == len(set(names))
    for p in paths:
        p = Path(p)
        assert p.parent.parent == tmp_path / "raw_trivy"
        assert p.name.startswith("trivy-srv-") and p.name.endswith(".json")
        assert len(p.read_text().strip().splitlines()) == 1


def test_report_shape(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    rep = next(r for r in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture))
               if r["ArtifactName"] == "srv-sql-01.lab.local")
    assert rep["SchemaVersion"] == 2 and rep["ArtifactType"] == "vm"
    assert rep["CreatedAt"] == "2026-10-06T12:00:00Z"
    assert rep["Metadata"]["OS"] == {"Family": "windows", "Name": "10.0.20348.2762"}
    py = [res for res in rep["Results"] if res["Type"] == "python-pkg"]
    assert py and all(res["Class"] == "lang-pkgs" for res in py)
    vulns = [v for res in rep["Results"] for v in res.get("Vulnerabilities", [])]
    lf = [v for v in vulns if v["PkgName"] == "langflow"]
    assert lf and lf[0]["VulnerabilityID"] == "CVE-2026-0770"
    assert lf[0]["InstalledVersion"] == "1.7.3" and lf[0]["Severity"] == "CRITICAL"
    assert lf[0]["PrimaryURL"] == "https://osv.dev/vulnerability/GHSA-g22f-v6f7-2hrh"
    for v in vulns:
        assert set(v) >= {"VulnerabilityID", "PkgName", "InstalledVersion",
                          "FixedVersion", "Status", "Severity", "PrimaryURL"}


def test_packages_listed_even_without_vulns(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    for rep in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture)):
        for res in rep["Results"]:
            assert res["Packages"], (rep["ArtifactName"], res["Target"])


def test_debian_container_result_is_os_pkgs(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    rep = next(r for r in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture))
               if r["ArtifactName"] == "srv-monitor-01.lab.local")
    deb = [res for res in rep["Results"] if res["Type"] == "debian"]
    assert deb and deb[0]["Class"] == "os-pkgs"
    assert deb[0]["Vulnerabilities"][0]["VulnerabilityID"] == "CVE-2022-23134"


def test_no_cve_vuln_keeps_osv_id(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    ids = {v["VulnerabilityID"]
           for r in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture))
           for res in r["Results"] for v in res.get("Vulnerabilities", [])}
    assert "GHSA-no-cve-0000" in ids


def test_seed_mode_writes_one_report_per_server_per_day(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    stream = tr.generate("stream", T0, cast, 1337, fixture=small_fixture)
    seed = tr.generate("seed", T0, cast, 1337, fixture=small_fixture)
    assert len(seed) == len(stream) * inv.n_days()


def test_disabled_without_fixture_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    monkeypatch.setattr(config, "EXPOSURE_ENABLED", False)
    assert tr.generate("stream", T0, s.build_cast(seed=1337), 1337) == []


def test_node_pkg_results_point_at_node_modules(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    for rep in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture)):
        for res in rep["Results"]:
            if res["Type"] == "node-pkg":
                assert "node_modules" in res["Target"], res["Target"]


def test_vuln_fixed_version_is_per_vuln(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    small_fixture["trivy"]["npm:lodash"]["vulns"][0]["fixed"] = "4.17.12"
    cast = s.build_cast(seed=1337)
    rep = next(r for r in _reports(tr.generate("stream", T0, cast, 1337, fixture=small_fixture))
               if r["ArtifactName"] == "srv-web-01.lab.local")
    got = {v["VulnerabilityID"]: v["FixedVersion"] for res in rep["Results"]
           for v in res.get("Vulnerabilities", []) if v["PkgName"] == "lodash"}
    assert got["CVE-2024-0002"] == "4.17.12"
