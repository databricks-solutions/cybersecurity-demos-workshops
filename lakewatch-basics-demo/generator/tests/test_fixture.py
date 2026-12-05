import copy
import json

import pytest

import _fixture as fx
import config


def test_fingerprint_changes_with_scenario():
    ref = fx.ref_tables()
    a = fx.fingerprint(config.EXPOSURE_SCENARIO, ref)
    other = copy.deepcopy(config.EXPOSURE_SCENARIO)
    other["entry_host"] = "WIN-EP10"
    assert a == fx.fingerprint(copy.deepcopy(config.EXPOSURE_SCENARIO), ref)
    assert a != fx.fingerprint(other, ref)
    assert a != fx.fingerprint(config.EXPOSURE_SCENARIO, dict(ref, osv="x.y.z"))


def test_check_fixture_accepts_matching(small_fixture):
    fx.check_fixture(small_fixture)


def test_check_fixture_rejects_changed_config(small_fixture):
    other = copy.deepcopy(config.EXPOSURE_SCENARIO)
    other["plants"]["dc"][0]["cves"] = ["CVE-2099-0001"]
    with pytest.raises(ValueError, match="build_inventory_fixture.py"):
        fx.check_fixture(small_fixture, scenario=other)


def test_check_fixture_rejects_missing_item(small_fixture):
    del small_fixture["trivy"]["npm:vite"]
    with pytest.raises(ValueError, match="npm:vite"):
        fx.check_fixture(small_fixture)


def test_load_fixture_roundtrip(tmp_path, small_fixture):
    p = tmp_path / "f.json"
    p.write_text(json.dumps(small_fixture))
    assert fx.load_fixture(str(p)) == small_fixture


def test_candidate_version_prefers_enumerated_versions():
    rec = {"versions": ["1.0", "1.1"], "ranges": [{"introduced": "0", "fixed": "1.2", "last_affected": None}]}
    assert fx.candidate_version(rec) == "1.1"


def test_candidate_version_falls_back_to_last_affected_then_introduced():
    assert fx.candidate_version({"versions": [], "ranges": [
        {"introduced": "0", "fixed": None, "last_affected": "3.4"}]}) == "3.4"
    assert fx.candidate_version({"versions": None, "ranges": [
        {"introduced": "6.2.0", "fixed": "6.2.4", "last_affected": None}]}) == "6.2.0"


def test_candidate_version_none_when_only_open_lower_bound():
    assert fx.candidate_version({"versions": [], "ranges": [
        {"introduced": "0", "fixed": "2.0", "last_affected": None}]}) is None


def test_records_at_version_uses_exact_matches_only():
    recs = [
        {"id": "A", "cves": ["CVE-1"], "versions": ["1.0", "1.1"], "ranges": []},
        {"id": "B", "cves": ["CVE-2"], "versions": [], "ranges": [{"introduced": "1.1", "fixed": "1.5", "last_affected": None}]},
        {"id": "C", "cves": ["CVE-3"], "versions": ["2.0"], "ranges": []},
    ]
    assert [r["id"] for r in fx.records_at_version(recs, "1.1")] == ["A", "B"]


def test_choose_trivy_for_plant_dedups_by_cve():
    recs = [
        {"id": "PYSEC-1", "cves": ["CVE-9"], "versions": ["1.7.3"], "ranges": [{"introduced": "0", "fixed": "", "last_affected": None}]},
        {"id": "GHSA-x", "cves": ["CVE-9"], "versions": ["1.7.3"], "ranges": [{"introduced": "0", "fixed": "", "last_affected": None}]},
    ]
    info = {"CVE-9": {"ssvc": "active", "reach": 8}}
    out = fx.choose_trivy(recs, want_cves={"CVE-9"}, cve_info=info, exploited_ok=True)
    assert out["version"] == "1.7.3"
    assert out["vulns"] == [{"id": "GHSA-x", "cves": ["CVE-9"], "fixed": ""}]


def test_choose_trivy_background_drops_exploited_cves():
    recs = [
        {"id": "GHSA-a", "cves": ["CVE-A"], "versions": ["2.0"], "ranges": [{"introduced": "0", "fixed": "2.1", "last_affected": None}]},
        {"id": "GHSA-b", "cves": ["CVE-B"], "versions": ["2.0"], "ranges": [{"introduced": "0", "fixed": "2.1", "last_affected": None}]},
    ]
    info = {"CVE-A": {"ssvc": "active", "reach": 3}, "CVE-B": {"ssvc": "none", "reach": 1}}
    out = fx.choose_trivy(recs, want_cves=None, cve_info=info, exploited_ok=False)
    assert out["vulns"] == [{"id": "GHSA-b", "cves": ["CVE-B"], "fixed": "2.1"}]
    assert out["fixed"] == "2.1"


def test_choose_trivy_raises_when_plant_cve_has_no_version():
    recs = [{"id": "GHSA-a", "cves": ["CVE-A"], "versions": [], "ranges": [{"introduced": "0", "fixed": "2.0", "last_affected": None}]}]
    with pytest.raises(ValueError, match="CVE-A"):
        fx.choose_trivy(recs, want_cves={"CVE-A"}, cve_info={}, exploited_ok=True)


def test_sql_uses_configured_tables():
    ref = {"cves": "c.s.cves", "osv": "c.s.osv", "bridge": "c.s.bridge"}
    item = config.EXPOSURE_SCENARIO["catalogue"]["tvm"][2]
    assert "c.s.bridge" in fx.sql_reach(ref, ["CVE-1"])
    assert "c.s.cves" in fx.sql_tvm_contrast(ref, item, 3)
    assert "c.s.osv" in fx.sql_osv_records(ref, "PyPI", "langflow")


def test_sql_quotes_single_quotes():
    ref = fx.ref_tables()
    sql = fx.sql_osv_records(ref, "npm", "o'brien")
    assert "o''brien" in sql
def test_build_with_fake_runner_produces_a_valid_fixture():
    import build_inventory_fixture as b

    def fake_run(sql):
        if "AS matches" in sql:
            ids = [s.split("'")[0] for s in sql.split("cve_id IN ('")[1].split(")")[0].split("', '")]
            return [{"cve_id": i, "matches": True} for i in ids]
        if "coalesce(ssvc_exploitation, 'none') <> 'active'" in sql:
            return [{"cve_id": "CVE-2024-0001"}, {"cve_id": "CVE-2024-0002"}]
        if "osv" in sql.split("\n")[0] or "aff.package.name" in sql:
            pkg = sql.split("aff.package.name = '")[1].split("'")[0]
            plant = {"langflow": "CVE-2026-0770", "vite": "CVE-2025-31125",
                     "zabbix": "CVE-2022-23134"}.get(pkg, "CVE-2024-0004")
            return [{"id": f"GHSA-{pkg}", "cves": [plant], "versions": ["1.0.0"],
                     "ranges": [{"introduced": "0", "fixed": "1.0.1", "last_affected": None}]}]
        if "count(DISTINCT tech) AS reach" in sql and "first(ssvc_exploitation" in sql:
            ids = sql.split("cve_id IN (")[1].split(")")[0].replace("'", "").split(", ")
            return [{"cve_id": i, "ssvc": "none" if i.startswith("CVE-2024-000") else "active",
                     "cvss": 7.0, "severity": "HIGH", "reach": 3} for i in ids]
        raise AssertionError(sql)

    out = b.build(fake_run)
    fx.check_fixture(out)
    assert out["tvm"]["microsoft:outlook_2016"]["plants"] == ["CVE-2023-23397"]
    assert out["trivy"]["pypi:langflow"]["vulns"][0]["cves"] == ["CVE-2026-0770"]
    assert out["cves"]["CVE-2026-0770"]["ssvc"] == "active"


def test_fixed_version_comes_from_the_range_of_the_installed_version():
    recs = [{"id": "GHSA-j", "cves": ["CVE-J"], "versions": ["2.8.10", "2.9.3"],
             "ranges": [{"introduced": "2.8.0", "fixed": "2.8.11", "last_affected": None},
                        {"introduced": "2.9.0", "fixed": "2.9.4", "last_affected": None}]}]
    out = fx.choose_trivy(recs, want_cves=None, cve_info={}, exploited_ok=False)
    assert out["version"] == "2.9.3"
    assert out["fixed"] == "2.9.4"


def _fake_runner(ssvc_of):
    def run(sql):
        if "AS matches" in sql:
            ids = [s.split("'")[0] for s in sql.split("cve_id IN ('")[1].split(")")[0].split("', '")]
            return [{"cve_id": i, "matches": True} for i in ids]
        if "coalesce(ssvc_exploitation, 'none') <> 'active'" in sql:
            return [{"cve_id": "CVE-2024-0001"}]
        if "aff.package.name" in sql:
            pkg = sql.split("aff.package.name = '")[1].split("'")[0]
            plant = {"langflow": "CVE-2026-0770", "vite": "CVE-2025-31125",
                     "zabbix": "CVE-2022-23134"}.get(pkg, "CVE-2024-0004")
            return [{"id": f"GHSA-{pkg}", "cves": [plant], "versions": ["1.0.0"],
                     "ranges": [{"introduced": "0", "fixed": "1.0.1", "last_affected": None}]}]
        if "first(ssvc_exploitation" in sql:
            ids = sql.split("cve_id IN (")[1].split(")")[0].replace("'", "").split(", ")
            return [{"cve_id": i, "ssvc": ssvc_of(i), "cvss": 7.0, "severity": "HIGH",
                     "reach": 3} for i in ids]
        raise AssertionError(sql)
    return run


def test_build_rejects_non_active_isolated_trivy_cve():
    import build_inventory_fixture as b
    run = _fake_runner(lambda i: "none" if i in ("CVE-2025-31125",) or i.startswith("CVE-2024-000")
                       else "active")
    with pytest.raises(ValueError, match="CVE-2025-31125"):
        b.build(run)


def test_each_trivy_vuln_has_its_own_fixed_version():
    recs = [
        {"id": "GHSA-a", "cves": ["CVE-A"], "versions": ["2.9.3"],
         "ranges": [{"introduced": "2.9.0", "fixed": "2.9.4", "last_affected": None}]},
        {"id": "GHSA-b", "cves": ["CVE-B"], "versions": ["2.9.3"],
         "ranges": [{"introduced": "2.9.0", "fixed": "2.9.10.8", "last_affected": None}]},
    ]
    out = fx.choose_trivy(recs, want_cves=None, cve_info={}, exploited_ok=False)
    assert {v["cves"][0]: v["fixed"] for v in out["vulns"]} == {"CVE-A": "2.9.4", "CVE-B": "2.9.10.8"}


class _Resp:
    def __init__(self, state, result=None, chunks=1):
        from types import SimpleNamespace as NS
        self.statement_id = "s1"
        self.status = NS(state=state, error=None)
        self.result = result
        self.manifest = NS(schema=NS(columns=[NS(name="cve_id", type_name=NS(value="STRING"))]),
                           total_chunk_count=chunks)


def test_runner_handles_zero_rows_and_sleeps_while_polling():
    import build_inventory_fixture as b
    from databricks.sdk.service.sql import StatementState
    calls = {"get": 0, "sleep": 0}
    pending, done = _Resp(StatementState.PENDING), _Resp(StatementState.SUCCEEDED, result=None, chunks=0)

    def get(_sid):
        calls["get"] += 1
        return done

    rows = b._collect(pending, get=get, chunk=lambda *_: None,
                      sleep=lambda _s: calls.__setitem__("sleep", calls["sleep"] + 1), sql="x")
    assert rows == [] and calls == {"get": 1, "sleep": 1}
