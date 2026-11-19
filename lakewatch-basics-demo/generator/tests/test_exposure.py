import copy

import pytest

import _exposure as ex
import _scenario as s
import config


def test_default_path_matches_incident_g():
    cast = s.build_cast(seed=1337)
    path = ex.exposure_path(cast)
    assert [h.hostname for h in path] == [n.hostname for n in cast.lateral_path]
    assert path[-1].hostname == cast.crown_jewel.hostname


def test_server_device_ids_are_stable_and_distinct():
    cast = s.build_cast(seed=1337)
    servers = [h for h in ex.all_hosts(cast) if h.kind == "server"]
    ids = {h.device_id for h in servers}
    assert len(ids) == len(servers)
    assert all(len(i) == 40 for i in ids)
    assert ex.server_device_id("srv-dc-01") == ex.server_device_id("srv-dc-01")


def test_endpoint_hosts_keep_cast_device_ids():
    cast = s.build_cast(seed=1337)
    eps = {h.hostname: h for h in ex.all_hosts(cast) if h.kind == "endpoint"}
    for ep in cast.endpoints:
        assert eps[ep.hostname].device_id == ep.device_id_defender


def test_selector_strings():
    cast = s.build_cast(seed=1337)
    hosts = {h.hostname: h for h in ex.all_hosts(cast)}
    assert ex.selector(hosts["WIN-EP05"]) == "endpoint:Windows"
    assert ex.selector(hosts["srv-sql-01"]) == "server:sql"


def test_default_scenario_is_valid():
    ex.validate_scenario()


def test_unknown_plant_hop_is_rejected():
    bad = copy.deepcopy(config.EXPOSURE_SCENARIO)
    bad["plants"]["nowhere"] = bad["plants"]["sql"]
    with pytest.raises(ValueError, match="nowhere"):
        ex.validate_scenario(bad)


def test_plant_with_unknown_item_is_rejected():
    bad = copy.deepcopy(config.EXPOSURE_SCENARIO)
    bad["plants"]["sql"] = [{"source": "trivy", "item": "pypi:does-not-exist",
                             "cves": ["CVE-2026-0770"]}]
    with pytest.raises(ValueError, match="does-not-exist"):
        ex.validate_scenario(bad)


def test_isolated_host_on_path_is_rejected():
    bad = copy.deepcopy(config.EXPOSURE_SCENARIO)
    bad["isolated"] = [dict(bad["isolated"][0], host_role="sql")]
    with pytest.raises(ValueError, match="on the exposure path"):
        ex.validate_scenario(bad)


def test_crown_jewel_role_must_end_the_path():
    bad = copy.deepcopy(config.EXPOSURE_SCENARIO)
    bad["crown_jewel_role"] = "sql"
    with pytest.raises(ValueError, match="crown_jewel_role"):
        ex.validate_scenario(bad)


def test_other_entry_host_moves_the_path():
    cast = s.build_cast(seed=1337)
    other = copy.deepcopy(config.EXPOSURE_SCENARIO)
    other["entry_host"] = "WIN-EP10"
    assert ex.exposure_path(cast, other)[0].hostname == "WIN-EP10"


def test_isolated_hosts_resolve_to_first_server_of_role():
    cast = s.build_cast(seed=1337)
    hosts = [h.hostname for h, _plant in ex.isolated_hosts(cast)]
    assert hosts == ["srv-web-01", "srv-monitor-01"]


def test_reference_tables_derive_from_catalog_and_schema():
    assert config.CVE_TABLE == f"{config.REF_CATALOG}.{config.REF_SCHEMA}.cves_v5"
    assert config.OSV_TABLE.endswith(".osv_vulnerabilities")
    assert config.CWE_ATTACK_BRIDGE_TABLE.endswith(".cwe_capec_attack")
    assert config.SOURCE_DIRS["trivy"] == "raw_trivy"


def test_trivy_select_plant_is_rejected():
    bad = copy.deepcopy(config.EXPOSURE_SCENARIO)
    bad["plants"]["sql"] = [{"source": "trivy", "item": "pypi:langflow",
                             "select": {"min_reach": 1, "limit": 1}}]
    with pytest.raises(ValueError, match="trivy plants need explicit 'cves'"):
        ex.validate_scenario(bad)
