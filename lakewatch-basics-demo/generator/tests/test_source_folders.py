"""The sources split into folders (and datasources): each event is in the folder of the first parser
that claims it in the parser order of the source, so it lands in the table of that parser."""
import functools
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

import _crowdstrike_fdr as crowdstrike
import _defender_xdr as defender
import _scenario
import _windows_events_xml as windows
import config

DEMO = Path(__file__).resolve().parents[2]
# The parsers of each source, in their claim order over all of the source's datasources.
PARSER_ORDER = {
    "windows_events_xml": [
        "windows_security_authentication", "windows_security_account_change", "windows_security_group_management",
        "windows_security_user_access", "windows_security_process", "windows_security_network",
        "windows_security_other", "windows_sysmon_process", "windows_sysmon_network", "windows_sysmon_dns",
        "windows_sysmon_file", "windows_sysmon_registry", "windows_sysmon_other", "windows_powershell_script",
        "windows_defender_detection", "windows_taskscheduler", "windows_ntlm_authentication",
        "windows_smbserver_detection", "windows_system", "windows_application", "windows_event_other"],
    "crowdstrike_fdr": [
        "crowdstrike_detection", "crowdstrike_process", "crowdstrike_network", "crowdstrike_dns", "crowdstrike_http",
        "crowdstrike_file", "crowdstrike_auth", "crowdstrike_account_change", "crowdstrike_group_management",
        "crowdstrike_scheduled_task", "crowdstrike_script", "crowdstrike_email", "crowdstrike_ssh",
        "crowdstrike_config_change", "crowdstrike_other"],
    "defender_xdr": [
        "defender_device_events", "defender_device_info", "defender_device_network_info",
        "defender_device_file_certificate_info", "defender_identity_events", "defender_alert_events",
        "defender_email_events", "defender_url_events", "defender_other_events",
        "defender_tvm_software_vulnerabilities", "defender_tvm_secure_config_assessment",
        "defender_tvm_secure_config_kb", "defender_tvm_software_inventory", "defender_tvm_other"],
}
GENERATORS = {"windows_events_xml": windows, "crowdstrike_fdr": crowdstrike, "defender_xdr": defender}


def datasources(source: str) -> dict[str, dict]:
    layout = yaml.safe_load((DEMO / "datasources.yaml").read_text())["datasources"]
    return {name: ds for name, ds in layout.items() if ds.get("source") == source}


@functools.lru_cache(maxsize=None)
def claims(parser: str) -> list[tuple[str, str, list | None]]:
    """(field, test, values) of the required fields: test in / contains_any / present."""
    spec = yaml.safe_load((DEMO / "parsers" / parser / "parser.yaml").read_text())
    fields = spec["fields"]
    fields = [{"name": k, **(v or {})} for k, v in fields.items()] if isinstance(fields, dict) else fields
    out = []
    for f in fields:
        if not f.get("required"):
            continue
        v = f.get("validate") or {}
        assert set(v) <= {"in", "contains_any"}, f"{parser}: claim {v}: update this test"
        test = "in" if "in" in v else "contains_any" if "contains_any" in v else "present"
        out.append((f["name"], test, [str(x) for x in v.get(test, [])] or None))
    return out


def first_claimer(source: str, row: dict) -> str:
    for parser in PARSER_ORDER[source]:
        ok = True
        for field, test, values in claims(parser):
            value = row.get(field)
            ok &= value is not None and (test == "present" or (test == "in" and str(value) in values)
                                         or (test == "contains_any" and any(x in str(value) for x in values)))
        if ok:
            return parser
    raise AssertionError(f"no parser claims {row}")


def rows_of(path: Path):
    if path.suffix == ".xml":
        for event in ET.parse(path).getroot():
            system = event.find("{*}System")
            yield {"EventID": system.findtext("{*}EventID"), "Provider": system.find("{*}Provider").get("Name"),
                   "Channel": system.findtext("{*}Channel")}
    else:
        for line in path.read_text().splitlines():
            yield json.loads(line)


@pytest.mark.parametrize("source", list(PARSER_ORDER))
def test_the_datasources_of_a_source_keep_its_parser_order(source):
    groups = datasources(source)
    assert len(groups) > 1
    together = [p for ds in groups.values() for p in ds["parsers"]]
    assert sorted(together) == sorted(PARSER_ORDER[source])   # every parser once
    for ds in groups.values():   # the parser order of the source within each
        idx = [PARSER_ORDER[source].index(p) for p in ds["parsers"]]
        assert idx == sorted(idx), ds["parsers"]
        assert ds["dir"].startswith(config.SOURCE_DIRS[source] + "/")


@pytest.fixture(scope="module")
def written(tmp_path_factory):
    """A small seed run of the split generators (scripted incidents and background)."""
    out = tmp_path_factory.mktemp("vol")
    saved = (config.VOLUME_BASE, config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.PLANT_INCIDENTS)
    config.VOLUME_BASE, config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.PLANT_INCIDENTS = str(out), 2, 1, True
    try:
        t0, cast = datetime(2026, 12, 4, 20, 0, tzinfo=timezone.utc), _scenario.build_cast(seed=1337)
        windows.generate(mode="seed", t0=t0, cast=cast, target_events=6000, seed=1337)
        crowdstrike.generate(mode="seed", t0=t0, cast=cast, target_events=6000, seed=1337)
        defender.generate(mode="seed", t0=t0, cast=cast, target_events=6000, seed=1337,
                          cve_ids=config.CVE_FALLBACK)
    finally:
        config.VOLUME_BASE, config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.PLANT_INCIDENTS = saved
    return out


@pytest.mark.parametrize("source", list(PARSER_ORDER))
def test_every_event_is_in_the_folder_of_its_first_claiming_parser(written, source):
    folder_of = {p: ds["dir"].split("/", 1)[1] for ds in datasources(source).values() for p in ds["parsers"]}
    root = written / config.SOURCE_DIRS[source]
    seen, per_folder = {}, {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        folder = path.relative_to(root).parts[0]
        for row in rows_of(path):
            key = json.dumps({f: row.get(f) for p in PARSER_ORDER[source] for f, _, _ in claims(p)}, sort_keys=True)
            if key not in seen:
                seen[key] = folder_of[first_claimer(source, row)]
            want = seen[key]
            assert folder == want, f"{source}: {path.name} in {folder}, its first claimer is in {want}: {str(row)[:200]}"
            per_folder[folder] = per_folder.get(folder, 0) + 1
    # every folder gets events, so the first ingestion creates the raw table and every parsed table
    assert set(per_folder) == set(folder_of.values()), per_folder
