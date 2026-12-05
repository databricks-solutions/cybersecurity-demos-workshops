"""Microsoft Defender TVM software-vulnerability snapshots.

Rows are flat DeviceTvmSoftwareVulnerabilities records (no envelope, no
timestamp), exactly like vendor-samples/microsoft/defender_xdr/
insights-logs-advancedhunting-devicetvmsoftwarevulnerabilities.json. One file
per snapshot day in the Defender XDR directory, so the Defender preset handles
TVM next to the other streams.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from pathlib import Path

import _fixture
import _inventory as inv
import _utils
import config

TVM_COLUMNS = (
    "DeviceId", "DeviceName", "OSPlatform", "OSVersion", "OSArchitecture",
    "SoftwareVendor", "SoftwareName", "SoftwareVersion", "CveId",
    "VulnerabilitySeverityLevel", "RecommendedSecurityUpdate",
    "RecommendedSecurityUpdateId", "CveTags", "CveMitigationStatus", "AadDeviceId")

SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def _aad_device_id(host) -> str:
    if host.kind != "endpoint" or host.os_platform != "Windows":
        return ""
    return str(uuid.UUID(hashlib.md5(f"aad:{host.hostname}".encode()).hexdigest()))


def make_row(finding, installs, fixture) -> dict:
    host = finding.host
    os_it = inv.os_item(host, installs)
    os_version = next(i.version for i in installs if i.host == host and i.item is os_it)
    item = finding.item
    sev = (fixture["cves"].get(finding.vuln_id) or {}).get("severity") or "MEDIUM"
    values = (
        host.device_id, host.fqdn, os_it["os"]["platform"], os_version, os_it["os"]["arch"],
        item["vendor"], item["name"], finding.version, finding.vuln_id,
        SEVERITY.get(sev, "Medium"), item["recommended_update"],
        item["recommended_update_id"], "[]", "", _aad_device_id(host))
    return dict(zip(TVM_COLUMNS, values))


def load_checked_fixture() -> dict:
    path = Path(__file__).parent / config.EXPOSURE_FIXTURE_PATH
    fx = _fixture.load_fixture(str(path))
    _fixture.check_fixture(fx)
    return fx


def preflight() -> None:
    """Fail before any generator writes if the fixture does not match the config."""
    if config.EXPOSURE_ENABLED:
        load_checked_fixture()


@_utils.parallel_writes()
def generate(mode: str, t0: datetime, cast, seed: int, fixture: dict | None = None) -> list[str]:
    fixture = fixture if fixture is not None else load_checked_fixture()
    installs, findings = inv.build(cast, fixture, seed)
    tvm_findings = [f for f in findings if f.source == "tvm"]
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["defender_xdr"]
    run_id = _utils.run_id(t0)
    paths = []
    for day in inv.snapshot_days(mode):
        rows = [make_row(f, installs, fixture) for f in inv.present(tvm_findings, day)]
        rows.sort(key=lambda r: (r["DeviceName"], r["SoftwareName"], r["CveId"]))
        date_str = inv.day_time(t0, day).strftime("%Y-%m-%d")
        path = str(out_root / config.DEFENDER_TVM_FOLDER / date_str /
                   f"insights-logs-advancedhunting-devicetvmsoftwarevulnerabilities-"
                   f"{seed:06d}-{run_id}-00000.json")
        _utils.write_jsonl(rows, path)
        paths.append(path)
    return paths
