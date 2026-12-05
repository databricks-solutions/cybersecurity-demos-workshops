"""Trivy JSON reports (SchemaVersion 2) for the servers' packages.

One report per server per snapshot day. Trivy reports have no hostname field,
so ArtifactType is "vm" and ArtifactName is the host FQDN; the Trivy preset
reads the host from there. Packages are listed even when they have no findings
(they are the package -> host edges for the exposure graph).
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import _defender_tvm
import _inventory as inv
import _utils
import config

ECOSYSTEM_CLASS = {
    "PyPI": ("lang-pkgs", "python-pkg"), "npm": ("lang-pkgs", "node-pkg"),
    "Maven": ("lang-pkgs", "jar"), "Go": ("lang-pkgs", "gobinary"),
    "Packagist": ("lang-pkgs", "composer"), "NuGet": ("lang-pkgs", "nuget"),
    "RubyGems": ("lang-pkgs", "gemspec"), "crates.io": ("lang-pkgs", "rust-binary"),
    "Debian": ("os-pkgs", "debian"), "Ubuntu": ("os-pkgs", "ubuntu"),
}


def _class_type(ecosystem: str) -> tuple[str, str]:
    return ECOSYSTEM_CLASS[ecosystem.split(":", 1)[0]]


def _vuln(f, fixture) -> dict:
    info = fixture["cves"].get(f.vuln_id) or {}
    osv_id = next((v["id"] for v in fixture["trivy"][f.item["key"]]["vulns"]
                   if (v["cves"] and v["cves"][0] == f.vuln_id) or v["id"] == f.vuln_id),
                  f.vuln_id)
    out = {
        "VulnerabilityID": f.vuln_id,
        "PkgName": f.item["package"],
        "InstalledVersion": f.version,
        "FixedVersion": f.fixed_version,
        "Status": "fixed" if f.fixed_version else "affected",
        "Severity": info.get("severity") or "UNKNOWN",
        "PrimaryURL": f"https://osv.dev/vulnerability/{osv_id}",
        "DataSource": {"ID": "osv", "Name": "OSV", "URL": "https://osv.dev"},
    }
    if info.get("cvss") is not None:
        out["CVSS"] = {"nvd": {"V3Score": info["cvss"]}}
    return out


def make_report(host, installs, findings, fixture, created_at: datetime) -> dict:
    os_it = inv.os_item(host, installs)
    os_version = next(i.version for i in installs if i.host == host and i.item is os_it)
    results = []
    for ins in sorted((i for i in installs if i.host == host and i.source == "trivy"),
                      key=lambda i: (i.item["target"], i.item["package"])):
        cls, typ = _class_type(ins.item["ecosystem"])
        res = next((r for r in results if r["Target"] == ins.item["target"] and r["Type"] == typ), None)
        if res is None:
            res = {"Target": ins.item["target"], "Class": cls, "Type": typ,
                   "Packages": [], "Vulnerabilities": []}
            results.append(res)
        res["Packages"].append({"Name": ins.item["package"], "Version": ins.version})
        res["Vulnerabilities"] += [_vuln(f, fixture) for f in findings
                                   if f.host == host and f.source == "trivy"
                                   and f.item["key"] == ins.item["key"]]
    for res in results:
        if not res["Vulnerabilities"]:
            del res["Vulnerabilities"]
    return {"SchemaVersion": 2, "CreatedAt": created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ArtifactName": host.fqdn, "ArtifactType": "vm",
            "Metadata": {"OS": {"Family": "windows", "Name": os_version}},
            "Results": results}


def generate(mode: str, t0: datetime, cast, seed: int, fixture: dict | None = None) -> list[str]:
    if not _utils.first_shard():   # no background chunks: shard 0 writes the whole source
        return []
    if fixture is None:
        if not config.EXPOSURE_ENABLED:
            return []
        fixture = _defender_tvm.load_checked_fixture()
    installs, findings = inv.build(cast, fixture, seed)
    hosts = sorted({i.host for i in installs if i.source == "trivy"}, key=lambda h: h.hostname)
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["trivy"]
    run_id = _utils.run_id(t0)
    files = []
    for day in inv.snapshot_days(mode):
        ts = inv.day_time(t0, day)
        live = inv.present(findings, day)
        for host in hosts:
            rep = make_report(host, installs, live, fixture, ts)
            path = out_root / ts.strftime("%Y-%m-%d") / f"trivy-{host.hostname}-{seed:06d}-{run_id}.json"
            files.append((str(path), (json.dumps(rep, separators=(",", ":")) + "\n").encode("utf-8")))
    # One small file per server and day: on a volume each file costs about 0.1 s, so write them at once.
    with ThreadPoolExecutor(max_workers=16) as pool:
        return list(pool.map(lambda f: _utils.write_file(*f), files))
