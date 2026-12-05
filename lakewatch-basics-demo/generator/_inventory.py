"""Per-host software inventory and vulnerability findings (TVM + Trivy).

Pure and deterministic: (cast, fixture, seed, scenario) -> installs, findings.
Findings are daily snapshots over n_days() days ending on T0's date; a patched
background finding is absent from patched_day on. Plants and isolated findings
are present on every day.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

import _exposure as ex
import _utils
import config

RNG_OFFSET = 7_000_003   # own RNG stream; never the shared generator RNG


# `item` (the catalogue dict) is excluded from eq/hash: dicts are unhashable and
# item_key already identifies it.
@dataclass(frozen=True)
class Install:
    host: ex.Host
    source: str          # "tvm" | "trivy"
    item_key: str
    version: str
    item: dict = field(compare=False, repr=False)


@dataclass(frozen=True)
class Finding:
    host: ex.Host
    source: str
    item_key: str
    version: str
    vuln_id: str
    cves: tuple
    fixed_version: str
    kind: str            # "plant" | "isolated" | "background"
    patched_day: int | None
    item: dict = field(compare=False, repr=False)


def n_days() -> int:
    return config.SEED_HISTORY_DAYS + 1


def snapshot_days(mode: str) -> list[int]:
    if mode == "seed":
        return list(range(n_days()))
    if mode == "stream":
        return [n_days() - 1]
    raise ValueError(f"unknown mode: {mode}")


def day_time(t0: datetime, day: int) -> datetime:
    return t0 - timedelta(days=n_days() - 1 - day)


def present(findings, day: int) -> list[Finding]:
    return [f for f in findings if f.patched_day is None or day < f.patched_day]


def os_item(host: ex.Host, installs) -> dict:
    items = [i.item for i in installs if i.host == host and i.source == "tvm" and "os" in i.item]
    if len(items) != 1:
        raise ValueError(f"{host.hostname} has {len(items)} OS items; expected 1")
    return items[0]


def _placements(cast, sc) -> list[tuple[ex.Host, dict, str]]:
    """(host, plant, kind) for every plant on the path and every isolated finding."""
    path = dict(zip(ex.hop_keys(sc), ex.exposure_path(cast, sc)))
    out = [(path[hop], p, "plant") for hop, plants in sc["plants"].items() for p in plants]
    out += [(host, iso, "isolated") for host, iso in ex.isolated_hosts(cast, sc)]
    return out


def build(cast, fixture: dict, seed: int, scenario: dict | None = None):
    sc = scenario if scenario is not None else config.EXPOSURE_SCENARIO
    rng = _utils.make_rng(seed + RNG_OFFSET)
    hosts = ex.all_hosts(cast)
    placements = _placements(cast, sc)
    planted = {(h.hostname, p["source"], p["item"]) for h, p, _ in placements}

    installs: list[Install] = []
    findings: list[Finding] = []
    for src in ("tvm", "trivy"):
        for item in sc["catalogue"][src]:
            targets = [h for h in hosts if ex.selector(h) in item["hosts"]]
            targets += [h for h, p, _ in placements
                        if p["source"] == src and p["item"] == item["key"] and h not in targets]
            for host in targets:
                is_plant_host = (host.hostname, src, item["key"]) in planted
                if src == "tvm":
                    version = item["version"] if is_plant_host else item["patched_version"]
                    installs.append(Install(host, src, item["key"], version, item))
                    for cve in fixture["tvm"][item["key"]]["contrast"]:
                        findings.append(_background(rng, sc, host, src, item, version,
                                                    cve, (cve,), ""))
                else:
                    tv = fixture["trivy"][item["key"]]
                    installs.append(Install(host, src, item["key"], tv["version"], item))
                    if is_plant_host:
                        continue   # plant/isolated vulns are added below
                    for v in tv["vulns"]:
                        vid = v["cves"][0] if v["cves"] else v["id"]
                        findings.append(_background(rng, sc, host, src, item, tv["version"],
                                                    vid, tuple(v["cves"]),
                                                    v.get("fixed", tv["fixed"])))

    by_key = {(src, it["key"]): it for src in ("tvm", "trivy") for it in sc["catalogue"][src]}
    for host, plant, kind in placements:
        item = by_key[(plant["source"], plant["item"])]
        if plant["source"] == "tvm":
            cves = plant.get("cves") or fixture["tvm"][item["key"]]["plants"]
            for cve in cves:
                findings.append(Finding(host, "tvm", item["key"], item["version"], cve,
                                        (cve,), "", kind, None, item))
        else:
            tv = fixture["trivy"][item["key"]]
            for v in tv["vulns"]:
                vid = v["cves"][0] if v["cves"] else v["id"]
                findings.append(Finding(host, "trivy", item["key"], tv["version"], vid,
                                        tuple(v["cves"]), v.get("fixed", tv["fixed"]),
                                        kind, None, item))
    return installs, findings


def _background(rng, sc, host, src, item, version, vuln_id, cves, fixed) -> Finding:
    patched = None
    if rng.random() < sc["patch_rate"]:
        patched = rng.randrange(1, n_days())
    return Finding(host, src, item["key"], version, vuln_id, cves, fixed,
                   "background", patched, item)
