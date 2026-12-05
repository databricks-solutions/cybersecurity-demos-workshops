"""Pure logic for the pinned inventory fixture (no Spark, no network).

build_inventory_fixture.py runs the SQL below on a SQL warehouse and feeds the
rows through these functions. Generators only call load_fixture/check_fixture.

Trivy versions use exact matches only: the installed version is a version the
OSV record enumerates (affected[].versions) or a range's last_affected /
introduced value. No ecosystem version comparison is done.
"""
from __future__ import annotations

import hashlib
import json

import _exposure
import config

_ID_PRIORITY = ("GHSA", "PYSEC", "GO", "RUSTSEC")


def ref_tables() -> dict:
    return {"cves": config.CVE_TABLE, "osv": config.OSV_TABLE,
            "bridge": config.CWE_ATTACK_BRIDGE_TABLE}


def fingerprint(scenario: dict, ref: dict) -> str:
    blob = json.dumps({"scenario": scenario, "ref": ref}, sort_keys=True, default=list)
    return hashlib.sha256(blob.encode()).hexdigest()


def _q(s: str) -> str:
    return s.replace("'", "''")


def _in_list(ids) -> str:
    return ", ".join(f"'{_q(i)}'" for i in ids)


def _reach_cte(ref: dict) -> str:
    return f"""rt AS (
  FROM {ref['bridge']} AS a
  |> JOIN {ref['bridge']} AS b ON a.dst_id = b.src_id AND b.rel = 'maps_to_technique'
  |> WHERE a.rel = 'related_attack_pattern'
  |> SELECT a.src_id AS cwe, b.dst_id AS tech)"""


def sql_reach(ref: dict, cve_ids) -> str:
    return f"""WITH {_reach_cte(ref)}
FROM {ref['cves']}
|> WHERE state = 'PUBLISHED' AND cve_id IN ({_in_list(cve_ids)})
|> SELECT cve_id, ssvc_exploitation, cvss_base_score, cvss_severity,
          explode(CASE WHEN size(cwe_ids) > 0 THEN cwe_ids
                       ELSE array(CAST(NULL AS STRING)) END) AS cwe
|> LEFT JOIN rt USING (cwe)
|> AGGREGATE first(ssvc_exploitation, true) AS ssvc, max(cvss_base_score) AS cvss,
             first(cvss_severity, true) AS severity, count(DISTINCT tech) AS reach
   GROUP BY cve_id"""


def _product_match(item: dict) -> str:
    return (f"exists(affected_products, p -> p.vendor = '{_q(item['cve_vendor'])}' "
            f"AND p.product LIKE '{_q(item['cve_product_like'])}')")


def sql_tvm_plants(ref: dict, item: dict, cve_ids) -> str:
    return f"""FROM {ref['cves']}
|> WHERE state = 'PUBLISHED' AND cve_id IN ({_in_list(cve_ids)})
|> SELECT cve_id, {_product_match(item)} AS matches"""


def sql_tvm_select(ref: dict, item: dict, min_reach: int, limit: int) -> str:
    return f"""WITH {_reach_cte(ref)}
FROM {ref['cves']}
|> WHERE state = 'PUBLISHED' AND ssvc_exploitation = 'active' AND {_product_match(item)}
|> SELECT cve_id, cvss_base_score, explode(cwe_ids) AS cwe
|> JOIN rt USING (cwe)
|> AGGREGATE count(DISTINCT tech) AS reach, max(cvss_base_score) AS cvss GROUP BY cve_id
|> WHERE reach >= {int(min_reach)}
|> ORDER BY reach DESC, cvss DESC NULLS LAST, cve_id
|> SELECT cve_id
|> LIMIT {int(limit)}"""


def sql_tvm_contrast(ref: dict, item: dict, n: int) -> str:
    return f"""FROM {ref['cves']}
|> WHERE state = 'PUBLISHED' AND coalesce(ssvc_exploitation, 'none') <> 'active'
     AND {_product_match(item)}
|> ORDER BY cvss_base_score DESC NULLS LAST, cve_id
|> SELECT cve_id
|> LIMIT {int(n)}"""


def sql_osv_records(ref: dict, ecosystem: str, package: str) -> str:
    aff_type = ("ARRAY<STRUCT<package: STRUCT<ecosystem: STRING, name: STRING>, "
                "versions: ARRAY<STRING>>>")
    return f"""FROM {ref['osv']}
|> WHERE date_withdrawn IS NULL AND id_prefix <> 'MAL'
|> SELECT id, aliases, upstream, affected_packages,
          explode(try_variant_get(raw, '$.affected', '{aff_type}')) AS aff
|> WHERE aff.package.ecosystem = '{_q(ecosystem)}' AND aff.package.name = '{_q(package)}'
|> SELECT id,
          filter(array_distinct(concat(array(id), coalesce(aliases, array()),
                                       coalesce(upstream, array()))),
                 c -> c LIKE 'CVE-%') AS cves,
          aff.versions AS versions,
          transform(filter(affected_packages,
                           p -> p.ecosystem = '{_q(ecosystem)}' AND p.package = '{_q(package)}'),
                    p -> named_struct('introduced', p.introduced, 'fixed', p.fixed,
                                      'last_affected', p.last_affected)) AS ranges
|> ORDER BY id"""


def candidate_version(record: dict) -> str | None:
    if record.get("versions"):
        return record["versions"][-1]
    for rng in record.get("ranges") or []:
        if rng.get("last_affected"):
            return rng["last_affected"]
        if rng.get("introduced") not in (None, "", "0"):
            return rng["introduced"]
    return None


def records_at_version(records: list[dict], version: str) -> list[dict]:
    out = []
    for r in records:
        if version in (r.get("versions") or []):
            out.append(r)
        elif any(version in (rng.get("introduced"), rng.get("last_affected"))
                 for rng in r.get("ranges") or []):
            out.append(r)
    return out


def _common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def _fixed(record: dict, version: str) -> str:
    """Fixed version of the range the installed version belongs to.

    Without version comparison, the range is the one whose introduced /
    last_affected equals the version, else the one whose introduced shares the
    longest prefix with it (2.9.3 -> the 2.9.0 range, not the 2.8.0 one).
    """
    ranges = [r for r in record.get("ranges") or [] if r.get("fixed")]
    if not ranges:
        return ""
    exact = [r for r in ranges if version in (r.get("introduced"), r.get("last_affected"))]
    if exact:
        return exact[0]["fixed"]
    return max(ranges, key=lambda r: _common_prefix(r.get("introduced") or "", version))["fixed"]


def _id_rank(osv_id: str) -> tuple:
    prefix = osv_id.split("-", 1)[0]
    return (_ID_PRIORITY.index(prefix) if prefix in _ID_PRIORITY else len(_ID_PRIORITY), osv_id)


def _vulns(records: list[dict], version: str, cve_info: dict, exploited_ok: bool) -> list[dict]:
    """One vuln per CVE (Trivy dedups); CVE-less records keep their own id.

    Each vuln carries the fixed version of its own record's range.
    """
    by_cve: dict[str, list[dict]] = {}
    no_cve: list[dict] = []
    for r in records:
        if not r["cves"]:
            no_cve.append({"id": r["id"], "cves": [], "fixed": _fixed(r, version)})
            continue
        for c in r["cves"]:
            by_cve.setdefault(c, []).append(r)
    out = []
    for cve, recs in sorted(by_cve.items()):
        if not exploited_ok and (cve_info.get(cve) or {}).get("ssvc") == "active":
            continue
        rec = sorted(recs, key=lambda r: _id_rank(r["id"]))[0]
        out.append({"id": rec["id"], "cves": [cve], "fixed": _fixed(rec, version)})
    return out + sorted(no_cve, key=lambda v: v["id"])


def choose_trivy(records: list[dict], want_cves: set[str] | None, cve_info: dict,
                 exploited_ok: bool) -> dict:
    """Pick an installed version and the vulns Trivy would report for it.

    want_cves: plant/isolated CVEs that must be present; None = background item
    (pick the version with the most non-exploited vulns).
    """
    if want_cves:
        for r in records:
            if want_cves & set(r["cves"]):
                version = candidate_version(r)
                if version:
                    at = records_at_version(records, version)
                    return {"version": version, "fixed": _fixed(r, version),
                            "vulns": _vulns(at, version, cve_info, exploited_ok)}
        raise ValueError(f"no OSV record with an exact version for {sorted(want_cves)}")
    best = None
    for r in records:
        version = candidate_version(r)
        if not version:
            continue
        vulns = _vulns(records_at_version(records, version), version, cve_info, exploited_ok)
        if vulns and (best is None or len(vulns) > len(best["vulns"])):
            best = {"version": version, "fixed": _fixed(r, version), "vulns": vulns}
    if best is None:
        raise ValueError("no OSV record gives an exact version with non-exploited vulns")
    return best


def load_fixture(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_fixture(fx: dict, scenario: dict | None = None, ref: dict | None = None) -> None:
    scenario = scenario if scenario is not None else config.EXPOSURE_SCENARIO
    ref = ref if ref is not None else ref_tables()
    _exposure.validate_scenario(scenario)
    if fx.get("fingerprint") != fingerprint(scenario, ref):
        raise ValueError("inventory fixture was built from a different config; "
                         "rerun build_inventory_fixture.py")
    for src in ("tvm", "trivy"):
        for item in scenario["catalogue"][src]:
            if item["key"] not in fx[src]:
                raise ValueError(f"fixture has no {src} entry for {item['key']!r}")
