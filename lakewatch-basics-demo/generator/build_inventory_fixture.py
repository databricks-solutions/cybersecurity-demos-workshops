"""Build fixtures/inventory_matches.json from the reference tables (run locally).

    python3 build_inventory_fixture.py --profile <profile> --warehouse <warehouse-id>

Read-only: SELECT statements only. Rerun whenever config.EXPOSURE_SCENARIO or
the reference-table names change (generators refuse a stale fixture).
Find a warehouse id with: databricks warehouses list --profile <profile>
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import _exposure
import _fixture as fx
import config


def _plants_for(source: str, key: str, scenario: dict) -> list[dict]:
    plants = [p for hop in scenario["plants"].values() for p in hop]
    plants += list(scenario["isolated"])
    return [p for p in plants if p["source"] == source and p["item"] == key]


def build(run_sql) -> dict:
    scenario = config.EXPOSURE_SCENARIO
    _exposure.validate_scenario(scenario)
    ref = fx.ref_tables()
    out = {"fingerprint": fx.fingerprint(scenario, ref),
           "built_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "ref_tables": ref, "cves": {}, "tvm": {}, "trivy": {}}
    wanted: set[str] = set()

    for item in scenario["catalogue"]["tvm"]:
        plant_ids: list[str] = []
        for p in _plants_for("tvm", item["key"], scenario):
            if "cves" in p:
                rows = run_sql(fx.sql_tvm_plants(ref, item, p["cves"]))
                found = {r["cve_id"]: r["matches"] for r in rows}
                for cve in p["cves"]:
                    if not found.get(cve):
                        raise ValueError(f"{cve} does not exist or does not affect "
                                         f"{item['cve_vendor']} {item['cve_product_like']}")
                plant_ids += p["cves"]
            else:
                sel = p["select"]
                rows = run_sql(fx.sql_tvm_select(ref, item, sel["min_reach"], sel["limit"]))
                if not rows:
                    raise ValueError(f"select found no CVE for {item['key']}")
                plant_ids += [r["cve_id"] for r in rows]
        contrast = [r["cve_id"] for r in
                    run_sql(fx.sql_tvm_contrast(ref, item, scenario["contrast_per_product"]))]
        out["tvm"][item["key"]] = {"plants": sorted(set(plant_ids)), "contrast": contrast}
        wanted |= set(plant_ids) | set(contrast)

    osv_records = {}
    for item in scenario["catalogue"]["trivy"]:
        recs = run_sql(fx.sql_osv_records(ref, item["ecosystem"], item["package"]))
        osv_records[item["key"]] = recs
        for r in recs:
            wanted |= set(r["cves"])

    for row in (run_sql(fx.sql_reach(ref, sorted(wanted))) if wanted else []):
        out["cves"][row["cve_id"]] = {"ssvc": row["ssvc"], "cvss": row["cvss"],
                                      "severity": row["severity"], "reach": int(row["reach"])}

    for item in scenario["catalogue"]["trivy"]:
        plants = _plants_for("trivy", item["key"], scenario)
        want = {c for p in plants for c in p.get("cves", [])} or None
        out["trivy"][item["key"]] = fx.choose_trivy(
            osv_records[item["key"]], want, out["cves"], exploited_ok=bool(plants))

    _check_exploitable(out, scenario)
    return out


def _check_exploitable(out: dict, scenario: dict) -> None:
    """Every plant and isolated CVE (TVM and Trivy) must be SSVC-active, reach >= 1,
    and (Trivy) present in the item's vulns at the chosen version."""
    checks = [(key, cve) for key, entry in out["tvm"].items() for cve in entry["plants"]]
    trivy = [p for hop in scenario["plants"].values() for p in hop if p["source"] == "trivy"]
    trivy += [p for p in scenario["isolated"] if p["source"] == "trivy"]
    for p in trivy:
        present = {c for v in out["trivy"][p["item"]]["vulns"] for c in v["cves"]}
        for cve in p["cves"]:
            if cve not in present:
                raise ValueError(f"plant {cve} ({p['item']}) is not reported at version "
                                 f"{out['trivy'][p['item']]['version']}")
            checks.append((p["item"], cve))
    for key, cve in checks:
        info = out["cves"].get(cve) or {}
        if info.get("ssvc") != "active" or info.get("reach", 0) < 1:
            raise ValueError(f"plant {cve} ({key}) must be SSVC-active with reach >= 1; got {info}")


def _sdk_runner(profile: str, warehouse: str):
    from databricks.sdk import WorkspaceClient
    w = WorkspaceClient(profile=profile)

    def run(sql: str) -> list[dict]:
        resp = w.statement_execution.execute_statement(
            statement=sql, warehouse_id=warehouse, wait_timeout="50s")
        return _collect(resp, get=w.statement_execution.get_statement,
                        chunk=w.statement_execution.get_statement_result_chunk_n,
                        sleep=time.sleep, sql=sql)

    return run


def _collect(resp, get, chunk, sleep, sql: str) -> list[dict]:
    """Poll until done (1 s between polls), then read all chunks; zero rows -> []."""
    from databricks.sdk.service.sql import StatementState

    while resp.status.state in (StatementState.PENDING, StatementState.RUNNING):
        sleep(1)
        resp = get(resp.statement_id)
    if resp.status.state != StatementState.SUCCEEDED:
        raise RuntimeError(f"{resp.status.state}: {resp.status.error}\n{sql}")
    cols = [c.name for c in resp.manifest.schema.columns]
    types = [c.type_name.value for c in resp.manifest.schema.columns]
    rows = list((resp.result.data_array if resp.result else None) or [])
    for n in range(1, resp.manifest.total_chunk_count or 1):
        rows += chunk(resp.statement_id, n).data_array or []
    return [{c: _cast(v, t) for c, v, t in zip(cols, row, types)} for row in rows]


def _cast(value, type_name: str):
    if value is None:
        return None
    if type_name in ("ARRAY", "STRUCT", "MAP"):
        return json.loads(value)
    if type_name in ("INT", "LONG", "SHORT", "BYTE"):
        return int(value)
    if type_name in ("DOUBLE", "FLOAT", "DECIMAL"):
        return float(value)
    if type_name == "BOOLEAN":
        return value in (True, "true")
    return value


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", required=True)
    ap.add_argument("--warehouse", required=True)
    ap.add_argument("--out", default=config.EXPOSURE_FIXTURE_PATH)
    args = ap.parse_args()
    fixture = build(_sdk_runner(args.profile, args.warehouse))
    path = Path(__file__).parent / args.out
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fixture, indent=1, sort_keys=True) + "\n")
    n_trivy = sum(len(v["vulns"]) for v in fixture["trivy"].values())
    print(f"wrote {path}: {len(fixture['cves'])} CVEs, {len(fixture['tvm'])} TVM items, "
          f"{len(fixture['trivy'])} Trivy items ({n_trivy} vulns)")


if __name__ == "__main__":
    main()
