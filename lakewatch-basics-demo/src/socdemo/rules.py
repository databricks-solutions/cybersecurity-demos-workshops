"""Detection rules: render the rule YAML files and apply them with the Lakewatch rules API.

The rules are plain data (`rules/*.yaml`, with {{catalog}}, {{schema}} and {{warehouse_id}}). All rule REST
calls of the demo stay in this module.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

import yaml

from socdemo.config import DemoConfig
from socdemo.deploy import data_path

BASE = "/api/2.0/lakewatch"
# The keys of a rule that a PATCH may change (the identity keys cannot change).
IDENTITY = ("catalog_name", "schema_name", "rule_name")


def rule_files() -> list[Path]:
    return sorted(data_path("rules").glob("*.yaml"))


def render(path: Path, cfg: DemoConfig, warehouse_id: str, cron: str) -> dict:
    """The rule of a YAML file with the placeholders filled and the demo's rule schedule."""
    values = {"catalog": cfg.catalog, "schema": cfg.schema, "warehouse_id": warehouse_id}
    text = re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: values[m.group(1)], Path(path).read_text())
    rule = yaml.safe_load(text)
    rule["schedule"] = {**rule.get("schedule", {}), "cron_expression": cron}
    return rule


def find(api, rule: dict) -> dict | None:
    token = None
    while True:
        query = {"catalog_name": rule["catalog_name"], "page_size": 100, **({"page_token": token} if token else {})}
        page = api.do("GET", f"{BASE}/rules", query=query) or {}
        for r in page.get("rules", []):
            if (r.get("schema_name"), r.get("rule_name")) == (rule["schema_name"], rule["rule_name"]):
                return r
        token = page.get("next_page_token")
        if not token:
            return None


def _differs(have, want) -> bool:
    """True when a value of the rule file is not what the API holds (keys the API adds are ignored)."""
    if isinstance(want, dict):
        return not isinstance(have, dict) or any(_differs(have.get(k), v) for k, v in want.items())
    if isinstance(want, str) and isinstance(have, str):
        return want.strip() != have.strip()
    return have != want


def apply(api, rule: dict, warehouse_id: str) -> str:
    """Create the rule, or PATCH the fields that differ. Returns created, updated or unchanged.

    A create or PATCH is validated first (SQL dry run on the warehouse) and starts one run of the rule."""
    found = find(api, rule)
    fields = {k: v for k, v in rule.items() if k not in IDENTITY}
    if found is None:
        api.do("POST", f"{BASE}/rules:validateRule", body={"rule": rule, "warehouse": warehouse_id})
        api.do("POST", f"{BASE}/rules", body=rule)
        return "created"
    changed = sorted(k for k, v in fields.items() if _differs(found.get(k), v))
    if not changed:
        return "unchanged"
    # An update is validated with its resource name and mask.
    api.do("POST", f"{BASE}/rules:validateRule", body={
        "rule": {**rule, "name": f"rules/{found['rule_id']}"}, "warehouse": warehouse_id,
        "update_mask": ",".join(changed)})
    api.do("PATCH", f"{BASE}/rules/{found['rule_id']}", query={"update_mask": ",".join(changed)},
           body={k: fields[k] for k in changed})
    return "updated"


def deploy_rules(api, cfg: DemoConfig, warehouse_id: str, cron: str) -> dict[str, str]:
    """Apply every rule file; returns rule name -> action.

    A rule that fails (for example a parsed table that has no rows yet, so it does not exist) does not
    stop the others; the error lists all of them at the end. Running it again applies the rest."""
    out, failed = {}, []
    for path in rule_files():
        rule = render(path, cfg, warehouse_id, cron)
        try:
            out[rule["rule_name"]] = action = apply(api, rule, warehouse_id)
        except Exception as exc:  # noqa: BLE001 - report every failing rule once
            failed.append(f"{rule['rule_name']}: {exc}")
            print(f"rule {rule['rule_name']}: FAILED ({exc})")
            continue
        state = "enabled" if rule["schedule"].get("enabled") else "disabled"
        print(f"rule {rule['rule_name']}: {action} ({state})")
    if failed:
        raise RuntimeError(f"{len(failed)} rule(s) failed:\n  " + "\n  ".join(failed))
    return out


def _set_lookback(api, rule_id: str, lookback: str) -> None:
    api.do("PATCH", f"{BASE}/rules/{rule_id}", query={"update_mask": "timerange"},
           body={"timerange": {"extend_lookback": lookback}})


def backfill_lookback(history_days: int) -> str:
    """The lookback that covers a seed run of history_days (one day more for the seed's partial day)."""
    return f"{int(history_days) + 1}d"


def backfill(api, cfg: DemoConfig, warehouse_id: str, cron: str, lookback: str = "11d", wait=None,
             only: set[str] | None = None) -> list[str]:
    """Run each enabled rule that uses IN_TIMERANGE once over the seed history, then set its lookback back.

    Lakewatch has no backfill API: a longer timerange.extend_lookback and a PATCH (which starts one
    run) is the way. The rules without IN_TIMERANGE already read the whole table. `only`: rule names
    to backfill (default: all). Each wait accepts only a run that started after that rule's PATCH (not
    the run of an earlier create). The lookbacks are restored even when a wait fails or is
    interrupted; a restore that fails does not stop the others. Returns the names of the rules that ran."""
    from socdemo.lakewatch import wait_for_run
    wait = wait or (lambda api, job_id, since_ms: wait_for_run(api, job_id, since_ms))
    targets = []
    for path in rule_files():
        rule = render(path, cfg, warehouse_id, cron)
        if only is not None and rule["rule_name"] not in only:
            continue
        if rule["schedule"].get("enabled") and rule.get("timerange", {}).get("extend_lookback", "0s") != "0s":
            found = find(api, rule)
            if found is None:
                raise RuntimeError(f"rule {rule['rule_name']} is not deployed; run `socdemo rules` first")
            targets.append((rule, found))
    patched = []
    try:
        for rule, found in targets:
            _set_lookback(api, found["rule_id"], lookback)
            patched.append((rule, found, int(time.time() * 1000)))
        for rule, found, since_ms in patched:
            job_id = (found.get("status") or {}).get("job_id") or \
                (api.do("GET", f"{BASE}/rules/{found['rule_id']}").get("status") or {}).get("job_id")
            wait(api, job_id, since_ms)
            print(f"rule {rule['rule_name']}: backfill run finished")
    finally:
        left = []
        for rule, found, _ in patched:
            try:
                _set_lookback(api, found["rule_id"], rule["timerange"]["extend_lookback"])
            except Exception as exc:  # noqa: BLE001 - restore the others, then report
                left.append(f"{rule['rule_name']} ({exc})")
        if left:
            raise RuntimeError(f"the lookback of {len(left)} rule(s) is still {lookback}: {'; '.join(left)}. "
                               f"Run `socdemo rules` to set it back.")
    return [rule["rule_name"] for rule, _ in targets]


def signal_counts(sql, cfg: DemoConfig, hours: int | None = None) -> dict[str, int]:
    """Signals per demo rule (all, or of the last `hours` hours of event time)."""
    when = f" AND event_time >= current_timestamp() - INTERVAL {int(hours)} HOURS" if hours else ""
    prefix = f"{cfg.catalog}.{cfg.schema}.".replace("'", "''")   # a literal prefix: no LIKE wildcards
    statement = (f"SELECT rule_name, count(*) FROM `{cfg.catalog}`.`__lakewatch`.`signals` "
                 f"WHERE startswith(rule_name, '{prefix}'){when} GROUP BY rule_name")
    return {row[0].rsplit(".", 1)[-1]: int(row[1]) for row in sql(statement)}


# The rule_catalog table: the demo rules as the API holds them, for the dashboard (rule metadata is
# not in SQL).
CATALOG_COLUMNS = ("rule STRING, base_rule STRING, source STRING, enabled BOOLEAN, severity STRING, "
                   "fidelity STRING, category STRING, tactic ARRAY<STRING>, technique_id ARRAY<STRING>, "
                   "technique ARRAY<STRING>, description STRING")


def list_rules(api, cfg: DemoConfig) -> list[dict]:
    """All rules of the demo schema (one paginated listing)."""
    out, token = [], None
    while True:
        query = {"catalog_name": cfg.catalog, "page_size": 100, **({"page_token": token} if token else {})}
        page = api.do("GET", f"{BASE}/rules", query=query) or {}
        out += [r for r in page.get("rules", []) if r.get("schema_name") == cfg.schema]
        token = page.get("next_page_token")
        if not token:
            return out


def rule_catalog_rows(api_rules: list[dict], names: set[str]) -> list[dict]:
    """One row per demo rule (rule_name in names), sorted by rule."""
    rows = []
    for r in api_rules:
        name = r.get("rule_name")
        if name not in names:
            continue
        mitre = r.get("mitre") or []
        base, _, source = name.partition("__")
        rows.append({"rule": name, "base_rule": (r.get("annotations") or {}).get("lw.base_rule", base),
                     "source": source, "enabled": bool((r.get("schedule") or {}).get("enabled")),
                     "severity": r.get("severity"), "fidelity": r.get("fidelity"),
                     "category": r.get("category"),
                     # one rule can have two techniques of one tactic: the tactic once
                     "tactic": list(dict.fromkeys(m["tactic"] for m in mitre if m.get("tactic"))),
                     "technique_id": [m["technique_id"] for m in mitre if m.get("technique_id")],
                     "technique": [m["technique"] for m in mitre if m.get("technique")],
                     "description": " ".join((r.get("description") or "").split())})
    return sorted(rows, key=lambda row: row["rule"])


def _literal(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, list):
        return f"array({', '.join(_literal(v) for v in value)})" if value else "CAST(array() AS ARRAY<STRING>)"
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def rule_catalog_sql(rows: list[dict], cfg: DemoConfig) -> list[str]:
    """CREATE OR REPLACE TABLE rule_catalog, then one INSERT of all rows (none without rows)."""
    table = f"`{cfg.catalog}`.`{cfg.schema}`.rule_catalog"
    out = [f"CREATE OR REPLACE TABLE {table} ({CATALOG_COLUMNS}) COMMENT 'Demo detection rules as deployed: "
           f"enabled, severity, fidelity, MITRE tactics and techniques.'"]
    if rows:
        values = ",\n".join("(" + ", ".join(_literal(v) for v in row.values()) + ")" for row in rows)
        out.append(f"INSERT INTO {table} VALUES\n{values}")
    return out


def write_rule_catalog(api, cfg: DemoConfig, warehouse_id: str) -> int:
    """Write rule_catalog from the rules API (the real state, not only the files). Returns the rule count.

    Only the dashboard reads the table: a failure prints a warning and returns 0, so that it does not
    stop the deploy (or its backfill)."""
    try:
        names = {yaml.safe_load(path.read_text())["rule_name"] for path in rule_files()}
        rows = rule_catalog_rows(list_rules(api, cfg), names)
        for statement in rule_catalog_sql(rows, cfg):
            api.sql(statement, warehouse_id)
    except Exception as exc:  # noqa: BLE001
        print(f"rule_catalog: not written ({exc}); run `socdemo rules` again for the dashboard")
        return 0
    print(f"rule_catalog: {len(rows)} rules")
    return len(rows)
