"""Detection rules: render the rule YAML files and apply them with the Lakewatch rules API.

The rules are plain data (`rules/*.yaml`, with {{catalog}}, {{schema}} and {{warehouse_id}}). All rule REST
calls of the demo stay in this module.
"""
from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from socdemo import retry
from socdemo.config import DemoConfig
from socdemo.names import canonical
from socdemo.deploy import data_path
from socdemo.retry import RETRY_DELAYS, TRANSIENT, transient  # noqa: F401 - the names callers use

BASE = "/api/2.0/lakewatch"
# The keys of a rule that a PATCH may change (the identity keys cannot change).
IDENTITY = ("catalog_name", "schema_name", "rule_name")
WORKERS = 4   # rule creates in flight at once; `socdemo --rule-workers` (1 where Lakewatch fails creates under load)
_UNKNOWN = object()
GHOST = ("Lakewatch says the name is taken but does not list the rule: a create that failed with a server error "
         "left it half made. Only dropping the schema clears it (`socdemo teardown --yes`, then `databricks "
         "bundle destroy`); the deploy goes on without it")


class RulesFailed(RuntimeError):
    """Some rules could not be applied. `actions`: rule name -> action of the rules that were."""

    def __init__(self, failed: list[str], actions: dict[str, str]):
        super().__init__(f"{len(failed)} rule(s) failed:\n  " + "\n  ".join(failed))
        self.actions = actions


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
    """The deployed rule of a rule file (also under a renamed name, socdemo/names.py)."""
    token = None
    while True:
        query = {"catalog_name": rule["catalog_name"], "page_size": 100, **({"page_token": token} if token else {})}
        page = api.do("GET", f"{BASE}/rules", query=query) or {}
        for r in page.get("rules", []):
            if (r.get("schema_name"), canonical(r.get("rule_name"))) == (rule["schema_name"], canonical(rule["rule_name"])):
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


def apply(api, rule: dict, warehouse_id: str, found=_UNKNOWN) -> str:
    """Create the rule, or PATCH the fields that differ. Returns created, updated or unchanged.

    `found`: the rule as the API holds it, or None, when the caller listed the rules already.
    A create or PATCH is validated first (SQL dry run on the warehouse); a create starts one run of the rule."""
    if found is _UNKNOWN:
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


def _apply_with_retry(api, rule: dict, warehouse_id: str, found, sleep=time.sleep) -> str:
    """apply, retried (socdemo/retry.py: a transient error, a create that made the rule after all, a ghost
    name: created as _r2, _r3, ...)."""
    return retry.ensure(lambda name, f: apply(api, {**rule, "rule_name": name}, warehouse_id, f),
                        lambda: find(api, rule), rule["rule_name"], what=f"rule {rule['rule_name']}",
                        found=found, ghost_message=GHOST, sleep=sleep)


def deploy_rules(api, cfg: DemoConfig, warehouse_id: str, cron: str, *, workers: int = WORKERS,
                 sleep=time.sleep) -> dict[str, str]:
    """Apply every rule file; returns rule name -> action.

    The rules are listed once and applied `workers` at a time. A rule that fails (for example a parsed
    table that has no rows yet, so it does not exist) does not stop the others; the error lists all of
    them at the end. Running it again applies the rest."""
    wanted = [render(path, cfg, warehouse_id, cron) for path in rule_files()]
    have = {canonical(r.get("rule_name")): r for r in list_rules(api, cfg)}

    def one(rule):
        return _apply_with_retry(api, rule, warehouse_id, have.get(rule["rule_name"]), sleep)

    out, failed = {}, []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [(rule, pool.submit(one, rule)) for rule in wanted]
        for rule, future in futures:
            try:
                out[rule["rule_name"]] = action = future.result()
            except Exception as exc:  # noqa: BLE001 - report every failing rule once
                failed.append(f"{rule['rule_name']}: {exc}")
                print(f"rule {rule['rule_name']}: FAILED ({exc})")
                continue
            state = "enabled" if rule["schedule"].get("enabled") else "disabled"
            print(f"rule {rule['rule_name']}: {action} ({state})")
    if failed:
        raise RulesFailed(failed, out)
    return out


def _set_lookback(api, rule_id: str, lookback: str) -> None:
    api.do("PATCH", f"{BASE}/rules/{rule_id}", query={"update_mask": "timerange"},
           body={"timerange": {"extend_lookback": lookback}})


def backfill_lookback(history_days: int) -> str:
    """The lookback that covers a seed run of history_days (one day more for the seed's partial day)."""
    return f"{int(history_days) + 1}d"


BACKFILL_GRACE_S = 60   # how long to look for the run that a lookback PATCH starts before starting one


def _start_and_wait(api, job_id, since_ms: int, sleep=time.sleep, now=time.time) -> dict:
    """Wait for one run of the rule's job that started at or after since_ms (taken before the PATCH of the
    lookback, so a run that Lakewatch starts during the PATCH counts).

    Lakewatch up to 2026-11 started that run itself; today it does not. So look for it for
    BACKFILL_GRACE_S first (a second run over the history would raise its signals twice), then start it
    after the active run (such as the run of the create) ends; again if the job skipped it."""
    from socdemo.directory_listing import wait_or_start
    return wait_or_start(api, job_id, since_ms, grace_s=BACKFILL_GRACE_S, sleep=sleep, now=now)


def backfill(api, cfg: DemoConfig, warehouse_id: str, cron: str, lookback: str = "11d", wait=None,
             only: set[str] | None = None, *, workers: int = 16) -> list[str]:
    """Run each enabled rule that uses IN_TIMERANGE once over the seed history, then set its lookback back.

    Lakewatch has no backfill API: a longer timerange.extend_lookback and one run is the way. A PATCH of
    the timerange alone no longer starts a run (since 2026-12), so each rule's run is started here if
    Lakewatch did not start one, and all of them run and are waited for at once (before, each wait sat out a 120 s grace in turn: about
    95 minutes for 31 rules). The rules without IN_TIMERANGE already read the whole table. `only`: rule
    names to backfill (default: all). `wait(api, job_id, since_ms)`: a test hook that replaces the run.
    The lookbacks are restored even when a run fails or is interrupted; a restore that fails does not
    stop the others. Returns the names of the rules that ran."""
    wait = wait or _start_and_wait
    deployed = {canonical(r.get("rule_name")): r for r in list_rules(api, cfg)}
    targets, missing = [], []
    for path in rule_files():
        rule = render(path, cfg, warehouse_id, cron)
        if only is not None and rule["rule_name"] not in only:
            continue
        if rule["schedule"].get("enabled") and rule.get("timerange", {}).get("extend_lookback", "0s") != "0s":
            found = deployed.get(rule["rule_name"])
            if found is None:   # backfill the others; reported at the end
                missing.append(rule["rule_name"])
                continue
            targets.append((rule, found))
    patched, lock = [], threading.Lock()

    def run(item):
        rule, found = item
        since_ms = int(time.time() * 1000)   # before the PATCH: a run it starts at once still counts
        with lock:   # recorded before the PATCH, so the finally below restores it whatever happens next
            patched.append((rule, found))
        _set_lookback(api, found["rule_id"], lookback)
        job_id = (found.get("status") or {}).get("job_id") or \
            (api.do("GET", f"{BASE}/rules/{found['rule_id']}").get("status") or {}).get("job_id")
        wait(api, job_id, since_ms)
        print(f"rule {rule['rule_name']}: backfill run finished")

    def restore(item):
        rule, found = item
        try:
            _set_lookback(api, found["rule_id"], rule["timerange"]["extend_lookback"])
        except Exception as exc:  # noqa: BLE001 - restore the others, then report
            return f"{rule['rule_name']} ({exc})"
        return None

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            errors = [f.exception() for f in [pool.submit(run, t) for t in targets]]
        failed = [e for e in errors if e is not None]
        if failed:
            raise RuntimeError(f"{len(failed)} backfill run(s) failed; first: {failed[0]}") from failed[0]
    finally:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            left = [x for x in pool.map(restore, list(patched)) if x]
        if left:
            raise RuntimeError(f"the lookback of {len(left)} rule(s) is still {lookback}: {'; '.join(left)}. "
                               f"Run `socdemo rules` to set it back.")
    if missing:
        raise RuntimeError(f"{len(missing)} enabled rule(s) are not deployed, so not backfilled: {', '.join(missing)}. "
                           f"Run `socdemo rules` first.")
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
        if canonical(name) not in names:
            continue
        mitre = r.get("mitre") or []
        base, _, source = canonical(name).partition("__")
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
