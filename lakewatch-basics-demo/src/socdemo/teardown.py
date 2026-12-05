"""Remove the demo's Lakewatch objects and tables. `databricks bundle destroy` removes the rest
(the schema, the volume and the generator job)."""
from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor

from socdemo import deploy, rules
from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch
from socdemo.names import canonical

def teardown(api, cfg: DemoConfig, warehouse_id: str, yes: bool, workers: int = 16) -> None:
    if not yes:
        sys.exit(f"teardown deletes the demo's rules, datasources, parsers, tables and functions in "
                 f"{cfg.catalog}.{cfg.schema}; run it again with --yes")
    pool = ThreadPoolExecutor(max_workers=workers)
    failures: list[str] = []

    def tolerant(fn):
        """Run a delete or drop; once more after an error (Lakewatch times out some deletes under load),
        then record it and go on with the others."""
        def run(*args):
            for attempt in (1, 2):
                try:
                    return fn(*args)
                except Exception as exc:  # noqa: BLE001 - reported at the end
                    if attempt == 2:
                        failures.append(f"{getattr(fn, '__name__', 'step')}{args}: {type(exc).__name__}: {exc}")
                    else:
                        time.sleep(3)
        return run

    @tolerant
    def sql(statement: str) -> None:
        api.sql(statement, warehouse_id)

    names = {rules.render(path, cfg, warehouse_id, "0 0 0 * * ?")["rule_name"] for path in rules.rule_files()}
    found_rules = [r for r in rules.list_rules(api, cfg) if canonical(r.get("rule_name")) in names]   # one listing

    @tolerant
    def delete_rule(rule: dict) -> None:
        api.do("DELETE", f"{rules.BASE}/rules/{rule['rule_id']}")
        print(f"rule {rule['rule_name']}: deleted")
    list(pool.map(delete_rule, found_rules))
    drops = [f"DROP VIEW IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`{view}`" for view in deploy.view_names()]
    drops += [f"DROP TABLE IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`rule_catalog`",
              f"DROP MATERIALIZED VIEW IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`source_volume`"]
    list(pool.map(sql, drops))
    print("views, source_volume and rule_catalog dropped")
    lw = Lakewatch(api, cfg.catalog, cfg.schema)
    layout = deploy.layout()["datasources"]
    wanted = set(layout)
    listed = [d for d in lw._list("datasources")
              if d.get("schema_name") == cfg.schema and canonical(d.get("datasource_name")) in wanted]

    @tolerant
    def delete_datasource(ds: dict) -> None:
        if lw.find_datasource(ds["datasource_name"]) is None:   # a timed-out delete that went through
            return
        lw.delete_datasource(ds["datasource_id"])
        print(f"datasource {ds['datasource_name']}: deleted")
    list(pool.map(delete_datasource, listed))
    tables = ({f"{name}_raw" for name in wanted} | {f"{d['datasource_name']}_raw" for d in listed}
              | set(deploy.parsed_tables()))
    list(pool.map(sql, [f"DROP TABLE IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`{t}`" for t in sorted(tables)]))
    # Only the demo's own parsers: other parsers in the same schema stay.
    names = {p for p in deploy.parser_specs() if not p.startswith(deploy.BUILTIN)}
    left = lw.delete_parsers(names)
    print(f"{len(names) - len(left)} parsers deleted; still referenced: "
          f"{', '.join(p['parser_name'] for p in left)}" if left else f"{len(names)} parsers deleted")
    list(pool.map(sql, [f"DROP FUNCTION IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.{function}"
                        for function in ("win_event_data_bigint", "win_event_data", "win_event_id", "win_event_data_map")]))
    pool.shutdown()
    print("functions dropped")
    if failures:
        raise RuntimeError(f"teardown: {len(failures)} step(s) failed (run it again):\n  " + "\n  ".join(failures))
