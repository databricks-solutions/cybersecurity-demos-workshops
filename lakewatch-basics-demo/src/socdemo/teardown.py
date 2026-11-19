"""Remove the demo's Lakewatch objects and tables. `databricks bundle destroy` removes the rest
(the schema, the volume and the generator job)."""
from __future__ import annotations

import sys

from socdemo import deploy, rules
from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch


def teardown(api, cfg: DemoConfig, warehouse_id: str, yes: bool) -> None:
    if not yes:
        sys.exit(f"teardown deletes the demo's rules, datasources, parsers, tables and functions in "
                 f"{cfg.catalog}.{cfg.schema}; run it again with --yes")
    for path in rules.rule_files():
        rule = rules.render(path, cfg, warehouse_id, "0 0 0 * * ?")
        found = rules.find(api, rule)
        if found is not None:
            api.do("DELETE", f"{rules.BASE}/rules/{found['rule_id']}")
            print(f"rule {rule['rule_name']}: deleted")
    for view in deploy.view_names():
        api.sql(f"DROP VIEW IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`{view}`", warehouse_id)
    api.sql(f"DROP TABLE IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`rule_catalog`", warehouse_id)
    api.sql(f"DROP MATERIALIZED VIEW IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`source_volume`", warehouse_id)
    print("views, source_volume and rule_catalog dropped")
    lw = Lakewatch(api, cfg.catalog, cfg.schema)
    for name, ds in deploy.layout()["datasources"].items():
        found = lw.find_datasource(name)
        if found is not None:
            lw.delete_datasource(found["datasource_id"])
            print(f"datasource {name}: deleted")
        tables = ds.get("tables") or {}
        for table in [f"{name}_raw"] + [tables.get(p, p.removeprefix(deploy.BUILTIN)) for p in ds["parsers"]]:
            api.sql(f"DROP TABLE IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.`{table}`", warehouse_id)
    # Only the demo's own parsers: other parsers in the same schema stay.
    names = {p for p in deploy.parser_specs() if not p.startswith(deploy.BUILTIN)}
    left = lw.delete_parsers(names)
    print(f"{len(names) - len(left)} parsers deleted; still referenced: "
          f"{', '.join(p['parser_name'] for p in left)}" if left else f"{len(names)} parsers deleted")
    for function in ("win_event_data_bigint", "win_event_data", "win_event_id", "win_event_data_map"):
        api.sql(f"DROP FUNCTION IF EXISTS `{cfg.catalog}`.`{cfg.schema}`.{function}", warehouse_id)
    print("functions dropped")
