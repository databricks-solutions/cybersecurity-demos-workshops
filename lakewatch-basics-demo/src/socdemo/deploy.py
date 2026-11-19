"""Deploy the demo's Lakewatch objects: the Windows helper functions, the parsers, the datasources.

The parsers and datasources are plain data (`parsers/`, `datasources.yaml`). All Lakewatch REST calls
stay in this module, socdemo/lakewatch.py and socdemo/rules.py.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

import yaml

from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch, ingestion_job_id, parser_summary, wait_for_run

BUILTIN = "builtin:"


def data_path(name: str) -> Path:
    """A data file of the demo (parsers, sql, rules, datasources.yaml): inside the wheel, else in the
    repository."""
    packaged = Path(__file__).resolve().parent / "_data" / name
    if packaged.exists():
        return packaged
    return Path(__file__).resolve().parents[2] / name


def layout() -> dict:
    return yaml.safe_load(data_path("datasources.yaml").read_text())


def parser_specs() -> list[str]:
    """Every parser of datasources.yaml (custom names and `builtin:<name>`), once, in file order."""
    return list(dict.fromkeys(p for ds in layout()["datasources"].values() for p in ds["parsers"]))


def builtins_needed() -> set[str]:
    return {p.removeprefix(BUILTIN) for p in parser_specs() if p.startswith(BUILTIN)}


def helpers_sql(cfg: DemoConfig) -> list[str]:
    """The CREATE FUNCTION statements of sql/helpers.sql for the demo schema."""
    text = data_path("sql/helpers.sql").read_text().replace("${schema}", f"`{cfg.catalog}`.`{cfg.schema}`")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("--"))
    return [s.strip() for s in re.split(r";\s*(?:\n|$)", body) if s.strip()]


def view_names() -> list[str]:
    """The views of sql/views.sql (not the materialized view source_volume)."""
    return re.findall(r"CREATE OR REPLACE VIEW \$\{schema\}\.(\w+)", data_path("sql/views.sql").read_text())


def parsed_tables() -> dict[str, str]:
    """Parsed table -> datasource name, for every parser of datasources.yaml (in file order)."""
    out = {}
    for name, ds in layout()["datasources"].items():
        tables = ds.get("tables") or {}
        for parser in ds["parsers"]:
            out.setdefault(tables.get(parser, parser.removeprefix(BUILTIN)), name)
    return out


# The daily refresh of source_volume: after the datasources' ingestion (17:30 UTC), before the rules.
SOURCE_VOLUME_CRON = "0 15 18 * * ?"


def source_volume_sql(cfg: DemoConfig, existing: set[str]) -> str | None:
    """The materialized view source_volume (events per parsed table and day) over the parsed tables that
    exist. A plain view scans every table (about a minute), too slow for a dashboard."""
    selects = [f"SELECT '{table}' AS table_name, '{ds.removeprefix('demo_')}' AS source, CAST(time AS DATE) AS day, "
               f"count(*) AS events, max(time) AS newest FROM `{cfg.catalog}`.`{cfg.schema}`.`{table}` GROUP BY ALL"
               for table, ds in parsed_tables().items() if table in existing]
    if not selects:
        return None
    return (f"CREATE OR REPLACE MATERIALIZED VIEW `{cfg.catalog}`.`{cfg.schema}`.source_volume COMMENT 'Events per "
            f"parsed table and day, and the newest event time (refreshed daily).' "
            f"SCHEDULE CRON '{SOURCE_VOLUME_CRON}' AT TIME ZONE 'UTC' AS\n" + "\nUNION ALL\n".join(selects))


def views_sql(cfg: DemoConfig, datasource_ids: list[str] | None = None) -> list[str]:
    """The CREATE VIEW statements of sql/views.sql (the Genie space and the dashboard read these views).

    datasource_ids: the demo's datasources, for the system events of lakewatch_events."""
    ids = ", ".join("'" + i.replace("'", "''") + "'" for i in datasource_ids or [])
    prefix = f"{cfg.catalog}.{cfg.schema}.".replace("'", "''")
    text = (data_path("sql/views.sql").read_text()
            .replace("${schema}", f"`{cfg.catalog}`.`{cfg.schema}`")
            .replace("${signals}", f"`{cfg.catalog}`.`__lakewatch`.`signals`")
            .replace("${system_events}", f"`{cfg.catalog}`.`__lakewatch`.`system_events`")
            .replace("${datasource_filter}", f"resource_id IN ({ids})" if ids else "FALSE")
            .replace("${rule_prefix}", f"'{prefix}'"))
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("--"))
    return [s.strip() for s in re.split(r";\s*(?:\n|$)", body) if s.strip()]


def deploy_views(api, cfg: DemoConfig, warehouse_id: str) -> None:
    """Create the views; they need the parsed tables (after the datasources' first ingestion)."""
    names = set(layout()["datasources"])
    ids = [d["datasource_id"] for d in Lakewatch(api, cfg.catalog, cfg.schema)._list("datasources")
           if d.get("schema_name") == cfg.schema and d.get("datasource_name") in names]
    for statement in views_sql(cfg, ids):
        api.sql(statement, warehouse_id)
        print(f"view {statement.split('(')[0].split()[4].split('.')[-1]}: created or replaced")
    # SHOW TABLES rows: database, tableName, isTemporary
    existing = {row[1] for row in api.sql(f"SHOW TABLES IN `{cfg.catalog}`.`{cfg.schema}`", warehouse_id)}
    for table in parsed_tables():
        if table not in existing:
            print(f"source_volume: skipped {table} (no table yet)")
    statement = source_volume_sql(cfg, existing)
    if statement:
        try:   # only the dashboard reads it: a failure must not stop the deploy
            api.sql(statement, warehouse_id)
            print("materialized view source_volume: created or replaced (refreshed now and daily)")
        except Exception as exc:  # noqa: BLE001
            print(f"source_volume: not created ({exc}); the Data health page of the dashboard stays empty")


def deploy_helpers(api, cfg: DemoConfig, warehouse_id: str) -> None:
    for statement in helpers_sql(cfg):
        api.sql(statement, warehouse_id)
        print(f"function {statement.split('(')[0].split('.')[-1]}: created or replaced")


def deploy_parsers(lw: Lakewatch) -> dict[str, tuple[str, int]]:
    """Ensure the custom parsers (a new version only when a spec changed) and look up the built-ins.

    Returns parser spec (as in datasources.yaml) -> (parser id, version)."""
    builtins, out = None, {}
    for spec in parser_specs():
        if spec.startswith(BUILTIN):
            builtins = builtins or lw.builtin_parsers()
            pid, version = builtins[spec.removeprefix(BUILTIN)]
            print(f"parser {spec}: built-in (parser {pid}, version {version})")
        else:
            text = (data_path("parsers") / spec / "parser.yaml").read_text()
            action, pid, version = lw.ensure_parser(spec, text, parser_summary(text))
            print(f"parser {spec}: {action} (parser {pid}, version {version})")
        out[spec] = (pid, version)
    return out


def deploy_datasources(lw: Lakewatch, parser_ids: dict[str, tuple[str, int]], cfg: DemoConfig,
                       warehouse_id: str, cron: str, only: list[str] | None = None) -> dict[str, dict]:
    """Ensure the datasources of datasources.yaml over `{volume_root}/<dir>/` (folders created if missing).

    Returns datasource name -> datasource (as the API returned it) for the datasources created or
    updated: a create or a parser change starts an ingestion run that `wait_for_ingestion` can wait for."""
    out = {}
    for name, ds in layout()["datasources"].items():
        if only and name not in only:
            continue
        tables = ds.get("tables") or {}
        parsers = [(*parser_ids[p], tables.get(p, p.removeprefix(BUILTIN))) for p in ds["parsers"]]
        location = f"{cfg.volume_root}/{ds['dir']}/"
        lw.api.mkdirs(location)   # the API rejects a location that does not exist
        autoloader = {"format": ds["format"], "location": location,
                      **({"format_options": ds["format_options"]} if ds.get("format_options") else {})}
        action, made = lw.ensure_datasource(name, autoloader, parsers, f"{name}_raw", warehouse_id,
                                            {"cron_expression": cron})
        print(f"datasource {name}: {action} ({made.get('datasource_id')})")
        if action != "unchanged":
            out[name] = made
    return out


def wait_for_ingestion(api, datasources: dict[str, dict], since_ms: int, *, sleep=time.sleep,
                       attempts: int = 20, timeout_s: int = 3600) -> None:
    """Wait for one finished run of each datasource's ingestion job started at or after since_ms.

    A datasource that was just created may not report its job yet: read it again a few times."""
    for name, ds in datasources.items():
        job_id = ingestion_job_id(ds)
        for _ in range(attempts):
            if job_id:
                break
            sleep(15)
            job_id = ingestion_job_id(api.do("GET", f"/api/2.0/lakewatch/datasources/{ds['datasource_id']}"))
        if not job_id:
            raise RuntimeError(f"datasource {name} has no ingestion job")
        run = wait_for_run(api, job_id, since_ms, sleep=sleep, timeout_s=timeout_s)
        print(f"datasource {name}: ingestion run {run.get('run_id')} finished")
