"""Command line entry point: `socdemo [--profile P] [--catalog C] [--schema S] <command> --warehouse-id W`."""
from __future__ import annotations

import argparse
import sys
import time

from socdemo.config import DemoConfig

COMMANDS = {
    "check": "Check the prerequisites (onboarded catalog, built-in parsers, serverless warehouse)",
    "helpers": "Create the Windows EventData helper functions in the demo schema",
    "parsers": "Deploy the custom parsers (a new version only when a spec changed)",
    "datasources": "Deploy the parsers and the datasources over the raw volume",
    "views": "Create the views of the Genie space (after the datasources' first ingestion)",
    "rules": "Apply the detection rules (create, or PATCH the fields that changed)",
    "backfill": "Run each enabled IN_TIMERANGE rule once over the seed history, then restore its lookback",
    "ingest": "Directory listing mode: patch the ingestion notebooks and run every datasource's ingestion now",
    "status": "Rows per demo table and signals per rule",
    "teardown": "Delete the rules, datasources, parsers, tables and functions (needs --yes)",
    "deploy": "check, helpers, parsers, datasources, views, rules and backfill, in this order",
    "up": "Everything from an empty schema at once: bundle deploy, seed run, Lakewatch objects, ingestion, "
          "rules with their backfill, views, Genie space and dashboard (socdemo/fast.py)",
}
DATASOURCE_CRON = "0 30 17 * * ?"
# Directory listing mode: the generator job starts the ingestion, so Lakewatch's own run is yearly (it can use a
# notebook that Lakewatch wrote again, with file events).
DIRECTORY_LISTING_CRON = "0 0 0 1 1 ?"
RULE_CRON = "0 30 18 * * ?"
HISTORY_DAYS = 10   # the history_days default of databricks.yml


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="socdemo", description="Lakewatch SOC demo")
    parser.add_argument("--profile", default=None, help="Databricks CLI profile")
    parser.add_argument("--catalog", required=True, help="Catalog onboarded to Lakewatch")
    parser.add_argument("--schema", default="soc_demo")
    parser.add_argument("--volume", default="raw")
    parser.add_argument("--directory-listing", action="store_true",
                        help="The volume's storage has no file events: Auto Loader lists the folder (the "
                             "ingestion notebooks are patched and the runs started by socdemo)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in COMMANDS.items():
        cmd = sub.add_parser(name, help=text, description=text)
        cmd.add_argument("--warehouse-id", required=name != "ingest", help="Serverless SQL warehouse")
        if name == "up":
            cmd.add_argument("--bundle-target", required=True,
                             help="Target of databricks.yml (its workspace and catalog: the same as --catalog)")
            cmd.add_argument("--t0", default=None, help="Fixed 'now' of the seed run (ISO, UTC; default: the run's start)")
            cmd.add_argument("--workers", type=int, default=8, help="parsers and datasources created at once")
        if name in ("datasources", "deploy", "up"):
            cmd.add_argument("--datasource-cron", default=None,
                             help=f"Quartz cron, UTC (default {DATASOURCE_CRON}; {DIRECTORY_LISTING_CRON} "
                                  "with --directory-listing)")
            cmd.add_argument("--datasource-compute", choices=["standard", "performance"], default="standard",
                             help="performance: DS_COMPUTE_PERFORMANCE_OPTIMIZED (faster ingestion start, higher cost)")
            if name != "up":
                cmd.add_argument("--no-wait", action="store_true",
                                 help="Do not wait for the first ingestion run of each datasource")
        if name in ("rules", "backfill", "deploy", "teardown", "up"):
            cmd.add_argument("--rule-cron", default=RULE_CRON, help="Quartz cron, UTC")
        if name in ("rules", "deploy", "up"):
            cmd.add_argument("--rule-workers", type=int, default=4,
                             help="rules created at once (1 = one at a time, where Lakewatch fails creates under load)")
        if name in ("backfill", "deploy", "up"):
            cmd.add_argument("--history-days", type=int, default=HISTORY_DAYS,
                             help="history_days of the seed run (the backfill covers it)")
            cmd.add_argument("--lookback", default=None,
                             help="Lookback of the backfill run (default: history days + 1, for example 11d)")
        if name in ("deploy", "up"):
            cmd.add_argument("--no-backfill", action="store_true")
        if name == "teardown":
            cmd.add_argument("--yes", action="store_true", help="Really delete")
    return parser


def _stamp(what: str) -> None:
    """A step header with the UTC time, so a deploy log shows where the time goes."""
    from datetime import datetime, timezone
    print(f"== {datetime.now(timezone.utc):%H:%M:%S} {what}", flush=True)


def execute(args, api) -> int:
    from socdemo import check, deploy, rules
    from socdemo.lakewatch import Lakewatch

    cfg = DemoConfig(args.catalog, args.schema, args.volume, args.profile, args.directory_listing)
    lw = Lakewatch(api, cfg.catalog, cfg.schema)
    if args.command == "up":
        from socdemo import fast
        return fast.up(
            api, cfg, args.warehouse_id, bundle=fast.Bundle(args.bundle_target, args.profile, fast.bundle_root()),
            t0=args.t0, rule_cron=args.rule_cron,
            datasource_cron=args.datasource_cron or (DIRECTORY_LISTING_CRON if cfg.directory_listing else DATASOURCE_CRON),
            compute_mode={"performance": "DS_COMPUTE_PERFORMANCE_OPTIMIZED"}.get(args.datasource_compute),
            rule_workers=args.rule_workers, lookback=args.lookback or rules.backfill_lookback(args.history_days),
            backfill=not args.no_backfill, history_days=args.history_days, workers=args.workers)
    if args.command in ("check", "deploy"):
        _stamp("check")
        problems = check.run_checks(api, cfg, args.warehouse_id, deploy.builtins_needed())
        for line in problems:
            print(f"problem: {line}", file=sys.stderr)
        print("check: OK" if not problems else f"check: {len(problems)} problem(s)")
        if problems or args.command == "check":
            return 1 if problems else 0
    if args.command in ("parsers", "datasources", "rules", "deploy"):
        print(f"lakewatch folder {cfg.catalog}.{cfg.schema}: {lw.ensure_folder()}")   # before the first asset
    if args.command in ("helpers", "deploy"):
        _stamp("helpers")
        deploy.deploy_helpers(api, cfg, args.warehouse_id)
    if args.command == "parsers":
        deploy.deploy_parsers(lw)
    if args.command in ("datasources", "deploy"):
        _stamp("parsers and datasources")
        since_ms = int(time.time() * 1000)
        cron = args.datasource_cron or (DIRECTORY_LISTING_CRON if cfg.directory_listing else DATASOURCE_CRON)
        compute = {"performance": "DS_COMPUTE_PERFORMANCE_OPTIMIZED"}.get(args.datasource_compute)
        made = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), cfg, args.warehouse_id, cron,
                                         compute_mode=compute)
        if not args.no_wait:
            _stamp("first ingestion")
            deploy.wait_for_ingestion(api, made, since_ms, directory_listing=cfg.directory_listing)
    if args.command == "ingest":
        from socdemo import directory_listing
        directory_listing.ingest(api, directory_listing.schema_jobs(api, cfg.catalog, cfg.schema))
    if args.command in ("views", "deploy"):
        _stamp("views")
        deploy.deploy_views(api, cfg, args.warehouse_id)
    actions, rules_failed = {}, None
    if args.command in ("rules", "deploy"):
        _stamp("rules")
        try:
            actions = rules.deploy_rules(api, cfg, args.warehouse_id, args.rule_cron, workers=args.rule_workers)
        except rules.RulesFailed as exc:   # backfill the rules that were applied; report the rest at the end
            rules_failed, actions = exc, exc.actions
        finally:   # also after failed rules: the table shows the rules that exist
            rules.write_rule_catalog(api, cfg, args.warehouse_id)
    if args.command == "backfill" or (args.command == "deploy" and not args.no_backfill):
        # On a second deploy, only the new rules: a backfill of a rule that already ran over the
        # history raises its signals again. `socdemo backfill` runs all of them on purpose.
        only = deploy_backfill_targets(actions) if args.command == "deploy" else None
        if only == set():
            print("backfill: no new rules (run `socdemo backfill` to run all of them again)")
        else:
            _stamp("backfill")
            rules.backfill(api, cfg, args.warehouse_id, args.rule_cron,
                           args.lookback or rules.backfill_lookback(args.history_days), only=only)
    if args.command in ("deploy", "backfill"):
        _stamp("done")
    if rules_failed is not None:
        raise rules_failed
    if args.command == "status":
        print_status(api, cfg, args.warehouse_id)
    if args.command == "teardown":
        from socdemo import teardown
        teardown.teardown(api, cfg, args.warehouse_id, args.yes)
    return 0


def deploy_backfill_targets(actions: dict[str, str]) -> set[str]:
    """The rules that a deploy backfills: those it created."""
    return {name for name, action in actions.items() if action == "created"}


def print_status(api, cfg: DemoConfig, warehouse_id: str) -> None:
    from socdemo import rules

    def sql(statement):
        return api.sql(statement, warehouse_id)

    # SHOW TABLES rows: database, tableName, isTemporary
    tables = [row[1] for row in sql(f"SHOW TABLES IN `{cfg.catalog}`.`{cfg.schema}`")]
    if tables:
        union = " UNION ALL ".join(f"SELECT '{t}', count(*) FROM `{cfg.catalog}`.`{cfg.schema}`.`{t}`"
                                   for t in tables)
        for table, rows in sorted(sql(union)):
            print(f"table {table}: {rows} rows")
    for name, count in sorted(rules.signal_counts(sql, cfg).items()):
        print(f"rule {name}: {count} signals")


def run(argv: list[str] | None = None) -> None:
    from socdemo.lakewatch import SdkApi

    args = build_parser().parse_args(argv)
    sys.exit(execute(args, SdkApi(args.profile)))
