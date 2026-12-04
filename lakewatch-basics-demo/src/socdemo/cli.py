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
    "status": "Rows per demo table and signals per rule",
    "teardown": "Delete the rules, datasources, parsers, tables and functions (needs --yes)",
    "deploy": "check, helpers, parsers, datasources, views, rules and backfill, in this order",
}
DATASOURCE_CRON = "0 30 17 * * ?"
RULE_CRON = "0 30 18 * * ?"
HISTORY_DAYS = 10   # the history_days default of databricks.yml


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="socdemo", description="Lakewatch v2 SOC demo")
    parser.add_argument("--profile", default=None, help="Databricks CLI profile")
    parser.add_argument("--catalog", required=True, help="Catalog onboarded to Lakewatch")
    parser.add_argument("--schema", default="soc_demo")
    parser.add_argument("--volume", default="raw")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in COMMANDS.items():
        cmd = sub.add_parser(name, help=text, description=text)
        cmd.add_argument("--warehouse-id", required=True, help="Serverless SQL warehouse")
        if name in ("datasources", "deploy"):
            cmd.add_argument("--datasource-cron", default=DATASOURCE_CRON, help="Quartz cron, UTC")
            cmd.add_argument("--no-wait", action="store_true",
                             help="Do not wait for the first ingestion run of each datasource")
        if name in ("rules", "backfill", "deploy", "teardown"):
            cmd.add_argument("--rule-cron", default=RULE_CRON, help="Quartz cron, UTC")
        if name in ("backfill", "deploy"):
            cmd.add_argument("--history-days", type=int, default=HISTORY_DAYS,
                             help="history_days of the seed run (the backfill covers it)")
            cmd.add_argument("--lookback", default=None,
                             help="Lookback of the backfill run (default: history days + 1, for example 11d)")
        if name == "deploy":
            cmd.add_argument("--no-backfill", action="store_true")
        if name == "teardown":
            cmd.add_argument("--yes", action="store_true", help="Really delete")
    return parser


def execute(args, api) -> int:
    from socdemo import check, deploy, rules
    from socdemo.lakewatch import Lakewatch

    cfg = DemoConfig(args.catalog, args.schema, args.volume, args.profile)
    lw = Lakewatch(api, cfg.catalog, cfg.schema)
    if args.command in ("check", "deploy"):
        problems = check.run_checks(api, cfg, args.warehouse_id, deploy.builtins_needed())
        for line in problems:
            print(f"problem: {line}", file=sys.stderr)
        print("check: OK" if not problems else f"check: {len(problems)} problem(s)")
        if problems or args.command == "check":
            return 1 if problems else 0
    if args.command in ("parsers", "datasources", "rules", "deploy"):
        print(f"lakewatch folder {cfg.catalog}.{cfg.schema}: {lw.ensure_folder()}")   # before the first asset
    if args.command in ("helpers", "deploy"):
        deploy.deploy_helpers(api, cfg, args.warehouse_id)
    if args.command == "parsers":
        deploy.deploy_parsers(lw)
    if args.command in ("datasources", "deploy"):
        since_ms = int(time.time() * 1000)
        made = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), cfg, args.warehouse_id,
                                         args.datasource_cron)
        if not args.no_wait:
            deploy.wait_for_ingestion(api, made, since_ms)
    if args.command in ("views", "deploy"):
        deploy.deploy_views(api, cfg, args.warehouse_id)
    actions = {}
    if args.command in ("rules", "deploy"):
        try:
            actions = rules.deploy_rules(api, cfg, args.warehouse_id, args.rule_cron)
        finally:   # also after failed rules: the table shows the rules that exist
            rules.write_rule_catalog(api, cfg, args.warehouse_id)
    if args.command == "backfill" or (args.command == "deploy" and not args.no_backfill):
        # On a second deploy, only the new rules: a backfill of a rule that already ran over the
        # history raises its signals again. `socdemo backfill` runs all of them on purpose.
        only = deploy_backfill_targets(actions) if args.command == "deploy" else None
        if only == set():
            print("backfill: no new rules (run `socdemo backfill` to run all of them again)")
        else:
            rules.backfill(api, cfg, args.warehouse_id, args.rule_cron,
                           args.lookback or rules.backfill_lookback(args.history_days), only=only)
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
