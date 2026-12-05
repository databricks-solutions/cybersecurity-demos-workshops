import yaml

from socdemo import deploy
from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch

BASE = "/api/2.0/lakewatch"


def test_helpers_sql_quotes_identifiers():
    statements = deploy.helpers_sql(DemoConfig("my-catalog", "s"))
    assert len(statements) == 4
    for statement in statements:
        assert "`my-catalog`.`s`.win_event_" in statement
        assert "${" not in statement


def test_ensure_parser_unchanged(api):
    lw = Lakewatch(api, "cat", "s")
    first = lw.ensure_parser("x", "description: X\n", "X")
    second = lw.ensure_parser("x", "description: X\n", "X")
    assert first[0] == "created" and second[0] == "unchanged"
    assert len(api.posts(f"{BASE}/parsers")) == 1


def test_deploy_parsers_covers_datasources(api):
    ids = deploy.deploy_parsers(Lakewatch(api, "cat", "s"))
    layout = yaml.safe_load(deploy.data_path("datasources.yaml").read_text())
    wanted = {p for ds in layout["datasources"].values() for p in ds["parsers"]}
    assert set(ids) == wanted
    assert len(api.posts(f"{BASE}/parsers")) == len([p for p in wanted if not p.startswith("builtin:")])


def test_datasource_body(api):
    lw = Lakewatch(api, "c", "s")
    ids = deploy.deploy_parsers(lw)
    deploy.deploy_datasources(lw, ids, DemoConfig("c", "s"), "wh", "0 30 17 * * ?", only=["demo_windows_security"])
    (body,) = [c[3] for c in api.posts(f"{BASE}/datasources")]
    assert body["autoloader"]["format"] == "AUTOLOADER_FORMAT_XML"
    assert body["autoloader"]["format_options"] == {"rowTag": "Event"}
    assert body["autoloader"]["location"] == "/Volumes/c/s/raw/raw_windows_events_xml/security/"
    assert body["autoloader"]["raw_table"]["table_name"] == "demo_windows_security_raw"
    assert body["schedule"] == {"cron_expression": "0 30 17 * * ?"}
    assert body["warehouse_id"] == "wh"


def test_datasource_tables_map(api):
    lw = Lakewatch(api, "c", "s")
    ids = deploy.deploy_parsers(lw)
    deploy.deploy_datasources(lw, ids, DemoConfig("c", "s"), "wh", "0 30 17 * * ?", only=["demo_azure_entra"])
    (body,) = [c[3] for c in api.posts(f"{BASE}/datasources")]
    tables = [p["target_table"]["table_name"] for p in body["parsers"]]
    assert tables == ["azure_signin", "azure_audit", "azure_entra_other"]


def test_wait_for_ingestion_waits_for_each_job(api):
    done = {"state": {"life_cycle_state": "TERMINATED", "result_state": "SUCCESS"}, "run_id": 7}
    api.job_runs = {"11": [done], "12": [done]}
    datasources = {"a": {"status": {"ingestion_job": {"job_id": "11"}}},
                   "b": {"status": {"ingestion_job": {"job_id": "12"}}}}
    deploy.wait_for_ingestion(api, datasources, since_ms=0, sleep=lambda s: None)
    jobs = [c[2]["job_id"] for c in api.calls if c[1] == "/api/2.1/jobs/runs/list"]
    assert jobs == [11, 12]


def test_wait_for_ingestion_reads_job_id_later(api):
    """A new datasource may have no ingestion job yet: read it again."""
    done = {"state": {"life_cycle_state": "TERMINATED", "result_state": "SUCCESS"}, "run_id": 7}
    api.job_runs = {"11": [done]}
    api.datasources["d1"] = {"datasource_id": "d1", "status": {"ingestion_job": {"job_id": "11"}}}
    deploy.wait_for_ingestion(api, {"a": {"datasource_id": "d1"}}, since_ms=0, sleep=lambda s: None)


def test_redeploy_with_new_schedule_patches_schedule(api):
    lw = Lakewatch(api, "c", "s")
    ids = deploy.deploy_parsers(lw)
    cfg = DemoConfig("c", "s")
    deploy.deploy_datasources(lw, ids, cfg, "wh", "0 30 17 * * ?", only=["demo_trivy"])
    deploy.deploy_datasources(lw, ids, cfg, "wh", "0 0 3 * * ?", only=["demo_trivy"])
    patches = [c for c in api.calls if c[0] == "PATCH" and "/datasources/" in c[1]]
    assert len(patches) == 1
    assert patches[0][2] == {"update_mask": "schedule"}
    assert patches[0][3]["schedule"] == {"cron_expression": "0 0 3 * * ?"}
    assert patches[0][3]["warehouse_id"] == "wh"


def test_redeploy_with_new_location_fails_clearly(api):
    import pytest
    lw = Lakewatch(api, "c", "s")
    ids = deploy.deploy_parsers(lw)
    deploy.deploy_datasources(lw, ids, DemoConfig("c", "s"), "wh", "0 30 17 * * ?", only=["demo_trivy"])
    with pytest.raises(RuntimeError, match="teardown"):
        deploy.deploy_datasources(lw, ids, DemoConfig("c", "s", volume="other"), "wh", "0 30 17 * * ?",
                                  only=["demo_trivy"])


def test_alerts_view_counts_distinct():
    alerts = next(s for s in deploy.views_sql(DemoConfig("c", "s")) if ".alerts" in s.split("AS", 1)[0])
    assert "count(DISTINCT time, summary)" in alerts
    assert "GROUP BY alert_id" in alerts


def test_parsed_tables_use_table_map():
    tables = deploy.parsed_tables()
    assert tables["azure_signin"] == "demo_azure_entra"
    assert tables["windows_sysmon_process"] == "demo_windows_sysmon"
    assert not any(t.startswith("builtin:") for t in tables)
    assert set(tables.values()) <= set(deploy.layout()["datasources"])


def test_source_volume_skips_missing_tables():
    sql = deploy.source_volume_sql(DemoConfig("my-cat", "s"), {"zeek_dhcp"})
    assert sql.startswith("CREATE OR REPLACE MATERIALIZED VIEW `my-cat`.`s`.source_volume")
    # 54 small scans take about a minute: a daily refresh after the ingestion, not a plain view.
    assert f"SCHEDULE CRON '{deploy.SOURCE_VOLUME_CRON}' AT TIME ZONE 'UTC'" in sql
    assert "`my-cat`.`s`.`zeek_dhcp`" in sql and "UNION ALL" not in sql
    assert "'zeek_dhcp' AS source" in sql   # the datasource name without demo_
    assert deploy.source_volume_sql(DemoConfig("my-cat", "s"), set()) is None


def test_deploy_views_warns_for_missing_table(api, capsys):
    api.sql_results["SHOW TABLES"] = [["s", "zeek_dhcp", False], ["s", "demo_zeek_raw", False]]
    deploy.deploy_views(api, DemoConfig("cat", "s"), "wh")
    assert "source_volume: skipped azure_signin (no table yet)" in capsys.readouterr().out
    assert api.sql_calls[-1].startswith("CREATE OR REPLACE MATERIALIZED VIEW `cat`.`s`.source_volume")


def test_view_names_include_dashboard_views():
    assert {"alerts", "lakewatch_events"} <= set(deploy.view_names())


def test_teardown_drops_source_volume(api):
    from socdemo import teardown
    teardown.teardown(api, DemoConfig("cat", "s"), "wh", yes=True)
    assert "DROP MATERIALIZED VIEW IF EXISTS `cat`.`s`.`source_volume`" in api.sql_calls


def _summary_pattern(kind: str) -> str:
    """The regexp of the alerts view that takes hosts or users from the summary."""
    alerts = (deploy.data_path("sql/views.sql").read_text().split("CREATE OR REPLACE VIEW ${schema}.alerts")[1]
              .split(";")[0])
    marker = {"hosts": "AS summary_hosts", "users": "AS summary_users"}[kind]
    before = alerts.split(marker)[0]
    return before.rsplit("'(?:", 1)[1].rsplit("', 1)", 1)[0].join(["(?:", ""]).replace("\\\\", "\\")


def test_summary_hosts():
    import re
    pattern = _summary_pattern("hosts")
    def hosts(s):
        return re.findall(pattern, s.lower())
    assert hosts("Lateral pivot from srv-sql-01 to domain controller srv-dc-01.lab.local by alice.suspect") == \
        ["srv-sql-01", "srv-dc-01"]
    assert hosts("Crown-jewel access to srv-dc-01.lab.local by non-admin alice.suspect") == ["srv-dc-01"]
    assert hosts("Beaconing from win-ep12.lab.local to 45.135.232.71:443") == ["win-ep12"]
    assert hosts("DNS beaconing from 10.4.24.51 to ns3.dns-resolver-svc.net") == []   # a DNS name is no host


def test_summary_users():
    import re
    pattern = _summary_pattern("users")
    assert re.findall(pattern, "login from new country jp for dorothy.torres@contoso.com") == ["dorothy.torres"]
    assert re.findall(pattern, "crown-jewel access to srv-dc-01.lab.local by non-admin alice.suspect") == \
        ["alice.suspect"]


def test_lakewatch_events_filter_on_datasource_ids(api):
    lw = Lakewatch(api, "cat", "s")
    made = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), DemoConfig("cat", "s"), "wh", "0 30 17 * * ?",
                                     only=["demo_windows_security"])
    ds_id = made["demo_windows_security"]["datasource_id"]
    deploy.deploy_views(api, DemoConfig("cat", "s"), "wh")
    events = next(s for s in api.sql_calls if ".lakewatch_events" in s.split("AS", 1)[0])
    assert f"resource_id IN ('{ds_id}')" in events


def test_lakewatch_events_without_datasources(api):
    deploy.deploy_views(api, DemoConfig("cat", "s"), "wh")
    events = next(s for s in api.sql_calls if ".lakewatch_events" in s.split("AS", 1)[0])
    assert "OR FALSE" in events


def test_source_volume_failure_does_not_stop_views(api, capsys):
    api.sql_results["SHOW TABLES"] = [["s", "zeek_dhcp", False]]
    real = api.sql
    def sql(statement, warehouse_id):
        if "MATERIALIZED VIEW" in statement:
            raise RuntimeError("pipelines are not enabled")
        return real(statement, warehouse_id)
    api.sql = sql
    deploy.deploy_views(api, DemoConfig("cat", "s"), "wh")   # no exception: the dashboard is optional
    assert "source_volume: not created (pipelines are not enabled)" in capsys.readouterr().out


def test_ensure_folder_creates_missing(api):
    from socdemo.lakewatch import Lakewatch
    assert Lakewatch(api, "cat", "s").ensure_folder() == "created"
    assert [c[3] for c in api.posts("/api/2.0/lakewatch/folders")] == [{"catalog_name": "cat", "schema_name": "s"}]


def test_ensure_folder_skips_present(api):
    from socdemo.lakewatch import Lakewatch
    api.folders.add(("cat", "s"))
    assert Lakewatch(api, "cat", "s").ensure_folder() == "exists"
    assert api.posts("/api/2.0/lakewatch/folders") == []
