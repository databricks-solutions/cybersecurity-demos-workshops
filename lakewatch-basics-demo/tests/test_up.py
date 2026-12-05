"""`socdemo up` (socdemo/fast.py) against the fake api: every datasource ingested once, every rule created
once, the backfilled rules created with the backfill lookback and set back to their own after the run."""
import threading

from conftest import BASE, FakeApi
from socdemo import deploy, fast, rules
from socdemo.config import DemoConfig

NOTEBOOK = "# Databricks notebook source\nrun_ingestion_with_telemetry(\n    raw_ingest=None,\n)\n"


class UpApi(FakeApi):
    """Plus the jobs and workspace calls of the ingestion and the rule runs."""

    def __init__(self):
        super().__init__()
        self.lock = threading.Lock()
        self.run_nows, self.imports, self.rule_bodies, self.lookback_patches = [], [], [], []
        self.volume_files = []
        self.sql_results["SELECT (SELECT count(*)"] = [["10", "10"]]
        self.sql_results["SHOW TABLES"] = [["s", t, False] for t in deploy.parsed_tables()]

    def do(self, method, path, *, query=None, body=None):
        with self.lock:
            if (method, path) == ("POST", f"{BASE}/datasources"):
                made = super().do(method, path, query=query, body=body)
                made["status"] = {"ingestion_job": {"job_id": f"9{len(self.datasources)}"}}
                return made
            if (method, path) == ("POST", f"{BASE}/rules"):
                self.rule_bodies.append(body)
                made = super().do(method, path, query=query, body=body)
                made["status"] = {"job_id": f"8{len(self.rules)}"}
                return made
            if method == "PATCH" and path.startswith(f"{BASE}/rules/") and query["update_mask"] == "timerange":
                self.lookback_patches.append((path.rsplit("/", 1)[-1], body["timerange"]["extend_lookback"]))
            if path == "/api/2.1/jobs/get":
                return {"settings": {"tasks": [{"task_key": "t", "notebook_task": {"notebook_path": f"/nb/{query['job_id']}"}}]}}
            if path == "/api/2.0/workspace/export":
                import base64
                return {"content": base64.b64encode(NOTEBOOK.encode()).decode()}
            if path == "/api/2.0/workspace/get-status":
                return {"object_type": "NOTEBOOK", "language": "PYTHON"}
            if path == "/api/2.0/workspace/import":
                self.imports.append(body["path"])
                return {}
            if path == "/api/2.1/jobs/runs/list":
                if (query or {}).get("active_only"):
                    return {"runs": []}
                return {"runs": [{"run_id": 5}]} if str(query["job_id"]).startswith("8") else {"runs": []}
            if path.startswith("/api/2.0/fs/directories/"):
                return {"contents": list(self.volume_files)}
            if path == "/api/2.1/jobs/run-now":
                self.run_nows.append(body["job_id"])
                return {"run_id": 1}
            if path == "/api/2.1/jobs/runs/get":
                return {"run_id": query["run_id"], "state": {"life_cycle_state": "TERMINATED", "result_state": "SUCCESS"}}
            return super().do(method, path, query=query, body=body)


def test_up_without_seed_ingests_each_datasource_once_and_backfills_at_create(capsys):
    api = UpApi()
    cfg = DemoConfig("cat", "s", directory_listing=True)
    assert fast.up(api, cfg, "wh", bundle=None, seed=False, rule_cron="0 30 18 * * ?",
                   datasource_cron="0 0 0 1 1 ?", lookback="11d") == 0
    layout = deploy.layout()["datasources"]
    assert sorted(api.run_nows) == sorted(int(f"9{i}") for i in range(1, len(layout) + 1))   # one run each
    assert api.imports   # the ingestion notebooks patched
    wanted = [rules.render(p, cfg, "wh", "0 30 18 * * ?") for p in rules.rule_files()]
    assert len(api.rule_bodies) == len(wanted)
    backfilled = {r["rule_name"] for r in wanted if r["schedule"].get("enabled")
                  and r.get("timerange", {}).get("extend_lookback", "0s") != "0s"}
    created = {b["rule_name"]: b["timerange"].get("extend_lookback") for b in api.rule_bodies}
    assert backfilled and all(created[n] == "11d" for n in backfilled)
    # every backfilled rule set back to its own lookback after its run
    own = {r["rule_name"]: r["timerange"]["extend_lookback"] for r in wanted if r["rule_name"] in backfilled}
    by_id = {rid: r["rule_name"] for rid, r in api.rules.items()}
    assert sorted((by_id[rid], lb) for rid, lb in api.lookback_patches) == sorted(own.items())
    out = capsys.readouterr().out
    assert "materialized view source_volume created" in out and "every rule's first run finished" in out
    assert any("CREATE OR REPLACE MATERIALIZED VIEW" in s for s in api.sql_calls)


def test_rule_tables_are_the_parsed_tables_in_its_sql():
    cfg = DemoConfig("cat", "s")
    rule = rules.render(next(p for p in rules.rule_files() if p.stem == "auth_brute_force_by_ip__winsec"),
                        cfg, "wh", "x")
    assert fast.rule_tables(rule, cfg) == {"windows_security_authentication"}


def test_up_refuses_a_raw_volume_with_files_of_an_earlier_seed():
    import pytest
    api = UpApi()
    api.volume_files = [{"name": "raw_windows_events_xml", "is_directory": True}]
    with pytest.raises(RuntimeError, match="files of an earlier run"):
        fast.up(api, DemoConfig("cat", "s"), "wh", bundle=fast.Bundle("t", None, fast.bundle_root()), seed=True,
                rule_cron="x", datasource_cron="x", lookback="11d", deploy_bundle=False)
