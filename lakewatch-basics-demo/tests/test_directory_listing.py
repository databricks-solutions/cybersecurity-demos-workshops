"""Directory listing mode: the patch of the Lakewatch ingestion notebook, and the runs the demo starts."""
import base64

import pytest

from socdemo import directory_listing as dl

# The Auto Loader chain as Lakewatch writes it in the ingestion notebook (backslash continuation).
CHAINED = """# Databricks notebook source
df = spark.readStream.format("cloudFiles") \\
    .option("cloudFiles.format", "json") \\
    .option('cloudFiles.useManagedFileEvents', "true") \\
    .option("cloudFiles.includeExistingFiles", "true") \\
    .load(location)
"""
# The same option as the last call inside parentheses.
PARENS = """df = (spark.readStream.format("cloudFiles")
      .option("cloudFiles.useManagedFileEvents", "true"))
"""


def test_patch_takes_out_only_the_option_and_the_notebook_still_parses():
    for source in (CHAINED, PARENS):
        fixed = dl.patch_source(source)
        assert "useManagedFileEvents" not in fixed
        assert 'option("cloudFiles.format", "json")' in fixed or source is PARENS
        compile(fixed, "notebook", "exec")


def test_patch_leaves_a_notebook_without_the_option_alone():
    plain = CHAINED.replace("""    .option('cloudFiles.useManagedFileEvents', "true") \\\n""", "")
    assert dl.patch_source(plain) == plain


def test_patch_refuses_an_unknown_form():
    with pytest.raises(RuntimeError, match="form this patch does not know"):
        dl.patch_source('options = {"cloudFiles.useManagedFileEvents": "true"}')


class FakeApi:
    """The REST calls of the module, with one notebook task and one active run."""

    def __init__(self, source=CHAINED, active=1, result="SUCCESS"):
        self.source, self.result, self.calls = source, result, []
        self.active = [{"run_id": 7}] * active
        self.imported = None

    def do(self, method, path, *, query=None, body=None):
        self.calls.append((method, path))
        if path == "/api/2.1/jobs/get":
            return {"settings": {"tasks": [{"task_key": "ingest", "notebook_task": {
                "notebook_path": "/Workspace/Users/someone/.lakewatch/ingest_ds"}}]}}
        if path == "/api/2.0/workspace/export":
            assert query["path"] == "/Users/someone/.lakewatch/ingest_ds"   # without the /Workspace prefix
            return {"content": base64.b64encode((self.imported or self.source).encode()).decode()}
        if path == "/api/2.0/workspace/get-status":
            return {"object_type": "NOTEBOOK", "language": "PYTHON"}
        if path == "/api/2.0/workspace/import":
            assert body["overwrite"] and body["format"] == "SOURCE" and body["language"] == "PYTHON"
            self.imported = base64.b64decode(body["content"]).decode()
            return {}
        if path == "/api/2.1/jobs/runs/list":
            return {"runs": list(self.active)}
        if path == "/api/2.1/jobs/runs/cancel":
            self.active = []
            return {}
        if path == "/api/2.1/jobs/run-now":
            return {"run_id": 99}
        if path == "/api/2.1/jobs/runs/get":
            return {"run_id": query["run_id"], "state": {"life_cycle_state": "TERMINATED",
                                                         "result_state": self.result, "state_message": "x"}}
        if path == "/api/2.0/lakewatch/datasources":
            return {"datasources": [{"datasource_id": "d1", "datasource_name": "demo_a", "schema_name": "s"},
                                    {"datasource_id": "d2", "datasource_name": "other", "schema_name": "t"}]}
        if path == "/api/2.0/lakewatch/datasources/d1":
            return {"status": {"ingestion_job": {"job_id": "123"}}}
        raise AssertionError(f"unexpected call {method} {path}")


def test_use_directory_listing_imports_the_patched_notebook_once():
    api = FakeApi()
    assert dl.use_directory_listing(api, "123") == ["/Users/someone/.lakewatch/ingest_ds"]
    assert "useManagedFileEvents" not in api.imported
    assert dl.use_directory_listing(api, "123") == []   # already patched: no second import
    assert [c for c in api.calls if c[1] == "/api/2.0/workspace/import"] == [("POST", "/api/2.0/workspace/import")]


def test_ingest_cancels_the_old_run_patches_and_waits_for_its_own_run():
    api = FakeApi()
    done = dl.ingest(api, {"demo_a": "123"}, sleep=lambda s: None)
    assert done["demo_a"]["run_id"] == 99
    order = [p for _, p in api.calls if p in ("/api/2.0/workspace/import", "/api/2.1/jobs/runs/cancel",
                                              "/api/2.1/jobs/run-now")]
    assert order == ["/api/2.0/workspace/import", "/api/2.1/jobs/runs/cancel", "/api/2.1/jobs/run-now"]


def test_ingest_raises_when_the_run_fails():
    with pytest.raises(RuntimeError, match="ended FAILED"):
        dl.ingest(FakeApi(active=0, result="FAILED"), {"demo_a": "123"}, sleep=lambda s: None)


def test_schema_jobs_reads_only_the_demo_schema():
    assert dl.schema_jobs(FakeApi(), "c", "s") == {"demo_a": "123"}
