# Databricks notebook source
# MAGIC %md
# MAGIC # Ingest now (directory listing mode)
# MAGIC
# MAGIC The generator job runs this after it wrote the logs, when the job parameter `directory_listing` is
# MAGIC `true` (workspaces where the volume's storage has no file events). It patches the Lakewatch ingestion
# MAGIC notebook of each datasource of the demo schema to directory listing and runs it, so the rules see the
# MAGIC new logs. See `src/socdemo/directory_listing.py`.

# COMMAND ----------

import sys

dbutils.widgets.text("catalog", "")
dbutils.widgets.text("schema", "")
dbutils.widgets.text("src", "")
catalog, schema, src = (dbutils.widgets.get(k).strip() for k in ("catalog", "schema", "src"))
sys.path.insert(0, src if src.startswith("/Workspace") else f"/Workspace{src}")

from databricks.sdk import WorkspaceClient   # noqa: E402

from socdemo import directory_listing as dl   # noqa: E402 - only the standard library


class Api:
    def __init__(self):
        self.w = WorkspaceClient()

    def do(self, method, path, *, query=None, body=None):
        return self.w.api_client.do(method, path, query=query, body=body) or {}


api = Api()
jobs = dl.schema_jobs(api, catalog, schema)
print(f"{len(jobs)} datasource(s) in {catalog}.{schema}" + ("" if jobs else ": nothing to ingest yet (seed run)"))
dl.ingest(api, jobs)
