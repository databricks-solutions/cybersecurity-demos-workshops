"""Small Lakewatch REST client: parsers, datasources, ingestion-job wait.

Copied from identity-graph-demo/src/igdemo/lakewatch.py (each demo package is standalone).
Changes: ensure_datasource takes the Auto Loader settings and the schedule of datasources.yaml
(XML, cron); builtin_parsers lists all built-ins once.
All Lakewatch REST calls of the demo stay in this module, socdemo/deploy.py and socdemo/rules.py,
so that the switch to bundle resources (when DABs support Lakewatch objects) is small.
"""

from __future__ import annotations

import hashlib
import time

import yaml

BASE = "/api/2.0/lakewatch"
_UNKNOWN = object()   # `found` not given: look the object up


def parser_summary(spec_text: str) -> str:
    """The first sentence of the spec description, for the parser description."""
    description = " ".join((yaml.safe_load(spec_text) or {}).get("description", "").split())
    return description.split(" (")[0].split(". ")[0].rstrip(".")


class Lakewatch:
    def __init__(self, api, catalog: str, schema: str):
        self.api, self.catalog, self.schema = api, catalog, schema

    @staticmethod
    def spec_tag(spec_text: str) -> str:
        return "spec-sha256:" + hashlib.sha256(spec_text.encode("utf-8")).hexdigest()[:12]

    def _table(self, table: str) -> dict:
        return {"catalog_name": self.catalog, "schema_name": self.schema, "table_name": table}

    def _list(self, kind: str) -> list[dict]:
        items, token = [], None
        while True:
            query = {"catalog_name": self.catalog, "page_size": 100}
            if token:
                query["page_token"] = token
            page = self.api.do("GET", f"{BASE}/{kind}", query=query) or {}
            items += page.get(kind, [])
            token = page.get("next_page_token")
            if not token:
                return items

    def _find(self, kind: str, key: str, name: str) -> dict | None:
        return next((i for i in self._list(kind)
                     if i.get(key) == name and i.get("schema_name") == self.schema), None)

    def ensure_folder(self) -> str:
        """Register the schema as a Lakewatch folder (parsers, datasources and rules need it).

        The UC schema must exist; there is no delete call. Returns "exists" or "created"."""
        token = None
        while True:
            query = {"catalog_name": self.catalog, **({"page_token": token} if token else {})}
            page = self.api.do("GET", f"{BASE}/folders", query=query) or {}
            if any(f.get("schema_name") == self.schema for f in page.get("folders", [])):
                return "exists"
            token = page.get("next_page_token")
            if not token:
                break
        self.api.do("POST", f"{BASE}/folders", body={"catalog_name": self.catalog, "schema_name": self.schema})
        return "created"

    def ensure_parser(self, name: str, spec_text: str, summary: str, found=_UNKNOWN) -> tuple[str, str, int]:
        """`found`: the parser as listed, or None, when the caller listed the parsers already."""
        tag = self.spec_tag(spec_text)
        description = f"{summary} ({tag})"
        if found is _UNKNOWN:
            found = self._find("parsers", "parser_name", name)
        if found is None:
            made = self.api.do("POST", f"{BASE}/parsers", body={
                "catalog_name": self.catalog, "schema_name": self.schema, "parser_name": name,
                "description": description, "spec": spec_text})
            return "created", made["parser_id"], int(made.get("latest_version", 1))
        pid = found["parser_id"]
        versions = self.api.do("GET", f"{BASE}/parsers/{pid}/versions").get("parser_versions", [])
        if versions:
            latest = max(versions, key=lambda v: int(v["version"]))
            if tag in (latest.get("description") or ""):
                return "unchanged", pid, int(latest["version"])
        made = self.api.do("POST", f"{BASE}/parsers/{pid}/versions",
                           body={"spec": spec_text, "description": description})
        return "new version", pid, int(made["version"])

    def builtin_parsers(self) -> dict[str, tuple[str, int]]:
        """Name -> (id, latest version) of every built-in parser."""
        items, token = [], None
        while True:
            page = self.api.do("GET", f"{BASE}/builtin-parsers",
                               query={"page_size": 100, **({"page_token": token} if token else {})}) or {}
            items += page.get("builtin_parsers", [])
            token = page.get("next_page_token")
            if not token:
                return {p["parser_name"]: (p["parser_id"], int(p.get("latest_version", 1))) for p in items}

    def ensure_datasource(self, name: str, autoloader: dict, parsers: list[tuple[str, int, str]],
                          raw_table: str, warehouse_id: str, schedule: dict,
                          compute_mode: str | None = None, found=_UNKNOWN) -> tuple[str, dict]:
        """Create the datasource, or update its parsers and schedule when they changed. Returns (action,
        datasource). A change of the files it reads (format, location, options) is an error.

        `autoloader`: format, location and format_options; `parsers`: (id, version, target table) in
        routing order. warehouse_id is input-only: create and update need it; reads never return it.
        `compute_mode`: e.g. DS_COMPUTE_PERFORMANCE_OPTIMIZED (faster start, higher cost); None = Lakewatch's default."""
        wanted = [{"id": pid, "version": str(v), "target_table": self._table(t)} for pid, v, t in parsers]
        if found is _UNKNOWN:
            found = self.find_datasource(name)
        if found is None:
            return "created", self.api.do("POST", f"{BASE}/datasources", body={
                "catalog_name": self.catalog, "schema_name": self.schema, "datasource_name": name,
                "autoloader": {**autoloader, "include_existing_files": True,
                               "raw_table": self._table(raw_table)},
                "parsers": wanted, "schedule": schedule, "warehouse_id": warehouse_id,
                **({"compute_mode": compute_mode} if compute_mode else {})})
        old = found.get("autoloader") or {}
        moved = [k for k in ("format", "location", "format_options") if old.get(k) != autoloader.get(k)]
        if moved:
            raise RuntimeError(f"datasource {name}: {', '.join(moved)} changed; run `socdemo teardown` and "
                               f"deploy again (a datasource cannot move to other files)")
        have = [(p.get("id"), str(p.get("version"))) for p in found.get("parsers", [])]
        changes = {}
        if have != [(p["id"], p["version"]) for p in wanted]:
            changes["parsers"] = wanted
        if found.get("schedule") != schedule:
            changes["schedule"] = schedule
        if compute_mode and found.get("compute_mode") != compute_mode:
            changes["compute_mode"] = compute_mode
        if not changes:
            return "unchanged", found
        return "updated", self.api.do("PATCH", f"{BASE}/datasources/{found['datasource_id']}",
                                      query={"update_mask": ",".join(changes)},
                                      body={**changes, "warehouse_id": warehouse_id})

    def find_datasource(self, name: str) -> dict | None:
        return self._find("datasources", "datasource_name", name)

    def get_datasource(self, datasource_id: str) -> dict:
        return self.api.do("GET", f"{BASE}/datasources/{datasource_id}")

    def delete_datasource(self, datasource_id: str) -> None:
        self.api.do("DELETE", f"{BASE}/datasources/{datasource_id}")

    def delete_parsers(self, names: set[str], *, attempts: int = 20, wait_s: int = 15, sleep=time.sleep,
                       busy: type[Exception] | None = None) -> list[dict]:
        """Delete the parsers of this schema with these names (other parsers in the schema stay). A
        deleted datasource releases its parsers only after a while, so retry the ones that the API still
        reports as referenced. Returns those left."""
        if busy is None:
            from databricks.sdk.errors import ResourceConflict as busy
        left = [p for p in self._list("parsers")
                if p.get("schema_name") == self.schema and p.get("parser_name") in names]
        for _ in range(attempts):
            still = []
            for p in left:
                try:
                    self.api.do("DELETE", f"{BASE}/parsers/{p['parser_id']}")
                except busy:
                    still.append(p)
            left = still
            if not left:
                break
            sleep(wait_s)
        return left


def ingestion_job_id(datasource: dict) -> str | None:
    return ((datasource.get("status") or {}).get("ingestion_job") or {}).get("job_id")


def wait_for_run(api, job_id: str, since_ms: int, *, grace_s: int = 120, poll_s: int = 15,
                 timeout_s: int = 3600, sleep=time.sleep, now=time.time) -> dict:
    """Wait for a run of job_id that started at or after since_ms; start one after grace_s."""
    start, triggered = now(), False
    while True:
        runs = api.do("GET", "/api/2.1/jobs/runs/list", query={
            "job_id": int(job_id), "start_time_from": since_ms, "limit": 5}).get("runs", [])
        if runs:
            state = runs[0].get("state", {})
            if state.get("life_cycle_state") in ("TERMINATED", "SKIPPED", "INTERNAL_ERROR"):
                if state.get("result_state") != "SUCCESS":
                    raise RuntimeError(f"job {job_id} run {runs[0].get('run_id')} ended "
                                       f"{state.get('result_state')}: {state.get('state_message')}")
                return runs[0]
        elif not triggered and now() - start >= grace_s:
            triggered = True
            try:
                api.do("POST", "/api/2.1/jobs/run-now", body={"job_id": int(job_id)})
            except Exception as exc:  # noqa: BLE001 - Lakewatch may own the job; wait for its schedule
                print(f"  run-now on job {job_id} failed ({exc}); waiting for the scheduled run")
        if now() - start > timeout_s:
            raise RuntimeError(f"no finished run of job {job_id} after {timeout_s}s")
        sleep(poll_s)


class SdkApi:
    """The real api: Databricks SDK REST calls, volume folders and SQL."""

    def __init__(self, profile: str):
        from databricks.sdk import WorkspaceClient
        self.w = WorkspaceClient(profile=profile)

    def do(self, method, path, *, query=None, body=None):
        return self.w.api_client.do(method, path, query=query, body=body) or {}

    def mkdirs(self, volume_path: str) -> None:
        """Create a volume folder and its parents (no error if it exists)."""
        self.w.files.create_directory(volume_path.rstrip("/"))

    def sql(self, statement: str, warehouse_id: str) -> list[list]:
        from databricks.sdk.service.sql import StatementState
        resp = self.w.statement_execution.execute_statement(
            statement=statement, warehouse_id=warehouse_id, wait_timeout="50s")
        while resp.status.state in (StatementState.PENDING, StatementState.RUNNING):
            time.sleep(2)
            resp = self.w.statement_execution.get_statement(resp.statement_id)
        if resp.status.state != StatementState.SUCCEEDED:
            raise RuntimeError(resp.status.error.message if resp.status.error else str(resp.status.state))
        return (resp.result.data_array or []) if resp.result else []
