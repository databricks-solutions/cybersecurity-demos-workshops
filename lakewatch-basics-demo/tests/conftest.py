"""A fake Lakewatch v2 REST api that keeps parsers, versions, datasources and rules in memory."""
import itertools

import pytest

BASE = "/api/2.0/lakewatch"
BUILTINS = {"azure_signin": ("bi-signin", 2), "azure_audit": ("bi-audit", 3),
            "azure_monitor_activity": ("bi-activity", 1)}


class NotFound(Exception):
    pass


class FakeApi:
    def __init__(self):
        self.calls, self.sql_calls = [], []
        self.parsers, self.versions, self.datasources, self.rules = {}, {}, {}, {}
        self.folders = set()   # (catalog, schema) registered as Lakewatch folders
        self.builtins = dict(BUILTINS)
        self.schemas = {"cat.__lakewatch"}
        self.volumes = {"cat.s.raw"}
        self.warehouses = {"wh": {"id": "wh", "warehouse_type": "PRO", "enable_serverless_compute": True}}
        self.fail = {}   # (method, path prefix) -> exception
        self.sql_results = {}   # SQL statement prefix -> rows
        self.job_runs = {}   # job id -> runs (newest first), for /api/2.1/jobs/runs/list
        self._ids = itertools.count(1)

    def mkdirs(self, volume_path):
        self.calls.append(("MKDIRS", volume_path, None, None))

    def sql(self, statement, warehouse_id):
        self.sql_calls.append(statement)
        return next((rows for prefix, rows in self.sql_results.items() if statement.startswith(prefix)), [])

    def do(self, method, path, *, query=None, body=None):
        self.calls.append((method, path, query, body))
        for (m, prefix), exc in self.fail.items():
            if m == method and path.startswith(prefix):
                raise exc
        if (method, path) == ("GET", "/api/2.1/jobs/runs/list"):
            return {"runs": self.job_runs.get(str(query["job_id"]), [])}
        if (method, path) == ("POST", "/api/2.1/jobs/run-now"):
            return {"run_id": 1}
        if path.startswith("/api/2.1/unity-catalog/volumes/"):
            name = path.rsplit("/", 1)[-1]
            if name not in self.volumes:
                raise NotFound(name)
            return {"full_name": name}
        if path.startswith("/api/2.1/unity-catalog/schemas/"):
            name = path.rsplit("/", 1)[-1]
            if name not in self.schemas:
                raise NotFound(name)
            return {"full_name": name}
        if path.startswith("/api/2.0/sql/warehouses/"):
            wid = path.rsplit("/", 1)[-1]
            if wid not in self.warehouses:
                raise NotFound(wid)
            return self.warehouses[wid]
        if (method, path) == ("GET", f"{BASE}/folders"):
            return {"folders": [{"catalog_name": c, "schema_name": s} for c, s in sorted(self.folders)
                                if c == query["catalog_name"]]}
        if (method, path) == ("POST", f"{BASE}/folders"):
            self.folders.add((body["catalog_name"], body["schema_name"]))
            return {**body}
        if (method, path) == ("GET", f"{BASE}/parsers"):
            return {"parsers": list(self.parsers.values())}
        if (method, path) == ("POST", f"{BASE}/parsers"):
            pid = f"p{next(self._ids)}"
            self.parsers[pid] = {**body, "parser_id": pid, "latest_version": 1}
            self.versions[pid] = [{"version": "1", "description": body["description"]}]
            return self.parsers[pid]
        if method == "GET" and path.endswith("/versions"):
            return {"parser_versions": self.versions[path.split("/")[-2]]}
        if method == "POST" and path.endswith("/versions"):
            pid = path.split("/")[-2]
            version = str(len(self.versions[pid]) + 1)
            self.versions[pid].append({"version": version, "description": body["description"]})
            return {"version": version}
        if (method, path) == ("GET", f"{BASE}/builtin-parsers"):
            return {"builtin_parsers": [{"parser_name": n, "parser_id": i, "latest_version": v}
                                        for n, (i, v) in self.builtins.items()]}
        if (method, path) == ("GET", f"{BASE}/datasources"):
            return {"datasources": list(self.datasources.values())}
        if (method, path) == ("POST", f"{BASE}/datasources"):
            did = f"d{next(self._ids)}"
            self.datasources[did] = {**body, "datasource_id": did}
            return self.datasources[did]
        if method == "GET" and path.startswith(f"{BASE}/datasources/"):
            return self.datasources[path.rsplit("/", 1)[-1]]
        if method == "PATCH" and path.startswith(f"{BASE}/datasources/"):
            did = path.rsplit("/", 1)[-1]
            self.datasources[did].update(body)
            return self.datasources[did]
        if (method, path) == ("GET", f"{BASE}/rules"):
            return {"rules": list(self.rules.values())}
        if (method, path) == ("POST", f"{BASE}/rules:validateRule"):
            return {}
        if (method, path) == ("POST", f"{BASE}/rules"):
            rid = f"r{next(self._ids)}"
            self.rules[rid] = {**body, "rule_id": rid}
            return self.rules[rid]
        if method == "GET" and path.startswith(f"{BASE}/rules/"):
            return self.rules[path.rsplit("/", 1)[-1]]
        if method == "PATCH" and path.startswith(f"{BASE}/rules/"):
            rid = path.rsplit("/", 1)[-1]
            for key in query["update_mask"].split(","):
                self.rules[rid][key] = body[key]
            return self.rules[rid]
        if method == "DELETE":
            kind, oid = path.removeprefix(f"{BASE}/").split("/")
            getattr(self, kind).pop(oid, None)
            return {}
        if method == "GET" and path.startswith(f"{BASE}/parsers/"):
            return self.parsers[path.rsplit("/", 1)[-1]]
        raise AssertionError(f"unexpected call {method} {path}")

    def posts(self, path):
        return [c for c in self.calls if c[0] == "POST" and c[1] == path]


@pytest.fixture
def api():
    return FakeApi()
