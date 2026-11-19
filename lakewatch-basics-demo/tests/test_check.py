from socdemo import check
from socdemo.config import DemoConfig

from conftest import NotFound


def test_check_passes(api):
    assert check.run_checks(api, DemoConfig("cat", "s"), "wh", {"azure_audit"}) == []


def test_check_reports_each_problem(api):
    api.builtins.pop("azure_audit")
    api.volumes.add("other.s.raw")
    api.warehouses["wh"].update(warehouse_type="CLASSIC", enable_serverless_compute=False)
    problems = check.run_checks(api, DemoConfig("other", "s"), "wh", {"azure_audit", "azure_signin"})
    assert len(problems) == 3, problems
    assert any("other" in p and "onboarded" in p for p in problems)
    assert any("azure_audit" in p for p in problems)
    assert any("wh" in p and "serverless" in p for p in problems)


def test_check_missing_warehouse(api):
    problems = check.run_checks(api, DemoConfig("cat", "s"), "nope", set())
    assert problems == ["SQL warehouse nope not found"]


def test_check_reports_missing_volume(api):
    api.volumes = set()
    problems = check.run_checks(api, DemoConfig("cat", "s"), "wh", set())
    assert problems == ["volume cat.s.raw not found; run `databricks bundle deploy` first"]


def test_check_reports_warehouse_permission_error(api):
    api.fail[("GET", "/api/2.0/sql/warehouses/")] = PermissionError("PERMISSION_DENIED")
    problems = check.run_checks(api, DemoConfig("cat", "s"), "wh", set())
    assert problems == ["cannot read SQL warehouse wh: PERMISSION_DENIED"]
