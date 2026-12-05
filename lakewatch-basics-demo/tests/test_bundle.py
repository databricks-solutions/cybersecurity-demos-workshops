"""The bundle resolves the generator job with the documented defaults."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[1]


def _validate(*extra):
    profile, catalog = os.environ["SOCDEMO_TEST_PROFILE"], os.environ["SOCDEMO_TEST_CATALOG"]
    run = subprocess.run(["databricks", "bundle", "validate", "-t", "demo", "-p", profile,
                          "--var", f"catalog={catalog}", *extra, "-o", "json"],
                         cwd=DEMO, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


@pytest.fixture(scope="module")
def bundle():
    # SOCDEMO_TEST_PROFILE / SOCDEMO_TEST_CATALOG: a workspace profile and an onboarded catalog.
    profile, catalog = os.environ.get("SOCDEMO_TEST_PROFILE"), os.environ.get("SOCDEMO_TEST_CATALOG")
    if shutil.which("databricks") is None or not profile or not catalog:
        pytest.skip("needs the databricks CLI, SOCDEMO_TEST_PROFILE and SOCDEMO_TEST_CATALOG")
    run = subprocess.run(["databricks", "bundle", "validate", "-t", "demo", "-p", profile,
                          "--var", f"catalog={catalog}", "-o", "json"],
                         cwd=DEMO, capture_output=True, text=True)
    if run.returncode != 0:
        pytest.skip(f"bundle validate needs a working profile: {run.stderr[:200]}")
    return json.loads(run.stdout)


def test_generator_job_resolves(bundle):
    job = bundle["resources"]["jobs"]["soc_demo_generator"]
    assert job["schedule"]["quartz_cron_expression"] == "0 50 16 * * ?"
    assert job["schedule"]["pause_status"] == "UNPAUSED"
    params = {p["name"]: p["default"] for p in job["parameters"]}
    assert params["mode"] == "stream"
    assert params["catalog"] == os.environ["SOCDEMO_TEST_CATALOG"]
    assert params["events_per_day"] == "100000"
    assert params["history_days"] == "10"
    assert job["tasks"][0]["notebook_task"]["notebook_path"].endswith("generator/gen_all")


def test_no_genie_by_default(bundle):
    assert not bundle["resources"].get("genie_spaces")


def test_genie_retargeted(bundle):
    catalog = os.environ["SOCDEMO_TEST_CATALOG"]
    out = _validate("--var", "genie=true", "--var", "warehouse_id=0123456789abcdef")
    (space,) = out["resources"]["genie_spaces"].values()
    text = json.dumps(space)
    assert "soc_demo_catalog" not in text
    assert f"{catalog}.soc_demo." in text
    assert space["warehouse_id"] == "0123456789abcdef"


def test_no_dashboard_by_default(bundle):
    assert not bundle["resources"].get("dashboards")


def test_dashboard_only_when_enabled(bundle):
    out = _validate("--var", "dashboard=true", "--var", "warehouse_id=0123456789abcdef")
    dash = out["resources"]["dashboards"]["soc_demo_operations"]
    assert dash["display_name"] == "SOC demo operations"
    assert dash["dataset_catalog"] == os.environ["SOCDEMO_TEST_CATALOG"]
    assert dash["dataset_schema"] == "soc_demo"
    assert dash["warehouse_id"] == "0123456789abcdef"
    assert not out["resources"].get("genie_spaces")   # the two switches are independent
