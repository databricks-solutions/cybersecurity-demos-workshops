"""The AI/BI dashboard of the demo. Content: dashboard/soc_operations.lvdash.json (from dashboard/build_dashboard.py)."""
from __future__ import annotations

from pathlib import Path

from databricks.bundles.dashboards import Dashboard

DEMO = Path(__file__).resolve().parents[1]
DASHBOARD_FILE = DEMO / "dashboard" / "soc_operations.lvdash.json"


def operations_dashboard() -> Dashboard:
    # The dataset queries use bare names; dataset_catalog/dataset_schema point them at the demo schema.
    return Dashboard(
        display_name="SOC demo operations",
        file_path=str(DASHBOARD_FILE.relative_to(DEMO)),   # relative to the bundle root
        warehouse_id="${var.warehouse_id}",
        dataset_catalog="${var.catalog}",
        dataset_schema="${var.schema}",
        parent_path="/Workspace/Users/${workspace.current_user.userName}/lakewatch-basics-demo",
    )
