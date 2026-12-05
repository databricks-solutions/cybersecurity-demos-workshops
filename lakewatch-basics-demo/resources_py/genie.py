"""The Genie space of the demo (Agent mode). Content: genie/soc_demo_investigation.geniespace.json."""
from __future__ import annotations

from pathlib import Path

from databricks.bundles.genie_spaces import GenieSpace, Permission

SPACE_FILE = Path(__file__).resolve().parents[1] / "genie" / "soc_demo_investigation.geniespace.json"


def genie_space() -> GenieSpace:
    return GenieSpace(
        title="SOC demo investigation",
        description=("Investigate the planted incidents of the Lakewatch SOC demo (synthetic data for "
                     "contoso.com): sign-ins, endpoint process, network and DNS events, Windows security "
                     "events, e-mail, Azure activity, and the Lakewatch detection signals."),
        warehouse_id="${var.warehouse_id}",
        parent_path="/Workspace/Users/${workspace.current_user.userName}/lakewatch-basics-demo",
        serialized_space=SPACE_FILE.read_text(),
        # Everyone in the workspace can ask questions, but not edit the space. A deploy resets this ACL.
        permissions=[Permission(level="CAN_RUN", group_name="users")],
    )
