"""Bundle resources in Python: the Genie space (`--var genie=true`) and the dashboard
(`--var dashboard=true`).

Both need the parsed tables and the views, which exist only after `socdemo deploy`. So the first
`databricks bundle deploy` leaves them out (false, the default), and a second deploy with
`--var genie=true --var dashboard=true --var warehouse_id=<id>` creates them. The space file uses
the placeholder names `soc_demo_catalog.soc_demo`; the genie_agent_retarget mutator rewrites them to
${var.catalog}.${var.schema}.
"""
from __future__ import annotations

from databricks.bundles.core import Bundle, Resources, Variable, variables

from resources_py.dashboard import operations_dashboard
from resources_py.genie import genie_space


@variables
class Variables:
    genie: Variable[bool]
    dashboard: Variable[bool]


def load_resources(bundle: Bundle) -> Resources:
    resources = Resources()
    if bundle.resolve_variable(Variables.genie):
        resources.add_genie_space("soc_demo_investigation", genie_space())
    if bundle.resolve_variable(Variables.dashboard):
        resources.add_dashboard("soc_demo_operations", operations_dashboard())
    return resources
