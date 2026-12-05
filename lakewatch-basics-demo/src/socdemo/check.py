"""Prerequisites that the demo cannot create: an onboarded catalog, the built-in parsers, a warehouse."""
from __future__ import annotations

from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch


def _not_found(exc: Exception) -> bool:
    """A NotFound of the SDK (or of a test api), not a permission or network error."""
    return "NotFound" in type(exc).__name__ or "DoesNotExist" in type(exc).__name__


def run_checks(api, cfg: DemoConfig, warehouse_id: str, builtins_needed: set[str]) -> list[str]:
    """One line per problem; an empty list means the demo can deploy."""
    problems = []
    try:
        # Lakewatch creates the __lakewatch schema (signals, system events) when it onboards a catalog.
        api.do("GET", f"/api/2.1/unity-catalog/schemas/{cfg.catalog}.__lakewatch")
    except Exception as exc:  # noqa: BLE001 - not found or no access: both block the deploy
        problems.append(f"catalog {cfg.catalog} is not onboarded to Lakewatch, or you cannot read it "
                        f"(no {cfg.catalog}.__lakewatch schema: {exc})")
    try:
        have = Lakewatch(api, cfg.catalog, cfg.schema).builtin_parsers()
        problems += [f"built-in parser {name} is missing (update Lakewatch or change datasources.yaml)"
                     for name in sorted(builtins_needed - set(have))]
    except Exception as exc:  # noqa: BLE001
        problems.append(f"cannot list the Lakewatch built-in parsers: {exc}")
    volume = f"{cfg.catalog}.{cfg.schema}.{cfg.volume}"
    try:
        # The bundle creates the schema and the volume; the CLI needs both.
        api.do("GET", f"/api/2.1/unity-catalog/volumes/{volume}")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"volume {volume} not found; run `databricks bundle deploy` first" if _not_found(exc)
                        else f"cannot read volume {volume}: {exc}")
    try:
        wh = api.do("GET", f"/api/2.0/sql/warehouses/{warehouse_id}")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"SQL warehouse {warehouse_id} not found" if _not_found(exc)
                        else f"cannot read SQL warehouse {warehouse_id}: {exc}")
    else:
        if not wh.get("enable_serverless_compute"):
            problems.append(f"SQL warehouse {warehouse_id} is not serverless (the rules need a serverless "
                            f"warehouse)")
    return problems
