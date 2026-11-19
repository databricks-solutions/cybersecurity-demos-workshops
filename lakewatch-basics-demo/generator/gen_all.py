# Databricks notebook source
# DBTITLE 1,Demo data generator: run all sources with shared T0
# MAGIC %md
# MAGIC ## Run all demo data generators with one coordinated `t0`
# MAGIC
# MAGIC All sources are generated against the same `t0` so scripted incidents
# MAGIC align across telemetry (e.g. incident A — alice's suspicious login at
# MAGIC `t0 − 21h` — produces matching entries in Windows, Defender, CrowdStrike,
# MAGIC and Entra at the same timestamp).
# MAGIC
# MAGIC Widgets (job parameters of the soc_demo_generator job):
# MAGIC - `mode`: `seed` (`history_days` of history) or `stream` (the last 24 h)
# MAGIC - `catalog`, `schema`, `volume`: the raw volume to write to
# MAGIC - `events_per_day`: events per day for each source
# MAGIC - `history_days`: days of history of a seed run

# COMMAND ----------

dbutils.widgets.dropdown("mode", "seed", ["seed", "stream"])
dbutils.widgets.text("catalog", "main")
dbutils.widgets.text("schema", "soc_demo")
dbutils.widgets.text("volume", "raw")
dbutils.widgets.text("events_per_day", "100000")
dbutils.widgets.text("history_days", "10")

# COMMAND ----------

from datetime import datetime, timezone

import config
import _params
import _state
import _scenario as scenario
import _windows_events_xml as windows_gen
import _defender_xdr as defender_gen
import _crowdstrike_fdr as crowdstrike_gen
import _azure_entra as entra_gen
import _azure_activity as activity_gen
import _zeek_dhcp as zeek_dhcp_gen
import _trivy as trivy_gen
import _defender_tvm as tvm_gen


def compute_target(mode: str) -> int:
    """Target event count per generator for the given mode."""
    if mode == "seed":
        return config.EVENTS_PER_DAY_TARGET * config.SEED_HISTORY_DAYS
    if mode == "stream":
        return int(config.EVENTS_PER_DAY_TARGET * config.STREAM_WINDOW_HOURS / 24)
    raise ValueError(f"unknown mode: {mode}")


def fetch_cve_ids() -> list[str]:
    """Pull 14 recent actively-exploited CVEs from config.CVE_TABLE, or use fallback."""
    if not config.CVE_DYNAMIC:
        return config.CVE_FALLBACK
    rows = spark.sql(f"""
        SELECT cve_id FROM {config.CVE_TABLE}
        WHERE state = 'PUBLISHED' AND ssvc_exploitation = 'active'
        ORDER BY date_published DESC LIMIT 14
    """).collect()
    return [r.cve_id for r in rows] or config.CVE_FALLBACK


def run_windows(mode, t0, cast, target, seed, **_) -> list[str]:
    return windows_gen.generate(mode=mode, t0=t0, cast=cast,
                                 target_events=target, seed=seed)


def run_defender(mode, t0, cast, target, seed, cve_ids, **_) -> list[str]:
    return defender_gen.generate(mode=mode, t0=t0, cast=cast,
                                  target_events=target, seed=seed,
                                  cve_ids=cve_ids)


def run_crowdstrike(mode, t0, cast, target, seed, **_) -> list[str]:
    return crowdstrike_gen.generate(mode=mode, t0=t0, cast=cast,
                                     target_events=target, seed=seed)


def run_entra(mode, t0, cast, target, seed, **_) -> list[str]:
    return entra_gen.generate(mode=mode, t0=t0, cast=cast,
                               target_events=target, seed=seed)


def run_activity(mode, t0, cast, target, seed, cve_ids, **_) -> list[str]:
    return activity_gen.generate(mode=mode, t0=t0, cast=cast,
                                  target_events=target, seed=seed,
                                  cve_ids=cve_ids)


def run_zeek_dhcp(mode, t0, cast, target, seed, **_) -> list[str]:
    # DHCP volume is cast/window-driven; target_events is ignored downstream.
    return zeek_dhcp_gen.generate(mode=mode, t0=t0, cast=cast,
                                  target_events=target, seed=seed)


def run_trivy(mode, t0, cast, seed, **_) -> list[str]:
    # Snapshot-driven (one report per server per day); target_events is ignored.
    return trivy_gen.generate(mode=mode, t0=t0, cast=cast, seed=seed)


GENERATORS = [
    ("windows_events_xml", run_windows),
    ("defender_xdr",       run_defender),
    ("crowdstrike_fdr",    run_crowdstrike),
    ("azure_entra",        run_entra),
    ("azure_activity",     run_activity),
    ("zeek_dhcp",          run_zeek_dhcp),
    ("trivy",              run_trivy),
]


def run_all(mode: str, t0: datetime = None, seed: int = None) -> dict[str, list[str]]:
    """Run all generators against a shared t0, cast, and CVE list."""
    if t0 is None:
        t0 = datetime.now(tz=timezone.utc)
    if seed is None:
        seed = config.RANDOM_SEED

    # Stale exposure fixture -> fail before any generator writes to the Volume.
    tvm_gen.preflight()
    cast = scenario.build_cast(seed=seed)
    # A stream run covers only the time since the last run (at most STREAM_WINDOW_HOURS), so the
    # first daily run after a seed does not write the seed's last hours again.
    window = _state.prepare_window(mode, config.VOLUME_BASE, t0)
    target = compute_target(mode)
    cve_ids = fetch_cve_ids()

    print(f"Mode:    {mode}")
    print(f"T0:      {t0.isoformat()}")
    print(f"Target:  {target:,} events per generator")
    if window is not None:
        print(f"Window:  {window} h (since the last run)")
    print(f"CVE IDs: {cve_ids[:3]}... ({len(cve_ids)} total)")

    results: dict[str, list[str]] = {}
    for name, runner in GENERATORS:
        print(f"\n--- {name} ---")
        paths = runner(mode=mode, t0=t0, cast=cast, target=target,
                       seed=seed, cve_ids=cve_ids)
        print(f"Wrote {len(paths)} file(s)")
        for p in paths[:3]:
            print(f"  {p}")
        if len(paths) > 3:
            print(f"  ... and {len(paths)-3} more")
        results[name] = paths
    _state.write_state(config.VOLUME_BASE, t0)
    return results


# COMMAND ----------

_params.apply_params({name: dbutils.widgets.get(name)
                      for name in ("catalog", "schema", "volume", "events_per_day", "history_days")})
print(f"Volume:  {config.VOLUME_BASE}")
mode = dbutils.widgets.get("mode")
results = run_all(mode=mode)

print("\n=== Summary ===")
total_files = 0
for name, paths in results.items():
    print(f"  {name:25s} {len(paths):4d} file(s)")
    total_files += len(paths)
print(f"\n  TOTAL: {total_files} files across {len(results)} sources")
