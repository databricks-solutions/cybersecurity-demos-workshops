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
# MAGIC - `sources`, `shard`, `shards`: the fan-out of the job (one task per source and shard; `all`, 0, 1 =
# MAGIC   everything in one run). A task writes its sources' background chunks i with i % shards == shard;
# MAGIC   shard 0 also the scripted incidents. The files are the same for any number of shards.
# MAGIC - `t0`: optional fixed "now" (ISO, UTC); else `start_ms` (the job run's start, the same in every
# MAGIC   task), else now
# MAGIC - `write_state`: `true` writes the time of this run for the next stream run (the job's `finalize`
# MAGIC   task does it after all tasks; `auto` = only a run of everything)

# COMMAND ----------

dbutils.widgets.dropdown("mode", "seed", ["seed", "stream"])
dbutils.widgets.text("catalog", "main")
dbutils.widgets.text("schema", "soc_demo")
dbutils.widgets.text("volume", "raw")
dbutils.widgets.text("events_per_day", "100000")
dbutils.widgets.text("history_days", "10")
dbutils.widgets.text("t0", "")   # optional ISO time of "now" for a seed run (empty = now); for reproducible runs
dbutils.widgets.text("start_ms", "")   # {{job.start_time.timestamp_ms}}: the shared t0 of the fan-out tasks
dbutils.widgets.text("sources", "all")
dbutils.widgets.text("shard", "0")
dbutils.widgets.text("shards", "1")
dbutils.widgets.text("write_state", "auto")
dbutils.widgets.text("compress", "true")   # gzip the raw files (config.COMPRESS_RAW)

# COMMAND ----------

import os
from datetime import datetime, timezone

import config
import _params
import _state
import _utils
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


NEEDS_CVES = {"defender_xdr", "azure_activity"}


def run_all(mode: str, t0: datetime = None, seed: int = None, sources: list[str] | None = None,
            write_state: bool | None = None) -> dict[str, list[str]]:
    """Run the generators (all, or `sources`) against a shared t0, cast, and CVE list.

    write_state: record t0 for the next stream run (None: only when this run writes everything)."""
    if t0 is None:
        t0 = datetime.now(tz=timezone.utc)
    if seed is None:
        seed = config.RANDOM_SEED
    selected = [(n, r) for n, r in GENERATORS if not sources or "all" in sources or n in sources]
    unknown = set(sources or []) - {n for n, _ in GENERATORS} - {"all"}
    if unknown:
        raise ValueError(f"unknown sources: {sorted(unknown)}")
    if write_state is None:
        write_state = len(selected) == len(GENERATORS) and config.SHARDS == 1

    import time as _time
    _start = _time.time()
    # Stale exposure fixture -> fail before any generator writes to the Volume.
    tvm_gen.preflight()
    cast = scenario.build_cast(seed=seed)
    print(f"setup: preflight and cast {_time.time() - _start:.1f}s")
    # A stream run covers only the time since the last run (at most STREAM_WINDOW_HOURS), so the
    # first daily run after a seed does not write the seed's last hours again.
    window = _state.prepare_window(mode, config.VOLUME_BASE, t0)
    target = compute_target(mode)
    _t = _time.time()
    # only the scripted incidents use the CVEs, and only shard 0 writes those
    cve_ids = fetch_cve_ids() if NEEDS_CVES & {n for n, _ in selected} and _utils.first_shard() else []
    print(f"setup: CVE ids {_time.time() - _t:.1f}s")

    print(f"Mode:    {mode}")
    print(f"T0:      {t0.isoformat()}")
    print(f"Target:  {target:,} events per generator")
    if window is not None:
        print(f"Window:  {window} h (since the last run)")
    print(f"CVE IDs: {cve_ids[:3]}... ({len(cve_ids)} total)")
    print(f"Sources: {[n for n, _ in selected]}, shard {config.SHARD} of {config.SHARDS}, {os.cpu_count()} CPUs")

    results: dict[str, list[str]] = {}
    for name, runner in selected:
        print(f"\n--- {name} ---")
        _t = _time.time()
        paths = runner(mode=mode, t0=t0, cast=cast, target=target,
                       seed=seed, cve_ids=cve_ids)
        print(f"Wrote {len(paths)} file(s) in {_time.time() - _t:.1f}s")
        for p in paths[:3]:
            print(f"  {p}")
        if len(paths) > 3:
            print(f"  ... and {len(paths)-3} more")
        results[name] = paths
    if write_state:
        _state.write_state(config.VOLUME_BASE, t0)
    return results


# COMMAND ----------

_params.apply_params({name: dbutils.widgets.get(name)
                      for name in ("catalog", "schema", "volume", "events_per_day", "history_days")})
print(f"Volume:  {config.VOLUME_BASE}")
mode = dbutils.widgets.get("mode")
config.SHARD, config.SHARDS = int(dbutils.widgets.get("shard")), int(dbutils.widgets.get("shards"))
config.COMPRESS_RAW = dbutils.widgets.get("compress").strip().lower() == "true"
_write_state = {"true": True, "false": False}.get(dbutils.widgets.get("write_state").strip().lower())
results = run_all(mode=mode, t0=_state.resolve_t0(dbutils.widgets.get("t0"), dbutils.widgets.get("start_ms")),
                  sources=[s.strip() for s in dbutils.widgets.get("sources").split(",") if s.strip()],
                  write_state=_write_state)

print("\n=== Summary ===")
total_files = 0
for name, paths in results.items():
    print(f"  {name:25s} {len(paths):4d} file(s)")
    total_files += len(paths)
print(f"\n  TOTAL: {total_files} files across {len(results)} sources")
