"""`socdemo up`: the whole demo from an empty schema in one command, every step that can overlap at once.

    bundle deploy: schema, raw volume, generator job (genie and dashboard off)
    -> seed run of the generator job: one task per source and shard (resources/generator.job.yml)
       | at the same time: checks, Lakewatch folder, helper functions, parsers and datasources (in parallel);
         each datasource's ingestion notebook patched (socdemo/directory_listing.py) and Lakewatch's first
         run cancelled (it reads the folder before the files are there)
    -> per datasource, as soon as the seed tasks of its source are done: one ingestion run, then the
       check raw rows = parsed rows
    -> per rule, as soon as the datasources of its tables are ingested: create it with the backfill
       lookback, so the run that the create starts covers the seed history; after that run, the rule's
       own lookback again (one run per rule: the old deploy ran each rule twice, create and backfill)
    -> after all ingestion: the views, then the materialized view source_volume (in the background)
    -> after the views and the rule catalog: bundle deploy of the Genie space and the dashboard
    -> done when every rule's first run, the seed run and the bundle deploys finished.

Every step prints `== HH:MM:SS +M:SS what`, so the log shows where the time goes.
"""
from __future__ import annotations

import re
import subprocess
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from socdemo import check, deploy, names, retry, rules
from socdemo import directory_listing as dl
from socdemo.config import DemoConfig
from socdemo.lakewatch import Lakewatch, ingestion_job_id

BASE = "/api/2.0/lakewatch"
FIRST_RUN_GRACE_S = 120   # how long to look for the run that a rule create starts before starting one


class Clock:
    """Stamped progress lines, from any thread."""

    def __init__(self, now=time.time):
        self.now, self.start, self.lock = now, now(), threading.Lock()

    def __call__(self, what: str) -> None:
        elapsed = int(self.now() - self.start)
        with self.lock:
            print(f"== {datetime.now(timezone.utc):%H:%M:%S} +{elapsed // 60}:{elapsed % 60:02d} {what}", flush=True)


class Gate:
    """A step that other steps wait for. A failed gate fails its waiters."""

    def __init__(self, name: str):
        self.name, self.event, self.error = name, threading.Event(), None

    def open(self) -> None:
        self.event.set()

    def fail(self, error: BaseException) -> None:
        self.error = error
        self.event.set()

    def wait(self, timeout_s: float = 7200) -> None:
        if not self.event.wait(timeout_s):
            raise TimeoutError(f"{self.name}: not done after {timeout_s}s")
        if self.error is not None:
            raise RuntimeError(f"{self.name} failed ({self.error})")


@dataclass
class Bundle:
    """`databricks bundle deploy` of the demo's bundle (the directory with databricks.yml)."""
    target: str
    profile: str | None
    root: Path

    def deploy(self, **variables) -> None:
        cmd = ["databricks", "bundle", "deploy", "-t", self.target, *(["-p", self.profile] if self.profile else [])]
        for key, value in variables.items():
            cmd += ["--var", f"{key}={value}"]
        done = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"{' '.join(cmd)} failed:\n{(done.stderr or done.stdout)[-3000:]}")


def bundle_root() -> Path:
    """The demo directory of the repository (databricks.yml), else the current directory."""
    repo = Path(__file__).resolve().parents[2]
    return repo if (repo / "databricks.yml").exists() else Path.cwd()


def generator_job(api, cfg: DemoConfig, target: str) -> dict:
    """The job settings of the bundle's generator job for this target, catalog and schema."""
    name = f"soc_demo_generator ({target})"
    for job in api.do("GET", "/api/2.1/jobs/list", query={"name": name, "limit": 25}).get("jobs", []):
        full = api.do("GET", "/api/2.1/jobs/get", query={"job_id": job["job_id"]})
        params = {p["name"]: p.get("default") for p in (full.get("settings") or {}).get("parameters", [])}
        if (params.get("catalog"), params.get("schema")) == (cfg.catalog, cfg.schema):
            return full
    raise RuntimeError(f"no job {name!r} for {cfg.catalog}.{cfg.schema}: run the bundle deploy first")


def source_tasks(job: dict) -> dict[str, list[str]]:
    """Generator source -> the task keys that write it (the tasks' `sources` parameter)."""
    out: dict[str, list[str]] = {}
    for task in (job.get("settings") or {}).get("tasks", []):
        sources = ((task.get("notebook_task") or {}).get("base_parameters") or {}).get("sources")
        for source in (sources or "").split(","):
            if source.strip():
                out.setdefault(source.strip(), []).append(task["task_key"])
    return out


class SeedRun:
    """The seed run of the generator job, watched from a thread: one gate per source (all its tasks
    succeeded) and one for the whole run."""

    def __init__(self, api, job: dict, *, t0: str | None, clock: Clock, poll_s: float = 4, sleep=time.sleep):
        self.api, self.clock, self.poll_s, self.sleep = api, clock, poll_s, sleep
        self.tasks = source_tasks(job)
        self.gates = {source: Gate(f"seed tasks of {source}") for source in self.tasks}
        self.done = Gate("seed run")
        params = {"mode": "seed", "directory_listing": "false", **({"t0": t0} if t0 else {})}
        # directory_listing=false: the job's own ingest task stays off, socdemo starts the runs
        self.run_id = api.do("POST", "/api/2.1/jobs/run-now",
                             body={"job_id": int(job["job_id"]), "job_parameters": params})["run_id"]
        clock(f"seed run {self.run_id} started ({sum(len(v) for v in self.tasks.values())} generator tasks)")
        threading.Thread(target=self._watch, name="seed-watch", daemon=True).start()

    def gate(self, source: str) -> Gate:
        if source not in self.gates:
            raise RuntimeError(f"no generator task writes {source}")
        return self.gates[source]

    def _watch(self) -> None:
        try:
            while True:
                run = self.api.do("GET", "/api/2.1/jobs/runs/get", query={"run_id": int(self.run_id)})
                states = {t["task_key"]: (t.get("state") or {}) for t in run.get("tasks", [])}
                for source, keys in self.tasks.items():
                    gate = self.gates[source]
                    if gate.event.is_set():
                        continue
                    results = [states.get(k, {}).get("result_state") for k in keys]
                    if all(r == "SUCCESS" for r in results):
                        self.clock(f"seed: {source} written")
                        gate.open()
                    elif any(r and r != "SUCCESS" for r in results):
                        bad = [k for k, r in zip(keys, results) if r and r != "SUCCESS"]
                        gate.fail(RuntimeError(f"seed task(s) {bad} ended {set(results) - {'SUCCESS', None}}"))
                state = run.get("state") or {}
                if state.get("life_cycle_state") in dl.DONE:
                    if state.get("result_state") == "SUCCESS":
                        self.clock("seed run finished")
                        self.done.open()
                    else:
                        error = RuntimeError(f"seed run {self.run_id} ended {state.get('result_state')}: "
                                             f"{state.get('state_message')}")
                        self.done.fail(error)
                        for gate in self.gates.values():
                            if not gate.event.is_set():
                                gate.fail(error)
                    return
                self.sleep(self.poll_s)
        except Exception as exc:  # noqa: BLE001 - fail every waiter instead of hanging them
            self.done.fail(exc)
            for gate in self.gates.values():
                if not gate.event.is_set():
                    gate.fail(exc)


def raw_volume_entries(api, cfg: DemoConfig) -> list[str]:
    """What the raw volume holds at its top (empty for a new volume; folders and the state file after a seed)."""
    try:
        listing = api.do("GET", f"/api/2.0/fs/directories{cfg.volume_root}")
    except Exception:  # noqa: BLE001 - no volume yet: nothing in it
        return []
    return [e.get("name") for e in (listing or {}).get("contents", [])]


def rule_tables(rule: dict, cfg: DemoConfig) -> set[str]:
    """The demo tables a rule reads (the parsed tables named in its SQL)."""
    pattern = rf"`?{re.escape(cfg.catalog)}`?\.`?{re.escape(cfg.schema)}`?\.`?(\w+)"
    return set(re.findall(pattern, rule["batch"]["sql"]["query"])) & set(deploy.parsed_tables())


def count_sql(cfg: DemoConfig, name: str, deployed: str | None = None) -> str:
    """Raw rows and parsed rows of one datasource (deployed: its name in Lakewatch, when renamed)."""
    ds = deploy.layout()["datasources"][name]
    tables = ds.get("tables") or {}
    q = lambda t: f"(SELECT count(*) FROM `{cfg.catalog}`.`{cfg.schema}`.`{t}`)"   # noqa: E731
    parsed = " + ".join(q(tables.get(p, p.removeprefix(deploy.BUILTIN))) for p in ds["parsers"])
    return f"SELECT {q((deployed or name) + '_raw')}, {parsed}"


def wait_first_run(api, job_id, since_ms: int, *, grace_s: float = FIRST_RUN_GRACE_S, poll_s: float = 5,
                   sleep=time.sleep, now=time.time) -> dict:
    """Wait for the run that a rule create started (at or after since_ms); start one if none shows up
    within grace_s (socdemo/directory_listing.py wait_or_start)."""
    return dl.wait_or_start(api, job_id, since_ms, grace_s=grace_s, poll_s=poll_s, sleep=sleep, now=now)


def rule_job_id(api, rule_id: str, *, attempts: int = 30, sleep=time.sleep) -> str:
    for _ in range(attempts):
        job_id = (api.do("GET", f"{BASE}/rules/{rule_id}").get("status") or {}).get("job_id")
        if job_id:
            return job_id
        sleep(3)
    raise RuntimeError(f"rule {rule_id} has no job")


def create_rule(api, rule: dict, warehouse_id: str, *, sleep=time.sleep) -> dict:
    """Validate and create the rule, retried like every create (socdemo/retry.py: a create that failed can
    still have made it; a ghost name: created as _r2, _r3, ...). Returns the rule as the API holds it."""
    def attempt(name: str, found: dict | None) -> dict:
        if found is not None:   # made by a create that failed
            return found
        body = {**rule, "rule_name": name}
        api.do("POST", f"{BASE}/rules:validateRule", body={"rule": body, "warehouse": warehouse_id})
        made = api.do("POST", f"{BASE}/rules", body=body)
        return made if made.get("rule_id") else rules.find(api, body)
    return retry.ensure(attempt, lambda: rules.find(api, rule), rule["rule_name"], what=f"rule {rule['rule_name']}",
                        ghost_message=rules.GHOST, sleep=sleep)


def up(api, cfg: DemoConfig, warehouse_id: str, *, bundle: Bundle | None, seed: bool = True, t0: str | None = None,
       rule_cron: str, datasource_cron: str, compute_mode: str | None = None, rule_workers: int = 4,
       lookback: str = "11d", backfill: bool = True, history_days: int = 10, workers: int = 8,
       deploy_bundle: bool = True) -> int:
    """Run everything (module docstring). Returns 0, or raises with every step that failed."""
    clock = Clock()
    errors: list[str] = []
    lock = threading.Lock()

    def failed(what: str, exc: BaseException) -> None:
        with lock:
            errors.append(f"{what}: {exc}")
        clock(f"FAILED {what}: {exc}")

    # 1. The bundle: schema, volume, generator job (the variables of this deploy: also for a target
    # without a catalog, such as `demo`)
    variables = {"catalog": cfg.catalog, "schema": cfg.schema, "volume": cfg.volume, "history_days": history_days,
                 **({"directory_listing": "true"} if cfg.directory_listing else {})}
    if bundle is not None and deploy_bundle:
        clock(f"bundle deploy ({bundle.target})")
        try:   # the Genie space and the dashboard need the tables: after them (step 5)
            bundle.deploy(genie="false", dashboard="false", **variables)
        except RuntimeError as exc:
            # Deployed by an earlier `up` (then `teardown`): keep them, unchanged, instead of deleting them
            if "destructive actions" not in str(exc) or not any(k in str(exc) for k in ("genie_spaces", "dashboards")):
                raise
            print("bundle: the Genie space and the dashboard are deployed; kept")
            bundle.deploy(genie="true", dashboard="true", warehouse_id=warehouse_id, **variables)
        clock("bundle deployed")
    problems = check.run_checks(api, cfg, warehouse_id, deploy.builtins_needed())
    if problems:
        raise RuntimeError("check: " + "; ".join(problems))
    clock("check OK")

    # 2. The seed run, and the Lakewatch objects at the same time
    lw = Lakewatch(api, cfg.catalog, cfg.schema)
    if seed:
        if bundle is None:
            raise RuntimeError("a seed run needs the bundle target (its generator job)")
        if any(d.get("schema_name") == cfg.schema for d in lw._list("datasources")):
            raise RuntimeError(f"{cfg.catalog}.{cfg.schema} has datasources already: a second seed run would write "
                               f"the history again. Run `socdemo teardown` and `databricks bundle destroy` first, "
                               f"or `socdemo deploy` to update the deployed demo.")
        left = raw_volume_entries(api, cfg)
        if left:   # files of an earlier seed: with another t0 or file format, the rows would be there twice
            raise RuntimeError(f"the raw volume {cfg.volume_root} has files of an earlier run ({', '.join(left[:5])}): "
                               f"run `databricks bundle destroy` (it removes the volume) before `socdemo up`.")
    seed_run = SeedRun(api, generator_job(api, cfg, bundle.target), t0=t0, clock=clock) if seed else None
    print(f"lakewatch folder {cfg.catalog}.{cfg.schema}: {lw.ensure_folder()}")
    # every step at once: the rules wait in their threads for their tables
    pool = ThreadPoolExecutor(max_workers=160, thread_name_prefix="up")
    helpers = pool.submit(deploy.deploy_helpers, api, cfg, warehouse_id)
    parser_ids = deploy.deploy_parsers(lw, workers=workers)
    clock(f"parsers ready ({len(parser_ids)})")
    # Datasources 3 at a time: with 8, Lakewatch failed some creates with a server error and kept the
    # names without the datasources (2026-12-05, 15 datasources)
    made = deploy.deploy_datasources(lw, parser_ids, cfg, warehouse_id, datasource_cron,
                                     compute_mode=compute_mode, workers=min(workers, 3))
    clock(f"datasources ready ({len(made)} created or updated)")
    layout = deploy.layout()["datasources"]
    ingested = {name: Gate(f"ingestion of {name}") for name in layout}

    def ingest(name: str) -> None:
        try:
            ds = made[name]
            job_id = ingestion_job_id(ds)
            for _ in range(60):   # a new datasource reports its job after a few seconds
                if job_id:
                    break
                time.sleep(3)
                job_id = ingestion_job_id(lw.get_datasource(ds["datasource_id"]))
            if not job_id:
                raise RuntimeError("no ingestion job")
            dl.prepare(api, job_id, directory_listing=cfg.directory_listing, poll_s=3)
            if seed_run is not None:
                seed_run.gate(layout[name]["source"]).wait()
            for attempt in (1, 2):
                run_id = dl.start_ingestion(api, job_id, directory_listing=cfg.directory_listing, poll_s=3)
                clock(f"{name}: ingestion run {run_id} started")
                dl.wait_for_run(api, run_id, poll_s=5)
                raw, parsed = (int(x) for x in api.sql(count_sql(cfg, name, ds.get("datasource_name")), warehouse_id)[0])
                if parsed >= raw or attempt == 2:
                    break
                clock(f"{name}: {parsed} of {raw} raw rows parsed; one more run")
            clock(f"{name}: ingested ({raw} raw rows, {parsed} parsed)")
            if parsed < raw:
                print(f"warning: {name}: {raw - parsed} raw rows not parsed")
            ingested[name].open()
        except Exception as exc:  # noqa: BLE001 - its rules fail with it; the others go on
            failed(f"ingestion of {name}", exc)
            ingested[name].fail(exc)

    for name in layout:
        if name in made:
            pool.submit(ingest, name)
        else:   # unchanged: ingested before
            ingested[name].open()

    # 3. Rules: each as soon as its tables are ingested
    wanted = [rules.render(path, cfg, warehouse_id, rule_cron) for path in rules.rule_files()]
    have = {names.canonical(r.get("rule_name")): r for r in rules.list_rules(api, cfg)}
    tables = deploy.parsed_tables()
    creates = threading.Semaphore(max(1, rule_workers))
    outcome: dict[str, str] = {}

    def rule_step(rule: dict) -> None:
        name = rule["rule_name"]
        try:
            needs = {tables[t] for t in rule_tables(rule, cfg)} or set(ingested)   # none found: wait for all
            for ds_name in sorted(needs):
                ingested[ds_name].wait()
            helpers.result()   # the rules call the helper functions
            found = have.get(name)
            if found is not None:   # deployed before: apply the changes, no backfill (its history ran)
                with creates:
                    outcome[name] = rules._apply_with_retry(api, rule, warehouse_id, found)
                return
            enabled = bool(rule["schedule"].get("enabled"))
            own = (rule.get("timerange") or {}).get("extend_lookback", "0s")
            backfilled = backfill and enabled and own != "0s"
            body = {**rule, "timerange": {**rule.get("timerange", {}), "extend_lookback": lookback}} if backfilled else rule
            since_ms = int(time.time() * 1000)
            with creates:
                created = create_rule(api, body, warehouse_id)
            outcome[name] = "created"
            if not enabled:
                return
            try:
                run = wait_first_run(api, rule_job_id(api, created["rule_id"]), since_ms)
            finally:
                if backfilled:
                    rules._set_lookback(api, created["rule_id"], own)
            clock(f"rule {name}: first run {run.get('run_id')} done" + (f" (backfill {lookback})" if backfilled else ""))
        except Exception as exc:  # noqa: BLE001 - report it with the others at the end
            outcome[name] = "failed"
            failed(f"rule {name}", exc)

    rule_futures = [pool.submit(rule_step, rule) for rule in wanted]

    # 4. Views after all ingestion; the materialized view in the background (only the dashboard reads it)
    def views_step() -> None:
        try:
            for gate in ingested.values():
                gate.wait()
            helpers.result()
            deploy.deploy_views(api, cfg, warehouse_id, materialized=False)
            clock("views created")
            pool.submit(materialized_step)
        except Exception as exc:  # noqa: BLE001
            failed("views", exc)
            raise

    def materialized_step() -> None:
        try:
            deploy.deploy_source_volume(api, cfg, warehouse_id)
            clock("materialized view source_volume created")
        except Exception as exc:  # noqa: BLE001
            failed("source_volume", exc)

    views = pool.submit(views_step)

    # 5. Rule catalog after the creates; then the Genie space and the dashboard (bundle)
    def creates_done() -> bool:
        return all(n in outcome for n in (r["rule_name"] for r in wanted))

    while not creates_done() and not all(f.done() for f in rule_futures):
        time.sleep(2)
    rules.write_rule_catalog(api, cfg, warehouse_id)
    clock(f"rules created ({sum(v == 'created' for v in outcome.values())} new, "
          f"{sum(v == 'failed' for v in outcome.values())} failed); rule_catalog written")
    final_bundle = None
    if bundle is not None and deploy_bundle:
        def bundle_step() -> None:
            try:
                views.result()
                bundle.deploy(genie="true", dashboard="true", warehouse_id=warehouse_id, **variables)
                clock("bundle deployed with the Genie space and the dashboard")
            except Exception as exc:  # noqa: BLE001
                failed("bundle deploy (genie, dashboard)", exc)
        final_bundle = pool.submit(bundle_step)

    for future in rule_futures:
        future.result()
    clock("every rule's first run finished")
    try:
        views.result()
    except Exception:  # noqa: BLE001 - reported
        pass
    if final_bundle is not None:
        final_bundle.result()
    if seed_run is not None:
        try:
            seed_run.done.wait()
        except Exception as exc:  # noqa: BLE001
            failed("seed run", exc)
    pool.shutdown(wait=True)
    clock(f"done ({len(errors)} failure(s))")
    if errors:
        raise RuntimeError(f"{len(errors)} step(s) failed:\n  " + "\n  ".join(errors))
    return 0


def traceback_text() -> str:   # pragma: no cover - debugging aid
    return traceback.format_exc()
