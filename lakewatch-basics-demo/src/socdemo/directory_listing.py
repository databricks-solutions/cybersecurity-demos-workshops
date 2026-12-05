"""Auto Loader in directory listing mode for the Lakewatch ingestion jobs (workspaces without file events).

Lakewatch writes one notebook for each datasource and runs it as the datasource's ingestion job. That
notebook turns on `cloudFiles.useManagedFileEvents`. Where the storage of the volume has no file events
(on AWS: the external location has no S3 event notifications), every run then fails with
CF_MANAGED_FILE_EVENTS_ENDPOINT_NOT_FOUND. The functions here take the option out of the notebook, so
Auto Loader lists the folder instead, and run the job themselves.

Lakewatch can write the notebook again at any time, so the patch goes in right before every run that
the demo starts. Lakewatch's own scheduled runs can use a notebook it wrote again, so in this mode the
demo gives the datasources a yearly schedule (socdemo/cli.py DIRECTORY_LISTING_CRON: Lakewatch's own run
on January 1 can fail) and starts every ingestion it depends on (the generator job's `ingest` task).

The patch also makes the runs shorter, in both modes (`fast_join`): Lakewatch's ingestion driver parses on
until three passes in a row find the backlog drained, and every pass starts the query of every parser again
(about 4 s a parser: 24 for the Windows events). A batch run's first pass that starts after the raw stage
finished already reads raw's final commit, so the patch lets one drained pass end the run. The demo checks
the counts after its runs (raw rows = parsed rows).

Only the standard library: the daily job imports this module without the demo's dependencies.
"""
from __future__ import annotations

import base64
import re
import time
from concurrent.futures import ThreadPoolExecutor

Error = RuntimeError

# `.option('cloudFiles.useManagedFileEvents', "true")`, as Lakewatch writes it. Only the call goes: the rest
# of the line (for example the trailing backslash of a chained call) stays, so the notebook still parses.
FILE_EVENTS = re.compile(r"""\.option\(\s*(['"])cloudFiles\.useManagedFileEvents\1\s*,\s*[^)]*\)""")
DONE = ("TERMINATED", "SKIPPED", "INTERNAL_ERROR")


# Set before the ingestion call; harmless where the library has no such constant (a module attribute only).
JOIN_MARK = "# socdemo: one drained pass ends the run"
JOIN_PATCH = (f"{JOIN_MARK} (socdemo/directory_listing.py)\n"
              "try:\n"
              "    import notebook_utils.query_listener.datasource_v2_driver as _socdemo_driver\n"
              "    _socdemo_driver._REQUIRED_DRAINED_PASSES = 1\n"
              "except Exception as _socdemo_error:  # a library without the module: run as Lakewatch wrote it\n"
              "    print(f\"socdemo: drained-pass patch not applied ({_socdemo_error})\")\n")
RUN_CALL = re.compile(r"^run_ingestion_with_telemetry\(", re.M)


def patch_source(source: str, *, directory_listing: bool = True, fast_join: bool = True) -> str:
    """The notebook source without the cloudFiles.useManagedFileEvents option (directory_listing), and with
    one drained pass ending the run (fast_join, once)."""
    fixed = source
    if directory_listing:
        fixed = FILE_EVENTS.sub("", fixed)
        if "useManagedFileEvents" in fixed:
            raise Error("the ingestion notebook sets cloudFiles.useManagedFileEvents in a form this patch does "
                        "not know; take the option out by hand and update FILE_EVENTS")
    if fast_join and JOIN_MARK not in fixed:
        fixed = RUN_CALL.sub(lambda m: JOIN_PATCH + m.group(0), fixed, count=1)
    return fixed


def use_directory_listing(api, job_id, *, directory_listing: bool = True, fast_join: bool = True) -> list[str]:
    """Patch the notebooks of the job's notebook tasks (patch_source). Returns the notebooks it changed
    (empty when none needed it)."""
    settings = api.do("GET", "/api/2.1/jobs/get", query={"job_id": int(job_id)}).get("settings") or {}
    changed = []
    for task in settings.get("tasks", []):
        path = (task.get("notebook_task") or {}).get("notebook_path")
        if not path:
            continue
        path = path[len("/Workspace"):] if path.startswith("/Workspace/") else path
        exported = api.do("GET", "/api/2.0/workspace/export", query={"path": path, "format": "SOURCE"})
        source = base64.b64decode(exported["content"]).decode()
        fixed = patch_source(source, directory_listing=directory_listing, fast_join=fast_join)
        if fixed == source:
            continue
        status = api.do("GET", "/api/2.0/workspace/get-status", query={"path": path})
        if status.get("object_type") != "NOTEBOOK":
            raise Error(f"{path} is a {status.get('object_type')}, not a notebook; patch it by hand")
        api.do("POST", "/api/2.0/workspace/import", body={
            "path": path, "format": "SOURCE", "language": status.get("language", "PYTHON"), "overwrite": True,
            "content": base64.b64encode(fixed.encode()).decode()})
        changed.append(path)
    return changed


def _active_runs(api, job_id) -> list[dict]:
    return api.do("GET", "/api/2.1/jobs/runs/list",
                  query={"job_id": int(job_id), "active_only": "true"}).get("runs", [])


def prepare(api, job_id, *, directory_listing: bool = True, timeout_s: int = 600, poll_s: int = 5,
            sleep=time.sleep, now=time.time) -> None:
    """Patch the job's notebook, then cancel the runs that may still use the notebook as Lakewatch wrote it
    (for example the first run, which Lakewatch starts when it creates the job) and wait until none is
    active: the job runs one run at a time and skips a run started while one is active."""
    use_directory_listing(api, job_id, directory_listing=directory_listing)
    for run in _active_runs(api, job_id):
        api.do("POST", "/api/2.1/jobs/runs/cancel", body={"run_id": run["run_id"]})
        print(f"  job {job_id}: cancelled run {run['run_id']} (it may use the notebook as Lakewatch wrote it)")
    start = now()
    while _active_runs(api, job_id):
        if now() - start > timeout_s:
            raise Error(f"job {job_id}: runs still active {timeout_s}s after the cancel")
        sleep(poll_s)


def start_ingestion(api, job_id, *, directory_listing: bool = True, timeout_s: int = 600, poll_s: int = 5,
                    sleep=time.sleep, now=time.time) -> int:
    """prepare, then start a run. Returns its run_id."""
    prepare(api, job_id, directory_listing=directory_listing, timeout_s=timeout_s, poll_s=poll_s, sleep=sleep,
            now=now)
    # again: Lakewatch may have written the notebook meanwhile
    use_directory_listing(api, job_id, directory_listing=directory_listing)
    return int(api.do("POST", "/api/2.1/jobs/run-now", body={"job_id": int(job_id)})["run_id"])


def wait_for_run(api, run_id: int, *, timeout_s: int = 3600, poll_s: int = 10, sleep=time.sleep,
                 now=time.time) -> dict:
    """Wait for the run to end; raise unless it succeeded."""
    start = now()
    while True:
        run = api.do("GET", "/api/2.1/jobs/runs/get", query={"run_id": int(run_id)})
        state = run.get("state") or {}
        if state.get("life_cycle_state") in DONE:
            if state.get("result_state") != "SUCCESS":
                raise Error(f"ingestion run {run_id} ended {state.get('result_state')}: "
                            f"{state.get('state_message')}")
            return run
        if now() - start > timeout_s:
            raise Error(f"ingestion run {run_id} not finished after {timeout_s}s")
        sleep(poll_s)


def wait_or_start(api, job_id, since_ms: int, *, grace_s: float = 120, poll_s: float = 5, timeout_s: int = 3600,
                  sleep=time.sleep, now=time.time) -> dict:
    """Wait for the job's run that started at or after since_ms (one that Lakewatch starts itself, after a
    rule create or a lookback PATCH); start one when none shows up within grace_s. Only one: a second run
    over a backfill window raises the signals twice.

    The job runs one run at a time and skips a run started while one is active, so the run is started
    after the active ones end, and started again when it was skipped anyway."""
    start, skipped = now(), set()

    def started_since():
        runs = api.do("GET", "/api/2.1/jobs/runs/list", query={
            "job_id": int(job_id), "start_time_from": since_ms, "limit": 25}).get("runs", [])
        return [r for r in runs if r["run_id"] not in skipped
                and (r.get("state") or {}).get("life_cycle_state") != "SKIPPED"]

    while True:
        runs = started_since()
        if runs:   # the list is newest first: the first run since since_ms
            return wait_for_run(api, runs[-1]["run_id"], poll_s=poll_s, sleep=sleep, now=now, timeout_s=timeout_s)
        if now() - start > grace_s:
            break
        sleep(poll_s)
    for _ in range(3):
        while _active_runs(api, job_id):
            if now() - start > timeout_s:
                raise Error(f"job {job_id}: a run is still active after {timeout_s}s")
            sleep(poll_s)
        runs = started_since()   # Lakewatch may have started it meanwhile
        run_id = runs[-1]["run_id"] if runs else int(api.do("POST", "/api/2.1/jobs/run-now",
                                                            body={"job_id": int(job_id)})["run_id"])
        try:
            return wait_for_run(api, run_id, poll_s=poll_s, sleep=sleep, now=now, timeout_s=timeout_s)
        except Error:
            state = api.do("GET", "/api/2.1/jobs/runs/get", query={"run_id": int(run_id)}).get("state") or {}
            if state.get("life_cycle_state") != "SKIPPED":
                raise
            skipped.add(run_id)
            print(f"  job {job_id}: run {run_id} skipped (a run was active); starting it again")
    raise Error(f"job {job_id}: every run started since {since_ms} was skipped")


def ingest(api, jobs: dict[str, str], *, sleep=time.sleep, now=time.time, timeout_s: int = 3600) -> dict[str, dict]:
    """Start the ingestion of every datasource (name -> ingestion job id), then wait for all of them."""
    with ThreadPoolExecutor(max_workers=max(len(jobs), 1)) as pool:   # the starts are independent
        started = {name: pool.submit(start_ingestion, api, job_id, sleep=sleep, now=now) for name, job_id in jobs.items()}
        runs = {name: future.result() for name, future in started.items()}
    finished = {}
    for name, run_id in runs.items():
        finished[name] = wait_for_run(api, run_id, sleep=sleep, now=now, timeout_s=timeout_s)
        print(f"datasource {name}: ingestion run {run_id} finished (directory listing)")
    return finished


def schema_jobs(api, catalog: str, schema: str) -> dict[str, str]:
    """Datasource name -> ingestion job id, for the datasources of catalog.schema."""
    jobs, token = {}, None
    while True:
        query = {"catalog_name": catalog, "page_size": 100, **({"page_token": token} if token else {})}
        page = api.do("GET", "/api/2.0/lakewatch/datasources", query=query) or {}
        for ds in page.get("datasources", []):
            if ds.get("schema_name") != schema:
                continue
            full = api.do("GET", f"/api/2.0/lakewatch/datasources/{ds['datasource_id']}")
            job = ((full.get("status") or {}).get("ingestion_job") or {}).get("job_id")
            if not job:
                raise Error(f"datasource {ds['datasource_name']} has no ingestion job yet")
            jobs[ds["datasource_name"]] = job
        token = page.get("next_page_token")
        if not token:
            return jobs
