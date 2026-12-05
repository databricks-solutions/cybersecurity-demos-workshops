"""The faster deploy: backfill runs started and waited for at once, rules applied in parallel with retries."""
from socdemo import rules
from socdemo.config import DemoConfig

CFG = DemoConfig("cat", "s")
BASE = "/api/2.0/lakewatch"


class RunsApi:
    """Job runs only: runs/list (since a time, or the active ones), run-now, runs/get."""

    def __init__(self, existing=None, *, skip_first=False, appears_after=None):
        self.existing = existing or []   # runs that started after the PATCH (Lakewatch up to 2026-11)
        self.appears_after = appears_after   # (polls, run): Lakewatch lists its run only after a few polls
        self.skip_first, self.started, self.calls, self.polls = skip_first, [], [], 0

    def do(self, method, path, *, query=None, body=None):
        self.calls.append((method, path))
        if path == "/api/2.1/jobs/runs/list":
            if query.get("active_only"):
                return {"runs": []}
            self.polls += 1
            late = [self.appears_after[1]] if self.appears_after and self.polls > self.appears_after[0] else []
            return {"runs": [*self.started[::-1], *late, *self.existing]}
        if path == "/api/2.1/jobs/run-now":
            run_id = 42 + len(self.started)
            self.started.append({"run_id": run_id})
            return {"run_id": run_id}
        if path == "/api/2.1/jobs/runs/get":
            if self.skip_first and query["run_id"] == 42:
                return {"run_id": 42, "state": {"life_cycle_state": "SKIPPED"}}
            return {"run_id": query["run_id"], "state": {"life_cycle_state": "TERMINATED", "result_state": "SUCCESS"}}
        raise AssertionError(f"unexpected {method} {path}")


def _clock():
    t = [0.0]

    def sleep(s):
        t[0] += s
    return sleep, lambda: t[0]


def test_backfill_run_is_started_when_lakewatch_did_not_start_one():
    api = RunsApi()
    sleep, now = _clock()
    run = rules._start_and_wait(api, "7", since_ms=0, sleep=sleep, now=now)
    assert run["run_id"] == 42 and api.calls.count(("POST", "/api/2.1/jobs/run-now")) == 1


def test_backfill_waits_for_the_run_lakewatch_started_and_starts_no_second_one():
    api = RunsApi(existing=[{"run_id": 5}])
    sleep, now = _clock()
    run = rules._start_and_wait(api, "7", since_ms=0, sleep=sleep, now=now)
    assert run["run_id"] == 5 and ("POST", "/api/2.1/jobs/run-now") not in api.calls


def test_backfill_waits_longer_than_a_few_seconds_for_a_run_listed_late():
    """Lakewatch's run is listed only after 30 s: no second run."""
    api = RunsApi(appears_after=(6, {"run_id": 5}))
    sleep, now = _clock()
    run = rules._start_and_wait(api, "7", since_ms=0, sleep=sleep, now=now)
    assert run["run_id"] == 5 and ("POST", "/api/2.1/jobs/run-now") not in api.calls


def test_a_skipped_backfill_run_is_started_again():
    api = RunsApi(skip_first=True)
    sleep, now = _clock()
    run = rules._start_and_wait(api, "7", since_ms=0, sleep=sleep, now=now)
    assert run["run_id"] == 43 and api.calls.count(("POST", "/api/2.1/jobs/run-now")) == 2


def test_transient_errors_are_recognised():
    assert rules.transient(RuntimeError("The request could not be processed. Please try again later and ..."))
    assert rules.transient(RuntimeError("429 Too Many Requests"))
    assert not rules.transient(RuntimeError("a rule named 'x' already exists"))


def test_a_create_that_failed_but_made_the_rule_is_not_created_twice(api):
    rule = rules.render(rules.rule_files()[0], CFG, "wh", "0 30 18 * * ?")
    created = []
    real_do = api.do

    def flaky(method, path, *, query=None, body=None):
        if (method, path) == ("POST", f"{BASE}/rules") and not created:
            created.append(real_do(method, path, query=query, body=body))   # made on the server...
            raise RuntimeError("InternalError: Please try again later")       # ...but the call failed
        return real_do(method, path, query=query, body=body)

    api.do = flaky
    action = rules._apply_with_retry(api, rule, "wh", None, sleep=lambda s: None)
    assert action == "unchanged" and len(api.posts(f"{BASE}/rules")) == 1


def test_deploy_rules_retries_a_transient_failure(api):
    seen = []
    real_do = api.do

    def once_flaky(method, path, *, query=None, body=None):
        if (method, path) == ("POST", f"{BASE}/rules:validateRule") and not seen:
            seen.append(1)
            raise RuntimeError("InternalError: Please try again later")
        return real_do(method, path, query=query, body=body)

    api.do = once_flaky
    out = rules.deploy_rules(api, CFG, "wh", "0 30 18 * * ?", sleep=lambda s: None)
    assert len(out) == len(rules.rule_files()) and set(out.values()) == {"created"}


def _ghosting(api, path, name_key):
    """POST `path` fails once with a server error, then says the name is taken (a ghost); another name works."""
    real_do, ghosts = api.do, set()

    def do(method, p, *, query=None, body=None):
        if (method, p) == ("POST", path):
            name = body[name_key]
            if not ghosts:
                ghosts.add(name)
                raise RuntimeError("InternalError: Please try again later")
            if name in ghosts:
                raise RuntimeError(f"a {name_key} named '{name}' already exists in cat.s")
        return real_do(method, p, query=query, body=body)
    api.do = do
    return ghosts


def test_a_create_listed_late_is_not_taken_for_a_ghost(api):
    """The create fails with a server error but made the datasource; the listing shows it only after a
    minute. The retry's "already exists" must not create a second datasource over the same folder."""
    from socdemo import deploy
    from socdemo.lakewatch import Lakewatch
    t = [0.0]
    real_do, failed = api.do, []

    def do(method, p, *, query=None, body=None):
        if (method, p) == ("POST", f"{BASE}/datasources") and body["datasource_name"] == "demo_trivy":
            if not failed:
                failed.append(real_do(method, p, query=query, body=body))   # made on the server...
                raise RuntimeError("InternalError: Please try again later")   # ...but the call failed
            raise RuntimeError("a datasource named 'demo_trivy' already exists in cat.s")
        out = real_do(method, p, query=query, body=body)
        if (method, p) == ("GET", f"{BASE}/datasources") and t[0] < 60:   # not listed for a minute
            out = {**out, "datasources": [d for d in out.get("datasources", []) if d["datasource_name"] != "demo_trivy"]}
        return out

    def sleep(s):
        t[0] += s
    api.do = do
    import socdemo.retry
    real_sleep, socdemo.retry.time.sleep = socdemo.retry.time.sleep, sleep
    try:
        lw = Lakewatch(api, "cat", "s")
        made = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), DemoConfig("cat", "s"), "wh", "x",
                                         only=["demo_trivy"])
    finally:
        socdemo.retry.time.sleep = real_sleep
    names = [d["datasource_name"] for d in api.datasources.values()]
    assert names.count("demo_trivy") == 1 and not any(n.startswith("demo_trivy_r") for n in names)
    assert made == {} or made["demo_trivy"]["datasource_name"] == "demo_trivy"


def test_a_ghost_rule_is_created_under_a_suffixed_name(api):
    from socdemo import names
    _ghosting(api, f"{BASE}/rules", "rule_name")
    out = rules.deploy_rules(api, CFG, "wh", "0 30 18 * * ?", workers=1, sleep=lambda s: None)
    made = sorted(r["rule_name"] for r in api.rules.values())
    assert len(made) == len(rules.rule_files()) and set(out.values()) == {"created"}
    renamed = [n for n in made if names.canonical(n) != n]
    assert len(renamed) == 1 and "_r2" in renamed[0] and renamed[0].count("__") == 1
    # the next deploy finds it under its file name
    assert set(rules.deploy_rules(api, CFG, "wh", "0 30 18 * * ?", workers=1).values()) == {"unchanged"}


def test_a_ghost_datasource_is_created_under_a_suffixed_name(api, monkeypatch):
    from socdemo import deploy
    from socdemo.lakewatch import Lakewatch
    monkeypatch.setattr("socdemo.retry.time.sleep", lambda s: None)
    ghosts = _ghosting(api, f"{BASE}/datasources", "datasource_name")
    lw = Lakewatch(api, "cat", "s")
    made = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), DemoConfig("cat", "s"), "wh", "x",
                                     only=["demo_trivy"])
    (ghost,) = ghosts
    assert ghost == "demo_trivy" and made["demo_trivy"]["datasource_name"] == "demo_trivy_r2"
    assert made["demo_trivy"]["autoloader"]["raw_table"]["table_name"] == "demo_trivy_r2_raw"
    # a second deploy finds it under its file name
    again = deploy.deploy_datasources(lw, deploy.deploy_parsers(lw), DemoConfig("cat", "s"), "wh", "x",
                                      only=["demo_trivy"])
    assert again == {}
