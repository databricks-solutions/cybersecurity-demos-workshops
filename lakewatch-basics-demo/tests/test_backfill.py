import pytest

from socdemo import rules
from socdemo.config import DemoConfig

CFG = DemoConfig("cat", "s")
BASE = "/api/2.0/lakewatch"


def _deploy(api):
    rules.deploy_rules(api, CFG, "wh", "0 30 18 * * ?")
    for r in api.rules.values():
        r["status"] = {"job_id": "99"}


def _lookback_patches(api):
    return [(c[1], c[3]["timerange"]["extend_lookback"]) for c in api.calls
            if c[0] == "PATCH" and "timerange" in (c[3] or {})]


def test_backfill_patches_only_enabled_in_timerange_rules(api):
    _deploy(api)
    done = []
    rules.backfill(api, CFG, "wh", "0 30 18 * * ?", wait=lambda api, job, since: done.append(job))
    targets = [r for r in api.rules.values()
               if r["schedule"]["enabled"] and r["timerange"]["extend_lookback"] != "0s"]
    assert targets
    patches = _lookback_patches(api)
    assert sorted(p for p, v in patches if v == "11d") == sorted(f"{BASE}/rules/{r['rule_id']}" for r in targets)
    assert all(r["timerange"]["extend_lookback"] == "3h" for r in targets)   # restored
    assert len(done) == len(targets)


def test_backfill_restores_lookback_on_error(api):
    _deploy(api)

    def boom(api, job, since):
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError):
        rules.backfill(api, CFG, "wh", "0 30 18 * * ?", wait=boom)
    assert all(r["timerange"]["extend_lookback"] in ("3h", "0s") for r in api.rules.values())


def test_teardown_requires_yes(api, capsys):
    from socdemo import teardown
    with pytest.raises(SystemExit):
        teardown.teardown(api, CFG, "wh", yes=False)
    assert not [c for c in api.calls if c[0] == "DELETE"]


def test_lookback_follows_history_days():
    assert rules.backfill_lookback(10) == "11d"
    assert rules.backfill_lookback(30) == "31d"


def test_cli_backfill_lookback_default():
    from socdemo.cli import build_parser
    args = build_parser().parse_args(["--catalog", "c", "backfill", "--warehouse-id", "w", "--history-days", "5"])
    assert args.history_days == 5 and args.lookback is None
    args = build_parser().parse_args(["--catalog", "c", "deploy", "--warehouse-id", "w"])
    assert args.history_days == 10


def test_backfill_only_given_rules(api):
    _deploy(api)
    some = sorted(r["rule_name"] for r in api.rules.values()
                  if r["schedule"]["enabled"] and r["timerange"]["extend_lookback"] != "0s")[:2]
    ran = rules.backfill(api, CFG, "wh", "0 30 18 * * ?", wait=lambda *a: None, only=set(some))
    assert sorted(ran) == some
    assert len([p for p, v in _lookback_patches(api) if v == "11d"]) == 2


def test_deploy_backfills_only_new_rules():
    from socdemo.cli import deploy_backfill_targets
    assert deploy_backfill_targets({"a": "created", "b": "unchanged", "c": "updated"}) == {"a"}
    assert deploy_backfill_targets({"a": "unchanged"}) == set()


def test_restore_continues_after_one_failure(api):
    _deploy(api)
    targets = sorted(r["rule_id"] for r in api.rules.values()
                     if r["schedule"]["enabled"] and r["timerange"]["extend_lookback"] != "0s")
    bad = targets[0]
    real_do = api.do

    def flaky(method, path, *, query=None, body=None):
        if method == "PATCH" and path.endswith(f"/{bad}") and body["timerange"]["extend_lookback"] == "3h":
            raise RuntimeError("503")
        return real_do(method, path, query=query, body=body)

    api.do = flaky
    with pytest.raises(RuntimeError, match="socdemo rules"):
        rules.backfill(api, CFG, "wh", "0 30 18 * * ?", wait=lambda *a: None)
    assert all(api.rules[r]["timerange"]["extend_lookback"] == "3h" for r in targets[1:])


def test_wait_since_is_after_each_patch(api, monkeypatch):
    _deploy(api)
    clock = iter(range(1000, 100000))
    monkeypatch.setattr(rules.time, "time", lambda: next(clock))
    patched_at, waited = {}, []
    real_do = api.do

    def record(method, path, *, query=None, body=None):
        if method == "PATCH" and body["timerange"]["extend_lookback"] == "11d":
            patched_at[path.rsplit("/", 1)[-1]] = rules.time.time() * 1000
        return real_do(method, path, query=query, body=body)

    api.do = record
    rules.backfill(api, CFG, "wh", "0 30 18 * * ?", wait=lambda api_, job, since: waited.append(since))
    # The waits come in the order of the PATCHes; each one accepts the runs from right before its own PATCH
    # (a run that Lakewatch starts during the PATCH counts), not the runs of before.
    assert waited and len(waited) == len(patched_at)
    assert all(since <= at for since, at in zip(waited, patched_at.values()))


def test_teardown_keeps_other_parsers_in_the_schema(api):
    from socdemo import deploy, teardown
    from socdemo.lakewatch import Lakewatch
    lw = Lakewatch(api, "cat", "s")
    deploy.deploy_parsers(lw)
    lw.ensure_parser("someone_elses_parser", "description: Other\n", "Other")
    teardown.teardown(api, CFG, "wh", yes=True)
    assert [p["parser_name"] for p in api.parsers.values()] == ["someone_elses_parser"]


def test_signal_counts_matches_prefix_literally():
    seen = []
    rules.signal_counts(lambda s: seen.append(s) or [], DemoConfig("my_cat", "o'brien"))
    (statement,) = seen
    assert "LIKE" not in statement
    assert "startswith(rule_name, 'my_cat.o''brien.')" in statement


def test_teardown_drops_the_views(api):
    from socdemo import teardown
    teardown.teardown(api, CFG, "wh", yes=True)
    for view in ("signals", "win_logons", "win_account_events", "sysmon_processes"):
        assert f"DROP VIEW IF EXISTS `cat`.`s`.`{view}`" in api.sql_calls
