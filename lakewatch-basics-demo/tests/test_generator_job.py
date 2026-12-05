"""resources/generator.job.yml: the fan-out tasks are written by tools/gen_generator_job.py."""
import importlib.util
from pathlib import Path

import yaml

DEMO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gen_generator_job", DEMO / "tools" / "gen_generator_job.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


def _tasks():
    job = yaml.safe_load(gen.JOB_FILE.read_text())["resources"]["jobs"]["soc_demo_generator"]
    return {t["task_key"]: t for t in job["tasks"]}


def test_job_file_is_up_to_date():
    text = gen.JOB_FILE.read_text()
    assert gen.updated(text) == text, "run `python tools/gen_generator_job.py`"


def test_finalize_waits_for_every_generator_task():
    tasks = _tasks()
    generators = {k for k, t in tasks.items() if (t.get("notebook_task") or {}).get("notebook_path", "").endswith("gen_all.py")}
    assert generators == set(gen.task_keys())
    assert {d["task_key"] for d in tasks["finalize"]["depends_on"]} == generators


def test_every_shard_of_every_source_has_a_task():
    shards: dict[str, set[int]] = {}
    for task in _tasks().values():
        params = (task.get("notebook_task") or {}).get("base_parameters") or {}
        if "shards" in params:
            n = int(params["shards"])
            got = shards.setdefault(params["sources"], set())
            got.add(int(params["shard"]))
            assert all(0 <= s < n for s in got)
    for sources, n in gen.FANOUT.values():
        assert shards[sources] == set(range(n)), sources
