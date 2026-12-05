"""The Genie space file: shape rules of the Genie API and of the demo."""
import json
import re
from pathlib import Path

import yaml

from socdemo import deploy
from socdemo.config import DemoConfig

DEMO = Path(__file__).resolve().parents[1]
SPACE = json.loads((DEMO / "genie" / "soc_demo_investigation.geniespace.json").read_text())
PREFIX = "soc_demo_catalog.soc_demo."
HEX32 = re.compile(r"^[0-9a-f]{32}$")


def _parsed_tables() -> set[str]:
    layout = yaml.safe_load((DEMO / "datasources.yaml").read_text())
    out = set()
    for ds in layout["datasources"].values():
        tables = ds.get("tables") or {}
        out |= {tables.get(p, p.removeprefix("builtin:")) for p in ds["parsers"]}
    return out


def _views() -> set[str]:
    return set(re.findall(r"CREATE OR REPLACE VIEW \$\{schema\}\.(\w+)", (DEMO / "sql" / "views.sql").read_text()))


def _all_sql() -> list[str]:
    ins = SPACE["instructions"]
    out = ["".join(q["sql"]) for q in ins.get("example_question_sqls", [])]
    out += ["".join(a["content"]) for q in SPACE["benchmarks"]["questions"] for a in q["answer"]]
    return out


def test_tables_sorted_and_known():
    ids = [t["identifier"] for t in SPACE["data_sources"]["tables"]]
    assert ids == sorted(ids) and 5 <= len(ids) <= 30
    known = _parsed_tables() | _views()
    for identifier in ids:
        assert identifier.startswith(PREFIX), identifier
        assert identifier.removeprefix(PREFIX) in known, identifier


def test_every_sample_question_is_benchmarked():
    samples = [q["question"][0] for q in SPACE["config"]["sample_questions"]]
    bench = {q["question"][0] for q in SPACE["benchmarks"]["questions"]}
    assert 6 <= len(samples) <= 8
    assert set(samples) <= bench
    assert len(bench) >= len(samples) + 10


def test_benchmarks_have_no_literal_dates():
    for sql in _all_sql():
        assert not re.search(r"\d{4}-\d{2}-\d{2}", sql), sql[:120]


def test_only_placeholder_catalog():
    for sql in _all_sql():
        code = re.sub(r"'(?:[^']|'')*'", "''", sql)   # names in string literals are data (domains, IPs)
        for name in re.findall(r"(?<![:\w.])(\w+)\.(\w+)\.(\w+)\b", code):
            if name[0] not in ("soc_demo_catalog",) and not name[0].isdigit():
                assert False, f"unexpected 3-part name {'.'.join(name)} in: {sql[:100]}"


def test_ids_are_unique_hex32_and_sorted():
    questions = SPACE["config"]["sample_questions"] + SPACE["benchmarks"]["questions"]
    ins = SPACE["instructions"]
    instructions = ins.get("text_instructions", []) + ins.get("example_question_sqls", []) + ins.get("sql_functions", [])
    for group in (questions, instructions):
        ids = [x["id"] for x in group]
        assert len(ids) == len(set(ids)) and all(HEX32.match(i) for i in ids)
    for key in ("example_question_sqls", "sql_functions"):
        ids = [x["id"] for x in ins.get(key, [])]
        assert ids == sorted(ids), key
    assert [q["id"] for q in SPACE["benchmarks"]["questions"]] == sorted(q["id"] for q in SPACE["benchmarks"]["questions"])
    assert len(ins["text_instructions"]) == 1


def test_views_sql_quotes_and_fills_placeholders():
    statements = deploy.views_sql(DemoConfig("my-catalog", "s"))
    assert len(statements) == len(_views()) >= 4
    for statement in statements:
        assert "${" not in statement
        assert "`my-catalog`.`s`." in statement
    signals = next(s for s in statements if ".signals" in s.split("AS", 1)[0])
    assert "`my-catalog`.`__lakewatch`.`signals`" in signals and "'my-catalog.s.'" in signals
    events = next(s for s in statements if ".lakewatch_events" in s.split("AS", 1)[0])
    assert "`my-catalog`.`__lakewatch`.`system_events`" in events and "'my-catalog.s.'" in events
    assert "resource_name IN" not in events   # datasource names repeat across schemas: ids only


def test_space_file_is_built_from_the_script():
    import subprocess, sys
    run = subprocess.run([sys.executable, str(DEMO / "genie" / "build_space.py"), "--check"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


def test_retarget_to_a_hyphenated_catalog_quotes_the_sql():
    import genie_agent_retarget as gar
    space, _ = gar.retarget_space(SPACE, gar.parse_rules({"soc_demo_catalog.soc_demo": "my-cat.soc_demo"}))
    sqls = ["".join(q["sql"]) for q in space["instructions"]["example_question_sqls"]]
    sqls += ["".join(a["content"]) for q in space["benchmarks"]["questions"] for a in q["answer"]]
    for sql in filter(None, sqls):
        assert not re.search(r"(?<!`)my-cat\.", sql), sql[:120]
        assert "`my-cat`.`soc_demo`." in sql, sql[:120]


def test_questions_do_not_use_a_24_hour_window():
    """The planted incidents are about a day old for most of the day: a 24-hour window misses them."""
    texts = [q["question"][0] for q in SPACE["config"]["sample_questions"] + SPACE["benchmarks"]["questions"]]
    assert not [t for t in texts if "24 hours" in t]
    assert "INTERVAL 24 HOURS" not in "".join(_all_sql())
