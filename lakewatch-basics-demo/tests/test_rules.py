from pathlib import Path

import yaml

from socdemo import rules
from socdemo.config import DemoConfig

DEMO = Path(__file__).resolve().parents[1]
BASE = "/api/2.0/lakewatch"


def test_demo_rules_use_schema_placeholder():
    files = sorted((DEMO / "rules").glob("*.yaml"))
    assert len(files) > 80
    for f in files:
        text = f.read_text()
        assert "schema_name: '{{schema}}'" in text, f.name
        assert "demo_v2" not in text and "beta_sources" not in text, f.name
        assert "compute_mode" not in text, f.name
        assert "{{catalog}}.{{schema}}." not in text, f"{f.name}: unquoted catalog/schema"


def test_render_rule():
    path = sorted((DEMO / "rules").glob("*.yaml"))[0]
    rule = rules.render(path, DemoConfig("c", "s"), "wh", "0 0 1 * * ?")
    assert (rule["catalog_name"], rule["schema_name"]) == ("c", "s")
    assert rule["batch"]["warehouse_id"] == "wh"
    assert rule["schedule"]["cron_expression"] == "0 0 1 * * ?"
    assert "`c`.`s`." in rule["batch"]["sql"]["query"] and "{{" not in str(rule)


def test_deploy_rules_twice_is_noop(api):
    path = sorted((DEMO / "rules").glob("*.yaml"))[0]
    rule = rules.render(path, DemoConfig("cat", "s"), "wh", "0 30 18 * * ?")
    assert rules.apply(api, rule, "wh") == "created"
    assert rules.apply(api, rule, "wh") == "unchanged"
    assert not [c for c in api.calls if c[0] == "PATCH"]
    changed = {**rule, "severity": "Low"}
    assert rules.apply(api, changed, "wh") == "updated"


def test_render_quotes_hyphenated_catalog():
    path = sorted((DEMO / "rules").glob("*.yaml"))[0]
    query = rules.render(path, DemoConfig("my-catalog", "s"), "wh", "0 0 1 * * ?")["batch"]["sql"]["query"]
    assert "`my-catalog`.`s`." in query and " my-catalog." not in query


def test_deploy_rules_continues_after_a_failure(api):
    import pytest
    first = sorted((DEMO / "rules").glob("*.yaml"))[0].stem
    real_do = api.do

    def failing(method, path, *, query=None, body=None):
        if path.endswith("rules:validateRule") and body["rule"]["rule_name"] == first:
            raise RuntimeError("TABLE_OR_VIEW_NOT_FOUND")
        return real_do(method, path, query=query, body=body)

    api.do = failing
    with pytest.raises(RuntimeError, match=first):
        rules.deploy_rules(api, DemoConfig("cat", "s"), "wh", "0 30 18 * * ?")
    assert len(api.rules) == len(list((DEMO / "rules").glob("*.yaml"))) - 1


def test_rule_files_are_valid_yaml():
    for f in sorted((DEMO / "rules").glob("*.yaml")):
        rule = yaml.safe_load(f.read_text())
        assert rule["catalog_name"] == "{{catalog}}" and rule["schema_name"] == "{{schema}}", f.name
        assert rule["annotations"]["lw.source_table"].startswith("{{schema}}."), f.name


def test_rule_text_is_english():
    """Rule descriptions, summaries and runbooks in English (one rule came in Japanese)."""
    import re
    for f in sorted((DEMO / "rules").glob("*.yaml")):
        assert not re.search(r"[　-鿿가-힯＀-￯]", f.read_text()), f.name
