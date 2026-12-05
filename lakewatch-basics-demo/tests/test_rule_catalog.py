"""The rule_catalog table: the demo rules as the rules API holds them (state, severity, MITRE)."""
from socdemo import rules, teardown
from socdemo.config import DemoConfig

PIVOT = "lateral_pivot_to_domain_controller__winsec"


def _api_rule(name, schema="s", **extra):
    rule = {"rule_name": name, "schema_name": schema, "severity": "Critical", "fidelity": "FIDELITY_HIGH",
            "category": "Static Signature", "description": "A pivot.", "schedule": {"enabled": True},
            "mitre": [{"taxonomy": "Enterprise", "tactic": "Lateral Movement", "technique_id": "T1021",
                       "technique": "Remote Services"}],
            "annotations": {"lw.base_rule": "lateral_pivot_to_domain_controller"}}
    rule.update(extra)
    return rule


def test_rows_from_api_rules():
    (row,) = rules.rule_catalog_rows([_api_rule(PIVOT)], {PIVOT})
    assert list(row) == ["rule", "base_rule", "source", "enabled", "severity", "fidelity", "category",
                         "tactic", "technique_id", "technique", "description"]
    assert row["base_rule"] == "lateral_pivot_to_domain_controller"
    assert row["source"] == "winsec"
    assert row["enabled"] is True
    assert row["tactic"] == ["Lateral Movement"]
    assert row["technique_id"] == ["T1021"]


def test_rows_keep_only_demo_rules():
    assert rules.rule_catalog_rows([_api_rule(PIVOT), _api_rule("other_rule")], {PIVOT})[0]["rule"] == PIVOT
    assert len(rules.rule_catalog_rows([_api_rule(PIVOT), _api_rule("other_rule")], {PIVOT})) == 1


def test_rule_without_mitre():
    rule = _api_rule("plain_rule", annotations={})
    del rule["mitre"]
    (row,) = rules.rule_catalog_rows([rule], {"plain_rule"})
    assert row["tactic"] == [] and row["base_rule"] == "plain_rule" and row["source"] == ""
    insert = rules.rule_catalog_sql([row], DemoConfig("c", "s"))[1]
    assert "CAST(array() AS ARRAY<STRING>)" in insert


def test_sql_quotes_catalog_and_escapes_text():
    (row,) = rules.rule_catalog_rows([_api_rule(PIVOT, description="it's a pivot")], {PIVOT})
    create, insert = rules.rule_catalog_sql([row], DemoConfig("my-cat", "s"))
    assert "`my-cat`.`s`.rule_catalog" in create and "`my-cat`.`s`.rule_catalog" in insert
    assert "'it''s a pivot'" in insert
    assert create.startswith("CREATE OR REPLACE TABLE") and "tactic ARRAY<STRING>" in create


def test_no_insert_without_rows():
    assert len(rules.rule_catalog_sql([], DemoConfig("c", "s"))) == 1


def test_write_rule_catalog_runs_create_then_insert(api):
    rules.deploy_rules(api, DemoConfig("cat", "s"), "wh", "0 30 18 * * ?")
    count = rules.write_rule_catalog(api, DemoConfig("cat", "s"), "wh")
    assert count == len(rules.rule_files())
    assert api.sql_calls[0].startswith("CREATE OR REPLACE TABLE")
    assert api.sql_calls[1].startswith("INSERT INTO")


def test_teardown_drops_rule_catalog(api):
    teardown.teardown(api, DemoConfig("cat", "s"), "wh", yes=True)
    assert "DROP TABLE IF EXISTS `cat`.`s`.`rule_catalog`" in api.sql_calls


def test_tactic_listed_once():
    # connection_to_known_c2_indicator__* have two Command and Control techniques.
    rule = _api_rule("c2_rule", mitre=[
        {"tactic": "Command and Control", "technique_id": "T1071", "technique": "Application Layer Protocol"},
        {"tactic": "Command and Control", "technique_id": "T1573", "technique": "Encrypted Channel"}])
    (row,) = rules.rule_catalog_rows([rule], {"c2_rule"})
    assert row["tactic"] == ["Command and Control"]
    assert row["technique_id"] == ["T1071", "T1573"]


def test_rule_catalog_failure_does_not_raise(api, capsys):
    def sql(statement, warehouse_id):
        raise RuntimeError("warehouse stopped")
    api.sql = sql
    assert rules.write_rule_catalog(api, DemoConfig("cat", "s"), "wh") == 0
    assert "rule_catalog: not written (warehouse stopped)" in capsys.readouterr().out
