"""The demo layout: parsers, bundle variables, and a clone that deploys as is."""
from pathlib import Path

import yaml

from socdemo.config import DemoConfig

DEMO = Path(__file__).resolve().parents[1]


def test_every_custom_parser_has_a_folder():
    layout = yaml.safe_load((DEMO / "datasources.yaml").read_text())
    custom = {p for ds in layout["datasources"].values() for p in ds["parsers"]
              if not p.startswith("builtin:")}
    copied = {p.name for p in (DEMO / "parsers").iterdir() if (p / "parser.yaml").exists()}
    assert copied == custom


def test_volume_root():
    assert DemoConfig("c", "s").volume_root == "/Volumes/c/s/raw"


def test_every_bundle_variable_is_used():
    """A variable that no resource uses only confuses (and a lookup can fail the deploy)."""
    variables = yaml.safe_load((DEMO / "databricks.yml").read_text())["variables"]
    resources = "\n".join(p.read_text() for p in [*(DEMO / "resources").glob("*.yml"),
                                                    *(DEMO / "resources_py").glob("*.py")])
    used_by_mutator = {"genie_table_mapping"}   # genie_agent_retarget reads it by this name
    unused = [name for name in variables if name not in used_by_mutator
              and f"${{var.{name}}}" not in resources and f"{name}:" not in resources]
    assert not unused, unused


def test_bundle_needs_nothing_outside_the_repo():
    """A fresh clone can deploy: no local path dependencies; the retarget mutator comes from PyPI."""
    text = (DEMO / "pyproject.toml").read_text()
    assert "path = " not in text, "pyproject.toml has a local path source"
    assert '"source = { editable = "../' not in (DEMO / "uv.lock").read_text()
    assert "path = \"../" not in (DEMO / "uv.lock").read_text()
    assert "pydabs-genie-agent-retarget" in text
    readme = (DEMO / "README.md").read_text()
    assert "uv sync --extra dev" in readme
