"""Each hunt notebook has the agreed shape (tools/run_hunts.py runs them against a workspace)."""
import re
from pathlib import Path

import pytest

HUNTS = sorted((Path(__file__).resolve().parents[1] / "hunts").glob("*.sql"))
INCIDENTS = {"A", "C", "E", "F", "G", "H", "I", "J", "K", "L", "M"}
SEP = "-- COMMAND ----------"


def cells(path: Path) -> list[str]:
    return [c.strip() for c in path.read_text().split(SEP)]


def test_one_hunt_per_incident():
    assert {p.name.split("_")[0] for p in HUNTS} == INCIDENTS


@pytest.mark.parametrize("path", HUNTS, ids=lambda p: p.stem)
def test_hunt_shape(path):
    text = path.read_text()
    assert text.startswith("-- Databricks notebook source\n")
    parts = cells(path)
    first = parts[0]
    # The notebook creates its widgets: named parameters (:catalog, :schema) bind to widgets of the same name.
    assert "-- MAGIC %python" in parts[1] and 'dbutils.widgets.text("catalog"' in parts[1] \
        and 'dbutils.widgets.text("schema"' in parts[1], "second cell must create the widgets"
    assert "-- MAGIC %md" in first and "Hypothesis" in first and "Expected result" in first
    queries = [c for c in parts if c and "-- MAGIC" not in c]
    assert 3 <= len(queries) <= 6, len(queries)
    # Backquoted, so that a catalog such as my-catalog works.
    assert all("IDENTIFIER('`' || :catalog || '`." in q for q in queries)
    assert "IDENTIFIER(:catalog" not in text
    assert "-- EXPECT:" in queries[-1]
    assert not re.search(r"\d{4}-\d{2}-\d{2}", text), "no literal dates"
    assert "|>" in text
    assert "IN_TIMERANGE" not in text, "notebooks run outside the Query page"
