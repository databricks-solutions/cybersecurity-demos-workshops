"""Inject the parent directory into sys.path so tests can import the
sibling modules without needing a setup.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import json as _json

import pytest


@pytest.fixture
def small_fixture():
    """tests/data/fixture_small.json with a fingerprint for the current config."""
    import _fixture
    import config
    path = Path(__file__).parent / "data" / "fixture_small.json"
    fx = _json.loads(path.read_text())
    fx["ref_tables"] = _fixture.ref_tables()
    fx["fingerprint"] = _fixture.fingerprint(config.EXPOSURE_SCENARIO, fx["ref_tables"])
    return fx
