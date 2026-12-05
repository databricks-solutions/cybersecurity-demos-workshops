"""Job parameters reach the generator, and the defaults run offline."""
from datetime import datetime, timezone
from pathlib import Path

import config


def test_apply_params_sets_config(monkeypatch, tmp_path):
    import _params
    for name in ("VOLUME_BASE", "EVENTS_PER_DAY_TARGET", "SEED_HISTORY_DAYS"):
        monkeypatch.setattr(config, name, getattr(config, name))
    _params.apply_params({"catalog": "c", "schema": "s", "volume": "v",
                          "events_per_day": "1000", "history_days": "2"})
    assert config.VOLUME_BASE == "/Volumes/c/s/v"
    assert config.EVENTS_PER_DAY_TARGET == 1000
    assert config.SEED_HISTORY_DAYS == 2


def test_generators_read_volume_at_call_time(monkeypatch, tmp_path):
    import _scenario
    import _trivy
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    paths = _trivy.generate(mode="stream", t0=datetime(2026, 11, 9, tzinfo=timezone.utc),
                            cast=_scenario.build_cast(seed=1337), seed=1337)
    assert paths and all(Path(p).is_relative_to(tmp_path) for p in paths)


def test_offline_defaults():
    assert config.CVE_DYNAMIC is False
    assert config.VOLUME_BASE == "/Volumes/main/soc_demo/raw"
    assert (config.REF_CATALOG, config.REF_SCHEMA) == ("reference", "vulnerability")


def test_fixture_not_stale():
    import _defender_tvm
    _defender_tvm.preflight()


def test_encoded_powershell_is_detectable():
    """Incident A's encoded PowerShell matches the encoded_powershell rule (20+ base64 characters)."""
    import base64
    import re

    import _crowdstrike_fdr
    import _defender_xdr
    import _windows_events_xml
    rule = re.compile(r"(?i)(-EncodedCommand\s+[A-Za-z0-9+/=]{20,}|\s-e(nc)?\s+[A-Za-z0-9+/=]{20,})")
    for module in (_crowdstrike_fdr, _defender_xdr, _windows_events_xml):
        text = Path(module.__file__).read_text()
        assert "JABjAGwAaQ..." not in text and "SQBFAFgA..." not in text, module.__name__
    assert rule.search(config.ENCODED_PS_COMMAND_LINE)
    assert rule.search(config.FOOTHOLD_PS_COMMAND_LINE)
    assert "IEX" in base64.b64decode(config.FOOTHOLD_PS_COMMAND_LINE.split()[-1]).decode("utf-16-le")
    payload = config.ENCODED_PS_COMMAND_LINE.split()[-1]
    assert "c2.example.bad" in base64.b64decode(payload).decode("utf-16-le")
