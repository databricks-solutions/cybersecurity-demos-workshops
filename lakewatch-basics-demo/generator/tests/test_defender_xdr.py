import json
from datetime import datetime, timezone

import _defender_xdr as gen
import _scenario as s


def test_envelope_has_required_fields():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_device_logon(rng=gen._utils.make_rng(1), ts=ts,
                                 user=cast.users[0], endpoint=cast.endpoints[0],
                                 remote_ip="10.4.1.50", action_type="LogonSuccess")
    assert ev["time"].endswith("Z")
    assert ev["category"] == "AdvancedHunting-DeviceLogonEvents"
    assert "properties" in ev
    assert ev["properties"]["ActionType"] == "LogonSuccess"
    assert ev["properties"]["DeviceId"] == cast.endpoints[0].device_id_defender


def test_email_events_envelope():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_email_event(rng=gen._utils.make_rng(1), ts=ts,
                                sender="payroll@contos0.com",
                                recipient=cast.bob_target.upn,
                                subject="Urgent: Q4 Bonus Statement",
                                url="https://bit.ly/contoso-q4-bonus")
    assert ev["category"] == "AdvancedHunting-EmailEvents"
    assert ev["properties"]["SenderFromAddress"] == "payroll@contos0.com"
    assert ev["properties"]["RecipientEmailAddress"] == cast.bob_target.upn


def test_alert_info_with_cve():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_alert_info(rng=gen._utils.make_rng(1), ts=ts,
                               cve_id="CVE-2025-59287", endpoint=cast.endpoints[0],
                               alert_id="ALT-12345")
    assert ev["category"] == "AdvancedHunting-AlertInfo"
    assert "CVE-2025-59287" in ev["properties"]["Title"]


def test_generate_writes_files(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    paths = gen.generate(mode="stream", t0=t0, cast=cast, target_events=200,
                         seed=1337, cve_ids=["CVE-2025-59287"])
    assert paths
    for p in paths:
        assert p.endswith(".jsonl") or p.endswith(".json")
        assert not p.endswith(".gz")
    with open(paths[0], "rt") as f:
        first = json.loads(f.readline())
    assert "category" in first
    assert first["category"].startswith("AdvancedHunting-")


def test_incident_g_defender_mirrors_hops():
    import _defender_xdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_g(gen._utils.make_rng(15), t0, cast)
    logons = [ev for _ts, ev in events
              if ev["category"] == "AdvancedHunting-DeviceLogonEvents"]
    assert len(logons) == len(cast.lateral_path) - 1
    for i, ev in enumerate(logons):
        p = ev["properties"]
        assert p["DeviceName"] == cast.lateral_path[i + 1].fqdn
        assert p["RemoteIP"] == cast.lateral_path[i].ip
        assert p["AccountName"] == cast.alice_suspect.upn.split("@")[0]
