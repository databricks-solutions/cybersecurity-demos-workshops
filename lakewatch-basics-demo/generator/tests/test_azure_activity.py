import json
from datetime import datetime, timezone

import _azure_activity as gen
import _scenario as s


def test_administrative_event():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_administrative(rng=gen._utils.make_rng(1), ts=ts,
                                    actor=cast.users[0],
                                    operation_name="MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE",
                                    resource_group="rg-prod")
    assert ev["category"] == "Administrative"
    assert ev["operationName"] == "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE"


def test_security_event_with_cve():
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_security(rng=gen._utils.make_rng(1), ts=ts,
                             cve_id="CVE-2025-59287",
                             resource_id="/subscriptions/x/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-prod-01")
    assert ev["category"] == "Security"
    assert "CVE-2025-59287" in ev["properties"]["message"]


def test_generate_writes_files(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    paths = gen.generate(mode="stream", t0=t0, cast=cast, target_events=200,
                         seed=1337, cve_ids=["CVE-2025-59287"])
    assert paths
    for p in paths:
        assert p.endswith(".jsonl")
        assert not p.endswith(".gz")
    with open(paths[0], "rt") as f:
        first = json.loads(f.readline())
    assert first["category"] in ("Administrative", "Policy", "Security")


def test_incident_h_azure_grants_privileged_rbac_to_bob():
    import _azure_activity as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rgs = ["rg-prod", "rg-platform"]
    events = gen._emit_incident_h(gen._utils.make_rng(16), t0, cast, rgs)
    assert events, "Incident H must emit a cloud role assignment"
    ev = events[-1][1]
    assert ev["operationName"] == "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
    p = ev["properties"]
    assert p["principalId"] == cast.bob_target.object_id
    assert p["roleName"] in ("Owner", "User Access Administrator")
    assert ev["identity"]["claims"]["preferred_username"] == cast.alice_suspect.upn
