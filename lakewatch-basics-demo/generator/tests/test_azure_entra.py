import json
from datetime import datetime, timezone

import _azure_entra as gen
import _scenario as s


def test_signin_log_envelope():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_signin(rng=gen._utils.make_rng(1), ts=ts,
                          user=cast.users[0],
                          ip="10.4.1.50", city="New York", country="US")
    assert ev["category"] == "SignInLogs"
    assert ev["operationName"] == "Sign-in activity"
    assert ev["properties"]["userPrincipalName"] == cast.users[0].upn


def test_suspicious_signin_marks_high_risk():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_signin(rng=gen._utils.make_rng(1), ts=ts,
                          user=cast.alice_suspect,
                          ip="185.220.101.42", city="Berlin", country="DE",
                          risk_level="high")
    assert ev["properties"]["riskLevelDuringSignIn"] == "high"
    assert ev["properties"]["location"]["countryOrRegion"] == "DE"


def test_signin_populates_geocoordinates():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_signin(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                          ip="10.4.1.50", city="London", country="GB",
                          lat=51.5074, long=-0.1278)
    coords = ev["properties"]["location"]["geoCoordinates"]
    assert coords["latitude"] == 51.5074
    assert coords["longitude"] == -0.1278


def test_audit_log_password_reset():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_audit(rng=gen._utils.make_rng(1), ts=ts,
                         actor=cast.admin_users[0],
                         target_user=cast.alice_suspect,
                         activity="Reset user password")
    assert ev["category"] == "AuditLogs"
    assert ev["properties"]["activityDisplayName"] == "Reset user password"


def test_generate_writes_files(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    paths = gen.generate(mode="stream", t0=t0, cast=cast, target_events=200, seed=1337)
    assert paths
    for p in paths:
        assert p.endswith(".jsonl")
        assert not p.endswith(".gz")
    with open(paths[0], "rt") as f:
        first = json.loads(f.readline())
    assert first["category"] in ("SignInLogs", "NonInteractiveUserSignInLogs",
                                   "ServicePrincipalSignInLogs", "AuditLogs")


def _mod_props(target_resource):
    """displayName -> json-unwrapped newValue, mirroring how the preset reads it."""
    import json
    out = {}
    for mp in target_resource.get("modifiedProperties", []):
        nv = mp.get("newValue")
        out[mp["displayName"]] = json.loads(nv) if nv is not None else None
    return out


def test_group_audit_matches_aad_preset_shape():
    import _azure_entra as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(1)

    g = gen.make_group_audit(rng, ts, actor=cast.admin_users[0], member=cast.bob_target,
                             group_name="Helpdesk", group_id=s.GROUP_IDS["Helpdesk"])
    assert g["category"] == "AuditLogs"
    assert g["properties"]["activityDisplayName"] == "Add member to group"
    # actor.user.name comes from InitiatedBy.user.userPrincipalName.
    assert g["properties"]["initiatedBy"]["user"]["userPrincipalName"] == cast.admin_users[0].upn
    trs = g["properties"]["targetResources"]
    # group.name comes from the Group target's Group.DisplayName modifiedProperty,
    # JSON-stringified so parse_json(newValue) unwraps it to the raw group name.
    group_tr = next(tr for tr in trs if tr["type"] == "Group")
    assert _mod_props(group_tr)["Group.DisplayName"] == "Helpdesk"
    # user.name (the member) comes from the User target's userPrincipalName.
    user_tr = next(tr for tr in trs if tr["type"] == "User")
    assert user_tr["userPrincipalName"] == cast.bob_target.upn


def test_role_audit_matches_aad_preset_shape():
    import _azure_entra as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(1)

    r = gen.make_role_audit(rng, ts, actor=cast.alice_suspect, principal=cast.bob_target,
                            role_name="Global Administrator",
                            role_id=s.DIRECTORY_ROLE_IDS["Global Administrator"])
    assert r["properties"]["activityDisplayName"] == "Add member to role"
    assert r["properties"]["category"] == "RoleManagement"
    assert r["properties"]["initiatedBy"]["user"]["userPrincipalName"] == cast.alice_suspect.upn
    # Real AAD role assignments carry the role in the principal's
    # Role.DisplayName modifiedProperty; there is no separate "Role" target.
    principal_tr = next(tr for tr in r["properties"]["targetResources"]
                        if tr["type"] == "User")
    assert principal_tr["userPrincipalName"] == cast.bob_target.upn
    assert _mod_props(principal_tr)["Role.DisplayName"] == "Global Administrator"


def test_incident_h_entra_builds_path_and_escalation():
    import _azure_entra as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_h(gen._utils.make_rng(11), t0, cast)
    activities = [ev["properties"]["activityDisplayName"] for _ts, ev in events]
    # Hierarchy emitted twice (history + recent window): nesting edges show up
    # at least 2x len(GROUP_NESTING).
    assert activities.count("Add member to group") >= 2 * len(s.GROUP_NESTING)
    assert "Add member to role" in activities
    # The Global Administrator escalation: role name carried in the principal's
    # Role.DisplayName modifiedProperty (real AAD shape, what the preset reads).
    esc = [ev for _ts, ev in events
           if ev["properties"]["activityDisplayName"] == "Add member to role"
           and any(_mod_props(tr).get("Role.DisplayName") == "Global Administrator"
                   for tr in ev["properties"]["targetResources"])]
    assert esc, "expected a Global Administrator role assignment"
    initiator = esc[-1]["properties"]["initiatedBy"]["user"]["userPrincipalName"]
    assert initiator == cast.alice_suspect.upn


def test_incident_h_entra_hierarchy_in_recent_stream_window():
    """The full transitive path must also appear inside a 24h stream window."""
    import _azure_entra as gen
    import _scenario as s
    import config
    from datetime import datetime, timezone, timedelta
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_h(gen._utils.make_rng(11), t0, cast)
    window_start = t0 - timedelta(hours=config.STREAM_WINDOW_HOURS)
    esc = s.incident_anchor("H", t0)

    in_window = [(ts, ev) for ts, ev in events if window_start <= ts <= t0]
    activities = [ev["properties"]["activityDisplayName"] for _ts, ev in in_window]
    # Both nesting edges AND the role assignments present within the 24h window.
    assert activities.count("Add member to group") >= len(s.GROUP_NESTING)
    assert activities.count("Add member to role") >= len(s.ROLE_ASSIGNMENTS)
    # The standing-hierarchy rebuild precedes the escalation at T0-3h.
    hierarchy_ts = [ts for ts, ev in in_window if ts < esc]
    assert hierarchy_ts, "recent-window hierarchy must precede the escalation"


def test_signin_failure_sets_error_code():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_signin(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                         ip="45.66.35.20", city="Amsterdam", country="NL",
                         error_code=50126)
    assert ev["properties"]["status"]["errorCode"] == 50126
    assert ev["resultType"] == "50126"
    assert ev["resultSignature"] == "FAILURE"


def test_signin_success_default_error_code_zero():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_signin(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                         ip="10.4.1.50", city="New York", country="US")
    assert ev["properties"]["status"]["errorCode"] == 0
    assert ev["resultSignature"] == "SUCCESS"


def test_incident_l_bruteforce_then_success():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_l_bruteforce(gen._utils.make_rng(41), t0, cast)
    # All attempts from one user and one source IP.
    upns = {ev["properties"]["userPrincipalName"] for _ts, ev in events}
    ips = {ev["properties"]["ipAddress"] for _ts, ev in events}
    assert len(upns) == 1
    assert len(ips) == 1
    # Ordered: 5+ failures, then exactly one success as the final event.
    events_sorted = sorted(events, key=lambda te: te[0])
    codes = [ev["properties"]["status"]["errorCode"] for _ts, ev in events_sorted]
    assert codes.count(0) == 1
    assert codes[-1] == 0
    assert sum(1 for c in codes[:-1] if c != 0) >= 5
    # The success lands within 30 minutes of the first failure.
    span = events_sorted[-1][0] - events_sorted[0][0]
    assert span.total_seconds() <= 30 * 60


def test_incident_m_mfa_disabled_victim_and_controls():
    from collections import defaultdict
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_m_mfa_disabled(gen._utils.make_rng(51), t0, cast)
    by_user = defaultdict(list)
    for ts, ev in events:
        tr = ev["properties"]["targetResources"][0]
        by_user[tr["userPrincipalName"]].append((ts, ev["properties"]["activityDisplayName"]))
    # Victim: a disable, and no re-enable afterwards.
    victim = cast.users[s.MFA_VICTIM_INDEX].upn
    victim_acts = [a for _ts, a in sorted(by_user[victim])]
    assert s.MFA_DISABLE_ACTIVITY in victim_acts
    assert s.MFA_ENABLE_ACTIVITY not in victim_acts
    # Controls: a disable followed by a re-enable (true negatives).
    for idx in s.MFA_CONTROL_INDICES:
        ctrl = cast.users[idx].upn
        acts = [a for _ts, a in sorted(by_user[ctrl])]
        assert acts[0] == s.MFA_DISABLE_ACTIVITY
        assert s.MFA_ENABLE_ACTIVITY in acts


def test_incident_k_impossible_travel_multi_country():
    from collections import defaultdict
    cast = s.build_cast(seed=1337)
    window_start = datetime(2026, 4, 13, 12, 0, 0, tzinfo=timezone.utc)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_k_impossible_travel(gen._utils.make_rng(31),
                                                    window_start, t0, cast)
    by_user = defaultdict(list)
    for _ts, ev in events:
        by_user[ev["properties"]["userPrincipalName"]].append(ev)
    assert len(by_user) >= 3
    # Every leg must draw from the pinned, geo-verified pool — no random IPs whose
    # real MaxMind location would contradict the labeled city.
    pinned_ips = {loc[4] for loc in gen._TRAVEL_HOME_US + gen._TRAVEL_ABROAD}
    for _upn, evs in by_user.items():
        countries = {e["properties"]["location"]["countryOrRegion"] for e in evs}
        assert len(countries) >= 2                     # multiple countries per user
        for e in evs:
            assert e["properties"]["ipAddress"] in pinned_ips
            c = e["properties"]["location"]["geoCoordinates"]
            assert not (c["latitude"] == 0.0 and c["longitude"] == 0.0)


def test_signin_has_authentication_requirement_and_details():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(1)
    inter = gen.make_signin(rng, ts, cast.users[0], ip="10.4.1.50", city="New York", country="US")
    nonint = gen.make_signin(rng, ts, cast.users[0], ip="10.4.1.50", city="New York", country="US",
                             is_non_interactive=True, app="Microsoft Graph")
    assert inter["properties"]["authenticationRequirement"] == "multiFactorAuthentication"
    assert nonint["properties"]["authenticationRequirement"] == "singleFactorAuthentication"
    assert inter["properties"]["authenticationDetails"]
    legacy = gen.make_signin(rng, ts, cast.users[0], ip="10.4.1.50", city="New York", country="US",
                             client_app="IMAP4")
    assert legacy["properties"]["clientAppUsed"] == "IMAP4"
    assert legacy["properties"]["authenticationRequirement"] == "singleFactorAuthentication"


def test_background_has_some_legacy_auth_signins():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(3)
    apps = [gen._make_random_background(rng, ts, cast)[1]["properties"].get("clientAppUsed") for _ in range(4000)]
    legacy = [a for a in apps if a and a in gen.LEGACY_CLIENT_APPS]
    assert 5 <= len(legacy) <= 100
