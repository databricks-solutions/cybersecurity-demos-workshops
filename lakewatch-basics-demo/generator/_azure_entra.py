"""Azure Entra (formerly Azure AD) emission module.

Generates SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs,
and AuditLogs categories — all multiplexed via the `category` field on the
shared Azure Monitor diagnostic-settings envelope.

Sample shapes mirror vendor-samples/azure/aad_*_logs/samples.json.
"""
from __future__ import annotations

import math
import os
import uuid
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

import _scenario as _s
import _temporal
import _utils
import config


def _envelope(ts: datetime, category: str, operation_name: str,
               properties: dict, result_type="0", result_signature="SUCCESS",
               level="4", caller_ip="10.4.1.50", identity=""):
    return {
        "time": _utils.iso8601(ts),
        "resourceId": f"/tenants/{config.TENANT_ID}/providers/Microsoft.aadiam",
        "operationName": operation_name,
        "operationVersion": "1.0",
        "category": category,
        "tenantId": config.TENANT_ID,
        "resultType": result_type,
        "resultSignature": result_signature,
        "durationMs": 0,
        "callerIpAddress": caller_ip,
        "correlationId": str(uuid.uuid4()),
        "identity": identity,
        "level": level,
        "properties": properties,
    }


# Common Entra sign-in failure error codes (properties.status.errorCode).
_SIGNIN_FAILURE_REASONS = {
    50126: "Error validating credentials due to invalid username or password.",
    50053: "Account is locked; the user tried to sign in too many times with an incorrect user ID or password.",
    50055: "The password is expired.",
}


# Legacy-authentication clients: basic auth, so no MFA (clientAppUsed values of the sign-in log).
LEGACY_CLIENT_APPS = ("IMAP4", "POP3", "Exchange ActiveSync", "Authenticated SMTP", "Other clients")
# Share of background sign-ins that use a legacy-authentication client.
LEGACY_AUTH_PROB = 0.005


def _authentication(ts, client_app, is_non_interactive, is_service_principal, error_code):
    """(authenticationRequirement, authenticationDetails) of a sign-in."""
    when = _utils.iso8601(ts)
    password = {"authenticationStepDateTime": when, "authenticationMethod": "Password",
                "authenticationMethodDetail": "Password in the cloud", "succeeded": error_code == 0,
                "authenticationStepResultDetail": "Correct password" if error_code == 0 else "Invalid username or password",
                "authenticationStepRequirement": "Primary authentication"}
    if is_service_principal:
        return "singleFactorAuthentication", [{
            "authenticationStepDateTime": when, "authenticationMethod": "Client secret",
            "succeeded": error_code == 0, "authenticationStepRequirement": "Primary authentication"}]
    if client_app in LEGACY_CLIENT_APPS:
        return "singleFactorAuthentication", [password]
    if is_non_interactive:
        return "singleFactorAuthentication", [{
            "authenticationStepDateTime": when, "authenticationMethod": "Previously satisfied",
            "succeeded": error_code == 0,
            "authenticationStepResultDetail": "MFA requirement satisfied by claim in the token",
            "authenticationStepRequirement": "Primary authentication"}]
    details = [password]
    if error_code == 0:
        details.append({"authenticationStepDateTime": when, "authenticationMethod": "Mobile app notification",
                        "authenticationMethodDetail": "Microsoft Authenticator", "succeeded": True,
                        "authenticationStepResultDetail": "MFA successfully completed",
                        "authenticationStepRequirement": "Multifactor authentication"})
    return "multiFactorAuthentication", details


def make_signin(rng, ts, user, ip, city, country, lat=0.0, long=0.0, risk_level="none",
                 app="Azure Portal", is_non_interactive=False, is_service_principal=False,
                 error_code=0, client_app="Browser"):
    category = "SignInLogs"
    if is_non_interactive:
        category = "NonInteractiveUserSignInLogs"
    elif is_service_principal:
        category = "ServicePrincipalSignInLogs"
    correlation = str(uuid.uuid4())
    auth_requirement, auth_details = _authentication(ts, client_app, is_non_interactive,
                                                     is_service_principal, error_code)
    if error_code == 0:
        signin_status = {"errorCode": 0,
                         "additionalDetails": "MFA requirement satisfied by claim in the token"}
        result_signature = "SUCCESS"
    else:
        signin_status = {"errorCode": error_code,
                         "failureReason": _SIGNIN_FAILURE_REASONS.get(error_code, "Sign-in failed."),
                         "additionalDetails": "None"}
        result_signature = "FAILURE"
    props = {
        "id": str(uuid.uuid4()),
        "createdDateTime": _utils.iso8601(ts),
        "userDisplayName": user.display_name,
        "userPrincipalName": user.upn,
        "userId": user.object_id,
        "appId": str(uuid.uuid4()),
        "appDisplayName": app,
        "ipAddress": ip,
        "ipAddressFromResourceProvider": "",
        "status": signin_status,
        "clientAppUsed": client_app,
        "authenticationRequirement": auth_requirement,
        "authenticationDetails": auth_details,
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "deviceDetail": {
            "deviceId": "",
            "operatingSystem": "Windows10",
            "browser": "Chrome 146.0.0",
            "isCompliant": False,
            "isManaged": False,
        },
        "location": {
            "city": city,
            "state": "",
            "countryOrRegion": country,
            "geoCoordinates": {"latitude": lat, "longitude": long},
        },
        "correlationId": correlation,
        "conditionalAccessStatus": "notApplied",
        "isInteractive": not is_non_interactive,
        "tokenIssuerType": "AzureAD",
        "riskDetail": "none" if risk_level == "none" else "investigationsThreatIntelligence",
        "riskLevelAggregated": risk_level,
        "riskLevelDuringSignIn": risk_level,
        "riskState": "atRisk" if risk_level in ("high", "medium") else "none",
        "riskEventTypes": [],
        "resourceDisplayName": app,
        "originalRequestId": str(uuid.uuid4()),
        "clientCredentialType": "none",
        "processingTimeInMilliseconds": rng.randrange(50, 500),
    }
    return _envelope(ts, category, "Sign-in activity", props,
                      result_type=str(error_code), result_signature=result_signature,
                      caller_ip=ip, identity=user.upn.split("@")[0])


def make_audit(rng, ts, actor, target_user, activity="Update user"):
    target_resources = [{
        "id": target_user.object_id,
        "displayName": target_user.display_name,
        "type": "User",
        "userPrincipalName": target_user.upn,
        "modifiedProperties": [],
    }]
    props = {
        "id": str(uuid.uuid4()),
        "category": "UserManagement",
        "correlationId": str(uuid.uuid4()),
        "result": "success",
        "resultReason": "",
        "activityDisplayName": activity,
        "activityDateTime": _utils.iso8601(ts),
        "loggedByService": "Core Directory",
        "operationType": "Update",
        "initiatedBy": {
            "user": {
                "id": actor.object_id,
                "displayName": actor.display_name,
                "userPrincipalName": actor.upn,
            }
        },
        "targetResources": target_resources,
        "additionalDetails": [],
    }
    return _envelope(ts, "AuditLogs", activity, props,
                      identity=actor.upn.split("@")[0])


# ─── Real Azure AD / Entra AuditLogs helpers ────────────────────────────────
#
# The DASL AAD-audit preset (and the public Microsoft Sentinel parsers it
# mirrors, e.g. Threat_Essentials_UserAssignedPrivilegedRole /
# UseraddedtoPrivilgedGroups) read the audit record like this:
#
#   InitiatedBy.user.userPrincipalName        -> actor.user.name
#   mv-expand targetResources
#   mv-expand targetResources.modifiedProperties
#     where displayName == "Group.DisplayName"  -> group.name  (newValue, JSON-stringified)
#     where displayName == "Role.DisplayName"   -> role        (newValue, JSON-stringified)
#   targetResources.userPrincipalName          -> user.name    (the member/principal)
#
# Crucially `oldValue`/`newValue` are JSON-*stringified* scalars: a string
# value is double-quoted ("\"Helpdesk\""), matching real AAD logs, so the
# preset's parse_json(tostring(newValue)) unwraps it back to the raw value.


def _mod_prop(display_name, new_value, old_value=None):
    """A single modifiedProperties entry. Values are JSON-stringified, matching
    the real AAD AuditLogs convention (a string scalar comes out double-quoted)."""
    import json as _json
    return {
        "displayName": display_name,
        "oldValue": _json.dumps(old_value) if old_value is not None else None,
        "newValue": _json.dumps(new_value) if new_value is not None else None,
    }


def _initiated_by_user(actor, caller_ip="10.4.1.50"):
    """The real AAD InitiatedBy.user shape (displayName, UPN, ipAddress, roles, id)."""
    return {"user": {"id": actor.object_id,
                     "displayName": actor.display_name,
                     "userPrincipalName": actor.upn,
                     "ipAddress": caller_ip,
                     "roles": []}}


def make_group_audit(rng, ts, actor, member, group_name, group_id,
                     activity="Add member to group"):
    """Entra AuditLogs: group membership change (member added to group).

    Matches the real AAD AuditLogs shape: the group target resource carries the
    group name in a ``Group.DisplayName`` modifiedProperty (the preset reads
    ``group.name`` from there), and the member target resource carries
    ``userPrincipalName`` (the preset reads ``user.name`` from there).
    """
    target_resources = [
        {"id": group_id, "displayName": group_name, "type": "Group",
         "administrativeUnits": [],
         "modifiedProperties": [
             _mod_prop("Group.DisplayName", group_name),
             _mod_prop("Group.ObjectID", group_id),
             _mod_prop("Group.WellKnownObjectName", group_name)]},
        {"id": member.object_id, "displayName": member.display_name, "type": "User",
         "userPrincipalName": member.upn, "administrativeUnits": [],
         "modifiedProperties": []},
    ]
    props = {
        "id": str(uuid.uuid4()),
        "category": "GroupManagement",
        "correlationId": str(uuid.uuid4()),
        "result": "success",
        "resultReason": "",
        "activityDisplayName": activity,
        "activityDateTime": _utils.iso8601(ts),
        "loggedByService": "Core Directory",
        "operationType": "Add",
        "initiatedBy": _initiated_by_user(actor),
        "targetResources": target_resources,
        "additionalDetails": [],
    }
    return _envelope(ts, "AuditLogs", activity, props, identity=actor.upn.split("@")[0])


def make_nested_group_audit(rng, ts, actor, child_group, child_id, parent_group, parent_id):
    """Entra AuditLogs: a group added as a member of another group (nesting).

    Same ``Add member to group`` shape as :func:`make_group_audit`, except the
    *member* target resource is itself a Group (the child). The parent group
    name lands in ``group.name`` (via ``Group.DisplayName``); the child group is
    the member target resource.
    """
    target_resources = [
        {"id": parent_id, "displayName": parent_group, "type": "Group",
         "administrativeUnits": [],
         "modifiedProperties": [
             _mod_prop("Group.DisplayName", parent_group),
             _mod_prop("Group.ObjectID", parent_id),
             _mod_prop("Group.WellKnownObjectName", parent_group)]},
        {"id": child_id, "displayName": child_group, "type": "Group",
         "administrativeUnits": [], "modifiedProperties": []},
    ]
    props = {
        "id": str(uuid.uuid4()),
        "category": "GroupManagement",
        "correlationId": str(uuid.uuid4()),
        "result": "success",
        "resultReason": "",
        "activityDisplayName": "Add member to group",
        "activityDateTime": _utils.iso8601(ts),
        "loggedByService": "Core Directory",
        "operationType": "Add",
        "initiatedBy": _initiated_by_user(actor),
        "targetResources": target_resources,
        "additionalDetails": [{"key": "TargetType", "value": "Group"}],
    }
    return _envelope(ts, "AuditLogs", "Add member to group", props,
                     identity=actor.upn.split("@")[0])


def make_role_audit(rng, ts, actor, principal, role_name, role_id,
                    activity="Add member to role"):
    """Entra AuditLogs: directory role assignment (principal -> role).

    Matches the real AAD ``RoleManagement`` shape: the principal target resource
    carries ``userPrincipalName`` (preset reads ``user.name``) and a
    ``Role.DisplayName`` modifiedProperty holding the role name (the preset reads
    the role assignment from there). ``Role.TemplateId`` carries the role GUID.
    """
    target_resources = [
        {"id": principal.object_id, "displayName": principal.display_name, "type": "User",
         "userPrincipalName": principal.upn, "administrativeUnits": [],
         "modifiedProperties": [
             _mod_prop("Role.DisplayName", role_name),
             _mod_prop("Role.TemplateId", role_id),
             _mod_prop("Role.WellKnownObjectName", role_name)]},
    ]
    props = {
        "id": str(uuid.uuid4()),
        "category": "RoleManagement",
        "correlationId": str(uuid.uuid4()),
        "result": "success",
        "resultReason": "",
        "activityDisplayName": activity,
        "activityDateTime": _utils.iso8601(ts),
        "loggedByService": "Core Directory",
        "operationType": "Assign",
        "initiatedBy": _initiated_by_user(actor),
        "targetResources": target_resources,
        "additionalDetails": [],
    }
    return _envelope(ts, "AuditLogs", activity, props, identity=actor.upn.split("@")[0])


# ─── generate() entry point ────────────────────────────────────────────────

def generate(mode: str, t0: datetime, cast: _s.Cast, target_events: int,
             seed: int) -> list[str]:
    """Generate Azure Entra events; parallelize background chunks."""
    rng = _utils.make_rng(seed)
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["azure_entra"]

    if mode == "seed":
        window_start = t0 - timedelta(days=config.SEED_HISTORY_DAYS)
    elif mode == "stream":
        window_start = t0 - timedelta(hours=config.STREAM_WINDOW_HOURS)
    else:
        raise ValueError(f"unknown mode: {mode}")
    window_seconds = (t0 - window_start).total_seconds()
    run_id = _utils.run_id(t0)

    paths: list[str] = []

    # 1. Scripted incidents — driver, batch_idx=0; only shard 0 writes them, so only shard 0 builds them.
    if _utils.first_shard():
        incident_events: list[tuple[datetime, dict]] = []
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_a(rng, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_h(rng, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_k_impossible_travel(rng, window_start, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_l_bruteforce(rng, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_m_mfa_disabled(rng, t0, cast))
        if incident_events:
            paths.extend(_write_jsonl_batch(incident_events, out_root, seed, run_id, 0))
            incident_events = None

    # 2. Background — parallelize across processes.
    chunk_size = config.GEN_CHUNK_SIZE
    if target_events <= 0:
        return paths
    num_chunks = math.ceil(target_events / chunk_size)

    chunk_specs: list[tuple] = []
    remaining = target_events
    for i in range(num_chunks):
        batch_size = min(chunk_size, remaining)
        chunk_specs.append((seed, run_id, i + 1, batch_size, window_start,
                            window_seconds, str(out_root), cast))
        remaining -= batch_size

    max_workers = config.GEN_MAX_WORKERS
    if max_workers is None:
        max_workers = os.cpu_count() or 1
    chunk_specs = _utils.shard_of(chunk_specs)   # this task's chunks (config.SHARD of config.SHARDS)
    effective_workers = max(1, min(max_workers, len(chunk_specs)))

    if effective_workers == 1:
        for spec in chunk_specs:
            paths.extend(_generate_chunk(spec))
    else:
        with ProcessPoolExecutor(max_workers=effective_workers) as ex:
            for chunk_paths in ex.map(_generate_chunk, chunk_specs):
                paths.extend(chunk_paths)

    return paths


def _generate_chunk(spec) -> list[str]:
    """Worker entry point. Generates one chunk's events and writes them."""
    seed, run_id, batch_idx, batch_size, window_start, window_seconds, out_root_str, cast = spec
    sub_rng = _utils.make_rng(seed * 1_000_003 + batch_idx * 9973)
    sampler = _temporal.sampler_for(window_start,
                                     window_start + timedelta(seconds=window_seconds),
                                     base_seed=seed)
    batch: list[tuple[datetime, dict]] = []
    for _ in range(batch_size):
        ts = sampler.sample(sub_rng)
        batch.append(_make_random_background(sub_rng, ts, cast))
    return _write_jsonl_batch(batch, Path(out_root_str), seed, run_id, batch_idx)


@_utils.parallel_writes()
def _write_jsonl_batch(events: list[tuple[datetime, dict]], out_root: Path,
                       seed: int, run_id: str, batch_idx: int) -> list[str]:
    """Bucket by date and write one file per day for this batch."""
    by_date: dict[str, list[dict]] = {}
    for ts, ev in events:
        by_date.setdefault(ts.strftime("%Y-%m-%d"), []).append(ev)
    paths: list[str] = []
    for date_str, evs in sorted(by_date.items()):
        path = str(out_root / date_str / f"entra-{seed:06d}-{run_id}-{batch_idx:05d}.jsonl")
        _utils.write_jsonl(evs, path)
        paths.append(path)
    return paths


_US_CITIES = [
    ("New York", "US", 40.7128, -74.0060),
    ("Seattle", "US", 47.6062, -122.3321),
    ("Austin", "US", 30.2672, -97.7431),
    ("Boston", "US", 42.3601, -71.0589),
    ("San Francisco", "US", 37.7749, -122.4194),
]

# Impossible-travel locations (Incident K). Unlike the background sign-ins above
# — which use private 10.4.x.x IPs that never resolve to a public geo — these
# legs carry REAL source IPs whose MaxMind geolocation genuinely matches the
# labeled city. That keeps live IP enrichment consistent with the arc map instead
# of contradicting it (the earlier version emitted random IPs that geolocated to
# arbitrary countries). All are residential/fixed-line ISPs, far enough apart that
# consecutive sign-ins imply an impossible velocity. (city, country, lat, long, ip)
_TRAVEL_HOME_US = [
    ("Rochester", "US", 44.0216, -92.4699, "216.188.204.80"),   # Jaguar Communications (MN)
    ("Monroe",    "US", 32.5286, -92.1061, "173.202.92.236"),   # CenturyLink (LA)
]
_TRAVEL_ABROAD = [
    ("Nanning", "CN", 22.8167, 108.3167, "182.89.227.104"),     # China Unicom
    ("Toluca",  "MX", 19.2879, -99.6532, "187.235.234.155"),    # Uninet / Telmex
    ("Tokyo",   "JP", 35.6895, 139.6917, "61.26.72.51"),        # JCOM
    ("Tainan",  "TW", 22.9908, 120.2133, "111.254.178.53"),     # Chunghwa Telecom / HiNet
]


def _make_random_background(rng, ts, cast):
    r = rng.random()
    if r < LEGACY_AUTH_PROB:
        # Legacy authentication (mail clients with basic auth): single factor, no MFA.
        user = rng.choice(cast.users)
        city, country, lat, long = rng.choice(_US_CITIES)
        return ts, make_signin(rng, ts, user, ip=f"10.4.{rng.randrange(1,255)}.{rng.randrange(1,255)}",
                                 city=city, country=country, lat=lat, long=long,
                                 app="Office 365 Exchange Online",
                                 client_app=rng.choice(LEGACY_CLIENT_APPS))
    if r < 0.70:
        # Interactive sign-in
        user = rng.choice(cast.users)
        city, country, lat, long = rng.choice(_US_CITIES)
        return ts, make_signin(rng, ts, user, ip=f"10.4.{rng.randrange(1,255)}.{rng.randrange(1,255)}",
                                 city=city, country=country, lat=lat, long=long)
    elif r < 0.90:
        # Non-interactive sign-in
        user = rng.choice(cast.users)
        city, country, lat, long = rng.choice(_US_CITIES)
        return ts, make_signin(rng, ts, user, ip=f"10.4.{rng.randrange(1,255)}.{rng.randrange(1,255)}",
                                 city=city, country=country, lat=lat, long=long,
                                 is_non_interactive=True, app="Microsoft Graph")
    elif r < 0.95:
        # Service principal sign-in
        svc = rng.choice(cast.service_users) if cast.service_users else cast.users[0]
        city, country, lat, long = rng.choice(_US_CITIES)
        return ts, make_signin(rng, ts, svc, ip=f"10.4.{rng.randrange(1,255)}.{rng.randrange(1,255)}",
                                 city=city, country=country, lat=lat, long=long,
                                 is_service_principal=True, app="Custom Service")
    else:
        # Audit log
        actor = rng.choice(cast.admin_users) if cast.admin_users else cast.users[0]
        target = rng.choice(cast.users)
        if rng.random() < 0.4:
            grp = rng.choice(list(_s.GROUP_IDS.keys()))
            return ts, make_group_audit(rng, ts, actor, target, grp, _s.GROUP_IDS[grp])
        return ts, make_audit(rng, ts, actor, target,
                                activity=rng.choice([
                                    "Update user", "Add user", "Reset user password"]))


def _emit_incident_a(rng, t0, cast):
    """Incident A: alice's high-risk RU sign-in + password-reset audit 2h earlier."""
    anchor = _s.incident_anchor("A", t0)
    out = []
    # Audit: password reset 2h before suspicious sign-in
    pwd_reset_ts = anchor - timedelta(hours=2)
    out.append((pwd_reset_ts, make_audit(rng, pwd_reset_ts,
                                            cast.admin_users[0] if cast.admin_users else cast.users[0],
                                            cast.alice_suspect,
                                            activity="Reset user password")))
    # Sign-in: high-risk from a known Tor exit node. 185.220.101.42 is a real
    # Tor exit (AbuseIPDB 100/100) that geolocates to Berlin, DE — label it
    # truthfully so live IP enrichment corroborates the alert instead of
    # contradicting a fabricated Moscow geo.
    out.append((anchor, make_signin(rng, anchor, cast.alice_suspect,
                                      ip="185.220.101.42",
                                      city="Berlin", country="DE",
                                      lat=52.5244, long=13.4105,
                                      risk_level="high")))
    return out


def _emit_incident_l_bruteforce(rng, t0, cast):
    """Incident L: a burst of failed sign-ins then a success for one account from
    one source IP, all inside 30 minutes (a credential brute-force that lands)."""
    anchor = _s.incident_anchor("L", t0)
    target = cast.users[_s.BRUTEFORCE_TARGET_INDEX]
    ip = _s.BRUTEFORCE_SRC_IP
    city, country, lat, long = ("Amsterdam", "NL", 52.3740, 4.8897)
    out = []
    ts = anchor
    for _ in range(_s.BRUTEFORCE_FAIL_COUNT):
        out.append((ts, make_signin(rng, ts, target, ip=ip, city=city, country=country,
                                     lat=lat, long=long, risk_level="medium",
                                     error_code=50126)))
        ts = ts + timedelta(seconds=rng.randint(30, 90))
    # The success arrives shortly after the last failure, well within 30 minutes
    # of the first attempt.
    success_ts = ts + timedelta(seconds=rng.randint(20, 60))
    out.append((success_ts, make_signin(rng, success_ts, target, ip=ip, city=city,
                                         country=country, lat=lat, long=long,
                                         risk_level="high")))
    return out


def _emit_incident_m_mfa_disabled(rng, t0, cast):
    """Incident M: multi-factor authentication disabled and not re-enabled.

    The victim's ``Disable Strong Authentication`` audit has no matching re-enable,
    so an absence detection fires on it. Two control users disable and then
    re-enable within the hour, giving the detection true negatives to skip.
    """
    anchor = _s.incident_anchor("M", t0)
    admin = cast.admin_users[0] if cast.admin_users else cast.users[0]
    out = []
    # Victim: disabled, never re-enabled.
    victim = cast.users[_s.MFA_VICTIM_INDEX]
    out.append((anchor, make_audit(rng, anchor, admin, victim,
                                   activity=_s.MFA_DISABLE_ACTIVITY)))
    # Controls: disabled, then re-enabled within the hour.
    for k, idx in enumerate(_s.MFA_CONTROL_INDICES):
        ctrl = cast.users[idx]
        d_ts = anchor + timedelta(minutes=5 * (k + 1))
        e_ts = d_ts + timedelta(minutes=rng.randint(10, 40))
        out.append((d_ts, make_audit(rng, d_ts, admin, ctrl, activity=_s.MFA_DISABLE_ACTIVITY)))
        out.append((e_ts, make_audit(rng, e_ts, admin, ctrl, activity=_s.MFA_ENABLE_ACTIVITY)))
    return out


def _emit_incident_k_impossible_travel(rng, window_start, t0, cast):
    """Incident K: impossible-travel sign-ins. A few users log in from far-apart
    cities within physically impossible windows. Each leg uses a real source IP
    whose true geolocation matches its label, so the arc map (#9) and live IP
    enrichment tell the same story rather than contradicting each other."""
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    travelers = [cast.users[i] for i in (7, 13, 21, 34)]  # deterministic non-named users
    for user in travelers:
        base = sampler.sample(rng)
        home = rng.choice(_TRAVEL_HOME_US)
        abroad = rng.sample(_TRAVEL_ABROAD, k=2)
        legs = [home] + abroad                            # 3 sign-ins, far apart
        for k, (city, country, lat, long, ip) in enumerate(legs):
            ts = min(base + timedelta(minutes=90 * k), t0)  # ~90 min between distant cities; clamped to t0
            out.append((ts, make_signin(rng, ts, user, ip=ip, city=city, country=country,
                                        lat=lat, long=long,
                                        risk_level="medium" if k > 0 else "none")))
    return out


def _emit_standing_identity_hierarchy(rng, base, cast, ig, admin):
    """Emit the nested-group + role-assignment + bob's Helpdesk-seat events.

    Anchored at `base`. Used twice: once well before T0 (history, only visible in
    a seed run) and once a few hours before the escalation (recent window, so a
    24h stream run also includes the full transitive privilege path).
    """
    out = []
    # Nested group memberships (child group -> parent group).
    for k, (child, parent) in enumerate(ig.nested):
        ts = base + timedelta(hours=k)
        out.append((ts, make_nested_group_audit(rng, ts, admin,
                                                 child, _s.GROUP_IDS[child],
                                                 parent, _s.GROUP_IDS[parent])))
    # Role assignments to groups (represented as role audits).
    for k, (group, role) in enumerate(ig.role_assignments):
        ts = base + timedelta(hours=10 + k)
        out.append((ts, make_role_audit(rng, ts, admin, cast.bob_target,
                                         role_name=role, role_id=_s.DIRECTORY_ROLE_IDS[role],
                                         activity="Add member to role")))
    # bob's standing Helpdesk seat.
    bob_seat_ts = base + timedelta(hours=20)
    out.append((bob_seat_ts, make_group_audit(rng, bob_seat_ts, admin, cast.bob_target,
                                               "Helpdesk", _s.GROUP_IDS["Helpdesk"])))
    return out


def _emit_incident_h(rng, t0, cast):
    """Incident H (Entra): standing nested hierarchy + roles + the escalation."""
    out = []
    ig = _s.build_identity_graph(cast)
    admin = cast.admin_users[0] if cast.admin_users else cast.users[0]

    # Standing structure is created across the history window (well before T0),
    # so a 60-day seed run shows the established hierarchy.
    hist_base = _s.incident_anchor("A", t0) - timedelta(days=20)
    out.extend(_emit_standing_identity_hierarchy(rng, hist_base, cast, ig, admin))

    # ALSO emit the same hierarchy inside the recent (24h) stream window, so a
    # 24h stream run includes the full transitive path too. The hierarchy spans
    # ~20h from `recent_base`; the escalation is at T0-3h. Anchor at T0-23h45m so
    # every recent event lands inside the 24h window AND before the escalation
    # (recent_base+20h = T0-3h45m < T0-3h; recent_base = T0-23h45m > T0-24h).
    recent_base = t0 - timedelta(hours=23, minutes=45)
    out.extend(_emit_standing_identity_hierarchy(rng, recent_base, cast, ig, admin))

    # Escalation: alice adds bob to Tier0-Admins AND assigns Global Administrator.
    esc = _s.incident_anchor("H", t0)
    out.append((esc, make_group_audit(rng, esc, ig.escalation.actor, ig.escalation.target,
                                       ig.escalation.group, _s.GROUP_IDS[ig.escalation.group])))
    out.append((esc + timedelta(seconds=30),
                make_role_audit(rng, esc + timedelta(seconds=30),
                                ig.escalation.actor, ig.escalation.target,
                                role_name=ig.escalation.role,
                                role_id=_s.DIRECTORY_ROLE_IDS[ig.escalation.role])))
    return out
