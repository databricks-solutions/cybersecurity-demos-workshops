"""Azure Activity Logs emission module.

Mirrors vendor-samples/azure/activity_logs/samples.json envelope and emits
three categories: Administrative (resource CRUD), Policy (Azure Policy),
Security (Defender for Cloud alerts referencing real CVEs).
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

SUB_ID = config.AZURE_SUBSCRIPTION_ID


def _envelope(ts, category, operation_name, properties, resource_id,
               result_type="Success", caller="anonymous"):
    return {
        "time": _utils.iso8601(ts),
        "resourceId": resource_id,
        "operationName": operation_name,
        "operationVersion": "2021-04-01",
        "category": category,
        "tenantId": config.TENANT_ID,
        "resultType": result_type,
        "resultSignature": "Succeeded.Created",
        "durationMs": 0,
        "callerIpAddress": "20.204.69.19",
        "correlationId": str(uuid.uuid4()),
        "identity": {
            "claims": {
                "name": caller,
                "preferred_username": caller,
            },
            "authorization": {"action": operation_name},
        },
        "level": "Information",
        "properties": properties,
    }


def _resource_id(subscription, rg, provider, resource_type, name):
    return f"/subscriptions/{subscription}/resourceGroups/{rg}/providers/{provider}/{resource_type}/{name}"


def make_administrative(rng, ts, actor, operation_name, resource_group):
    provider, rtype = "Microsoft.Storage", "storageAccounts"
    if "COMPUTE" in operation_name:
        provider, rtype = "Microsoft.Compute", "virtualMachines"
    elif "KEYVAULT" in operation_name:
        provider, rtype = "Microsoft.KeyVault", "vaults"
    name = f"res-{rng.randrange(10000)}"
    rid = _resource_id(SUB_ID, resource_group, provider, rtype, name)
    props = {
        "eventCategory": "Administrative",
        "entity": rid,
        "message": f"{operation_name} on {rid}",
        "hierarchy": f"{config.TENANT_ID}/{SUB_ID}",
        "eventDataId": str(uuid.uuid4()),
    }
    return _envelope(ts, "Administrative", operation_name, props, rid,
                      caller=actor.upn)


def make_policy(rng, ts, resource_group):
    policy_name = rng.choice(["require-encryption-at-rest", "deny-public-network-access",
                               "audit-vm-without-monitoring", "require-tag-environment"])
    rid = _resource_id(SUB_ID, resource_group, "Microsoft.Authorization",
                        "policyAssignments", policy_name)
    props = {
        "eventCategory": "Policy",
        "policyDefinitionName": policy_name,
        "policyAssignmentName": policy_name,
        "message": f"Policy {policy_name} evaluated as Audit",
        "eventDataId": str(uuid.uuid4()),
    }
    return _envelope(ts, "Policy", "Microsoft.Authorization/policies/audit/action",
                      props, rid, caller="Microsoft.Authorization")


def make_security(rng, ts, cve_id, resource_id):
    props = {
        "eventCategory": "Security",
        "entity": resource_id,
        "message": f"Microsoft Defender for Cloud detected suspicious activity related to {cve_id} on {resource_id}.",
        "eventDataId": str(uuid.uuid4()),
        "alertType": "VM_SuspiciousProcessExecution",
        "severity": rng.choice(["High", "Medium"]),
    }
    return _envelope(ts, "Security", "Microsoft.Security/alerts/action",
                      props, resource_id,
                      caller="Microsoft Defender for Cloud",
                      result_type="ActivityInProgress")


# Well-known Azure RBAC role definition IDs.
_RBAC_ROLE_IDS = {
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "User Access Administrator": "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
}


def make_role_assignment(rng, ts, actor, principal, role_name, resource_group):
    """Azure Activity: an RBAC role assignment (principal -> role at a scope)."""
    role_def_id = _RBAC_ROLE_IDS[role_name]
    scope = f"/subscriptions/{SUB_ID}/resourceGroups/{resource_group}"
    ra_name = str(uuid.uuid4())
    rid = f"{scope}/providers/Microsoft.Authorization/roleAssignments/{ra_name}"
    props = {
        "eventCategory": "Administrative",
        "entity": rid,
        "message": f"Granted {role_name} to {principal.upn} at {scope}",
        "hierarchy": f"{config.TENANT_ID}/{SUB_ID}",
        "eventDataId": str(uuid.uuid4()),
        "principalId": principal.object_id,
        "principalType": "User",
        "roleName": role_name,
        "roleDefinitionId": f"{scope}/providers/Microsoft.Authorization/roleDefinitions/{role_def_id}",
        "scope": scope,
    }
    return _envelope(ts, "Administrative",
                     "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
                     props, rid, caller=actor.upn)


def _emit_incident_h(rng, t0, cast, rgs):
    """Incident H (cloud edge): alice grants bob a privileged Azure RBAC role."""
    esc = _s.incident_anchor("H", t0) + timedelta(minutes=2)
    return [(esc, make_role_assignment(rng, esc, cast.alice_suspect, cast.bob_target,
                                       role_name="Owner",
                                       resource_group=rng.choice(rgs)))]


# ─── generate() entry point ────────────────────────────────────────────────

def generate(mode: str, t0: datetime, cast: _s.Cast, target_events: int,
             seed: int, cve_ids: list[str]) -> list[str]:
    """Generate Azure Activity events; parallelize background chunks."""
    rng = _utils.make_rng(seed)
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["azure_activity"]

    if mode == "seed":
        window_start = t0 - timedelta(days=config.SEED_HISTORY_DAYS)
    elif mode == "stream":
        window_start = t0 - timedelta(hours=config.STREAM_WINDOW_HOURS)
    else:
        raise ValueError(f"unknown mode: {mode}")
    window_seconds = (t0 - window_start).total_seconds()
    run_id = _utils.run_id(t0)

    rgs = ["rg-prod", "rg-staging", "rg-platform", "rg-data"]

    paths: list[str] = []

    # 1. Scripted incidents — driver, batch_idx=0; only shard 0 writes them, so only shard 0 builds them.
    if _utils.first_shard():
        incident_events: list[tuple[datetime, dict]] = []
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_b(rng, window_start, t0, cast, cve_ids, rgs))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_h(rng, t0, cast, rgs))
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
                            window_seconds, str(out_root), cast, rgs))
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
    seed, run_id, batch_idx, batch_size, window_start, window_seconds, out_root_str, cast, rgs = spec
    sub_rng = _utils.make_rng(seed * 1_000_003 + batch_idx * 9973)
    sampler = _temporal.sampler_for(window_start,
                                     window_start + timedelta(seconds=window_seconds),
                                     base_seed=seed)
    batch: list[tuple[datetime, dict]] = []
    for _ in range(batch_size):
        ts = sampler.sample(sub_rng)
        batch.append(_make_random_background(sub_rng, ts, cast, rgs))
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
        path = str(out_root / date_str / f"activity-{seed:06d}-{run_id}-{batch_idx:05d}.jsonl")
        _utils.write_jsonl(evs, path)
        paths.append(path)
    return paths


def _make_random_background(rng, ts, cast, rgs):
    r = rng.random()
    if r < 0.85:
        actor = rng.choice(cast.admin_users if cast.admin_users else cast.users)
        op = rng.choice([
            "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE",
            "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE",
            "MICROSOFT.KEYVAULT/VAULTS/WRITE",
            "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE",
            "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
        ])
        return ts, make_administrative(rng, ts, actor, op, rng.choice(rgs))
    else:
        return ts, make_policy(rng, ts, rng.choice(rgs))


def _emit_incident_b(rng, window_start, t0, cast, cve_ids, rgs):
    """For each of the 14 CVEs, emit a Security event referencing it."""
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    for cve in cve_ids[:14]:
        ts = sampler.sample(rng)
        rid = _resource_id(SUB_ID, rng.choice(rgs), "Microsoft.Compute",
                            "virtualMachines", f"vm-prod-{rng.randrange(100):02d}")
        out.append((ts, make_security(rng, ts, cve, rid)))
    return out
