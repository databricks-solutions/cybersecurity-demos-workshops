"""Zeek DHCP JSON emission module.

Emits Zeek-style DHCP transaction logs (one record per transaction, carrying a
``msg_types`` array) that the ``zeek/dhcp`` DASL preset maps to OCSF
``dhcp_activity``. CrowdStrike Falcon has no DHCP mapping, so DHCP is the one
source modelled in Zeek's shape rather than Falcon's.

Static-lease model: each endpoint keeps its deterministic cast IP for the whole
window. We emit an initial DISCOVER/OFFER/REQUEST/ACK acquisition near the
window start, then periodic REQUEST/ACK renewals. This populates
``dhcp_activity`` with coherent ``mac`` <-> ``host_name`` <-> ``assigned_addr``
bindings without modelling IP churn (see config.DHCP_* knobs).

DHCP volume is driven by the cast + window, NOT ``EVENTS_PER_DAY_TARGET`` —
``target_events`` is accepted for a uniform generator signature but ignored.

NOTE (deployment): for these files to become ``dhcp_activity``, the ``zeek/dhcp``
preset must be pointed at ``{VOLUME_BASE}/raw_zeek_dhcp`` in the workspace — a
one-time ingestion-wiring step outside this repo (the other sources' presets are
wired the same way).
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import _scenario as _s  # noqa: F401  (imported for parity / future incident hooks)
import _temporal
import _utils
import config


def _mac_for(endpoint) -> str:
    """Deterministic MAC address from the endpoint's CrowdStrike aid.

    Stable per seed (the aid is), so an endpoint's MAC is identical across runs
    and joins cleanly to its hostname/IP everywhere else in the demo.
    """
    h = endpoint.device_id_crowdstrike[:12].ljust(12, "0")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def make_dhcp_transaction(rng, ts, endpoint, msg_types, assigned_addr=None,
                          server_addr=None, lease_time=None, uid=None) -> dict:
    """One Zeek DHCP transaction record.

    Fields mirror Zeek's ``dhcp.log`` and match what the ``zeek/dhcp`` preset
    reads (client_addr, server_addr, mac, host_name, client_fqdn, domain,
    requested_addr, assigned_addr, lease_time, msg_types, duration, uids).
    ``ts`` is emitted as float epoch seconds (Zeek style); the preset casts it
    to a timestamp.
    """
    upper = [m.upper() for m in msg_types]
    is_acquisition = "DISCOVER" in upper
    return {
        "ts": ts.timestamp(),
        "uids": [uid or ("C" + "".join(f"{rng.randrange(16):x}" for _ in range(15)))],
        # During acquisition the client has no address yet (0.0.0.0); on renewal
        # it already holds its lease.
        "client_addr": "0.0.0.0" if is_acquisition else endpoint.ip,
        "server_addr": server_addr or config.DHCP_SERVER_IP,
        "mac": _mac_for(endpoint),
        "host_name": endpoint.hostname,
        "client_fqdn": endpoint.fqdn,
        "domain": config.DHCP_DOMAIN,
        "requested_addr": endpoint.ip,
        "assigned_addr": assigned_addr or endpoint.ip,
        "lease_time": float(lease_time or config.DHCP_LEASE_SECONDS),
        "msg_types": list(msg_types),
        "duration": round(rng.uniform(0.001, 0.05), 6),
    }


def _window_start(mode: str, t0: datetime) -> datetime:
    if mode == "seed":
        return t0 - timedelta(days=config.SEED_HISTORY_DAYS)
    if mode == "stream":
        return t0 - timedelta(hours=config.STREAM_WINDOW_HOURS)
    raise ValueError(f"unknown mode: {mode}")


def _emit_leases(rng, window_start, t0, cast):
    """Per-endpoint lease acquisition + periodic renewals across the window."""
    out: list[tuple[datetime, dict]] = []
    renew_interval = config.DHCP_LEASE_SECONDS * config.DHCP_RENEWAL_FRACTION
    for endpoint in cast.endpoints:
        # Initial acquisition near the window start (small per-host offset so
        # every host does not lease at the exact same instant).
        acq_ts = window_start + timedelta(seconds=rng.uniform(0, 3600))
        if acq_ts >= t0:
            continue
        out.append((acq_ts, make_dhcp_transaction(
            rng, acq_ts, endpoint,
            msg_types=["DISCOVER", "OFFER", "REQUEST", "ACK"])))
        # Renewals (REQUEST/ACK only) for the rest of the window.
        first_renewal = acq_ts + timedelta(seconds=renew_interval)
        for renew_ts in _temporal.beacon_schedule(first_renewal, t0,
                                                   renew_interval,
                                                   config.DHCP_RENEWAL_JITTER, rng):
            out.append((renew_ts, make_dhcp_transaction(
                rng, renew_ts, endpoint, msg_types=["REQUEST", "ACK"])))
    return out


@_utils.parallel_writes()
def _write_jsonl_batch(events, out_root: Path, seed: int, run_id: str) -> list[str]:
    """Bucket by date and write one file per day."""
    by_date: dict[str, list[dict]] = {}
    for ts, ev in events:
        by_date.setdefault(ts.strftime("%Y-%m-%d"), []).append(ev)
    paths: list[str] = []
    for date_str, evs in sorted(by_date.items()):
        path = str(out_root / date_str / f"zeek-dhcp-{seed:06d}-{run_id}.jsonl")
        _utils.write_jsonl(evs, path)
        paths.append(path)
    return paths


def generate(mode: str, t0: datetime, cast: "_s.Cast", target_events: int,
             seed: int) -> list[str]:
    """Emit DHCP lease/renewal transactions for every endpoint across the window.

    ``target_events`` is accepted for signature parity with the other sources
    but ignored — DHCP volume is a function of the cast size and window length.
    """
    if not _utils.first_shard():   # no background chunks: shard 0 writes the whole source
        return []
    if not config.DHCP_ENABLED:
        return []
    rng = _utils.make_rng(seed * 1_000_003 + 4004)   # 4004 = OCSF DHCP class_uid
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["zeek_dhcp"]
    window_start = _window_start(mode, t0)
    run_id = _utils.run_id(t0)
    events = _emit_leases(rng, window_start, t0, cast)
    if not events:
        return []
    return _write_jsonl_batch(events, out_root, seed, run_id)
