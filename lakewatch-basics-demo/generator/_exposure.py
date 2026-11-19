"""Vulnerability-exposure scenario helpers (Defender TVM + Trivy).

Resolves config.EXPOSURE_SCENARIO against the cast. The cast has no Defender
DeviceId for servers (_defender_xdr._ServerAsEndpoint uses one constant id for
all of them), so servers get a stable id derived from the hostname here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

import _scenario as _s
import config


@dataclass(frozen=True)
class Host:
    hostname: str
    fqdn: str
    ip: str
    device_id: str
    kind: str          # "endpoint" | "server"
    os_platform: str   # "Windows" | "Mac"
    role: str          # endpoints: os_platform; servers: role ("dc", "sql", ...)


def server_device_id(hostname: str) -> str:
    """Stable 40-hex Defender-style DeviceId for a server."""
    return hashlib.sha1(f"defender-device:{hostname}".encode()).hexdigest()


def all_hosts(cast) -> list[Host]:
    out = [Host(ep.hostname, ep.fqdn, ep.ip, ep.device_id_defender, "endpoint",
                ep.os_platform, ep.os_platform) for ep in cast.endpoints]
    out += [Host(srv.hostname, srv.fqdn, srv.ip, server_device_id(srv.hostname),
                 "server", "Windows", srv.role) for srv in cast.servers]
    return out


def selector(host: Host) -> str:
    return f"{host.kind}:{host.role}"


def _scenario(scenario):
    return scenario if scenario is not None else config.EXPOSURE_SCENARIO


def hop_keys(scenario: dict | None = None) -> list[str]:
    return ["entry"] + list(_scenario(scenario)["path_roles"])


def _server_host(cast, role: str) -> Host:
    srv = _s.server_by_role(cast.servers, role)
    if srv is None:
        raise ValueError(f"no server with role {role!r} in the cast")
    return next(h for h in all_hosts(cast) if h.hostname == srv.hostname)


def exposure_path(cast, scenario: dict | None = None) -> list[Host]:
    sc = _scenario(scenario)
    hosts = {h.hostname: h for h in all_hosts(cast)}
    if sc["entry_host"] not in hosts:
        raise ValueError(f"entry_host {sc['entry_host']!r} is not in the cast")
    return [hosts[sc["entry_host"]]] + [_server_host(cast, r) for r in sc["path_roles"]]


def isolated_hosts(cast, scenario: dict | None = None) -> list[tuple[Host, dict]]:
    return [(_server_host(cast, iso["host_role"]), iso)
            for iso in _scenario(scenario)["isolated"]]


def _check_plant(where: str, plant: dict, keys: dict) -> None:
    if plant.get("source") not in ("tvm", "trivy"):
        raise ValueError(f"{where}: source must be 'tvm' or 'trivy'")
    if plant.get("item") not in keys[plant["source"]]:
        raise ValueError(f"{where}: unknown {plant['source']} item {plant.get('item')!r}")
    if plant["source"] == "trivy" and "select" in plant:
        raise ValueError(f"{where}: trivy plants need explicit 'cves' (select is TVM-only)")
    if ("cves" in plant) == ("select" in plant):
        raise ValueError(f"{where}: give exactly one of 'cves' or 'select'")


def validate_scenario(scenario: dict | None = None) -> None:
    sc = _scenario(scenario)
    if sc["crown_jewel_role"] != sc["path_roles"][-1]:
        raise ValueError("crown_jewel_role must be the last of path_roles")
    keys = {src: {it["key"] for it in sc["catalogue"][src]} for src in ("tvm", "trivy")}
    hops = set(hop_keys(sc))
    for hop, plants in sc["plants"].items():
        if hop not in hops:
            raise ValueError(f"plant hop {hop!r} is not one of {sorted(hops)}")
        for i, plant in enumerate(plants):
            _check_plant(f"plants[{hop}][{i}]", plant, keys)
    for i, iso in enumerate(sc["isolated"]):
        if iso["host_role"] in sc["path_roles"]:
            raise ValueError(f"isolated[{i}] host_role {iso['host_role']!r} is on the exposure path")
        _check_plant(f"isolated[{i}]", iso, keys)
