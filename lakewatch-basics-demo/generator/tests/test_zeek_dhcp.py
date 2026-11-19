import json
import re
from datetime import datetime, timezone

import _scenario as s
import _zeek_dhcp as gen

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def test_mac_is_deterministic_and_wellformed():
    cast = s.build_cast(seed=1337)
    ep = cast.endpoints[0]
    mac1 = gen._mac_for(ep)
    mac2 = gen._mac_for(ep)
    assert mac1 == mac2                       # stable
    assert _MAC_RE.match(mac1), mac1          # aa:bb:cc:dd:ee:ff shape


def test_acquisition_transaction_fields():
    cast = s.build_cast(seed=1337)
    ep = cast.endpoints[0]
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_dhcp_transaction(gen._utils.make_rng(1), ts, ep,
                                    msg_types=["DISCOVER", "OFFER", "REQUEST", "ACK"])
    assert ev["msg_types"] == ["DISCOVER", "OFFER", "REQUEST", "ACK"]
    # Static-lease invariant: the assigned address is the endpoint's cast IP.
    assert ev["assigned_addr"] == ep.ip
    assert ev["requested_addr"] == ep.ip
    # Client has no address yet during acquisition.
    assert ev["client_addr"] == "0.0.0.0"
    assert ev["host_name"] == ep.hostname
    assert ev["client_fqdn"] == ep.fqdn
    assert ev["mac"] == gen._mac_for(ep)
    # ts is float epoch seconds (the preset casts it to a timestamp).
    assert isinstance(ev["ts"], float)
    assert isinstance(ev["msg_types"], list) and isinstance(ev["uids"], list)


def test_renewal_transaction_holds_address():
    cast = s.build_cast(seed=1337)
    ep = cast.endpoints[0]
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_dhcp_transaction(gen._utils.make_rng(1), ts, ep,
                                    msg_types=["REQUEST", "ACK"])
    # On renewal the client already holds its lease (not 0.0.0.0).
    assert ev["client_addr"] == ep.ip
    assert ev["assigned_addr"] == ep.ip


def test_generate_writes_jsonl_and_covers_all_endpoints(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    paths = gen.generate(mode="seed", t0=t0, cast=cast, target_events=0, seed=1337)
    assert paths
    macs_by_host, ips_by_host = {}, {}
    for p in paths:
        assert p.endswith(".jsonl") and not p.endswith(".gz")
        with open(p, "rt") as f:
            for line in f:
                rec = json.loads(line)
                macs_by_host.setdefault(rec["host_name"], set()).add(rec["mac"])
                ips_by_host.setdefault(rec["host_name"], set()).add(rec["assigned_addr"])
    # Every endpoint acquired a lease; mac<->host and host<->ip are 1:1 (static).
    hostnames = {ep.hostname for ep in cast.endpoints}
    assert hostnames.issubset(set(macs_by_host))
    for host, macs in macs_by_host.items():
        assert len(macs) == 1
    for host, ips in ips_by_host.items():
        assert len(ips) == 1


def test_generate_disabled_returns_empty(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    monkeypatch.setattr(config, "DHCP_ENABLED", False)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    assert gen.generate(mode="seed", t0=t0, cast=cast, target_events=0, seed=1337) == []


def test_assigned_addr_matches_cast_ip():
    """The DHCP-assigned IP for each host equals that endpoint's cast IP, so
    dhcp_activity joins cleanly to network/dns src_endpoint.ip."""
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    window_start = t0.replace(year=2026, month=4, day=13)
    events = gen._emit_leases(gen._utils.make_rng(1), window_start, t0, cast)
    ip_by_host = {ep.hostname: ep.ip for ep in cast.endpoints}
    seen = set()
    for _ts, ev in events:
        assert ev["assigned_addr"] == ip_by_host[ev["host_name"]]
        seen.add(ev["host_name"])
    assert seen == set(ip_by_host)
