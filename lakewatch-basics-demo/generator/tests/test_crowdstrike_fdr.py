import json
from datetime import datetime, timedelta, timezone

import _crowdstrike_fdr as gen
import _scenario as s


def test_process_rollup2_has_required_fields():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_process_rollup2(rng=gen._utils.make_rng(1), ts=ts,
                                    endpoint=cast.endpoints[0],
                                    command_line="cmd.exe /c whoami",
                                    image_file_name=r"C:\Windows\System32\cmd.exe",
                                    user=cast.users[0])
    assert ev["event_simpleName"] == "ProcessRollup2"
    assert ev["aid"] == cast.endpoints[0].device_id_crowdstrike
    # device.name / process.user.name resolve from these in the DASL preset
    assert ev["ComputerName"] == cast.endpoints[0].fqdn
    assert ev["UserName"] == cast.users[0].upn.split("@")[0]
    assert ev["UserSid"] == cast.users[0].sid
    assert "ContextTimeStamp" in ev
    assert "." in ev["ContextTimeStamp"]


def test_process_rollup2_without_user_omits_username():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_process_rollup2(rng=gen._utils.make_rng(1), ts=ts,
                                    endpoint=cast.endpoints[0],
                                    command_line="services.exe",
                                    image_file_name=r"C:\Windows\System32\services.exe")
    # System processes legitimately have no user, but still resolve a device.
    assert "UserName" not in ev
    assert ev["ComputerName"] == cast.endpoints[0].fqdn


def test_network_connect_ip4_remote_address():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_network_connect_ip4(rng=gen._utils.make_rng(1), ts=ts,
                                        endpoint=cast.endpoints[0],
                                        remote_ip="185.220.101.42",
                                        remote_port=443)
    assert ev["event_simpleName"] == "NetworkConnectIP4"
    assert ev["RemoteAddressIP4"] == "185.220.101.42"
    assert ev["RemotePort"] == "443"


def test_dns_request_has_domain():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_dns_request(rng=gen._utils.make_rng(1), ts=ts,
                                endpoint=cast.endpoints[0],
                                domain="c2.example.bad")
    assert ev["event_simpleName"] == "DnsRequest"
    assert ev["DomainName"] == "c2.example.bad"
    # RespondingDnsServer -> dst_endpoint.ip in OCSF; must always be present.
    assert ev["RespondingDnsServer"] in gen.CORP_DNS_SERVERS
    # Successful lookup returns address records (-> answers[]), ';'-terminated.
    assert ev["IP4Records"].endswith(";")
    assert ev["FirstIP4Record"] == ev["IP4Records"].split(";")[0]


def test_dns_request_nxdomain_has_server_but_no_answers():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_dns_request(rng=gen._utils.make_rng(1), ts=ts,
                                endpoint=cast.endpoints[0],
                                domain="does-not-exist.example", query_status="3")
    assert ev["RespondingDnsServer"] in gen.CORP_DNS_SERVERS
    assert "IP4Records" not in ev and "FirstIP4Record" not in ev


def test_http_request_has_required_fields():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_http_request(rng=gen._utils.make_rng(1), ts=ts,
                                 endpoint=cast.endpoints[0],
                                 host="stage2.example.bad", path="/download/stage2.bin",
                                 method="GET", status=200, remote_ip="185.220.101.42")
    assert ev["event_simpleName"] == "HttpRequest"
    # http_request.url resolves from HttpHost + HttpPath in the DASL preset.
    assert ev["HttpHost"] == "stage2.example.bad"
    assert ev["HttpPath"] == "/download/stage2.bin"
    assert ev["HttpMethod"] == "GET"
    assert ev["HttpStatus"] == "200"
    # Outbound: src_endpoint.ip <- LocalAddressIP4, dst_endpoint.ip <- RemoteAddressIP4.
    # FDR ConnectionDirection: 0 = outbound, 1 = inbound.
    assert ev["ConnectionDirection"] == "0"
    assert ev["LocalAddressIP4"] == cast.endpoints[0].ip
    assert ev["RemoteAddressIP4"] == "185.220.101.42"
    assert ev["HttpUserAgent"]


def test_incident_i_emits_dns_network_http_chain():
    """Incident I completes a DNS -> network -> HTTP chain to the same infra."""
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_i(gen._utils.make_rng(13), t0, cast)
    infra = s.build_attacker_infra()

    http = [ev for _ts, ev in events if ev["event_simpleName"] == "HttpRequest"]
    assert http, "Incident I should emit HttpRequest events"
    http_hosts = {ev["HttpHost"] for ev in http}
    # Every attacker domain gets an HTTP hop, to its first resolved (shared) IP.
    for dom, ips in infra.domain_to_ips.items():
        assert dom in http_hosts
        dom_http = [ev for ev in http if ev["HttpHost"] == dom]
        for ev in dom_http:
            assert ev["RemoteAddressIP4"] == ips[0]


def test_background_can_emit_http():
    """Background sometimes produces HttpRequest events (benign browsing)."""
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(7)
    benign_ips = {ip for _d, ip in s.BENIGN_EXTERNAL_DESTS}
    http_hits = external_http = 0
    for _ in range(6000):
        _ts, ev = gen._make_random_background(rng, t0, cast)
        if ev["event_simpleName"] == "HttpRequest":
            http_hits += 1
            if ev["RemoteAddressIP4"] in benign_ips:
                external_http += 1
    assert http_hits > 50
    assert external_http > 5


def test_user_logon_event():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_user_logon(rng=gen._utils.make_rng(1), ts=ts,
                               endpoint=cast.endpoints[0], user=cast.users[0])
    assert ev["event_simpleName"] == "UserLogon"
    assert ev["UserName"] == cast.users[0].upn.split("@")[0]
    assert ev["UserSid"] == cast.users[0].sid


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
    assert "event_simpleName" in first
    assert first["aid"]


def test_incident_g_crowdstrike_mirrors_hops():
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_g(gen._utils.make_rng(12), t0, cast)
    logons = [ev for _ts, ev in events if ev["event_simpleName"] == "UserLogon"]
    assert len(logons) == len(cast.lateral_path) - 1
    for i, ev in enumerate(logons):
        assert ev["UserName"] == cast.alice_suspect.upn.split("@")[0]
        assert ev["ComputerName"] == cast.lateral_path[i + 1].fqdn
        assert ev["RemoteAddressIP4"] == cast.lateral_path[i].ip


def test_incident_i_builds_connected_infra_cluster():
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_i(gen._utils.make_rng(13), t0, cast)
    infra = s.build_attacker_infra()

    dns = [ev for _ts, ev in events if ev["event_simpleName"] in ("DnsRequest", "SuspiciousDnsRequest")]
    resolved = {ev["DomainName"]: ev.get("IP4Records", "") for ev in dns}
    for dom, ips in infra.domain_to_ips.items():
        assert dom in resolved
        for ip in ips:
            assert ip in resolved[dom]

    procs = [ev for _ts, ev in events if ev["event_simpleName"] == "ProcessRollup2"]
    seen_hashes = {ev["SHA256HashData"] for ev in procs}
    assert set(infra.payload_hashes).issubset(seen_hashes)


def test_incident_j_beacon_is_periodic_low_cv():
    """Incident J emits, per host->C2 pair, DNS+network beacons at a regular
    cadence (low but non-zero inter-arrival CV) in BOTH tables."""
    import statistics
    from collections import defaultdict
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    window_start = t0 - timedelta(days=30)
    events = gen._emit_incident_j_beacon(gen._utils.make_rng(21), window_start, t0, cast)

    net = [(ts, ev) for ts, ev in events if ev["event_simpleName"] == "NetworkConnectIP4"]
    dns = [(ts, ev) for ts, ev in events if ev["event_simpleName"] == "DnsRequest"]
    assert net and dns

    pairs = defaultdict(list)
    for ts, ev in net:
        pairs[(ev["aid"], ev["RemoteAddressIP4"])].append(ts)
    assert len(pairs) == len(s.BEACON_C2)          # one clean pair per profile
    for _key, times in pairs.items():
        times.sort()
        gaps = [(times[i + 1] - times[i]).total_seconds() for i in range(len(times) - 1)]
        if len(gaps) >= 5:
            cv = statistics.pstdev(gaps) / statistics.mean(gaps)
            assert 0 < cv < 0.3

    beacon_ips = {ip for _d, ip, *_ in s.BEACON_C2}
    dns_answer_ips = {ev["FirstIP4Record"] for _ts, ev in dns}
    assert beacon_ips & dns_answer_ips             # C2 IPs resolve in DNS too


def test_background_can_target_benign_external():
    """Background network/DNS sometimes hit benign external dests (scatter cloud)."""
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(99)
    benign_ips = {ip for _d, ip in s.BENIGN_EXTERNAL_DESTS}
    net_hits = dns_hits = 0
    for _ in range(6000):
        _ts, ev = gen._make_random_background(rng, t0, cast)
        if ev["event_simpleName"] == "NetworkConnectIP4" and ev["RemoteAddressIP4"] in benign_ips:
            net_hits += 1
        if ev["event_simpleName"] == "DnsRequest" and ev.get("FirstIP4Record") in benign_ips:
            dns_hits += 1
    assert net_hits > 10
    assert dns_hits > 10


def test_crowdstrike_background_has_internal_server_connections():
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(42)
    server_ips = {srv.ip for srv in cast.servers}
    hits = 0
    for _ in range(4000):
        _ts, ev = gen._make_random_background(rng, t0, cast)
        if ev["event_simpleName"] == "NetworkConnectIP4" and ev["RemoteAddressIP4"] in server_ips:
            hits += 1
    assert hits > 10


def test_incident_j_beacon_disabled_returns_empty(monkeypatch):
    """When BEACON_ENABLED is False, _emit_incident_j_beacon returns []."""
    import config
    import _crowdstrike_fdr as gen
    import _scenario as s
    from datetime import datetime, timezone
    monkeypatch.setattr(config, "BEACON_ENABLED", False)
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    window_start = t0 - timedelta(days=30)
    rng = gen._utils.make_rng(21)
    assert gen._emit_incident_j_beacon(rng, window_start, t0, cast) == []


def test_network_connect_ip4_is_outbound():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_network_connect_ip4(rng=gen._utils.make_rng(1), ts=ts, endpoint=cast.endpoints[0],
                                       remote_ip="203.0.113.5", remote_port=443)
    assert ev["ConnectionDirection"] == "0"


def test_user_logon_client_computer_is_the_sensor_for_a_local_logon():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_user_logon(rng=gen._utils.make_rng(1), ts=ts, endpoint=cast.endpoints[0], user=cast.users[0])
    assert ev["ClientComputerName"] == cast.endpoints[0].hostname


def test_user_logon_client_computer_is_the_client_for_a_network_logon():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    ev = gen.make_user_logon(rng=gen._utils.make_rng(1), ts=ts, endpoint=cast.endpoints[0], user=cast.users[0],
                             logon_type="3", remote_ip="10.0.0.9", client_hostname="srv-sql-01")
    assert ev["ClientComputerName"] == "srv-sql-01"
    # a remote logon without a known client name has no ClientComputerName (as in real FDR)
    ev = gen.make_user_logon(rng=gen._utils.make_rng(1), ts=ts, endpoint=cast.endpoints[0], user=cast.users[0],
                             logon_type="10", remote_ip="185.220.101.42")
    assert "ClientComputerName" not in ev


def test_incident_g_logons_name_the_previous_hop_as_the_client():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    logons = [ev for _ts, ev in gen._emit_incident_g(gen._utils.make_rng(12), t0, cast)
              if ev["event_simpleName"] == "UserLogon"]
    for i, ev in enumerate(logons):
        assert ev["ClientComputerName"] == cast.lateral_path[i].hostname
    # the last hop is a server -> DC logon, the case of lateral_pivot_to_domain_controller__crowdstrike
    assert logons[-1]["ClientComputerName"].startswith("srv-sql-")
