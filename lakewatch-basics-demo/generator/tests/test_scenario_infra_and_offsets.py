from collections import Counter
from datetime import datetime, timedelta, timezone
import _scenario as s
import config


def test_attacker_infra_is_a_connected_cluster():
    infra = s.build_attacker_infra()
    # Domains resolve to a SHARED set of IPs (overlap => connected component).
    assert "c2.example.bad" in infra.domain_to_ips
    all_ips = {ip for ips in infra.domain_to_ips.values() for ip in ips}
    # The existing IoC IPs are part of the cluster.
    assert set(s.IOC_IPS).issubset(all_ips)
    # At least one IP is shared by two+ domains (overlap).
    ip_domain_count = Counter(ip for ips in infra.domain_to_ips.values() for ip in ips)
    assert any(c >= 2 for c in ip_domain_count.values())
    # Payloads have stable hashes tied to domains.
    assert infra.payload_hashes
    assert all(len(h) == 64 for h in infra.payload_hashes)


def test_new_incident_offsets_present():
    # G just after A (21h); H foothold ~4h, escalation ~3h; I spread (None).
    assert s.INCIDENT_OFFSETS["G"] == 20
    assert s.INCIDENT_OFFSETS["H"] == 3
    assert s.INCIDENT_OFFSETS["I"] is None
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    # G (20h before T0) is earlier than the phishing at C (4h before T0).
    assert s.incident_anchor("G", t0) < s.incident_anchor("C", t0)


def test_bruteforce_and_mfa_incident_offsets():
    # L (brute-force burst) and M (MFA-disabled) are anchored inside the 24h
    # stream window, so a stream run replays both without a full seed.
    assert s.INCIDENT_OFFSETS["L"] == 16
    assert s.INCIDENT_OFFSETS["M"] == 10
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    window_start = t0 - timedelta(hours=config.STREAM_WINDOW_HOURS)
    assert window_start <= s.incident_anchor("L", t0) <= t0
    assert window_start <= s.incident_anchor("M", t0) <= t0
