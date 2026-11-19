from datetime import datetime, timezone

import pytest

import _scenario as s
import config


def test_build_cast_is_deterministic():
    cast1 = s.build_cast(seed=1337)
    cast2 = s.build_cast(seed=1337)
    assert cast1 == cast2


def test_build_cast_has_required_named_users():
    cast = s.build_cast(seed=1337)
    names = {u.upn for u in cast.users}
    assert "alice.suspect@contoso.com" in names
    assert "bob.target@contoso.com" in names
    assert "carol.exfil@contoso.com" in names


def test_build_cast_population_sizes():
    cast = s.build_cast(seed=1337)
    assert len(cast.users) == config.N_USERS
    assert len(cast.admin_users) == config.N_ADMIN_USERS
    assert len(cast.endpoints) == config.N_ENDPOINTS
    assert len(cast.servers) == config.N_SERVERS


def test_endpoints_have_stable_ids():
    cast = s.build_cast(seed=1337)
    ep = cast.endpoints[0]
    assert ep.device_id_defender  # GUID-like
    assert ep.device_id_crowdstrike  # 32-char hex
    assert ep.hostname
    assert ep.ip
    assert len(ep.device_id_crowdstrike) == 32


def test_incidents_listed_by_code():
    inc = s.INCIDENTS
    assert "A" in inc
    assert "B" in inc
    assert "C" in inc
    assert "D" in inc
    assert "E" in inc
    assert "F" in inc


def test_incident_anchors_relative_to_t0():
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    anchor_a = s.incident_anchor("A", t0)
    # Incident A is T0 - 21h
    delta_hours = (t0 - anchor_a).total_seconds() / 3600
    assert 20.9 < delta_hours < 21.1


def test_ioc_ips_constant():
    assert "185.220.101.42" in s.IOC_IPS
    assert "45.83.59.219" in s.IOC_IPS
    assert "5.181.234.18" in s.IOC_IPS


def test_random_created_file_mixes_docs_and_executables():
    import _utils
    rng = _utils.make_rng(1337)
    exts = [s.random_created_file(rng, "alice.suspect").rsplit(".", 1)[-1].lower()
            for _ in range(5000)]
    page_visible = [e for e in exts if e in ("exe", "ps1", "bat")]
    docs = [e for e in exts if e in ("docx", "xlsx", "pdf", "pptx", "txt")]
    # Bulk are documents, but a meaningful minority are page-visible executables.
    assert len(docs) > len(exts) * 0.6
    assert 0.05 < len(page_visible) / len(exts) < 0.30
    # All three File Activity categories must appear.
    assert {"exe", "ps1", "bat"}.issubset(set(exts))


def test_random_created_file_paths_are_windows_style():
    import _utils
    rng = _utils.make_rng(1)
    for _ in range(200):
        assert s.random_created_file(rng, "bob.target").startswith("C:\\")
