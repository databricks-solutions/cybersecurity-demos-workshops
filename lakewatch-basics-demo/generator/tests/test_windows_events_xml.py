import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import _windows_events_xml as gen
import _scenario as s


def test_make_event_4624_has_required_data_fields():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_4624(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                       endpoint=cast.endpoints[0], src_ip="10.4.1.50")
    assert el.tag == "Event"
    eid = el.find(".//{*}EventID")
    # Test allowing both namespaced and bare elements
    if eid is None:
        eid = el.find(".//EventID")
    assert eid is not None
    assert eid.text == "4624"
    # Required data fields
    data_fields = set()
    for d in el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"):
        data_fields.add(d.get("Name"))
    for required in ("SubjectUserSid", "TargetUserName", "TargetDomainName",
                      "LogonType", "IpAddress", "AuthenticationPackageName"):
        assert required in data_fields, f"missing {required}"


def test_make_event_4625_marks_failure():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_4625(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                       endpoint=cast.endpoints[0], src_ip="10.4.1.50",
                       failure_reason_code="0xC000006A")
    eid_el = el.find(".//{*}EventID") or el.find(".//EventID")
    assert eid_el.text == "4625"
    # Keywords should indicate failure
    kw = el.find(".//{*}Keywords") or el.find(".//Keywords")
    assert kw.text == "0x8010000000000000"


def test_make_sysmon_1_process_create():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_sysmon_1(rng=gen._utils.make_rng(1), ts=ts,
                            user=cast.users[0], endpoint=cast.endpoints[0],
                            command_line="powershell.exe -ExecutionPolicy Bypass",
                            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    eid_el = el.find(".//{*}EventID") or el.find(".//EventID")
    assert eid_el.text == "1"
    provider = (el.find(".//{*}Provider") or el.find(".//Provider")).get("Name")
    assert "Sysmon" in provider


def test_make_sysmon_22_is_dns_query_not_auth():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_sysmon_22(rng=gen._utils.make_rng(1), ts=ts,
                            user=cast.users[0], endpoint=cast.endpoints[0],
                            query_name="evil.example.com")
    eid_el = el.find(".//{*}EventID") or el.find(".//EventID")
    assert eid_el.text == "22"
    # QueryName must be present (-> dns_activity.query.hostname).
    data_fields = {d.get("Name"): d.text
                   for d in (el.findall(".//{*}EventData/{*}Data")
                             or el.findall(".//EventData/Data"))}
    assert data_fields.get("QueryName") == "evil.example.com"
    # The rendered Message must describe a DNS query, NOT inherit the auth
    # default ("An account was successfully logged on.") which previously made
    # these records look like misclassified authentication events.
    msg = (el.find(".//{*}RenderingInfo/{*}Message")
           or el.find(".//RenderingInfo/Message")).text
    assert msg.startswith("Dns query:")
    assert "successfully logged on" not in msg
    assert "evil.example.com" in msg


def test_no_non_auth_event_inherits_auth_message():
    """Only 4624 may carry the 'successfully logged on' message; every other
    factory must render its own message (regression for the inherited default)."""
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(1)
    u, u2, ep = cast.users[0], cast.users[1], cast.endpoints[0]
    events = [
        gen.make_4625(rng, ts, u, ep, "10.4.1.50"),
        gen.make_4688(rng, ts, u, ep),
        gen.make_4634(rng, ts, u, ep),
        gen.make_4720(rng, ts, u, u2, ep),
        gen.make_4724(rng, ts, u, u2, ep),
        gen.make_4740(rng, ts, u2, ep),
        gen.make_4728(rng, ts, u, u2, "Domain Admins", ep),
        gen.make_4756(rng, ts, u, u2, "Enterprise Admins", ep),
        gen.make_4672(rng, ts, u, ep),
        gen.make_sysmon_1(rng, ts, u, ep, "cmd.exe /c whoami", r"C:\Windows\System32\cmd.exe"),
        gen.make_sysmon_3(rng, ts, u, ep, "10.4.2.3", 443),
        gen.make_sysmon_11(rng, ts, u, ep, r"C:\Users\x\a.exe"),
        gen.make_sysmon_22(rng, ts, u, ep, "evil.example.com"),
        gen.make_sysmon_5(rng, ts, u, ep),
        gen.make_powershell_4104(rng, ts, u, ep, "Invoke-Expression"),
    ]
    for el in events:
        eid = (el.find(".//{*}EventID") or el.find(".//EventID")).text
        msg = (el.find(".//{*}RenderingInfo/{*}Message")
               or el.find(".//RenderingInfo/Message")).text
        assert msg, f"EID {eid} has no message"
        assert "successfully logged on" not in msg, \
            f"EID {eid} inherited the auth default message"


def test_generate_writes_xml_chunked(tmp_path, monkeypatch):
    # Smoke test the orchestrator entry point — XML, uncompressed, chunked
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    paths = gen.generate(mode="stream", t0=t0, cast=cast, target_events=200, seed=1337)
    assert paths, "must write at least one file"
    for p in paths:
        assert p.endswith(".xml")
        assert not p.endswith(".gz")


def test_generate_chunks_at_1000_per_file(tmp_path, monkeypatch):
    # With 2500 events in a single day (small stream window keeps everything
    # bucketed to ~1-2 days), expect >=2 files per day.
    import config
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    cast = s.build_cast(seed=1337)
    # Use a 1-hour stream window so all events land on the same date
    monkeypatch.setattr(config, "STREAM_WINDOW_HOURS", 1)
    paths = gen.generate(mode="stream", t0=t0, cast=cast, target_events=2500, seed=1337)
    # >= 2 files (chunk_size=1000, 2500+ events)
    assert len(paths) >= 2
    # File names follow the chunk pattern: batch-NNNNNN-CCCC.xml
    for p in paths:
        assert "-" in p.rsplit("/", 1)[-1]
        assert p.endswith(".xml")


def test_make_4624_records_source_workstation():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_4624(rng=gen._utils.make_rng(1), ts=ts, user=cast.users[0],
                       endpoint=cast.crown_jewel, src_ip="10.4.7.12",
                       logon_type=3, workstation="WIN-EP05")
    fields = {d.get("Name"): d.text
              for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}
    assert fields["WorkstationName"] == "WIN-EP05"
    assert fields["IpAddress"] == "10.4.7.12"


def test_make_4728_member_added_to_global_group():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    el = gen.make_4728(rng=gen._utils.make_rng(1), ts=ts,
                       actor=cast.admin_users[0], member=cast.bob_target,
                       group_name="Tier0-Admins", endpoint=cast.crown_jewel)
    eid = el.find(".//{*}EventID") or el.find(".//EventID")
    assert eid.text == "4728"
    fields = {d.get("Name"): d.text
              for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}
    assert fields["TargetUserName"] == "Tier0-Admins"
    assert fields["MemberSid"] == cast.bob_target.sid
    # MemberName must carry the member's account name (not "-") so the OCSF
    # group_management.user.name resolves to the member, not just the SID.
    assert fields["MemberName"] == cast.bob_target.upn.split("@")[0]


def test_incident_g_emits_hop_chain_to_crown_jewel():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_g(gen._utils.make_rng(7), t0, cast)
    hops = []
    for _ts, el in events:
        eid = (el.find(".//{*}EventID") or el.find(".//EventID")).text
        if eid != "4624":
            continue
        fields = {d.get("Name"): d.text
                  for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}
        computer = (el.find(".//{*}Computer") or el.find(".//Computer")).text
        hops.append((fields["WorkstationName"], computer))
    path = cast.lateral_path
    assert len(hops) == len(path) - 1
    for i, (src_ws, dst_computer) in enumerate(hops):
        assert src_ws == path[i].hostname
        assert dst_computer == path[i + 1].fqdn


def test_incident_h_windows_has_foothold_and_escalation():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_h(gen._utils.make_rng(8), t0, cast)
    eids = []
    file_writes = []
    group_adds = []
    for _ts, el in events:
        eid = (el.find(".//{*}EventID") or el.find(".//EventID")).text
        eids.append(eid)
        fields = {d.get("Name"): d.text
                  for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}
        if eid == "11":
            file_writes.append(fields.get("TargetFilename", ""))
        if eid == "4728":
            group_adds.append((fields["TargetUserName"], fields["MemberSid"]))
    assert any("bob.target" in w and w.lower().endswith(".exe") for w in file_writes)
    assert "1" in eids
    assert ("Tier0-Admins", cast.bob_target.sid) in group_adds


def test_background_produces_some_host_to_host_logons():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(99)
    host_to_host = 0
    for _ in range(3000):
        _ts, el = gen._make_random_background(rng, t0, cast)
        eid = (el.find(".//{*}EventID") or el.find(".//EventID")).text
        if eid != "4624":
            continue
        fields = {d.get("Name"): d.text
                  for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}
        if fields.get("WorkstationName", "-") != "-":
            host_to_host += 1
    assert host_to_host > 20


def _eid(el):
    return (el.find(".//{*}EventID") or el.find(".//EventID")).text


def _fields(el):
    return {d.get("Name"): d.text
            for d in (el.findall(".//{*}EventData/{*}Data") or el.findall(".//EventData/Data"))}


def _computer(el):
    return (el.find(".//{*}Computer") or el.find(".//Computer")).text


def test_make_4768_and_4769_kerberos_fields():
    cast = s.build_cast(seed=1337)
    ts = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(1)
    tgt = gen.make_4768(rng, ts, cast.users[0], cast.crown_jewel, src_ip="10.4.7.7")
    tgs = gen.make_4769(rng, ts, cast.users[0], cast.crown_jewel, src_ip="10.4.7.7",
                        service_name="MSSQLSvc/srv-sql-01.lab.local:1433", encryption_type="0x17")
    assert _eid(tgt) == "4768" and _eid(tgs) == "4769"
    f = _fields(tgt)
    assert f["ServiceName"] == "krbtgt" and f["TicketEncryptionType"] == "0x12"
    assert f["IpAddress"] == "::ffff:10.4.7.7" and f["Status"] == "0x0"
    g = _fields(tgs)
    assert g["ServiceName"] == "MSSQLSvc/srv-sql-01.lab.local:1433"
    assert g["TicketEncryptionType"] == "0x17"
    assert g["TargetUserName"].lower().startswith(cast.users[0].upn.split("@")[0].lower())
    assert _computer(tgs) == cast.crown_jewel.fqdn


def test_incident_g_kerberoasting_and_backdoor_account():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_incident_g(gen._utils.make_rng(7), t0, cast)
    rubeus = [el for _t, el in events if _eid(el) == "1" and "kerberoast" in _fields(el).get("CommandLine", "").lower()]
    assert rubeus and _computer(rubeus[0]) == cast.win_ep05.fqdn
    rc4 = [_fields(el) for _t, el in events if _eid(el) == "4769" and _fields(el)["TicketEncryptionType"] == "0x17"]
    assert len({f["ServiceName"] for f in rc4}) >= 3
    assert {f["IpAddress"] for f in rc4} == {"::ffff:" + cast.win_ep05.ip}
    dc = cast.lateral_path[-1]
    created = [(el, _fields(el)) for _t, el in events if _eid(el) == "4720"]
    assert created and _computer(created[0][0]) == dc.fqdn
    assert created[0][1]["SubjectUserName"] == cast.alice_suspect.upn.split("@")[0]
    backdoor = created[0][1]["TargetUserName"]
    assert any(_eid(el) == "4728" and _fields(el)["TargetUserName"] == "Domain Admins"
               and _fields(el)["MemberName"] == backdoor for _t, el in events)


def test_account_lifecycle_emits_creations_resets_and_lockouts():
    from datetime import timedelta
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    events = gen._emit_account_lifecycle(gen._utils.make_rng(5), t0 - timedelta(days=1), t0, cast)
    by_eid = {}
    for ts, el in events:
        by_eid.setdefault(_eid(el), []).append((ts, el))
    for eid in ("4720", "4724", "4740"):
        assert by_eid.get(eid), f"no {eid}"
    # every lockout follows failed logons for the same account, shortly before
    for ts, el in by_eid["4740"]:
        user = _fields(el)["TargetUserName"]
        fails = [t for t, e in by_eid["4625"] if _fields(e)["TargetUserName"] == user and t <= ts]
        assert len(fails) >= 5 and (ts - min(fails)).total_seconds() <= 600


def test_background_includes_kerberos_tickets_on_the_dc():
    cast = s.build_cast(seed=1337)
    t0 = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    rng = gen._utils.make_rng(99)
    kerberos = []
    for _ in range(3000):
        _ts, el = gen._make_random_background(rng, t0, cast)
        if _eid(el) in ("4768", "4769"):
            kerberos.append(el)
    assert len(kerberos) > 50
    assert {_computer(el) for el in kerberos} == {cast.crown_jewel.fqdn}
    assert {_fields(el)["TicketEncryptionType"] for el in kerberos} == {"0x12"}
