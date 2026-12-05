"""Microsoft Defender XDR emission module.

Emits Advanced Hunting events wrapped in the Azure Event Hub diagnostic-
settings envelope:
    {time, tenantId, operationName, category: "AdvancedHunting-<Table>",
     properties: {...}, Tenant}

Mirrors vendor-samples/microsoft/defender_xdr/insights-logs-advancedhunting-*.json.
"""
from __future__ import annotations

import math
import os
import uuid
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

import _defender_tvm
import _scenario as _s
import _temporal
import _utils
import config


def _envelope(ts: datetime, category: str, properties: dict) -> dict:
    return {
        "time": _utils.iso8601(ts),
        "tenantId": config.TENANT_ID,
        "operationName": "Publish",
        "category": category,
        "_TimeReceivedBySvc": _utils.iso8601(ts - timedelta(seconds=1)),
        "properties": properties,
        "Tenant": "DefaultTenant",
    }


def make_device_logon(rng, ts, user, endpoint, remote_ip, action_type="LogonSuccess",
                       logon_type="Network", protocol="Kerberos"):
    props = {
        "AccountName": user.upn.split("@")[0],
        "AccountDomain": user.upn.split("@")[1].split(".")[0].lower(),
        "AccountSid": user.sid,
        "LogonType": logon_type,
        "DeviceName": endpoint.fqdn,
        "DeviceId": endpoint.device_id_defender,
        "ReportId": rng.randrange(1_000_000),
        "AppGuardContainerId": "",
        "LogonId": rng.randrange(1_000_000_000),
        "RemoteIP": remote_ip,
        "RemotePort": rng.randrange(1024, 65535),
        "RemoteDeviceName": "",
        "ActionType": action_type,
        "RemoteIPType": "Public" if not remote_ip.startswith(("10.", "172.", "192.168.")) else "Private",
        "IsLocalAdmin": user.is_admin,
        "Protocol": protocol,
        "FailureReason": None if action_type == "LogonSuccess" else "BadPassword",
        "Timestamp": _utils.iso8601(ts),
        "InitiatingProcessId": 0,
        "InitiatingProcessCreationTime": None,
        "InitiatingProcessFileName": None,
    }
    return _envelope(ts, "AdvancedHunting-DeviceLogonEvents", props)


def make_device_process(rng, ts, user, endpoint, command_line, image_path,
                         parent_image_path=r"C:\Windows\explorer.exe"):
    props = {
        "DeviceId": endpoint.device_id_defender,
        "DeviceName": endpoint.fqdn,
        "ActionType": "ProcessCreated",
        "FileName": Path(image_path).name,
        "FolderPath": str(Path(image_path).parent),
        "SHA1": "".join(f"{rng.randrange(16):x}" for _ in range(40)),
        "SHA256": "".join(f"{rng.randrange(16):x}" for _ in range(64)),
        "MD5": "".join(f"{rng.randrange(16):x}" for _ in range(32)),
        "FileSize": rng.randrange(10_000, 10_000_000),
        "ProcessVersionInfoCompanyName": "Microsoft Corporation",
        "ProcessVersionInfoProductName": Path(image_path).stem,
        "ProcessCommandLine": command_line,
        "ProcessIntegrityLevel": "Medium",
        "ProcessTokenElevation": "TokenElevationTypeDefault",
        "ProcessCreationTime": _utils.iso8601(ts),
        "ProcessId": rng.randrange(1000, 65535),
        "AccountName": user.upn.split("@")[0],
        "AccountDomain": user.upn.split("@")[1].split(".")[0].lower(),
        "AccountSid": user.sid,
        "InitiatingProcessFileName": Path(parent_image_path).name,
        "InitiatingProcessId": rng.randrange(1000, 65535),
        "InitiatingProcessCommandLine": parent_image_path,
        "Timestamp": _utils.iso8601(ts),
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-DeviceProcessEvents", props)


def make_device_file(rng, ts, user, endpoint, file_path, action_type="FileCreated"):
    # file_path is a Windows path; PureWindowsPath splits it correctly even when
    # the generator runs on Linux (plain Path would treat '\' as a name char).
    win_path = PureWindowsPath(file_path)
    props = {
        "DeviceId": endpoint.device_id_defender,
        "DeviceName": endpoint.fqdn,
        "ActionType": action_type,
        "FileName": win_path.name,
        "FolderPath": str(win_path.parent),
        "SHA1": "".join(f"{rng.randrange(16):x}" for _ in range(40)),
        "SHA256": "".join(f"{rng.randrange(16):x}" for _ in range(64)),
        "FileSize": rng.randrange(1_000, 5_000_000),
        "AccountName": user.upn.split("@")[0],
        "AccountDomain": user.upn.split("@")[1].split(".")[0].lower(),
        "Timestamp": _utils.iso8601(ts),
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-DeviceFileEvents", props)


def make_device_network(rng, ts, user, endpoint, remote_ip, remote_port,
                         action_type="ConnectionSuccess", protocol="Tcp"):
    props = {
        "DeviceId": endpoint.device_id_defender,
        "DeviceName": endpoint.fqdn,
        "ActionType": action_type,
        "RemoteIP": remote_ip,
        "RemotePort": remote_port,
        "RemoteIPType": "Public" if not remote_ip.startswith(("10.", "172.", "192.168.")) else "Private",
        "LocalIP": endpoint.ip,
        "LocalPort": rng.randrange(50000, 65535),
        "Protocol": protocol,
        "AccountName": user.upn.split("@")[0],
        "AccountDomain": user.upn.split("@")[1].split(".")[0].lower(),
        "InitiatingProcessFileName": "svchost.exe",
        "InitiatingProcessId": rng.randrange(1000, 65535),
        "Timestamp": _utils.iso8601(ts),
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-DeviceNetworkEvents", props)


def make_email_event(rng, ts, sender, recipient, subject, url=None,
                      delivery_action="Delivered"):
    network_message_id = str(uuid.uuid4())
    props = {
        "NetworkMessageId": network_message_id,
        "InternetMessageId": f"<{uuid.uuid4()}@{sender.split('@')[1]}>",
        "SenderFromAddress": sender,
        "SenderDisplayName": sender.split("@")[0].replace(".", " ").title(),
        "RecipientEmailAddress": recipient,
        "Subject": subject,
        "Timestamp": _utils.iso8601(ts),
        "DeliveryAction": delivery_action,
        "DeliveryLocation": "Inbox" if delivery_action == "Delivered" else "JunkFolder",
        "ThreatTypes": "Phish" if delivery_action == "DeliveredAsSpam" else "",
        "EmailDirection": "Inbound",
        "AttachmentCount": 0,
        "UrlCount": 1 if url else 0,
        "EmailLanguage": "en",
        "OrgLevelAction": "None",
        "OrgLevelPolicy": "",
        "UserLevelAction": "None",
        "UserLevelPolicy": "",
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-EmailEvents", props)


def make_email_url_info(rng, ts, network_message_id, url):
    props = {
        "Timestamp": _utils.iso8601(ts),
        "NetworkMessageId": network_message_id,
        "Url": url,
        "UrlDomain": url.split("/")[2] if "://" in url else url,
        "UrlLocation": "Body",
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-EmailUrlInfo", props)


def make_url_click(rng, ts, user, url, network_message_id=None):
    props = {
        "Timestamp": _utils.iso8601(ts),
        "Url": url,
        "AccountUpn": user.upn,
        "AccountObjectId": user.object_id,
        "ActionType": "ClickAllowed",
        "ThreatTypes": "Phish",
        "Workload": "Email",
        "IPAddress": f"10.4.{rng.randrange(1, 254)}.{rng.randrange(1, 254)}",
        "NetworkMessageId": network_message_id or str(uuid.uuid4()),
        "DetectionMethods": "URL detonation reputation",
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-UrlClickEvents", props)


def make_alert_info(rng, ts, cve_id, endpoint, alert_id,
                    title: str | None = None, severity: str | None = None):
    if title is None:
        title = f"Suspicious activity related to {cve_id} on {endpoint.hostname}"
    if severity is None:
        severity = rng.choice(["High", "Medium"])
    props = {
        "AlertId": alert_id,
        "Timestamp": _utils.iso8601(ts),
        "Title": title,
        "Category": "Exploit",
        "Severity": severity,
        "ServiceSource": "Microsoft Defender for Endpoint",
        "DetectionSource": "EDR",
        "AttackTechniques": "T1190",
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-AlertInfo", props)


def make_alert_evidence(rng, ts, cve_id, endpoint, alert_id,
                        title: str | None = None, severity: str | None = None):
    # AlertEvidence denormalizes the alert-context columns from AlertInfo so
    # detection rules can filter on Title/Severity without a self-join.
    if title is None:
        title = f"Suspicious activity related to {cve_id} on {endpoint.hostname}"
    if severity is None:
        severity = rng.choice(["High", "Medium"])
    props = {
        "AlertId": alert_id,
        "Timestamp": _utils.iso8601(ts),
        "Title": title,
        "Category": "Exploit",
        "Severity": severity,
        "ServiceSource": "Microsoft Defender for Endpoint",
        "DetectionSource": "EDR",
        "AttackTechniques": "T1190",
        "DeviceId": endpoint.device_id_defender,
        "DeviceName": endpoint.fqdn,
        "EntityType": "Machine",
        "EvidenceRole": "Impacted",
        "AdditionalFields": '{"ThreatId":"' + cve_id + '","ThreatName":"' + cve_id + '"}',
        "ReportId": rng.randrange(1_000_000),
    }
    return _envelope(ts, "AdvancedHunting-AlertEvidence", props)


# ─── generate() entry point ────────────────────────────────────────────────

def generate(mode: str, t0: datetime, cast: _s.Cast, target_events: int,
             seed: int, cve_ids: list[str]) -> list[str]:
    """Generate Defender XDR events; parallelize background chunks."""
    rng = _utils.make_rng(seed)
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["defender_xdr"]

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
            incident_events.extend(_emit_incident_g(rng, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_b(rng, window_start, t0, cast, cve_ids))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_c(rng, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_e_ioc(rng, window_start, t0, cast, count=80))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_f_exfil(rng, window_start, t0, cast))
        if incident_events:
            paths.extend(_write_jsonl_batch(incident_events, out_root, seed, run_id, 0))
            incident_events = None

    # 2. Background — parallelize across processes.
    chunk_size = config.GEN_CHUNK_SIZE
    if target_events <= 0:
        return paths + _tvm_paths(mode, t0, cast, seed)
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

    return paths + _tvm_paths(mode, t0, cast, seed)


def _tvm_paths(mode, t0, cast, seed) -> list[str]:
    """TVM snapshots into the same directory; own RNG, so other files are unchanged."""
    if not _utils.first_shard():   # the daily snapshot: shard 0 only
        return []
    if not config.EXPOSURE_ENABLED:
        return []
    return _defender_tvm.generate(mode, t0, cast, seed,
                                  fixture=_defender_tvm.load_checked_fixture())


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
    """Bucket a batch by (date, AH-table) and write one file per group.

    Filename includes run_id so stream runs don't overwrite seed files.
    """
    by_key: dict[tuple[str, str], list[dict]] = {}
    for ts, ev in events:
        date_str = ts.strftime("%Y-%m-%d")
        cat = ev["category"].replace("AdvancedHunting-", "").lower()
        by_key.setdefault((date_str, cat, config.DEFENDER_FOLDERS.get(ev["category"], config.DEFENDER_DEFAULT_FOLDER)),
                          []).append(ev)
    paths: list[str] = []
    for (date_str, cat, folder), evs in sorted(by_key.items()):   # folder: config.DEFENDER_FOLDERS
        path = str(out_root / folder / date_str /
                   f"insights-logs-advancedhunting-{cat}-{seed:06d}-{run_id}-{batch_idx:05d}.json")
        _utils.write_jsonl(evs, path)
        paths.append(path)
    return paths


def _make_random_background(rng, ts, cast):
    weights = [(0.30, "process"), (0.25, "file"), (0.20, "network"),
               (0.15, "logon"), (0.10, "email_normal")]
    r = rng.random()
    cum = 0
    choice = "process"
    for w, c in weights:
        cum += w
        if r < cum:
            choice = c
            break
    user = rng.choice(cast.users)
    endpoint = rng.choice(cast.endpoints)
    if choice == "process":
        return ts, make_device_process(rng, ts, user, endpoint,
                                         command_line="C:\\Windows\\System32\\cmd.exe /c whoami",
                                         image_path=r"C:\Windows\System32\cmd.exe")
    elif choice == "file":
        return ts, make_device_file(rng, ts, user, endpoint,
                                      file_path=_s.random_created_file(rng, user.upn.split('@')[0]))
    elif choice == "network":
        return ts, make_device_network(rng, ts, user, endpoint,
                                         remote_ip=f"10.4.{rng.randrange(1, 255)}.{rng.randrange(1, 255)}",
                                         remote_port=rng.choice([80, 443, 53]))
    elif choice == "logon":
        return ts, make_device_logon(rng, ts, user, endpoint,
                                       remote_ip=f"10.4.{rng.randrange(1, 255)}.{rng.randrange(1, 255)}")
    elif choice == "email_normal":
        peer = rng.choice(cast.users)
        return ts, make_email_event(rng, ts, sender=peer.upn,
                                      recipient=user.upn,
                                      subject=f"FYI: weekly report #{rng.randrange(100)}")


class _ServerAsEndpoint:
    def __init__(self, srv):
        self.hostname = srv.hostname
        self.fqdn = srv.fqdn
        self.ip = srv.ip
        self.device_id_defender = "".join(f"{(i * 5) % 16:x}" for i in range(40))
        self.os_platform = "Windows"


def _as_endpoint(node):
    return node if hasattr(node, "device_id_defender") else _ServerAsEndpoint(node)


def _emit_incident_g(rng, t0, cast):
    """Incident G mirror: alice's lateral logons + connections seen by Defender."""
    anchor = _s.incident_anchor("G", t0)
    out = []
    path = cast.lateral_path
    for i in range(len(path) - 1):
        src, dst = _as_endpoint(path[i]), _as_endpoint(path[i + 1])
        hop_ts = anchor + timedelta(minutes=10 * i)
        logon_type = "RemoteInteractive" if i == len(path) - 2 else "Network"
        port = 3389 if logon_type == "RemoteInteractive" else 445
        out.append((hop_ts, make_device_network(rng, hop_ts, cast.alice_suspect, src,
                                                 remote_ip=dst.ip, remote_port=port)))
        out.append((hop_ts + timedelta(seconds=5),
                    make_device_logon(rng, hop_ts + timedelta(seconds=5),
                                      cast.alice_suspect, dst,
                                      remote_ip=src.ip, logon_type=logon_type)))
    return out


def _emit_incident_a(rng, t0, cast):
    """Incident A: alice's suspicious DeviceLogon + 1h follow-up."""
    anchor = _s.incident_anchor("A", t0)
    out = []
    win = cast.win_ep05
    out.append((anchor, make_device_logon(rng, anchor, cast.alice_suspect, win,
                                            remote_ip="185.220.101.42",
                                            logon_type="RemoteInteractive")))
    pwsh_ts = anchor + timedelta(minutes=3)
    out.append((pwsh_ts, make_device_process(rng, pwsh_ts, cast.alice_suspect, win,
                                                command_line=config.ENCODED_PS_COMMAND_LINE,
                                                image_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")))
    net_ts = anchor + timedelta(minutes=5)
    out.append((net_ts, make_device_network(rng, net_ts, cast.alice_suspect, win,
                                              remote_ip="185.220.101.42", remote_port=443)))
    file_ts = anchor + timedelta(minutes=20)
    out.append((file_ts, make_device_file(rng, file_ts, cast.alice_suspect, win,
                                            file_path=r"\\fileshare\sensitive\Q4-strategy.xlsx",
                                            action_type="FileRead")))
    return out


def _emit_incident_b(rng, window_start, t0, cast, cve_ids):
    """Incident B: 14 AlertInfo+AlertEvidence events referencing real CVEs.

    Title and Severity are computed once per alert and passed to both the
    AlertInfo and AlertEvidence emitters so the two rows agree.
    """
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    for cve in cve_ids[:14]:
        ts = sampler.sample(rng)
        endpoint = rng.choice(cast.endpoints)
        alert_id = f"ALT-{rng.randrange(100000, 999999)}"
        title = f"Suspicious activity related to {cve} on {endpoint.hostname}"
        severity = rng.choice(["High", "Medium"])
        out.append((ts, make_alert_info(rng, ts, cve, endpoint, alert_id,
                                          title=title, severity=severity)))
        out.append((ts + timedelta(seconds=1),
                    make_alert_evidence(rng, ts + timedelta(seconds=1), cve, endpoint, alert_id,
                                          title=title, severity=severity)))
    return out


def _emit_incident_c(rng, t0, cast):
    """Incident C: phishing email to 12 users including bob + 3 click-throughs."""
    anchor = _s.incident_anchor("C", t0)
    out = []
    url = "https://bit.ly/contoso-q4-bonus"
    recipients = [cast.bob_target] + rng.sample([u for u in cast.users if u != cast.bob_target], 11)
    nmid = str(uuid.uuid4())
    for rec in recipients:
        out.append((anchor, make_email_event(rng, anchor,
                                               sender="payroll@contos0.com",
                                               recipient=rec.upn,
                                               subject="Urgent: Q4 Bonus Statement",
                                               url=url)))
    out.append((anchor + timedelta(seconds=1),
                make_email_url_info(rng, anchor + timedelta(seconds=1), nmid, url)))
    # 3 click-throughs
    for clicker in rng.sample(recipients, 3):
        click_ts = anchor + timedelta(minutes=rng.randrange(5, 120))
        out.append((click_ts, make_url_click(rng, click_ts, clicker, url, nmid)))
    return out


def _emit_incident_e_ioc(rng, window_start, t0, cast, count):
    """Incident E: DeviceNetworkEvents to IoC IPs."""
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    for _ in range(count):
        ts = sampler.sample(rng)
        user = rng.choice(cast.users)
        endpoint = rng.choice(cast.endpoints)
        ioc = rng.choice(_s.IOC_IPS)
        out.append((ts, make_device_network(rng, ts, user, endpoint, remote_ip=ioc, remote_port=443)))
    return out


def _emit_incident_f_exfil(rng, window_start, t0, cast):
    """Incident F: ~140 outbound emails from carol + 200 file reads."""
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    # 140 outbound from carol — model as EmailEvents with EmailDirection=Outbound
    for _ in range(140):
        ts = sampler.sample(rng)
        peer_local = "external" + str(rng.randrange(100))
        ev = make_email_event(rng, ts, sender=cast.carol_exfil.upn,
                                recipient=f"{peer_local}@external.example.com",
                                subject=f"Forwarded: doc #{rng.randrange(1000)}")
        ev["properties"]["EmailDirection"] = "Outbound"
        out.append((ts, ev))
    # 200 file reads from sensitive paths
    for _ in range(200):
        ts = sampler.sample(rng)
        endpoint = rng.choice(cast.endpoints)
        target = f"\\\\fileshare\\quarterly-reports\\Q{rng.randrange(1,5)}-{rng.randrange(2024,2027)}-{rng.randrange(1000)}.xlsx"
        out.append((ts, make_device_file(rng, ts, cast.carol_exfil, endpoint, file_path=target,
                                           action_type="FileRead")))
    return out
