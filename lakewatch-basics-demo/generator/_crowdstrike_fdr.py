"""CrowdStrike Falcon FDR (per-event schema) emission module.

Mirrors the shape of
  real CrowdStrike Falcon FDR samples (not in this repository)

Fields use Falcon's stringified types — most numbers come as strings,
timestamps as "<epoch_seconds>.<millis>" strings.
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

CID = "15b6cef151174e13b1dc9b110ff60b6f"   # fake but stable customer ID
CONFIG_BUILD = "1007.4.0015601.1"
CONFIG_STATE_HASH = "1182173713"

# Internal AD/corporate DNS resolvers that answer endpoint lookups. The DASL
# preset maps DnsRequest.RespondingDnsServer -> dst_endpoint.ip.
CORP_DNS_SERVERS = ["10.4.0.10", "10.4.0.11"]


def _dns_answer_ips(rng, count):
    """A few plausible public A-record answers for a resolved domain."""
    return [f"{rng.randrange(11, 223)}.{rng.randrange(0, 255)}."
            f"{rng.randrange(0, 255)}.{rng.randrange(1, 254)}" for _ in range(count)]

# Benign, everyday process activity for background noise — (command_line, image_file_name).
# Full image paths mirror what Falcon reports and keep the "Process" column readable.
_BACKGROUND_PROCESSES = [
    (r"C:\Windows\System32\cmd.exe /c whoami",
     r"C:\Windows\System32\cmd.exe"),
    (r"C:\Windows\System32\ipconfig.exe /all",
     r"C:\Windows\System32\ipconfig.exe"),
    (r"C:\Windows\System32\net.exe use",
     r"C:\Windows\System32\net.exe"),
    (r"C:\Windows\System32\tasklist.exe",
     r"C:\Windows\System32\tasklist.exe"),
    (r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer',
     r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    (r'"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"',
     r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile Get-Process",
     r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
    (r"C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
     r"C:\Windows\System32\reg.exe"),
]


def _base(rng, ts, event_simple_name, endpoint=None) -> dict:
    """Build the fields common to all Falcon FDR events."""
    eid = "".join(f"{rng.randrange(16):x}" for _ in range(8)) + "-1b62-11ed-" + \
          "".join(f"{rng.randrange(16):x}" for _ in range(4)) + "-" + \
          "".join(f"{rng.randrange(16):x}" for _ in range(12))
    return {
        "id": eid,
        "cid": CID,
        "aid": endpoint.device_id_crowdstrike if endpoint else "00000000000000000000000000000000",
        "aip": endpoint.ip if endpoint else "10.4.0.1",
        # ProcessRollup2 carries no hostname in raw Falcon data — the agent id (aid)
        # is the join key to aidmaster. Our DASL preset maps device.name straight from
        # ComputerName, so we surface the resolved fqdn here for every event.
        "ComputerName": endpoint.fqdn if endpoint else "",
        "event_platform": "Win" if (endpoint is None or endpoint.os_platform == "Windows") else "Mac",
        "ConfigBuild": CONFIG_BUILD,
        "ConfigStateHash": CONFIG_STATE_HASH,
        "EffectiveTransmissionClass": "2",
        "Entitlements": "15",
        "event_simpleName": event_simple_name,
        "timestamp": str(_utils.epoch_millis(ts)),
        "ContextTimeStamp": _utils.epoch_seconds_str(ts),
    }


def make_process_rollup2(rng, ts, endpoint, command_line, image_file_name,
                           user=None, parent_image=r"C:\Windows\explorer.exe", sha256=None):
    ev = _base(rng, ts, "ProcessRollup2", endpoint)
    if user is not None:
        # Raw Falcon ProcessRollup2 has no UserName; UserSid/AuthenticationId appear
        # on ~40% of events (user-context processes). Our preset reads process.user.name
        # straight from UserName, so we surface the resolved account name there.
        ev["UserName"] = user.upn.split("@")[0]
        ev["UserSid"] = user.sid
        ev["AuthenticationId"] = str(rng.randrange(100_000_000, 999_999_999))
        ev["ParentAuthenticationId"] = str(rng.randrange(100_000_000, 999_999_999))
    ev.update({
        "name": "ProcessRollup2V19",
        "RawProcessId": str(rng.randrange(1000, 65535)),
        "TargetProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "ParentProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "SourceProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "SessionProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "ProcessGroupId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "ImageFileName": image_file_name,
        "ParentBaseFileName": Path(parent_image).name,
        "CommandLine": command_line,
        "SHA256HashData": sha256 or "".join(f"{rng.randrange(16):x}" for _ in range(64)),
        "SHA1HashData": "".join(f"{rng.randrange(16):x}" for _ in range(40)),
        "MD5HashData": "".join(f"{rng.randrange(16):x}" for _ in range(32)),
        "ProcessStartTime": _utils.epoch_seconds_str(ts),
        "ProcessEndTime": "",
        "UID": "0",
        "RUID": "0",
        "SVUID": "0",
        "GID": "0",
        "RGID": "0",
        "SVGID": "0",
        "Tags": "27, 12094627905582, 12094627906234",
        "SourceThreadId": "0",
    })
    return ev


def make_synthetic_process_rollup2(rng, ts, endpoint, command_line, image_file_name):
    ev = make_process_rollup2(rng, ts, endpoint, command_line, image_file_name)
    ev["event_simpleName"] = "SyntheticProcessRollup2"
    ev["name"] = "SyntheticProcessRollup2V11"
    return ev


def make_end_of_process(rng, ts, endpoint):
    ev = _base(rng, ts, "EndOfProcess", endpoint)
    ev.update({
        "name": "EndOfProcessV3",
        "TargetProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "ExitCode": str(rng.choice([0, 1, -1, 255])),
        "ProcessEndTime": _utils.epoch_seconds_str(ts),
    })
    return ev


def make_network_connect_ip4(rng, ts, endpoint, remote_ip, remote_port,
                                local_port=None, protocol="6"):
    ev = _base(rng, ts, "NetworkConnectIP4", endpoint)
    ev.update({
        "name": "NetworkConnectIP4MacV12" if endpoint.os_platform == "Mac" else "NetworkConnectIP4V16",
        "ContextProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "LocalAddressIP4": endpoint.ip,
        "LocalPort": str(local_port or rng.randrange(50000, 65535)),
        "RemoteAddressIP4": remote_ip,
        "RemotePort": str(remote_port),
        "Protocol": protocol,
        "ConnectionFlags": "0",
        "ConnectionDirection": "0",   # outbound (FDR: 0 = outbound, 1 = inbound)
        "InContext": "0",
    })
    return ev


def make_dns_request(rng, ts, endpoint, domain, query_status="0", request_type="1",
                     answer_ips=None):
    ev = _base(rng, ts, "DnsRequest", endpoint)
    ev.update({
        "name": "DnsRequestMacV2" if endpoint.os_platform == "Mac" else "DnsRequestV7",
        "ContextProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "ContextThreadId": "0",
        "DomainName": domain,
        "QueryStatus": query_status,
        "RequestType": request_type,
        "CNAMERecords": "",
        # Resolver that answered the query -> dst_endpoint.ip in OCSF.
        "RespondingDnsServer": rng.choice(CORP_DNS_SERVERS),
        "DnsRequestCount": "1",
    })
    # Successful lookups return address records (-> OCSF answers[]). Falcon
    # formats *Records as ';'-separated lists with a trailing ';'.
    if query_status == "0":
        ips = answer_ips if answer_ips is not None else _dns_answer_ips(rng, rng.randint(1, 3))
        ev["IP4Records"] = ";".join(ips) + ";"
        ev["FirstIP4Record"] = ips[0]
        ev["DnsResponseType"] = rng.choice(["1", "2"])
    return ev


def make_suspicious_dns_request(rng, ts, endpoint, domain):
    ev = make_dns_request(rng, ts, endpoint, domain)
    ev["event_simpleName"] = "SuspiciousDnsRequest"
    ev["name"] = "SuspiciousDnsRequestV1"
    return ev


# Realistic user-agent strings for HTTP events (browser + a couple of tools).
_HTTP_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]
_HTTP_STATUS_TEXT = {
    200: "OK", 204: "No Content", 301: "Moved Permanently", 304: "Not Modified",
    403: "Forbidden", 404: "Not Found", 500: "Internal Server Error",
}
# Ordinary request paths for background HTTP noise.
_BENIGN_HTTP_PATHS = [
    "/", "/api/v1/status", "/login", "/static/app.js", "/health",
    "/favicon.ico", "/assets/main.css", "/download/update.bin",
]


def make_http_request(rng, ts, endpoint, host, path="/", method="GET",
                      status=200, remote_ip=None, remote_port=443,
                      user_agent=None):
    """CrowdStrike Falcon HttpRequest event.

    The DASL preset (falcon_per_event_schema) maps this to OCSF http_activity:
      HttpMethod            -> http_request.http_method
      HttpHost + HttpPath   -> http_request.url
      HttpUserAgent         -> http_request.user_agent
      HttpStatus            -> http_response.code
      LocalAddressIP4       -> src_endpoint.ip   (ConnectionDirection outbound)
      RemoteAddressIP4      -> dst_endpoint.ip
      HttpHost              -> dst_endpoint.domain
    Numeric fields are stringified to match Falcon's per-event schema (the
    preset reads them back with try_variant_get, which coerces the strings).
    """
    ev = _base(rng, ts, "HttpRequest", endpoint)
    ev.update({
        "name": "HttpRequestV1",
        "ContextProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "LocalAddressIP4": endpoint.ip,
        "LocalPort": str(rng.randrange(50000, 65535)),
        "RemoteAddressIP4": remote_ip or "0.0.0.0",
        "RemotePort": str(remote_port),
        "ConnectionDirection": "0",   # outbound (FDR: 0 = outbound, 1 = inbound)
        "HttpMethod": method,
        "HttpHost": host,
        "HttpPath": path,
        "HttpUserAgent": user_agent or rng.choice(_HTTP_USER_AGENTS),
        "HttpStatus": str(status),
        "HttpStatusText": _HTTP_STATUS_TEXT.get(status, ""),
        "HttpBodyLength": str(rng.randrange(0, 500_000)),
    })
    return ev


def make_file_create_info(rng, ts, endpoint, target_filename):
    ev = _base(rng, ts, "FileCreateInfo", endpoint)
    ev.update({
        "name": "FileCreateInfoV7",
        "ContextProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "TargetFileName": target_filename,
        "OperationFlags": "0",
        "MajorFunction": "0",
        "MinorFunction": "0",
        "IrpFlags": "0",
    })
    return ev


def make_file_open_info(rng, ts, endpoint, target_filename):
    ev = make_file_create_info(rng, ts, endpoint, target_filename)
    ev["event_simpleName"] = "FileOpenInfo"
    ev["name"] = "FileOpenInfoV6"
    return ev


# Logon types whose client is another host (network, network cleartext, remote interactive):
# ClientComputerName is that client, not the sensor host.
_REMOTE_LOGON_TYPES = {"3", "8", "10"}


def make_user_logon(rng, ts, endpoint, user, logon_type="11", remote_ip="127.0.0.1",
                    client_hostname=None):
    """``ClientComputerName`` is the client of the logon: the sensor host for a local logon, else
    ``client_hostname``. A remote logon without a known client name has no ClientComputerName."""
    ev = _base(rng, ts, "UserLogon", endpoint)
    ev.update({
        "name": "UserLogonV8",
        "UserName": user.upn.split("@")[0],
        "UserPrincipal": user.upn.replace("@", "@corp."),
        "UserSid": user.sid,
        "LogonDomain": user.upn.split("@")[1].split(".")[0],
        "LogonType": logon_type,
        "LogonTime": _utils.epoch_seconds_str(ts),
        "LogonServer": "DC2",
        "AuthenticationPackage": "Negotiate",
        "AuthenticationId": str(rng.randrange(100_000_000, 999_999_999)),
        "PasswordLastSet": "",
        "ClientComputerName": endpoint.hostname,
        "UserFlags": "49444",
        "UserLogonFlags": "0",
        "UserIsAdmin": "1" if user.is_admin else "0",
        "EventOrigin": "1",
        "RemoteAccount": "1",
        "ContextThreadId": str(rng.randrange(100_000_000_000, 999_999_999_999)),
        "ContextProcessId": str(rng.randrange(10_000_000_000_000, 99_999_999_999_999)),
        "RemoteAddressIP4": remote_ip,
    })
    client = client_hostname or (None if str(logon_type) in _REMOTE_LOGON_TYPES else endpoint.hostname)
    if client:
        ev["ClientComputerName"] = client
    else:
        del ev["ClientComputerName"]
    return ev


def make_user_logon_failed(rng, ts, endpoint, user, failure_reason="0xC000006A"):
    ev = make_user_logon(rng, ts, endpoint, user)
    ev["event_simpleName"] = "UserLogonFailed"
    ev["name"] = "UserLogonFailedV4"
    ev["Status"] = failure_reason
    return ev


# ─── generate() entry point ────────────────────────────────────────────────

def generate(mode: str, t0: datetime, cast: _s.Cast, target_events: int,
             seed: int) -> list[str]:
    """Generate CrowdStrike FDR events; parallelize background chunks."""
    rng = _utils.make_rng(seed)
    out_root = Path(config.VOLUME_BASE) / config.SOURCE_DIRS["crowdstrike_fdr"]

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
            incident_events.extend(_emit_incident_i(rng, t0, cast))
        incident_events.extend(_emit_incident_j_beacon(rng, window_start, t0, cast))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_e_ioc(rng, window_start, t0, cast, count=120))
        if config.PLANT_INCIDENTS:
            incident_events.extend(_emit_incident_f_exfil(rng, window_start, t0, cast, count=250))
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
    """Bucket by folder (config.CROWDSTRIKE_FOLDERS) and date; one file per folder and day for this batch."""
    by_date: dict[tuple[str, str], list[dict]] = {}
    for ts, ev in events:
        folder = config.CROWDSTRIKE_FOLDERS.get(ev["event_simpleName"], config.CROWDSTRIKE_DEFAULT_FOLDER)
        by_date.setdefault((folder, ts.strftime("%Y-%m-%d")), []).append(ev)
    paths: list[str] = []
    for (folder, date_str), evs in sorted(by_date.items()):
        path = str(out_root / folder / date_str / f"falcon-{seed:06d}-{run_id}-{batch_idx:05d}.jsonl")
        _utils.write_jsonl(evs, path)
        paths.append(path)
    return paths


def _make_random_background(rng, ts, cast):
    weights = [(0.25, "process"), (0.25, "network"), (0.18, "dns"),
               (0.12, "http"), (0.10, "file"), (0.10, "logon")]
    r = rng.random()
    cum = 0
    choice = "process"
    for w, c in weights:
        cum += w
        if r < cum:
            choice = c
            break
    endpoint = rng.choice(cast.endpoints)
    user = rng.choice(cast.users)
    if choice == "process":
        command_line, image_file_name = rng.choice(_BACKGROUND_PROCESSES)
        return ts, make_process_rollup2(rng, ts, endpoint,
                                          command_line=command_line,
                                          image_file_name=image_file_name,
                                          user=user)
    elif choice == "network":
        if rng.random() < config.BENIGN_EXTERNAL_PROB:
            _dom, remote = rng.choice(_s.BENIGN_EXTERNAL_DESTS)
            port = rng.choice([80, 443])
        elif cast.servers and rng.random() < 0.25:
            remote = rng.choice(cast.servers).ip
            port = rng.choice([445, 3389, 5985, 1433])
        else:
            remote = f"10.4.{rng.randrange(1, 255)}.{rng.randrange(1, 255)}"
            port = rng.choice([80, 443, 53, 22])
        return ts, make_network_connect_ip4(rng, ts, endpoint, remote_ip=remote, remote_port=port)
    elif choice == "dns":
        if rng.random() < config.BENIGN_EXTERNAL_PROB:
            dom, ip = rng.choice(_s.BENIGN_EXTERNAL_DESTS)
            return ts, make_dns_request(rng, ts, endpoint, domain=dom, answer_ips=[ip])
        return ts, make_dns_request(rng, ts, endpoint,
                                      domain=f"server{rng.randrange(20)}.example.com")
    elif choice == "http":
        if rng.random() < config.BENIGN_EXTERNAL_PROB:
            # Human browsing to a benign external site (host + its A record).
            dom, ip = rng.choice(_s.BENIGN_EXTERNAL_DESTS)
            method = rng.choice(["GET", "GET", "GET", "POST"])
            status = rng.choice([200, 200, 200, 304, 404])
            return ts, make_http_request(rng, ts, endpoint, host=dom,
                                          path=rng.choice(_BENIGN_HTTP_PATHS),
                                          method=method, status=status, remote_ip=ip)
        # Internal web/app server traffic.
        web = [s for s in cast.servers if s.role == "web"]
        if web and rng.random() < 0.5:
            srv = rng.choice(web)
            host, ip = srv.fqdn, srv.ip
        else:
            ip = f"10.4.{rng.randrange(1, 255)}.{rng.randrange(1, 255)}"
            host = f"intranet{rng.randrange(20)}.lab.local"
        return ts, make_http_request(rng, ts, endpoint, host=host,
                                      path=rng.choice(_BENIGN_HTTP_PATHS),
                                      method="GET", status=200,
                                      remote_ip=ip, remote_port=rng.choice([80, 443]))
    elif choice == "file":
        win_path = _s.random_created_file(rng, user.upn.split('@')[0])
        # Falcon reports device paths, not drive letters.
        target = win_path.replace("C:\\", "\\Device\\HarddiskVolume2\\", 1)
        if win_path.lower().endswith((".exe", ".ps1", ".bat", ".psm1", ".dll")):
            return ts, make_file_create_info(rng, ts, endpoint, target_filename=target)
        return ts, make_file_open_info(rng, ts, endpoint, target_filename=target)
    elif choice == "logon":
        return ts, make_user_logon(rng, ts, endpoint, user)


class _ServerAsEndpoint:
    """Adapt a Server to the endpoint fields the Falcon factories read."""
    def __init__(self, srv):
        self.hostname = srv.hostname
        self.fqdn = srv.fqdn
        self.ip = srv.ip
        self.device_id_crowdstrike = "".join(f"{(i * 7) % 16:x}" for i in range(32))
        self.os_platform = "Windows"


def _as_endpoint(node):
    return node if hasattr(node, "device_id_crowdstrike") else _ServerAsEndpoint(node)


def _emit_incident_g(rng, t0, cast):
    """Incident G mirror: alice's lateral logons + connections seen by Falcon."""
    anchor = _s.incident_anchor("G", t0)
    out = []
    path = cast.lateral_path
    for i in range(len(path) - 1):
        src, dst = _as_endpoint(path[i]), _as_endpoint(path[i + 1])
        hop_ts = anchor + timedelta(minutes=10 * i)
        logon_type = "10" if i == len(path) - 2 else "3"
        port = 3389 if logon_type == "10" else 445
        out.append((hop_ts, make_network_connect_ip4(rng, hop_ts, src,
                                                      remote_ip=dst.ip, remote_port=port)))
        out.append((hop_ts + timedelta(seconds=5),
                    make_user_logon(rng, hop_ts + timedelta(seconds=5), dst,
                                    cast.alice_suspect, logon_type=logon_type,
                                    remote_ip=src.ip, client_hostname=src.hostname)))
    return out


def _emit_incident_i(rng, t0, cast):
    """Incident I: attacker infra cluster — DNS resolutions, connections, payloads."""
    infra = _s.build_attacker_infra()
    sampler = _temporal.sampler_for(t0 - timedelta(days=config.SEED_HISTORY_DAYS), t0)
    out = []
    # A fixed fan-in set of internal hosts touches the infra.
    hosts = cast.endpoints[:config.INFRA_FANIN_HOSTS]
    for dom, ips in infra.domain_to_ips.items():
        for host in hosts:
            ts = sampler.sample(rng)
            out.append((ts, make_suspicious_dns_request(rng, ts, host, dom)))
            # Explicit resolved record with the DETERMINISTIC shared IPs.
            dns_ts = ts + timedelta(seconds=1)
            out.append((dns_ts, make_dns_request(rng, dns_ts, host, dom, answer_ips=ips)))
            for ip in ips:
                net_ts = ts + timedelta(seconds=2)
                out.append((net_ts, make_network_connect_ip4(rng, net_ts, host,
                                                              remote_ip=ip, remote_port=443)))
            # HTTP hop over the resolved infra IP — completes the
            # DNS -> network -> HTTP chain to the SAME domain+IP (the
            # entity-resolution / temporal-binding worked example). Payload
            # domains serve a GET download; the rest look like C2 check-ins.
            http_ts = ts + timedelta(seconds=3)
            if dom in infra.domain_to_hash:
                http_method, http_path, http_status = "GET", "/download/stage2.bin", 200
            else:
                http_method, http_path, http_status = "POST", "/gate.php", 200
            out.append((http_ts, make_http_request(rng, http_ts, endpoint=host,
                        host=dom, path=http_path, method=http_method,
                        status=http_status, remote_ip=ips[0])))
            # Payload execution with a stable hash on domains that drop one.
            if dom in infra.domain_to_hash:
                p_ts = ts + timedelta(seconds=5)
                out.append((p_ts, make_process_rollup2(rng, p_ts, host,
                            command_line=r"C:\Users\Public\update.exe",
                            image_file_name=r"C:\Users\Public\update.exe",
                            user=cast.users[0],
                            sha256=infra.domain_to_hash[dom])))
    return out


def _emit_incident_j_beacon(rng, window_start, t0, cast):
    """Incident J: periodic C2 beacons from dedicated compromised hosts.

    Each profile is one host -> one C2 dst at a fixed cadence + jitter, emitting a
    matched DNS lookup + network connection per tick, so the beacon signature
    appears in both dns_activity and network_activity. Hosts sit outside Incident
    I's fan-in set so each beacon is a clean single-host->single-dst signature.

    active_start is clamped to window_start (like incidents E/F) so stream-mode
    runs do not re-emit multi-day beacon history into historical date files.
    """
    if not config.BEACON_ENABLED:
        return []
    out = []
    base = config.INFRA_FANIN_HOSTS + 2   # skip Incident I's fan-in hosts (0..7)
    for i, (domain, ip, interval_s, jitter, active_days) in enumerate(_s.BEACON_C2):
        host = cast.endpoints[(base + i) % len(cast.endpoints)]
        active_start = max(t0 - timedelta(days=active_days), window_start)
        ticks = _temporal.beacon_schedule(active_start, t0, interval_s, jitter, rng)
        for ts in ticks:
            out.append((ts, make_dns_request(rng, ts, host, domain, answer_ips=[ip])))
            net_ts = ts + timedelta(seconds=1)
            out.append((net_ts, make_network_connect_ip4(rng, net_ts, host,
                                                          remote_ip=ip, remote_port=443)))
    return out


def _emit_incident_a(rng, t0, cast):
    anchor = _s.incident_anchor("A", t0)
    out = []
    win = cast.win_ep05
    out.append((anchor, make_user_logon(rng, anchor, win, cast.alice_suspect,
                                          logon_type="10", remote_ip="185.220.101.42")))
    pwsh_ts = anchor + timedelta(minutes=3)
    out.append((pwsh_ts, make_process_rollup2(rng, pwsh_ts, win,
                                                command_line=config.ENCODED_PS_COMMAND_LINE,
                                                image_file_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                                user=cast.alice_suspect)))
    dns_ts = anchor + timedelta(minutes=4)
    out.append((dns_ts, make_suspicious_dns_request(rng, dns_ts, win, "c2.example.bad")))
    net_ts = anchor + timedelta(minutes=5)
    out.append((net_ts, make_network_connect_ip4(rng, net_ts, win,
                                                   remote_ip="185.220.101.42", remote_port=443)))
    return out


def _emit_incident_e_ioc(rng, window_start, t0, cast, count):
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    for _ in range(count):
        ts = sampler.sample(rng)
        endpoint = rng.choice(cast.endpoints)
        ioc = rng.choice(_s.IOC_IPS)
        out.append((ts, make_network_connect_ip4(rng, ts, endpoint, remote_ip=ioc, remote_port=443)))
    return out


def _emit_incident_f_exfil(rng, window_start, t0, cast, count):
    sampler = _temporal.sampler_for(window_start, t0)
    out = []
    for _ in range(count):
        ts = sampler.sample(rng)
        endpoint = rng.choice(cast.endpoints)
        target = f"\\Device\\HarddiskVolume2\\fileshare\\quarterly-reports\\Q{rng.randrange(1,5)}-{rng.randrange(2024,2027)}-{rng.randrange(1000)}.xlsx"
        out.append((ts, make_file_open_info(rng, ts, endpoint, target)))
    return out
