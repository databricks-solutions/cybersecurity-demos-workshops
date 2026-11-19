"""Shared scenario: cast (users, endpoints, servers) and scripted incidents.

The cast is built deterministically from a seed. Every generator imports
the same `build_cast(seed)` and gets back the same actors, so the demo
questions return consistent multi-table answers.

The 6 scripted incidents (codes A-F) are anchored as offsets from a "T0"
timestamp passed in at runtime. In seed mode T0 is `current_timestamp()`
at notebook-run time; in stream mode T0 is the end of the fresh window.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

import _utils as u
import config

# Static lookups
IOC_IPS = ["185.220.101.42", "45.83.59.219", "5.181.234.18"]
# 185.220.101.42 is a known Tor exit node that geolocates to Berlin, DE — the
# suspicious geo tracks the IP's real MaxMind location, not a fabricated Moscow.
SUSPICIOUS_GEO = ("Berlin", "Germany", "DE", 52.5244, 13.4105)
NORMAL_GEO = ("New York", "United States", "US", 40.7128, -74.0060)

# ─── Identity hierarchy (Incident H) ─────────────────────────────────────────
# Stable GUIDs so Windows 4728/4756 and Entra audits agree on the same groups.
GROUP_IDS = {
    "Helpdesk":      "11111111-1111-4111-8111-111111111111",
    "IT-Support":    "22222222-2222-4222-8222-222222222222",
    "Server-Admins": "33333333-3333-4333-8333-333333333333",
    "Tier0-Admins":  "44444444-4444-4444-4444-444444444444",
}
# Well-known Entra directory-role template IDs (real values — nice realism).
DIRECTORY_ROLE_IDS = {
    "Privileged Role Administrator": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "Global Administrator":          "62e90394-69f5-4237-9190-012177145e10",
}
GROUP_NESTING = [("Helpdesk", "IT-Support"), ("IT-Support", "Server-Admins")]
ROLE_ASSIGNMENTS = [
    ("Server-Admins", "Privileged Role Administrator"),
    ("Tier0-Admins", "Global Administrator"),
]

# ─── Attacker infrastructure cluster (Incident I) ────────────────────────────
ATTACKER_DOMAINS = ["c2.example.bad", "stage2.example.bad",
                    "exfil.example.bad", "update-cdn.example.bad"]
# One extra shared hosting IP beyond the IoC IPs, to create overlap.
INFRA_SHARED_IP = "193.42.33.20"

# ─── C2 beacon profiles (Incident J) ─────────────────────────────────────────
# Dedicated beacon destinations, distinct from the IoC fan-in set, so each beacon
# reads as one clean src -> dst signature. The slow beacon reuses the shared infra
# IP to tie into Incident I. (domain, ip, interval_s, jitter_frac, active_days)
BEACON_C2 = [
    ("telemetry-sync.cdn-cloud.io", "91.211.88.14",   60,   0.15, 1.0),   # fast
    ("api-metrics.appsync-net.com", "45.135.232.71",  300,  0.15, 3.0),   # medium
    ("ns3.dns-resolver-svc.net",    INFRA_SHARED_IP,  3600, 0.20, 7.0),   # slow
]
# ─── Benign external destinations (browsing baseline) ────────────────────────
# Realistic CDN / SaaS / update endpoints touched irregularly by background
# traffic, so the beacon clusters (Incident J) stand out against a human-browsing
# scatter cloud. Without these, the ONLY external dst IPs are the attacker IPs.
BENIGN_EXTERNAL_DESTS = [
    ("api.github.com",                "140.82.113.6"),
    ("client.dropbox.com",            "162.125.1.15"),
    ("teams.microsoft.com",           "52.113.194.132"),
    ("update.googleapis.com",         "142.250.72.195"),
    ("outlook.office365.com",         "40.99.9.34"),
    ("slack.com",                     "3.89.171.30"),
    ("cdn.jsdelivr.net",              "151.101.1.229"),
    ("s3.amazonaws.com",              "52.216.128.10"),
    ("login.microsoftonline.com",     "20.190.159.4"),
    ("www.googleapis.com",            "142.250.72.202"),
    ("registry.npmjs.org",            "104.16.1.35"),
    ("pypi.org",                      "151.101.0.223"),
    ("github.githubassets.com",       "185.199.108.154"),
    ("api.dropboxapi.com",            "162.125.4.2"),
    ("zoom.us",                       "170.114.52.2"),
    ("api.slack.com",                 "3.91.20.11"),
    ("graph.microsoft.com",           "20.190.128.75"),
    ("fonts.gstatic.com",             "142.250.72.163"),
    ("objects.githubusercontent.com", "185.199.109.133"),
    ("edge.microsoft.com",            "13.107.6.158"),
]

# Stable payload SHA256s (lowercase hex, 64 chars).
PAYLOAD_HASHES = [
    "a" * 64,  # stage2 dropper
    "b" * 64,  # exfil tool
]

# Incident anchor offsets relative to T0. (label, offset_from_T0)
# Format: hours_before_T0 → datetime is computed as T0 - timedelta(hours=...)
INCIDENT_OFFSETS = {
    "A": 21,   # suspicious login + 1h follow-up activity
    "B": None, # rolling, spread across SEED_HISTORY_DAYS — handled per-generator
    "C": 4,    # phishing email
    "D": None, # baseline TTP coverage — handled per-generator
    "E": None, # IoC IP touches — handled per-generator
    "F": None, # 14d insider-threat exfil — handled per-generator
    "G": 20,   # lateral movement — just after A's initial compromise
    "H": 3,    # privilege escalation — after the phishing foothold (C at 4h)
    "I": None, # attacker infra touches — spread across the window like E
    "J": None, # C2 beaconing — self-windowed per beacon profile
    "K": None, # impossible-travel sign-ins — spread across the run window
    "L": 16,   # brute-force → success burst (Entra SignInLogs)
    "M": 10,   # MFA disabled and not re-enabled (Entra AuditLogs)
}

# ─── Brute-force → success (Incident L) ──────────────────────────────────────
# A dedicated external source IP runs a burst of failed sign-ins against one
# account and then succeeds, all inside 30 minutes. Distinct from the IoC set so
# the burst reads as one clean user+IP signature. 45.66.35.20 is a real Tor exit
# node (ams00.torexit.nl) that geolocates to Amsterdam, NL — genuinely flagged in
# reputation feeds, and its true geo matches the sign-in's labeled location.
BRUTEFORCE_SRC_IP = "45.66.35.20"
BRUTEFORCE_TARGET_INDEX = 11    # deterministic bulk user; distinct from A/H/K
BRUTEFORCE_FAIL_COUNT = 8

# ─── MFA disabled, not re-enabled (Incident M) ───────────────────────────────
# Entra AuditLogs activity names for turning strong authentication off/on. The
# victim's disable is never followed by a re-enable; two control users disable
# then re-enable within the hour (true negatives for the absence detection).
MFA_DISABLE_ACTIVITY = "Disable Strong Authentication"
MFA_ENABLE_ACTIVITY = "Enable Strong Authentication"
MFA_VICTIM_INDEX = 17
MFA_CONTROL_INDICES = (23, 29)


@dataclass(frozen=True)
class User:
    upn: str
    display_name: str
    sid: str
    object_id: str        # Entra object ID (GUID)
    is_admin: bool = False
    is_service: bool = False


@dataclass(frozen=True)
class Endpoint:
    hostname: str
    fqdn: str
    ip: str
    device_id_defender: str       # Defender DeviceId — 40-char hex sha1-like
    device_id_crowdstrike: str    # CrowdStrike aid — 32-char hex
    os_platform: str              # "Windows" or "Mac"


@dataclass(frozen=True)
class Server:
    hostname: str
    fqdn: str
    ip: str
    role: str                     # "dc", "fileshare", "exchange", ...


@dataclass(frozen=True)
class Cast:
    users: tuple[User, ...] = ()
    admin_users: tuple[User, ...] = ()
    service_users: tuple[User, ...] = ()
    endpoints: tuple[Endpoint, ...] = ()
    servers: tuple[Server, ...] = ()
    # Named principals referenced by scripted incidents
    alice_suspect: Optional[User] = None
    bob_target: Optional[User] = None
    carol_exfil: Optional[User] = None
    win_ep05: Optional[Endpoint] = None
    bob_endpoint: Optional[Endpoint] = None
    crown_jewel: Optional[Server] = None
    lateral_path: tuple = ()          # (win_ep05, fileshare_srv, sql_srv, dc_srv)
    user_department: dict = field(default_factory=dict)      # upn -> department
    endpoint_department: dict = field(default_factory=dict)  # hostname -> department


@dataclass(frozen=True)
class Escalation:
    actor: User
    target: User
    group: str
    role: str


@dataclass(frozen=True)
class IdentityGraph:
    groups: tuple
    nested: tuple                  # (child_group, parent_group)
    role_assignments: tuple        # (group, role_name)
    memberships: tuple             # (User, group_name)  — standing
    escalation: Escalation


def build_identity_graph(cast: "Cast") -> IdentityGraph:
    """Standing nested group/role structure + the attack escalation edge."""
    # bob holds the low-priv Helpdesk seat with an unintended transitive path.
    memberships = [(cast.bob_target, "Helpdesk")]
    # Populate groups with bulk users for realism (deterministic by index).
    groups = list(GROUP_IDS.keys())
    for i, usr in enumerate(cast.users):
        if usr in (cast.bob_target,):
            continue
        memberships.append((usr, groups[i % len(groups)]))
    escalation = Escalation(actor=cast.alice_suspect, target=cast.bob_target,
                            group="Tier0-Admins", role="Global Administrator")
    return IdentityGraph(
        groups=tuple(groups),
        nested=tuple(GROUP_NESTING),
        role_assignments=tuple(ROLE_ASSIGNMENTS),
        memberships=tuple(memberships),
        escalation=escalation,
    )


@dataclass(frozen=True)
class AttackerInfra:
    domains: tuple
    domain_to_ips: dict      # domain -> [ips]   (overlapping)
    payload_hashes: tuple
    domain_to_hash: dict     # domain -> sha256


def build_attacker_infra() -> AttackerInfra:
    ips = list(IOC_IPS) + [INFRA_SHARED_IP]
    # Deliberately overlap IPs across domains so the cluster is connected.
    domain_to_ips = {
        "c2.example.bad":         [ips[0], ips[3]],
        "stage2.example.bad":     [ips[0], ips[1]],   # shares ips[0] with c2
        "exfil.example.bad":      [ips[1], ips[2]],   # shares ips[1] with stage2
        "update-cdn.example.bad": [ips[2], ips[3]],   # shares ips[3] with c2
    }
    domain_to_hash = {
        "stage2.example.bad": PAYLOAD_HASHES[0],
        "exfil.example.bad":  PAYLOAD_HASHES[1],
    }
    return AttackerInfra(
        domains=tuple(ATTACKER_DOMAINS),
        domain_to_ips=domain_to_ips,
        payload_hashes=tuple(PAYLOAD_HASHES),
        domain_to_hash=domain_to_hash,
    )


# Common first/last names for the synthetic cast.
_FIRST = ["james", "mary", "robert", "patricia", "john", "jennifer", "michael",
         "linda", "david", "elizabeth", "richard", "barbara", "joseph", "susan",
         "thomas", "jessica", "charles", "sarah", "christopher", "karen",
         "daniel", "nancy", "matthew", "lisa", "anthony", "betty", "mark",
         "margaret", "donald", "sandra", "steven", "ashley", "paul", "kimberly",
         "andrew", "emily", "joshua", "donna", "kenneth", "michelle",
         "kevin", "dorothy", "brian", "carol", "george", "amanda",
         "edward", "melissa", "ronald", "deborah", "timothy", "stephanie",
         "jason", "rebecca", "jeffrey", "sharon", "ryan", "laura", "jacob", "cynthia"]
_LAST = ["smith", "johnson", "williams", "brown", "jones", "garcia", "miller",
         "davis", "rodriguez", "martinez", "hernandez", "lopez", "gonzalez",
         "wilson", "anderson", "thomas", "taylor", "moore", "jackson", "martin",
         "lee", "perez", "thompson", "white", "harris", "sanchez", "clark",
         "ramirez", "lewis", "robinson", "walker", "young", "allen", "king",
         "wright", "scott", "torres", "nguyen", "hill", "flores"]


def _gen_users(rng, count: int, admin: bool, service: bool) -> list[User]:
    used: set[str] = set()
    out: list[User] = []
    while len(out) < count:
        first = rng.choice(_FIRST)
        last = rng.choice(_LAST)
        upn_local = f"{first}.{last}"
        if upn_local in used:
            continue
        used.add(upn_local)
        if service:
            upn_local = f"svc_{first}"
        upn = f"{upn_local}@{config.ORG_DOMAIN}"
        sid = "S-1-5-21-" + "-".join(str(rng.randint(100000000, 4000000000)) for _ in range(3)) + f"-{rng.randint(1000, 99999)}"
        oid = u.uuid_hex(rng)
        out.append(User(upn=upn, display_name=f"{first.capitalize()} {last.capitalize()}",
                        sid=sid, object_id=oid, is_admin=admin, is_service=service))
    return out


def _gen_endpoints(rng, count: int) -> list[Endpoint]:
    out: list[Endpoint] = []
    for i in range(count):
        hostname = f"WIN-EP{i+1:02d}" if i < int(0.8 * count) else f"MAC-EP{i+1:02d}"
        out.append(Endpoint(
            hostname=hostname,
            fqdn=f"{hostname.lower()}.lab.local",
            ip=f"10.4.{rng.randint(1, 254)}.{rng.randint(1, 254)}",
            device_id_defender="".join(f"{rng.randrange(16):x}" for _ in range(40)),
            device_id_crowdstrike=u.uuid_hex(rng),
            os_platform="Windows" if hostname.startswith("WIN") else "Mac",
        ))
    return out


def _gen_servers(rng, count: int) -> list[Server]:
    base_roles = ["dc", "fileshare", "exchange", "sql", "web", "vpn", "backup", "monitor"]
    out: list[Server] = []
    for i in range(count):
        role = base_roles[i % len(base_roles)]
        index_within_role = i // len(base_roles) + 1
        hostname = f"srv-{role}-{index_within_role:02d}"
        out.append(Server(
            hostname=hostname,
            fqdn=f"{hostname}.lab.local",
            ip=f"10.4.0.{(i % 245) + 10}",
            role=role,
        ))
    return out


def server_by_role(servers, role):
    """First server with the given role, or None."""
    for srv in servers:
        if srv.role == role:
            return srv
    return None


def build_cast(seed: int = None) -> Cast:
    """Build the deterministic cast from a seed. Returns a Cast dataclass.

    The named demo principals (alice.suspect, bob.target, carol.exfil) are
    added to the user pool with stable identities so every generator gets
    consistent UPNs / SIDs / object IDs.
    """
    if seed is None:
        seed = config.RANDOM_SEED
    rng = u.make_rng(seed)
    # Generate the bulk first, then prepend named principals
    bulk = _gen_users(rng, config.N_USERS - 3, admin=False, service=False)
    admins = _gen_users(rng, config.N_ADMIN_USERS, admin=True, service=False)
    services = _gen_users(rng, 3, admin=False, service=True)
    # Build named principals deterministically (separate, stable SIDs/OIDs)
    alice_rng = u.make_rng(seed + 1)
    alice = User(
        upn="alice.suspect@contoso.com",
        display_name="Alice Suspect",
        sid="S-1-5-21-1465912304-2414743985-1337384068-3882",
        object_id=u.uuid_hex(alice_rng),
        is_admin=True, is_service=False,
    )
    bob_rng = u.make_rng(seed + 2)
    bob = User(
        upn="bob.target@contoso.com",
        display_name="Bob Target",
        sid="S-1-5-21-1465912304-2414743985-1337384068-4001",
        object_id=u.uuid_hex(bob_rng),
        is_admin=False, is_service=False,
    )
    carol_rng = u.make_rng(seed + 3)
    carol = User(
        upn="carol.exfil@contoso.com",
        display_name="Carol Exfil",
        sid="S-1-5-21-1465912304-2414743985-1337384068-4002",
        object_id=u.uuid_hex(carol_rng),
        is_admin=False, is_service=False,
    )
    all_users = [alice, bob, carol] + bulk
    # Ensure cast.users has exactly N_USERS by trimming bulk
    all_users = all_users[:config.N_USERS]
    endpoints = _gen_endpoints(rng, config.N_ENDPOINTS)
    servers = _gen_servers(rng, config.N_SERVERS)

    # Lateral-movement path: entry endpoint -> fileshare -> sql -> dc (crown jewel).
    lateral_nodes = [endpoints[4]]   # win_ep05
    for role in config.LATERAL_PATH_ROLES:
        lateral_nodes.append(server_by_role(servers, role))
    crown_jewel = lateral_nodes[-1]
    bob_endpoint = endpoints[5]      # WIN-EP06, distinct from alice's win_ep05

    # Department tagging — deterministic round-robin keeps it stable per seed.
    depts = list(config.DEPARTMENTS)
    user_department = {usr.upn: depts[i % len(depts)] for i, usr in enumerate(all_users)}
    endpoint_department = {ep.hostname: depts[i % len(depts)] for i, ep in enumerate(endpoints)}

    return Cast(
        users=tuple(all_users),
        admin_users=tuple(admins),
        service_users=tuple(services),
        endpoints=tuple(endpoints),
        servers=tuple(servers),
        alice_suspect=alice,
        bob_target=bob,
        carol_exfil=carol,
        win_ep05=endpoints[4],   # 0-indexed → endpoint #5
        bob_endpoint=bob_endpoint,
        crown_jewel=crown_jewel,
        lateral_path=tuple(lateral_nodes),
        user_department=user_department,
        endpoint_department=endpoint_department,
    )


# Public registry of all scripted incidents.
INCIDENTS = INCIDENT_OFFSETS


# ─── File-creation paths ─────────────────────────────────────────────────────
# Most file writes are ordinary documents, but the File Activity dashboard
# surfaces executable/script *creation* (.exe/.ps1/.bat) as a security signal.
# We emit a realistic minority of those: mostly benign installer/update
# artifacts, with a suspicious tail (payloads dropped into user-writable dirs).

# Fraction of file-creation events whose target is an executable/script.
EXECUTABLE_DROP_RATE = 0.20

# Benign executable/script creations — installs, updates, modules. {u} = username.
_BENIGN_DROPS = [
    r"C:\Users\{u}\AppData\Local\Microsoft\Teams\current\Teams.exe",
    r"C:\Users\{u}\AppData\Local\Programs\Python\Python311\python.exe",
    r"C:\Users\{u}\Downloads\{app}Setup.exe",
    r"C:\ProgramData\Package Cache\{guid}\vc_redist.x64.exe",
    r"C:\Program Files\WindowsApps\Update\{app}_update.exe",
    r"C:\Users\{u}\Documents\WindowsPowerShell\Modules\{app}\{app}.psm1",
    r"C:\Users\{u}\AppData\Roaming\Microsoft\Templates\build_report.ps1",
    r"C:\Windows\Temp\{app}_install.bat",
]
# Suspicious creations — masquerades and payloads in user-writable locations.
_SUSPICIOUS_DROPS = [
    r"C:\Users\{u}\AppData\Local\Temp\{rand}.exe",
    r"C:\Users\{u}\AppData\Roaming\{rand}.exe",
    r"C:\Users\Public\update.exe",
    r"C:\Windows\Temp\svch0st.exe",
    r"C:\Users\{u}\Downloads\invoice_{n}.exe",
    r"C:\ProgramData\{rand}.ps1",
    r"C:\Users\Public\Libraries\stage2.ps1",
    r"C:\Users\{u}\AppData\Local\Temp\run_{n}.bat",
]
_DROP_APPS = ["Zoom", "Slack", "Acrobat", "Notion", "GitHubDesktop", "Postman"]


def random_created_file(rng, username: str) -> str:
    """Path for a file-creation event — document churn with an executable tail.

    Returns a Windows-style ``C:\\`` path. ~``EXECUTABLE_DROP_RATE`` of calls
    return an executable/script (the bulk of the File Activity dashboard signal),
    split ~60/40 benign vs. suspicious; the rest are ordinary documents.
    """
    if rng.random() >= EXECUTABLE_DROP_RATE:
        ext = rng.choice(["docx", "xlsx", "pdf", "pptx", "txt"])
        return rf"C:\Users\{username}\Documents\file_{rng.randrange(10000)}.{ext}"
    template = rng.choice(_BENIGN_DROPS if rng.random() < 0.60 else _SUSPICIOUS_DROPS)
    return template.format(
        u=username,
        app=rng.choice(_DROP_APPS),
        guid=u.uuid_hex(rng),
        rand="".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8)),
        n=rng.randrange(1000, 9999),
    )


def incident_anchor(code: str, t0: datetime) -> datetime:
    """Return the canonical anchor time for an incident, relative to T0.

    For incidents with a None offset, raises ValueError — those incidents
    are spread across multiple times and handled directly by the generator.
    """
    offset = INCIDENT_OFFSETS.get(code)
    if offset is None:
        raise ValueError(f"Incident {code} has no single anchor; spread across run window")
    return t0 - timedelta(hours=offset)
