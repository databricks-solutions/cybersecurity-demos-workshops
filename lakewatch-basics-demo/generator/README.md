# Demo Data Generators

Generates realistic raw vendor data for the Lakewatch SOC demo.
All output goes to `/Volumes/<catalog>/<schema>/<volume>/<source>/` (job parameters of the
`soc_demo_generator` job) as uncompressed files. The demo's Lakewatch datasources read
these folders (see `../datasources.yaml`).

**Output formats per source:**
- Windows Events: `.xml` files, **chunked into 1000 records per file** per day
- All others: `.jsonl` / `.json` files, one per day per category

## Single entry point: `gen_all.py`

The only notebook is `gen_all.py`. It computes `t0 = now()` **once** and passes
that single shared timestamp to every generator so scripted incidents align
across all sources (e.g., incident A — alice's suspicious login at `t0 − 21h`
— produces matching entries in Windows, Defender, CrowdStrike, and Entra at
the same moment).

The per-source emission logic lives in importable modules:

| Module | Source | Event kinds (OCSF class names, for reference) |
|---|---|---|
| `_windows_events_xml.py` | Windows Sysmon + Security + PowerShell XML | authentication, account_change, user_access, group_management, process_activity, file_activity, network_activity, dns_activity, scheduled_job_activity, script_activity |
| `_defender_xdr.py` | Microsoft Defender XDR (Advanced Hunting) | authentication, process_activity, file_activity, network_activity, email_activity, http_activity, detection_finding |
| `_crowdstrike_fdr.py` | CrowdStrike Falcon FDR (per-event schema) | process_activity, network_activity, dns_activity, **http_activity**, file_activity, authentication |
| `_azure_entra.py` | Azure Entra SignInLogs + AuditLogs | authentication, account_change, group_management, user_access |
| `_azure_activity.py` | Azure Activity (Administrative + Policy + Security) | api_activity (incl. RBAC role assignments), detection_finding (via Security category) |
| `_zeek_dhcp.py` | Zeek DHCP (`dhcp.log` JSON) | dhcp_activity |
| `_defender_tvm.py` | Microsoft Defender TVM (`DeviceTvmSoftwareVulnerabilities`, flat rows, daily snapshot, written into `raw_defender_xdr/`) | vulnerability_finding |
| `_trivy.py` | Trivy JSON reports (SchemaVersion 2, one per server per day, `raw_trivy/`) | vulnerability_finding |

## Vulnerability exposure (TVM + Trivy)

`_inventory.py` gives the cast a software inventory and findings from
`config.EXPOSURE_SCENARIO`: SSVC-active, high-reach CVEs on every hop of the
incident-G path (WIN-EP05 -> srv-fileshare-01 -> srv-sql-01 -> srv-dc-01),
exploitable findings on two isolated servers (srv-web-01, srv-monitor-01) as
true negatives, and non-exploited background CVEs elsewhere. Both sources are
daily snapshots; some background findings disappear (patched) during the window.

Matches come from a pinned fixture, `fixtures/inventory_matches.json`, so runs
are offline and deterministic. Rebuild it (read-only queries) after changing
`EXPOSURE_SCENARIO` or the `REF_*` / `*_TABLE` names; generators refuse a stale
fixture:

    python3 build_inventory_fixture.py --profile <profile> --warehouse <id>

The tool reads `config.CVE_TABLE`, `OSV_TABLE` and `CWE_ATTACK_BRIDGE_TABLE` (from
`REF_CATALOG` / `REF_SCHEMA`); set them to the tables of your workspace first. The demo
itself never reads these tables.

Set `EXPOSURE_ENABLED = False` to produce exactly the previous output.

**`_zeek_dhcp.py` notes.** DHCP is the one source modelled in Zeek's shape
(CrowdStrike Falcon has no DHCP mapping). It is **cast/window-driven, not tied to
`EVENTS_PER_DAY_TARGET`**: one `DISCOVER/OFFER/REQUEST/ACK` acquisition per
endpoint near the window start, then periodic `REQUEST/ACK` renewals — so it is
low-volume by design. Static-lease model: each endpoint keeps its deterministic
cast IP (stable `mac` ↔ `host_name` ↔ `assigned_addr`), so `dhcp_activity` joins
cleanly to `network_activity`/`dns_activity` `src_endpoint.ip`. Knobs live under
`config.DHCP_*`.

> **Ingestion:** the `demo_zeek_dhcp` datasource of the demo reads `{VOLUME_BASE}/raw_zeek_dhcp`
> with the `zeek_dhcp` parser.

To run a single source against a custom `t0`, call its `.generate()` directly:

```python
from datetime import datetime, timezone
import _scenario, _windows_events_xml as win
win.generate(mode="stream",
             t0=datetime.now(tz=timezone.utc),
             cast=_scenario.build_cast(seed=1337),
             target_events=10_000,
             seed=1337)
```

## Windows background: Kerberos and account administration

Besides logons, processes and Sysmon events, the Windows background has:

- **Kerberos tickets** on the DC (`srv-dc-01`): 4768 (TGT) and 4769 (service tickets for `cifs/`, `host/`,
  `http/`, `ldap/` on the servers), AES (`0x12`) only. RC4 tickets appear only in incident G.
- **Account administration** on the DC, per day of the window: 2 new accounts (4720 + 4724), 6 helpdesk password
  resets (4724), and 4 lockouts (five 4625 failures, then 4740).

Entra sign-ins carry `authenticationRequirement` and `authenticationDetails` (MFA for interactive sign-ins, a
previous MFA claim for non-interactive ones, single factor for service principals), and 0.5% of the background
sign-ins use a legacy-authentication client (`IMAP4`, `POP3`, `Exchange ActiveSync`, `Authenticated SMTP`).
CrowdStrike network and HTTP events are outbound: `ConnectionDirection = "0"` (FDR: 0 outbound, 1 inbound).

## Demo Q → generator map

| Demo Q | Required generators |
|---|---|
| 1. Suspicious login + 1h timeline | windows, defender, crowdstrike, entra |
| 2. Actively-exploited CVEs + internal exposure | defender, activity (both reference CVEs from `cves_v5`) |
| 3. Phishing IR + co-recipients + clicks | defender (email events + url clicks) |
| 4. TTP detection coverage | all 5 (for breadth) |
| 5. IoC IP check | windows, defender, crowdstrike |
| 6. Insider-threat exfil | defender (emails + files), entra (auth pattern) |
| 7. Lateral movement path to the DC | windows, crowdstrike, defender (Incident G) |
| 8. Privilege-escalation path to Global Admin | entra, windows, activity (Incident H) |
| 9. Attacker infrastructure cluster | crowdstrike (Incident I) |

## Modes

Each generator has a `mode` widget with two values:

- **`seed`** — generate `history_days` of historical data at `events_per_day`. Run
  this once to populate the demo workspace.
- **`stream`** — generate fresh data anchored at "now", for the time since the
  last run (kept in `_generator_state.json` in the volume), at most
  `STREAM_WINDOW_HOURS` hours (default 24h). Run this daily as a Databricks job
  to keep demos current. So the first daily run after a seed does not write
  the seed's last hours again.

## Running

### Manually in the workspace

1. Open `gen_all.py` in the Databricks workspace
2. Set the widgets (`mode`: `seed` for the first run, `stream` afterwards; the
   volume and the scale)
3. Run all cells

To run a single source from a different notebook or shell, import the
relevant `_*.py` module and call its `generate()` function (see snippet above).

### As a daily job

The bundle deploys the `soc_demo_generator` job: `mode=stream` daily at 16:50 UTC (the
`generator_cron` variable). The datasources ingest at 17:30 UTC and the rules run at 18:30 UTC.

### Configuration knobs (`config.py`)

| Knob | Default | What it does |
|---|---|---|
| `VOLUME_BASE` | `/Volumes/main/soc_demo/raw` | Where to write (job parameters override it) |
| `MODE` | `seed` | Defaults overridable via widget |
| `RANDOM_SEED` | `1337` | Determinism — same seed gives same cast |
| `N_USERS` / `N_ENDPOINTS` / `N_SERVERS` | 100 / 100 / 50 | Cast size |
| `SEED_HISTORY_DAYS` | 30 | History depth for seed mode (the job parameter `history_days`, default 10, overrides it) |
| `STREAM_WINDOW_HOURS` | 24 | Window for stream mode |
| `EVENTS_PER_DAY_TARGET` | 500_000 | Per-generator density (the job parameter `events_per_day`, default 100,000, overrides it) |
| `STREAM_INCIDENT_PROBABILITY` | 1.0 | Re-fire scripted incident every run |
| `CVE_DYNAMIC` | `False` | `True` pulls active-exploitation CVEs from `CVE_TABLE` at runtime (needs that table) |

## Scripted incidents

Eleven scripted incidents drive the demo question payoffs:

- **A** — `alice.suspect` login from a known Tor exit node (`185.220.101.42`, geolocates to Berlin, DE) at `T0 − 21h` + 1h follow-up activity
- **B** — 14 Defender alerts referencing real recent CVEs across the seed window
- **C** — Phishing email at `T0 − 4h` to 12 recipients incl. `bob.target` + 3 clicks
- **D** — Baseline TTP telemetry spread across all endpoints
- **E** — Network events to IoC IPs `185.220.101.42`, `45.83.59.219`, `5.181.234.18`
- **F** — `carol.exfil` insider-threat pattern: 140 outbound emails + 200+ sensitive file reads over 14 days
- **G** — lateral movement: `alice.suspect` pivots `win_ep05 → srv-fileshare-01 → srv-sql-01 → srv-dc-01` (crown jewel) at `T0 − 20h`, ending in credential access on the DC. Seen across Windows, CrowdStrike, and Defender. Before the pivot she kerberoasts from `win_ep05` (`Rubeus.exe kerberoast`, three RC4 `0x17` service tickets, Security 4769 on the DC); after the credential access she creates the backdoor account `svc-adsync` on the DC (4720, 4724) and adds it to Domain Admins (4728).
- **H** — identity privilege path: nested `Helpdesk ⊂ IT-Support ⊂ Server-Admins` (→ Privileged Role Administrator) and `Tier0-Admins` (→ Global Administrator); `bob.target` holds an unintended transitive path. Post-phishing, `alice.suspect` escalates `bob.target` into `Tier0-Admins` + Global Administrator (Entra), grants a privileged Azure RBAC role (Azure Activity), with a payload foothold on bob's host (Windows).
- **I** — attacker infrastructure cluster: attacker domains resolving to shared hosting IPs (incl. the IoC IPs), payloads with stable hashes, touched by multiple internal hosts (CrowdStrike DNS/network/process).
- **J** — C2 beaconing: 3 dedicated compromised hosts beacon to distinct C2 destinations at fixed cadences (60s / 5m / 1h) with jitter, over the recent window. Matched DNS + network callbacks (CrowdStrike) so the signature shows in both `dns_activity` and `network_activity`. A benign external-traffic baseline (CDN/SaaS) is mixed into background so the beacons stand out.
- **K** — impossible-travel: a handful of users sign in from far-apart cities (US → intl) within physically impossible windows, using real source IPs whose MaxMind geolocation matches the labeled city so live IP enrichment agrees with the arc map (Entra SignInLogs).
- **L** — brute-force → success: a dedicated external IP runs a burst of failed sign-ins against one account (`error_code` 50126) and then succeeds, all inside 30 minutes, at `T0 − 16h` (Entra SignInLogs → `authentication`). Anchored in the 24h window, so a stream run replays it.
- **M** — MFA disabled, not re-enabled: at `T0 − 10h` a victim's `Disable Strong Authentication` audit has no matching re-enable; two control users disable then re-enable within the hour (true negatives for an absence detection). Entra AuditLogs → `account_change`.

## Running the tests

```bash
cd lakewatch-basics-demo/generator
python -m pytest tests/ -v
```

All tests run locally; no Databricks connection needed.
