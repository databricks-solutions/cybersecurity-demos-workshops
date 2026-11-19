"""Write soc_demo_investigation.geniespace.json (the Genie space of the demo) from the content below.

The space uses the placeholder names soc_demo_catalog.soc_demo; the bundle's genie_agent_retarget mutator
rewrites them to the target catalog and schema. All SQL uses time windows relative to now, because the
daily generator run plants the incidents again near "now".

Usage: python genie/build_space.py [--check]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "soc_demo_investigation.geniespace.json"
S = "`soc_demo_catalog`.`soc_demo`"   # quoted in SQL, so that a catalog such as my-catalog works
SOURCE = "soc_demo_catalog.soc_demo"     # data source identifiers are not quoted

TABLES = {
    "azure_activity_administrative": [],
    "azure_audit": [{"column_name": "operationName", "enable_entity_matching": True, "enable_format_assistance": True,
                     "synonyms": ["operation", "audit action"]}],
    "azure_signin": [{"column_name": "appDisplayName", "enable_entity_matching": True},
                     {"column_name": "ipAddress", "synonyms": ["source IP", "client IP"]},
                     {"column_name": "locationCountryOrRegion", "enable_entity_matching": True, "synonyms": ["country"]},
                     {"column_name": "statusErrorCode", "synonyms": ["error code", "failure reason"],
                      "description": ["0 = successful sign-in; any other value = failed sign-in (50126 = wrong password)."]},
                     {"column_name": "userPrincipalName", "synonyms": ["user", "account", "UPN"]}],
    "crowdstrike_auth": [{"column_name": "ComputerName", "synonyms": ["host", "hostname"]},
                         {"column_name": "event_simpleName", "enable_entity_matching": True}],
    "crowdstrike_dns": [{"column_name": "DomainName", "synonyms": ["domain", "query name"]}],
    "crowdstrike_network": [{"column_name": "RemoteAddressIP4", "synonyms": ["destination IP", "remote IP"]}],
    "crowdstrike_process": [{"column_name": "CommandLine", "synonyms": ["command line", "command"]},
                            {"column_name": "ComputerName", "synonyms": ["host", "hostname"]}],
    "defender_device_events": [{"column_name": "ActionType", "enable_entity_matching": True, "enable_format_assistance": True}],
    "defender_email_events": [{"column_name": "EmailDirection", "enable_entity_matching": True}],
    "defender_url_events": [{"column_name": "ActionType", "enable_entity_matching": True}],
    "signals": [{"column_name": "base_rule", "enable_entity_matching": True, "enable_format_assistance": True,
                 "synonyms": ["rule", "detection", "alert type"]},
                {"column_name": "severity", "enable_entity_matching": True},
                {"column_name": "source", "enable_entity_matching": True, "synonyms": ["source system", "sensor"]}],
    "sysmon_processes": [{"column_name": "process_name", "synonyms": ["program", "executable"]}],
    "win_account_events": [{"column_name": "action", "enable_entity_matching": True, "enable_format_assistance": True}],
    "win_logons": [{"column_name": "event", "enable_entity_matching": True, "enable_format_assistance": True}],
}

TEXT = f"""## PURPOSE
- You help SOC analysts, threat hunters and SOC managers investigate security events of contoso.com, a fictional company (all data is synthetic). The data comes from Lakewatch: one parsed table per log source, and the Lakewatch detection signals (alerts).

## DATA MAP
- signals: Lakewatch detection signals of the demo rules. base_rule is the detection (for example login_from_tor_exit_node), source is the log source of the rule variant (crowdstrike, defender, entra, winsec, sysmon, azure), summary names the user, host or IP, time is the time of the event.
- azure_signin: Entra ID sign-ins (userPrincipalName, ipAddress, locationCity, locationCountryOrRegion, locationLatitude, locationLongitude, statusErrorCode: 0 = success).
- azure_audit: Entra ID audit log (operationName such as 'Add member to role', 'Add member to group', 'Disable Strong Authentication'; properties is a VARIANT: actor = properties:initiatedBy.user.userPrincipalName::string, target = properties:targetResources[0].userPrincipalName::string).
- azure_activity_administrative: Azure Activity log, administrative writes (operationName such as MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE; the caller is identity:claims.name::string).
- crowdstrike_auth, crowdstrike_process, crowdstrike_network, crowdstrike_dns: CrowdStrike Falcon endpoint events (logons; process starts with CommandLine; network connections with RemoteAddressIP4; DNS lookups with DomainName and IP4Records). Host = ComputerName.
- defender_device_events: Microsoft Defender device events (ActionType such as FileRead, ProcessCreated, ConnectionSuccess; DeviceName, AccountName, FolderPath, FileName, RemoteIP).
- defender_email_events, defender_url_events: Defender for Office mail (SenderFromAddress, RecipientEmailAddress, Subject, EmailDirection Inbound/Outbound) and URL clicks (AccountUpn, Url).
- win_logons: Windows logons and Kerberos tickets from the Security log (event: 'logon success', 'logon failure', 'kerberos TGT', 'kerberos service ticket'; host, user_name, logon_type (3 network, 10 RDP), src_ip, service_name, ticket_encryption: 0x17 = RC4).
- win_account_events: Windows account and group changes (action: 'account created', 'password reset', 'added to group', ...; actor, account, group_name).
- sysmon_processes: Sysmon process starts on Windows hosts (host, user_name, process_name, command_line, parent_image).

## RULES
- Every table has a time column `time` (UTC). Always filter on a window relative to now, for example time >= current_timestamp() - INTERVAL 7 DAYS. Do not use fixed dates. "Recent" = the last 2 days (the planted activity is up to a day old), "this week" = the last 7 days.
- Host names differ between sources (win-ep05.lab.local in CrowdStrike and Windows, WIN-EP05 elsewhere). Compare hosts with lower(split_part(<host column>, '.', 1)). The views win_logons, win_account_events and sysmon_processes already have this short host name.
- User names: Entra and mail use user@contoso.com; endpoint logs use the short name (alice.suspect). Compare with lower(split_part(<user>, '@', 1)).
- Internal IP addresses start with 10. Everything else is external.
- In win_logons, Kerberos events (4768, 4769) name the user as user@contoso.com; logons (4624) use the short name. Compare split_part(user_name, '@', 1).
- Server-to-server movement (lateral movement) shows as network (3) and RDP (10) logons on srv-* hosts in crowdstrike_auth (event_simpleName = 'UserLogon').
- E-mail sender domains: SenderFromDomain is often empty. Take the domain from the address: lower(substring_index(SenderFromAddress, '@', -1)). A look-alike domain is one that is not contoso.com but close to it: levenshtein(domain, 'contoso.com') BETWEEN 1 AND 2 (for example contos0.com).
- signals: one event can have several identical signals (each rule run over the same window raises it again). Count alerts as count(DISTINCT summary), not count(*).
- signals.time can be the start of a rule window, not the moment of the event. For when something happened, use the source table (azure_signin, crowdstrike_auth, win_logons, ...).
- To follow a sign-in onto an endpoint, find the endpoint logon from the same IP address (crowdstrike_auth.RemoteAddressIP4 or SourceEndpointAddressIP4), then look at that host only. Users log on to many hosts every day; activity on other hosts is normal background.
- When a question asks what happened next, look at the hour after the event, on the same host and for the same user (crowdstrike_process, sysmon_processes).
- Prefer the views (win_logons, win_account_events, sysmon_processes, signals) over raw Windows tables.
"""

# (id suffix, question, SQL lines, usage guidance) — also used as benchmark answers.
EXAMPLES = [
    ("Which alerts fired in the last 2 days, by rule?",
     f"""SELECT base_rule, count(DISTINCT summary) AS alerts, min(time) AS first_seen, max(time) AS last_seen
FROM {S}.signals
WHERE time >= current_timestamp() - INTERVAL 2 DAYS
GROUP BY base_rule
ORDER BY alerts DESC""",
     "Alert counts by detection rule in a recent window."),
    ("Who was added to a Global Administrator role this week, and by whom?",
     f"""SELECT time, properties:initiatedBy.user.userPrincipalName::string AS actor,
       properties:targetResources[0].userPrincipalName::string AS target,
       trim(BOTH '"' FROM filter(from_json(properties:targetResources[0].modifiedProperties::string,
              'ARRAY<STRUCT<displayName: STRING, newValue: STRING>>'),
              p -> p.displayName = 'Role.DisplayName')[0].newValue) AS role
FROM {S}.azure_audit
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND operationName = 'Add member to role'
  AND properties:targetResources::string LIKE '%Global Administrator%'
ORDER BY time DESC""",
     "Privileged Entra role grants: actor and target from properties."),
    ("Which hosts connect to an internet address at a fixed interval?",
     f"""WITH c AS (
  SELECT lower(split_part(ComputerName, '.', 1)) AS host, RemoteAddressIP4 AS remote_ip, time,
         unix_timestamp(time) - lag(unix_timestamp(time)) OVER (PARTITION BY ComputerName, RemoteAddressIP4 ORDER BY time) AS gap_s
  FROM {S}.crowdstrike_network
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND RemoteAddressIP4 IS NOT NULL
    AND NOT RemoteAddressIP4 RLIKE '^(10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2[0-9]|3[01])\\\\.|127\\\\.)')
SELECT host, remote_ip, count(*) AS connections, percentile_approx(gap_s, 0.5) AS median_gap_seconds,
       round(stddev(gap_s) / avg(gap_s), 2) AS gap_variation
FROM c
GROUP BY host, remote_ip
HAVING count(*) >= 20 AND stddev(gap_s) / avg(gap_s) < 0.3
ORDER BY connections DESC""",
     "Beaconing: many connections with nearly equal gaps (low coefficient of variation)."),
    ("Which accounts had failed sign-ins and then a success from the same IP within 30 minutes?",
     f"""WITH bursts AS (
  SELECT ipAddress, userPrincipalName, count(*) AS failures, min(time) AS first_fail, max(time) AS last_fail
  FROM {S}.azure_signin
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND statusErrorCode <> 0
    AND NOT ipAddress RLIKE '^(10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2[0-9]|3[01])\\\\.)'
  GROUP BY ipAddress, userPrincipalName, window(time, '30 minutes')
  HAVING count(*) >= 5)
SELECT b.userPrincipalName, b.ipAddress, b.failures, b.first_fail, min(s.time) AS success_at
FROM bursts AS b
JOIN {S}.azure_signin AS s
  ON s.ipAddress = b.ipAddress AND s.userPrincipalName = b.userPrincipalName AND s.statusErrorCode = 0
 AND s.time BETWEEN b.last_fail AND b.last_fail + INTERVAL 30 MINUTES
GROUP BY b.userPrincipalName, b.ipAddress, b.failures, b.first_fail
ORDER BY success_at""",
     "Password guessing that worked: a failure burst, then a success from the same IP."),
    ("Who reads many files on the file share and also sends many e-mails outside the company?",
     f"""WITH mails AS (
  SELECT lower(split_part(SenderFromAddress, '@', 1)) AS account, count(*) AS external_mails
  FROM {S}.defender_email_events
  WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
  GROUP BY 1),
reads AS (
  SELECT lower(AccountName) AS account, count(DISTINCT FileName) AS share_files
  FROM {S}.defender_device_events
  WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND ActionType = 'FileRead'
  GROUP BY 1)
SELECT m.account, m.external_mails, r.share_files
FROM mails AS m JOIN reads AS r USING (account)
WHERE m.external_mails >= 20 AND r.share_files >= 50
ORDER BY r.share_files DESC""",
     "Insider exfiltration: the same account reads many share files and mails out."),
    ("Which users signed in from two countries too far apart to travel between in time?",
     f"""WITH s AS (
  SELECT userPrincipalName, time, locationCity, locationCountryOrRegion AS country, locationLatitude AS lat, locationLongitude AS lon,
         lag(time) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_time,
         lag(locationCity) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_city,
         lag(locationCountryOrRegion) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_country,
         lag(locationLatitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lat,
         lag(locationLongitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lon
  FROM {S}.azure_signin
  WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND statusErrorCode = 0 AND locationLatitude IS NOT NULL),
h AS (
  SELECT *, 2 * 6371 * asin(sqrt(pow(sin(radians(lat - prev_lat) / 2), 2)
              + cos(radians(prev_lat)) * cos(radians(lat)) * pow(sin(radians(lon - prev_lon) / 2), 2))) AS km,
         (unix_timestamp(time) - unix_timestamp(prev_time)) / 3600.0 AS hours
  FROM s WHERE prev_time IS NOT NULL AND prev_country <> country)
SELECT userPrincipalName, prev_city, locationCity AS city, prev_time, time, round(km) AS km,
       round(km / greatest(hours, 1 / 60.0)) AS km_per_hour
FROM h
WHERE km > 500 AND km / greatest(hours, 1 / 60.0) > 1000
ORDER BY time DESC""",
     "Impossible travel: consecutive successful sign-ins in different countries, faster than 1,000 km/h."),
]

EXAMPLES.append((
    "What did the accounts flagged by the Tor exit node rule run on the host they logged on to, in the hour after?",
    f"""WITH ips AS (
  SELECT DISTINCT regexp_extract(summary, '(\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+)', 1) AS ip
  FROM {S}.signals
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND base_rule = 'login_from_tor_exit_node'),
logons AS (
  SELECT a.time AS logon_time, lower(split_part(a.ComputerName, '.', 1)) AS host, lower(a.UserName) AS user_name, i.ip
  FROM {S}.crowdstrike_auth AS a
  JOIN ips AS i ON i.ip IN (a.RemoteAddressIP4, a.SourceEndpointAddressIP4)
  WHERE a.time >= current_timestamp() - INTERVAL 7 DAYS)
SELECT l.user_name, l.ip, l.host, l.logon_time, p.time, p.ImageFileName, p.CommandLine
FROM logons AS l
JOIN {S}.crowdstrike_process AS p
  ON lower(split_part(p.ComputerName, '.', 1)) = l.host AND lower(p.UserName) = l.user_name
 AND p.time BETWEEN l.logon_time AND l.logon_time + INTERVAL 1 HOUR
ORDER BY p.time""",
    "Follow a flagged sign-in IP to the endpoint logon from that IP, then that host's processes in the next hour."))

EXAMPLES.append((
    "Give a timeline of one user's ticket requests, server logons and account changes.",
    f"""SELECT time, 'kerberos tool' AS step, host, command_line AS detail
FROM {S}.sysmon_processes
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND user_name = 'alice.suspect'
  AND command_line RLIKE '(?i)rubeus|kerberoast|mimikatz'
UNION ALL
SELECT time, 'RC4 service ticket', host, service_name
FROM {S}.win_logons
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND split_part(user_name, '@', 1) = 'alice.suspect'
  AND ticket_encryption = '0x17'
UNION ALL
SELECT time, concat('logon type ', LogonType), lower(split_part(ComputerName, '.', 1)),
       coalesce(RemoteAddressIP4, SourceEndpointAddressIP4)
FROM {S}.crowdstrike_auth
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND lower(UserName) = 'alice.suspect'
  AND event_simpleName = 'UserLogon' AND lower(ComputerName) LIKE 'srv-%' AND LogonType IN (3, 10)
UNION ALL
SELECT time, action, host, concat_ws(' -> ', account, group_name)
FROM {S}.win_account_events
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND actor = 'alice.suspect'
ORDER BY time""",
    "Lateral movement timeline for one user: credential tools, RC4 tickets, server logons, account changes."))

# Questions with an SQL answer that are benchmarks only (likely audience questions).
EXTRA = [
    ("How many alerts did each source system raise in the last 7 days?",
     f"""SELECT source, count(DISTINCT summary) AS alerts
FROM {S}.signals
WHERE time >= current_timestamp() - INTERVAL 7 DAYS
GROUP BY source
ORDER BY alerts DESC"""),
    ("Which internal hosts connected to 185.220.101.42 in the last 7 days?",
     f"""SELECT lower(split_part(ComputerName, '.', 1)) AS host, count(*) AS connections, min(time) AS first_seen, max(time) AS last_seen
FROM {S}.crowdstrike_network
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND RemoteAddressIP4 = '185.220.101.42'
GROUP BY 1
ORDER BY connections DESC"""),
    ("Which senders used a domain that looks like contoso.com this week?",
     f"""SELECT lower(substring_index(SenderFromAddress, '@', -1)) AS sender_domain, SenderFromAddress, Subject,
       count(*) AS messages, count(DISTINCT RecipientEmailAddress) AS recipients, min(time) AS first_seen
FROM {S}.defender_email_events
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EmailDirection = 'Inbound'
  AND lower(substring_index(SenderFromAddress, '@', -1)) <> 'contoso.com'
  AND levenshtein(lower(substring_index(SenderFromAddress, '@', -1)), 'contoso.com') BETWEEN 1 AND 2
GROUP BY 1, 2, 3
ORDER BY recipients DESC"""),
    ("Which Windows accounts were created in the last 7 days, and by whom?",
     f"""SELECT time, host, actor, account
FROM {S}.win_account_events
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND action = 'account created'
ORDER BY time DESC"""),
    ("Who was added to the Domain Admins group in the last 7 days?",
     f"""SELECT time, host, actor, account, group_name
FROM {S}.win_account_events
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND action = 'added to group' AND group_name = 'Domain Admins'
ORDER BY time DESC"""),
    ("Which RC4 Kerberos service tickets were issued in the last 3 days?",
     f"""SELECT time, host, user_name, service_name, src_ip
FROM {S}.win_logons
WHERE time >= current_timestamp() - INTERVAL 3 DAYS AND event = 'kerberos service ticket' AND ticket_encryption = '0x17'
ORDER BY time"""),
    ("Which accounts had MFA disabled in the last 7 days and not enabled again?",
     f"""WITH e AS (
  SELECT time, operationName, properties:targetResources[0].userPrincipalName::string AS target,
         properties:initiatedBy.user.userPrincipalName::string AS actor
  FROM {S}.azure_audit
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS
    AND operationName IN ('Disable Strong Authentication', 'Enable Strong Authentication'))
SELECT target, max_by(actor, time) AS last_actor, max(time) AS last_change
FROM e
GROUP BY target
HAVING max_by(operationName, time) = 'Disable Strong Authentication'"""),
    ("Which hosts resolved c2.example.bad in the last 10 days?",
     f"""SELECT lower(split_part(ComputerName, '.', 1)) AS host, count(*) AS lookups, min(time) AS first_seen
FROM {S}.crowdstrike_dns
WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND DomainName = 'c2.example.bad'
GROUP BY 1
ORDER BY host"""),
    ("Which Azure role assignments did alice.suspect write in the last 7 days?",
     f"""SELECT time, identity:claims.name::string AS caller, properties:entity::string AS role_assignment, resultType
FROM {S}.azure_activity_administrative
WHERE time >= current_timestamp() - INTERVAL 7 DAYS
  AND operationName ILIKE 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE'
  AND identity:claims.name::string = 'alice.suspect@contoso.com'
ORDER BY time"""),
    ("Which programs did bob.target start on win-ep06 in the last 2 days, apart from the browser?",
     f"""SELECT time, host, process_name, command_line
FROM {S}.sysmon_processes
WHERE time >= current_timestamp() - INTERVAL 2 DAYS AND user_name = 'bob.target' AND host = 'win-ep06'
  AND lower(process_name) <> 'chrome.exe'
ORDER BY time"""),
    ("Who sent the most external e-mails in the last 14 days?",
     f"""SELECT lower(SenderFromAddress) AS sender, count(*) AS mails, count(DISTINCT RecipientEmailAddress) AS recipients
FROM {S}.defender_email_events
WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
GROUP BY 1
ORDER BY mails DESC
LIMIT 10"""),
]

# Multi-step questions for Agent mode: graded on the evaluation note, no single SQL.
AGENT = [
    ("Who signed in from a Tor exit node, and what did they run in the hour after?",
     "The answer must name alice.suspect (alice.suspect@contoso.com), the Tor exit IP 185.220.101.42 (Berlin, DE), "
     "and the host win-ep05, where an encoded PowerShell command (powershell.exe -EncodedCommand ...) ran within the "
     "hour after the sign-in. It should use the signals or azure_signin and an endpoint process table."),
    ("Show step by step how alice.suspect reached the domain controller.",
     "The answer must give the chain in time order: Rubeus.exe kerberoast on win-ep05 and RC4 (0x17) service tickets "
     "on srv-dc-01; logons by alice.suspect to srv-fileshare-01, srv-sql-01 and srv-dc-01 (RDP), about 10 minutes "
     "apart; then the account svc-adsync created and added to Domain Admins on srv-dc-01 by alice.suspect."),
]

# Benchmark answers that check only the columns that decide correctness (a valid answer may use other
# columns, counts or row shapes). The example SQL above stays complete.
BENCH_ANSWER = {
    "Which hosts connect to an internet address at a fixed interval?":
        f"""WITH c AS (
  SELECT lower(split_part(ComputerName, '.', 1)) AS host, RemoteAddressIP4 AS remote_ip,
         unix_timestamp(time) - lag(unix_timestamp(time)) OVER (PARTITION BY ComputerName, RemoteAddressIP4 ORDER BY time) AS gap_s
  FROM {S}.crowdstrike_network
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND RemoteAddressIP4 IS NOT NULL
    AND NOT RemoteAddressIP4 RLIKE '^(10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2[0-9]|3[01])\\\\.|127\\\\.)')
SELECT host, remote_ip
FROM c
GROUP BY host, remote_ip
HAVING count(*) >= 20 AND stddev(gap_s) / avg(gap_s) < 0.3
ORDER BY host""",
    "Who sent the most external e-mails in the last 14 days?":
        f"""SELECT SenderFromAddress
FROM {S}.defender_email_events
WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
GROUP BY SenderFromAddress
ORDER BY count(*) DESC
LIMIT 1""",
    "Which senders used a domain that looks like contoso.com this week?":
        f"""SELECT DISTINCT SenderFromAddress
FROM {S}.defender_email_events
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EmailDirection = 'Inbound'
  AND lower(substring_index(SenderFromAddress, '@', -1)) <> 'contoso.com'
  AND levenshtein(lower(substring_index(SenderFromAddress, '@', -1)), 'contoso.com') BETWEEN 1 AND 2""",
}

# The recommended question for incident G uses the wording of the timeline example: in Chat mode,
# "how did alice.suspect reach the domain controller?" picks up her normal Kerberos background instead.
TIMELINE_Q = ("Give a timeline of alice.suspect's credential tools, RC4 tickets, server logons and account "
              "changes in the last 7 days.")
EXTRA.append((TIMELINE_Q, next(sql for q, sql, _ in EXAMPLES if q.startswith("Give a timeline of one user"))))

SAMPLES = [EXAMPLES[0][0], AGENT[0][0], TIMELINE_Q, EXAMPLES[1][0], EXAMPLES[2][0], EXAMPLES[3][0],
           EXAMPLES[4][0], EXAMPLES[5][0]]

BENCH_ANSWER.update({
    "Which Azure role assignments did alice.suspect write in the last 7 days?":
        f"""SELECT time
FROM {S}.azure_activity_administrative
WHERE time >= current_timestamp() - INTERVAL 7 DAYS
  AND operationName ILIKE 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE'
  AND identity:claims.name::string = 'alice.suspect@contoso.com'""",
    "Which accounts had MFA disabled in the last 7 days and not enabled again?":
        f"""WITH e AS (
  SELECT time, operationName, properties:targetResources[0].userPrincipalName::string AS target
  FROM {S}.azure_audit
  WHERE time >= current_timestamp() - INTERVAL 7 DAYS
    AND operationName IN ('Disable Strong Authentication', 'Enable Strong Authentication'))
SELECT target
FROM e
GROUP BY target
HAVING max_by(operationName, time) = 'Disable Strong Authentication'""",
    "Which programs did bob.target start on win-ep06 in the last 2 days, apart from the browser?":
        f"""SELECT process_name, command_line
FROM {S}.sysmon_processes
WHERE time >= current_timestamp() - INTERVAL 2 DAYS AND user_name = 'bob.target' AND host = 'win-ep06'
  AND lower(process_name) <> 'chrome.exe'""",
})


def _hex(prefix: str, n: int) -> str:
    return f"{prefix}{n:0{32 - len(prefix)}x}"


def _lines(sql: str) -> list[str]:
    lines = sql.strip().split("\n")
    return [line + "\n" for line in lines[:-1]] + [lines[-1]]


def build() -> dict:
    questions = {q: _hex("b", i) for i, q in enumerate(
        [q for q, *_ in EXAMPLES] + [q for q, _ in EXTRA] + [q for q, _ in AGENT], 1)}
    bench = [{"id": questions[q], "question": [q],
              "answer": [{"format": "SQL", "content": _lines(BENCH_ANSWER.get(q, sql))}]}
             for q, sql, *_ in EXAMPLES + EXTRA]
    bench += [{"id": questions[q], "question": [q], "answer": [{"format": "SQL", "content": []}],
               "evaluation_note": [note]} for q, note in AGENT]
    return {
        "version": 2,
        "config": {"sample_questions": [{"id": _hex("a", i), "question": [q]} for i, q in enumerate(SAMPLES, 1)]},
        "data_sources": {"tables": [
            {"identifier": f"{SOURCE}.{t}", **({"column_configs": sorted(c, key=lambda x: x["column_name"])} if c else {})}
            for t, c in sorted(TABLES.items())]},
        "instructions": {
            "text_instructions": [{"id": _hex("c", 1), "content": _lines(TEXT)}],
            "example_question_sqls": [{"id": _hex("d", i), "question": [q], "sql": _lines(sql), "usage_guidance": [g]}
                                      for i, (q, sql, g) in enumerate(EXAMPLES, 1)],
        },
        "benchmarks": {"questions": sorted(bench, key=lambda b: b["id"])},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if the JSON file is out of date")
    args = ap.parse_args(argv)
    text = json.dumps(build(), indent=2) + "\n"
    if args.check:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"out of date: {OUT}", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
