-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt G: lateral movement to the domain controller
-- MAGIC
-- MAGIC **Start:** the alerts `lateral_pivot_to_domain_controller` and `crown_jewel_access_by_non_admin`.
-- MAGIC
-- MAGIC **Hypothesis:** IF an attacker owns a workstation account, THEN they steal service tickets
-- MAGIC (Kerberoasting), hop from server to server to the domain controller, and leave a way back in.
-- MAGIC CONFIRMED: one account logs on to a chain of servers that ends at the DC, after RC4 service tickets
-- MAGIC from its workstation, and a new privileged account follows. REFUTED: the logons are normal admin
-- MAGIC work (an admin account, a jump host, no new accounts).
-- MAGIC
-- MAGIC **Expected result:** `alice.suspect` runs `Rubeus.exe kerberoast` on `win-ep05`; the DC issues
-- MAGIC three RC4 (`0x17`) service tickets; then she logs on to `srv-fileshare-01`, `srv-sql-01` and
-- MAGIC `srv-dc-01` (RDP) 10 minutes apart, and creates `svc-adsync` and adds it to Domain Admins.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. The alerts: who touched the crown jewels (the DC) and from where.
FROM IDENTIFIER('`' || :catalog || '`.`__lakewatch`.`signals`')
|> WHERE (rule_name LIKE :catalog || '.' || :schema || '.lateral_pivot_to_domain_controller%'
          OR rule_name LIKE :catalog || '.' || :schema || '.crown_jewel_access_by_non_admin%')
   AND event_time >= current_timestamp() - INTERVAL 30 DAYS
|> AGGREGATE count(*) AS signals, min(event_time) AS first_seen GROUP BY rule_name, summary
|> ORDER BY first_seen DESC
|> LIMIT 20

-- COMMAND ----------

-- 2. Kerberoasting: a ticket tool on a workstation (Sysmon), then RC4 service tickets on the DC (4769).
SELECT 'sysmon process' AS evidence, time, Computer AS host,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'CommandLine') AS detail
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_sysmon_process`')
WHERE time >= current_timestamp() - INTERVAL 7 DAYS
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'CommandLine') RLIKE '(?i)rubeus|kerberoast'
UNION ALL
SELECT '4769 RC4 ticket', time, Computer,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'ServiceName')
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_security_authentication`')
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EventID = '4769'
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'TicketEncryptionType') = '0x17'
ORDER BY time

-- COMMAND ----------

-- 3. The path: the same account's network (3) and RDP (10) logons on servers, in time order.
--    A chain that ends at srv-dc-01 within an hour is the pivot.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_auth`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND event_simpleName = 'UserLogon'
   AND lower(ComputerName) LIKE 'srv-%' AND LogonType IN (3, 10)
   AND lower(UserName) = 'alice.suspect'
|> SELECT time, UserName, ComputerName AS target_host, LogonType,
          coalesce(SourceEndpointAddressIP4, RemoteAddressIP4) AS source_ip,
          time - lag(time) OVER (ORDER BY time) AS since_previous_hop
|> ORDER BY time

-- COMMAND ----------

-- 4. Persistence on the DC after the pivot, done by the same account: new accounts (4720),
--    password sets (4724) and additions to security groups (4728).
-- EXPECT: svc-adsync
SELECT time, EventID, Computer,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'SubjectUserName') AS actor,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'TargetUserName') AS target,
       CAST(NULL AS STRING) AS member
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_security_account_change`')
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EventID IN ('4720', '4724')
  AND lower(IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'SubjectUserName')) = 'alice.suspect'
UNION ALL
SELECT time, EventID, Computer,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'SubjectUserName'),
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'TargetUserName'),
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'MemberName')
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_security_group_management`')
WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EventID = '4728'
  AND lower(IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'SubjectUserName')) = 'alice.suspect'
ORDER BY time
