-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt H: privilege escalation to Global Administrator
-- MAGIC
-- MAGIC **Start:** a crown-jewels hypothesis (no rule covers it): who got the most powerful roles lately,
-- MAGIC and who gave them?
-- MAGIC
-- MAGIC **Hypothesis:** IF an attacker with a stolen account escalates a second account, THEN an account
-- MAGIC that does not normally manage roles grants a top role (Entra Global Administrator, a Tier 0 group,
-- MAGIC an Azure role assignment) within a short time, and the target account's host shows a foothold.
-- MAGIC CONFIRMED: one unusual actor makes all the grants within minutes. REFUTED: the grants come from the
-- MAGIC usual identity admins or a change ticket's service account.
-- MAGIC
-- MAGIC **Expected result:** `alice.suspect` adds `bob.target` to `Tier0-Admins` and to Global
-- MAGIC Administrator in Entra, writes an Azure role assignment in `rg-prod`, and Windows also logs the
-- MAGIC `Tier0-Admins` addition (4728). The earlier grants to `bob.target` by `emily.wilson` (an identity
-- MAGIC admin) are the unintended standing path that made him a good target. Earlier, `bob.target` ran `invoice_4837.exe` from Downloads and a
-- MAGIC hidden encoded PowerShell on `win-ep06`.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Role grants in Entra (last 7 days): who gave which role to whom. Group adds are daily admin work;
--    role grants are rare.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
   AND operationName IN ('Add member to role', 'Add eligible member to role')
|> EXTEND properties:initiatedBy.user.userPrincipalName::string AS actor,
          properties:targetResources[0].userPrincipalName::string AS target,
          filter(from_json(properties:targetResources[0].modifiedProperties::string,
                           'ARRAY<STRUCT<displayName: STRING, newValue: STRING>>'),
                 p -> p.displayName = 'Role.DisplayName')[0].newValue AS role_json
|> EXTEND trim(BOTH '"' FROM role_json) AS role
|> SELECT time, operationName, actor, target, role
|> ORDER BY time DESC

-- COMMAND ----------

-- 2. Additions to the Tier 0 group, and how often each actor did that before (a first-time actor is
--    the finding).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND operationName = 'Add member to group'
   AND properties:targetResources::string LIKE '%Tier0-Admins%'
|> EXTEND properties:initiatedBy.user.userPrincipalName::string AS actor
|> AGGREGATE count(*) AS additions, min(time) AS first_time, max(time) AS last_time GROUP BY actor
|> ORDER BY additions

-- COMMAND ----------

-- 3. The same actor in Azure: role assignments it wrote (Azure Activity, caller in identity claims).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_activity_administrative`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
   AND operationName ILIKE 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE'
   AND identity:claims.name::string = 'alice.suspect@contoso.com'
|> SELECT time, identity:claims.name::string AS caller, operationName,
          properties:entity::string AS role_assignment, resultType
|> ORDER BY time

-- COMMAND ----------

-- 4. The target's side: what ran on bob.target's workstation before the escalation (Sysmon process,
--    without the browser), and the Windows record of the Tier 0 group change.
-- EXPECT: invoice_4837.exe
SELECT time, Computer AS host, 'process' AS kind,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'Image') AS detail,
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'CommandLine') AS command_line
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_sysmon_process`')
WHERE time >= current_timestamp() - INTERVAL 2 DAYS AND lower(Computer) LIKE 'win-ep06%'
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'User') ILIKE '%bob.target'
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'Image') NOT ILIKE '%chrome.exe'
UNION ALL
SELECT time, Computer, '4728 group add',
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'TargetUserName'),
       IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'MemberName')
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_security_group_management`')
WHERE time >= current_timestamp() - INTERVAL 2 DAYS AND EventID = '4728'
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'TargetUserName') = 'Tier0-Admins'
ORDER BY time
