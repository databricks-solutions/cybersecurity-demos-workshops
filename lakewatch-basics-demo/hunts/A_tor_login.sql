-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt A: sign-in from a Tor exit node
-- MAGIC
-- MAGIC **Start:** the alert `login_from_tor_exit_node` (Entra, CrowdStrike, Defender, Windows).
-- MAGIC
-- MAGIC **Hypothesis:** IF an attacker uses a stolen account through Tor, THEN the Tor exit IP shows in
-- MAGIC the IdP sign-in log and on the endpoint, and the account does something unusual on a host soon
-- MAGIC after the sign-in. CONFIRMED: one account signs in from a Tor IP and runs suspicious commands
-- MAGIC within an hour. REFUTED: the Tor IP has no endpoint activity, or only normal programs follow.
-- MAGIC
-- MAGIC **Expected result:** `alice.suspect` signs in to the Azure Portal from `185.220.101.42` (Berlin,
-- MAGIC DE), then runs an encoded PowerShell download cradle on `win-ep05`.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. The alerts: which accounts and hosts the Tor rules flagged.
FROM IDENTIFIER('`' || :catalog || '`.`__lakewatch`.`signals`')
|> WHERE rule_name LIKE :catalog || '.' || :schema || '.login_from_tor_exit_node%'
   AND event_time >= current_timestamp() - INTERVAL 30 DAYS
|> AGGREGATE count(*) AS signals, min(event_time) AS first_seen GROUP BY rule_name, summary
|> ORDER BY first_seen

-- COMMAND ----------

-- 2. The Entra sign-in: the account, the app and the location of the Tor IP.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE ipAddress = '185.220.101.42' AND time >= current_timestamp() - INTERVAL 30 DAYS
|> SELECT time, userPrincipalName, appDisplayName, clientAppUsed, locationCity, locationCountryOrRegion,
          resultType
|> ORDER BY time

-- COMMAND ----------

-- 3. The same IP in every source (lw_observables): sign-ins, endpoint logons, network connections.
SELECT 'azure_signin' AS source_table, count(*) AS events, min(time) AS first_seen
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
WHERE array_contains(lw_observables.ip_addresses, '185.220.101.42') AND time >= current_timestamp() - INTERVAL 30 DAYS
UNION ALL
SELECT 'crowdstrike_auth', count(*), min(time) FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_auth`')
WHERE array_contains(lw_observables.ip_addresses, '185.220.101.42') AND time >= current_timestamp() - INTERVAL 30 DAYS
UNION ALL
SELECT 'crowdstrike_network', count(*), min(time) FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
WHERE array_contains(lw_observables.ip_addresses, '185.220.101.42') AND time >= current_timestamp() - INTERVAL 30 DAYS
UNION ALL
SELECT 'defender_device_events', count(*), min(time) FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
WHERE array_contains(lw_observables.ip_addresses, '185.220.101.42') AND time >= current_timestamp() - INTERVAL 30 DAYS

-- COMMAND ----------

-- 4. What the account ran in the hour after the Tor sign-in (CrowdStrike process events).
--    Look for the encoded PowerShell on win-ep05; decode it with unbase64() to see the download URL.
-- EXPECT: win-ep05
WITH signin AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
  |> WHERE ipAddress = '185.220.101.42' AND time >= current_timestamp() - INTERVAL 30 DAYS
  |> AGGREGATE min(time) AS t0)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_process`') AS p
|> JOIN signin ON p.time BETWEEN signin.t0 AND signin.t0 + INTERVAL 1 HOUR
|> WHERE lower(p.UserName) = 'alice.suspect'
|> SELECT p.time, p.ComputerName, p.UserName, p.ImageFileName, p.CommandLine
|> ORDER BY time
