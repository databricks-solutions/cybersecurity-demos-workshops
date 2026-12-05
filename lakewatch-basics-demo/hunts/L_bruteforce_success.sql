-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt L: password guessing that worked
-- MAGIC
-- MAGIC **Start:** a hypothesis. The ported brute-force rules need more than 200 failures from one IP; a
-- MAGIC careful attacker stays far below that.
-- MAGIC
-- MAGIC **Hypothesis:** IF an attacker guesses a password, THEN one external IP has a short burst of failed
-- MAGIC sign-ins for one account (error 50126, wrong password), followed by a success from the same IP.
-- MAGIC CONFIRMED: failures then a success, same account and IP, within 30 minutes. REFUTED: the failures
-- MAGIC come from the user's usual IP and device (a forgotten password), or no success follows.
-- MAGIC
-- MAGIC **Expected result:** `45.66.35.20` (a Tor exit, Amsterdam) fails 8 times against one account and
-- MAGIC then signs in successfully, all within about 10 minutes.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Bursts: failed sign-ins by external IP and account in 30-minute windows (last 7 days). Small
--    bursts count too.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND statusErrorCode <> 0
   AND NOT ipAddress RLIKE '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)'
|> AGGREGATE count(*) AS failures, collect_set(statusErrorCode) AS error_codes, min(time) AS first_fail,
             max(time) AS last_fail
   GROUP BY ipAddress, userPrincipalName, window(time, '30 minutes') AS burst_window
|> WHERE failures >= 5
|> SELECT ipAddress, userPrincipalName, failures, error_codes, first_fail, last_fail
|> ORDER BY failures DESC

-- COMMAND ----------

-- 2. Did a success follow? The first success from the same IP and account within 30 minutes of the
--    end of a burst.
WITH bursts AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND statusErrorCode <> 0
     AND NOT ipAddress RLIKE '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)'
  |> AGGREGATE count(*) AS failures, min(time) AS first_fail, max(time) AS last_fail
     GROUP BY ipAddress, userPrincipalName, window(time, '30 minutes') AS burst_window
  |> WHERE failures >= 5)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`') AS s
|> JOIN bursts USING (ipAddress, userPrincipalName)
|> WHERE s.statusErrorCode = 0 AND s.time BETWEEN bursts.last_fail AND bursts.last_fail + INTERVAL 30 MINUTES
|> AGGREGATE min(s.time) AS success_at, any_value(bursts.failures) AS failures, min(bursts.first_fail) AS first_fail
   GROUP BY ipAddress, userPrincipalName, bursts.burst_window
|> EXTEND success_at - first_fail AS duration
|> SELECT ipAddress, userPrincipalName, failures, first_fail, success_at, duration
|> ORDER BY success_at

-- COMMAND ----------

-- 3. Benign check: does the account normally sign in from this IP or country?
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND statusErrorCode = 0
   AND userPrincipalName IN (
     FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
     |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND ipAddress = '45.66.35.20'
     |> SELECT DISTINCT userPrincipalName)
|> AGGREGATE count(*) AS signins, min(time) AS first_seen, max(time) AS last_seen
   GROUP BY userPrincipalName, locationCountryOrRegion, ipAddress = '45.66.35.20' AS from_attacker_ip
|> ORDER BY signins DESC

-- COMMAND ----------

-- 4. The timeline of the attack: every sign-in from the attacking IP.
-- EXPECT: 45.66.35.20
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND ipAddress = '45.66.35.20'
|> SELECT time, ipAddress, userPrincipalName, statusErrorCode, appDisplayName, clientAppUsed,
          locationCity, locationCountryOrRegion
|> ORDER BY time
