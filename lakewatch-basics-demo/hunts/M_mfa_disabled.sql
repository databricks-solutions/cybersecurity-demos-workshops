-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt M: MFA turned off and left off
-- MAGIC
-- MAGIC **Start:** a hypothesis (the MFA rules are disabled in this demo): an attacker
-- MAGIC with admin rights removes MFA from an account to use it more easily.
-- MAGIC
-- MAGIC **Hypothesis:** IF MFA removal is part of an attack, THEN a "Disable Strong Authentication" audit
-- MAGIC event has no matching "Enable Strong Authentication" for the same account soon after, and the
-- MAGIC account then signs in with a single factor. CONFIRMED: no re-enable within an hour, and
-- MAGIC single-factor sign-ins follow. REFUTED: every disable is re-enabled (a helpdesk reset).
-- MAGIC
-- MAGIC **Expected result:** `emily.wilson` disables MFA for three accounts; `kevin.scott` and
-- MAGIC `susan.garcia` get it back within 30 minutes; `christopher.davis` does not.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Every MFA disable and enable in the audit log (last 7 days).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
   AND operationName IN ('Disable Strong Authentication', 'Enable Strong Authentication')
|> SELECT time, operationName, properties:initiatedBy.user.userPrincipalName::string AS actor,
          properties:targetResources[0].userPrincipalName::string AS target, result
|> ORDER BY time

-- COMMAND ----------

-- 2. The absence: disables with no enable for the same account in the next hour.
WITH events AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
     AND operationName IN ('Disable Strong Authentication', 'Enable Strong Authentication')
  |> SELECT time, operationName, properties:initiatedBy.user.userPrincipalName::string AS actor,
            properties:targetResources[0].userPrincipalName::string AS target)
FROM events AS d
|> WHERE d.operationName = 'Disable Strong Authentication'
|> LEFT JOIN events AS e ON e.target = d.target AND e.operationName = 'Enable Strong Authentication'
   AND e.time BETWEEN d.time AND d.time + INTERVAL 1 HOUR
|> AGGREGATE min(e.time) AS re_enabled_at GROUP BY d.time AS disabled_at, d.actor, d.target
|> EXTEND re_enabled_at IS NULL AS still_off
|> ORDER BY still_off DESC, disabled_at

-- COMMAND ----------

-- 3. Single-factor sign-ins before and after the disable, per account (the same length of time on
--    each side). A rise after the disable supports the hypothesis. In this demo data the share stays
--    the same (single-factor sign-ins are part of the normal background), so this step neither
--    confirms nor refutes; on real data it is the key check.
WITH disables AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND operationName = 'Disable Strong Authentication'
  |> AGGREGATE min(time) AS disabled_at
     GROUP BY properties:targetResources[0].userPrincipalName::string AS userPrincipalName)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`') AS s
|> JOIN disables USING (userPrincipalName)
|> WHERE s.time BETWEEN disables.disabled_at - (current_timestamp() - disables.disabled_at) AND current_timestamp()
|> AGGREGATE count(*) AS signins,
             round(avg(CASE WHEN lower(s.properties:authenticationRequirement::string) = 'singlefactorauthentication'
                            THEN 1.0 ELSE 0.0 END), 3) AS single_factor_share
   GROUP BY userPrincipalName, s.time > disables.disabled_at AS after_disable
|> ORDER BY userPrincipalName, after_disable

-- COMMAND ----------

-- 4. The case: accounts whose MFA is still off, with who turned it off.
-- EXPECT: christopher.davis
WITH events AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_audit`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
     AND operationName IN ('Disable Strong Authentication', 'Enable Strong Authentication')
  |> SELECT time, operationName, properties:initiatedBy.user.userPrincipalName::string AS actor,
            properties:targetResources[0].userPrincipalName::string AS target)
FROM events
|> AGGREGATE max_by(operationName, time) AS last_change, max(time) AS last_change_at,
             max_by(actor, time) AS last_actor
   GROUP BY target
|> WHERE last_change = 'Disable Strong Authentication'
