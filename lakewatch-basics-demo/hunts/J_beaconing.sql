-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt J: C2 beaconing
-- MAGIC
-- MAGIC **Start:** the alerts `potential_c2_beaconing` and `dns_c2_beaconing` (CrowdStrike), or a
-- MAGIC behavior hypothesis without them.
-- MAGIC
-- MAGIC **Hypothesis:** IF malware calls home, THEN one host connects to one external address many times
-- MAGIC at a nearly fixed interval (small spread of the gaps), and it resolves the same domain at the same
-- MAGIC rhythm. CONFIRMED: host→destination pairs with many connections and a low gap spread, matched by
-- MAGIC DNS. REFUTED: the regular pairs are known update or sync services.
-- MAGIC
-- MAGIC **Expected result:** three hosts beacon: `win-ep11` to `91.211.88.14` every 60 s, `win-ep12` to
-- MAGIC `45.135.232.71` every 5 min, `win-ep13` to `193.42.33.20` every hour (the shared IP of hunt I).
-- MAGIC Normal browsing to CDNs and SaaS has irregular gaps.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. The alerts: which host→destination pairs the beaconing rules flagged.
FROM IDENTIFIER('`' || :catalog || '`.`__lakewatch`.`signals`')
|> WHERE rule_name LIKE :catalog || '.' || :schema || '.%c2_beaconing%'
   AND event_time >= current_timestamp() - INTERVAL 10 DAYS
|> AGGREGATE count(*) AS signals, max(event_time) AS last_seen GROUP BY rule_name, summary
|> ORDER BY summary

-- COMMAND ----------

-- 2. Find beacons without the rules: per host and external destination, the number of connections,
--    the median gap and the gap spread (coefficient of variation; < 0.3 is machine-like).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND RemoteAddressIP4 IS NOT NULL
   AND NOT (RemoteAddressIP4 RLIKE '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|127\\.)')
|> EXTEND unix_timestamp(time) - lag(unix_timestamp(time))
          OVER (PARTITION BY ComputerName, RemoteAddressIP4 ORDER BY time) AS gap_s
|> AGGREGATE count(*) AS connections, percentile_approx(gap_s, 0.5) AS median_gap_s,
             stddev(gap_s) / avg(gap_s) AS gap_cv, min(time) AS first_seen, max(time) AS last_seen
   GROUP BY ComputerName, RemoteAddressIP4
|> WHERE connections >= 20 AND gap_cv < 0.3
|> ORDER BY connections DESC

-- COMMAND ----------

-- 3. The DNS side: the same rhythm in name lookups, which gives the C2 domain names.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
|> EXTEND unix_timestamp(time) - lag(unix_timestamp(time))
          OVER (PARTITION BY ComputerName, DomainName ORDER BY time) AS gap_s
|> AGGREGATE count(*) AS lookups, percentile_approx(gap_s, 0.5) AS median_gap_s,
             stddev(gap_s) / avg(gap_s) AS gap_cv, any_value(FirstIP4Record) AS resolves_to
   GROUP BY ComputerName, DomainName
|> WHERE lookups >= 20 AND gap_cv < 0.3
|> ORDER BY lookups DESC

-- COMMAND ----------

-- 4. Persistence: hours with at least one callback per beacon pair (a beacon is active in most hours
--    of its life; browsing is not).
-- EXPECT: win-ep11
WITH pairs AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND RemoteAddressIP4 IS NOT NULL
     AND NOT (RemoteAddressIP4 RLIKE '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|127\\.)'))
FROM pairs
|> AGGREGATE count(DISTINCT date_trunc('HOUR', time)) AS active_hours,
             (max(unix_timestamp(time)) - min(unix_timestamp(time))) / 3600 + 1 AS life_hours, count(*) AS connections
   GROUP BY lower(split_part(ComputerName, '.', 1)) AS host, RemoteAddressIP4
|> EXTEND round(active_hours / life_hours, 2) AS active_share
|> WHERE connections >= 20 AND active_share >= 0.8
|> ORDER BY connections DESC
