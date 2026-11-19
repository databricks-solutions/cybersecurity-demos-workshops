-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt E: connections to known-bad IPs
-- MAGIC
-- MAGIC **Start:** a threat-intel tip with three IPs: `185.220.101.42` (a Tor exit), `45.83.59.219` and
-- MAGIC `5.181.234.18`. The C2-indicator rules are disabled in this demo.
-- MAGIC
-- MAGIC **Hypothesis:** IF hosts talk to the reported IPs, THEN the endpoint network events
-- MAGIC (CrowdStrike, Defender, Sysmon) show outbound connections to them. CONFIRMED: connections from
-- MAGIC internal hosts, seen by more than one sensor. REFUTED: no connections in 30 days.
-- MAGIC
-- MAGIC **Expected result:** all three IPs have connections from about 40 hosts over the history; many
-- MAGIC hosts are seen by two or three sensors, which makes the finding stronger.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Hits per sensor and IP: how much, how many hosts, since when.
SELECT 'crowdstrike' AS sensor, RemoteAddressIP4 AS ioc_ip, count(*) AS connections,
       count(DISTINCT ComputerName) AS hosts, min(time) AS first_seen, max(time) AS last_seen
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
WHERE time >= current_timestamp() - INTERVAL 30 DAYS
  AND RemoteAddressIP4 IN ('185.220.101.42', '45.83.59.219', '5.181.234.18')
GROUP BY ALL
UNION ALL
SELECT 'defender', RemoteIP, count(*), count(DISTINCT DeviceName), min(time), max(time)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
WHERE time >= current_timestamp() - INTERVAL 30 DAYS
  AND RemoteIP IN ('185.220.101.42', '45.83.59.219', '5.181.234.18')
GROUP BY ALL
UNION ALL
SELECT 'sysmon', IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'DestinationIp'),
       count(*), count(DISTINCT Computer), min(time), max(time)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`windows_sysmon_network`')
WHERE time >= current_timestamp() - INTERVAL 30 DAYS
  AND IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`win_event_data`')(EventData, 'DestinationIp')
      IN ('185.220.101.42', '45.83.59.219', '5.181.234.18')
GROUP BY ALL
ORDER BY ioc_ip, sensor

-- COMMAND ----------

-- 2. Which hosts to look at first: hosts seen by the most sensors (short host name, lower case).
WITH hits AS (
  SELECT 'crowdstrike' AS sensor, lower(split_part(ComputerName, '.', 1)) AS host, RemoteAddressIP4 AS ioc_ip, time
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
  WHERE time >= current_timestamp() - INTERVAL 30 DAYS
    AND RemoteAddressIP4 IN ('185.220.101.42', '45.83.59.219', '5.181.234.18')
  UNION ALL
  SELECT 'defender', lower(split_part(DeviceName, '.', 1)), RemoteIP, time
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
  WHERE time >= current_timestamp() - INTERVAL 30 DAYS
    AND RemoteIP IN ('185.220.101.42', '45.83.59.219', '5.181.234.18'))
FROM hits
|> AGGREGATE count(DISTINCT sensor) AS sensors, count(DISTINCT ioc_ip) AS ioc_ips, count(*) AS connections,
             min(time) AS first_seen, max(time) AS last_seen
   GROUP BY host
|> ORDER BY sensors DESC, ioc_ips DESC, connections DESC
|> LIMIT 20

-- COMMAND ----------

-- 3. The DNS side: did the hosts resolve a name that points to one of the IPs?
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
|> WHERE time >= current_timestamp() - INTERVAL 30 DAYS
   AND (IP4Records RLIKE '185\\.220\\.101\\.42|45\\.83\\.59\\.219|5\\.181\\.234\\.18'
        OR FirstIP4Record IN ('185.220.101.42', '45.83.59.219', '5.181.234.18'))
|> AGGREGATE count(*) AS lookups, count(DISTINCT ComputerName) AS hosts, min(time) AS first_seen
   GROUP BY DomainName, FirstIP4Record
|> ORDER BY lookups DESC

-- COMMAND ----------

-- 4. The evidence list for the incident: per IP, the first host and the first connection.
-- EXPECT: 185.220.101.42
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_network`')
|> WHERE time >= current_timestamp() - INTERVAL 30 DAYS
   AND RemoteAddressIP4 IN ('185.220.101.42', '45.83.59.219', '5.181.234.18')
|> AGGREGATE min_by(ComputerName, time) AS first_host, min(time) AS first_seen,
             count(DISTINCT ComputerName) AS hosts, collect_set(RemotePort) AS ports
   GROUP BY RemoteAddressIP4 AS ioc_ip
|> ORDER BY first_seen
