-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt I: map the attacker's infrastructure
-- MAGIC
-- MAGIC **Start:** one known C2 domain, `c2.example.bad` (from hunt E). The DGA rules do not fit: these
-- MAGIC domains are fixed names.
-- MAGIC
-- MAGIC **Hypothesis:** IF the attacker runs more than one server, THEN the known domain shares IP
-- MAGIC addresses with other domains, internal hosts resolve those domains too, and the same payload
-- MAGIC (one hash) runs on those hosts. CONFIRMED: shared IPs lead to new domains and to hosts that also
-- MAGIC run the payload. REFUTED: the IPs belong to a big CDN with thousands of unrelated domains.
-- MAGIC
-- MAGIC **Expected result:** `c2.example.bad` shares `193.42.33.20` with `update-cdn.example.bad` and
-- MAGIC `ns3.dns-resolver-svc.net`, and `185.220.101.42` with `stage2.example.bad`; the hosts that resolve
-- MAGIC them run `C:\Users\Public\update.exe` with one of two fixed hashes.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. The seed: who resolved the known C2 domain, and to which IPs (all A records, not only the first).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND DomainName = 'c2.example.bad'
|> SELECT DomainName AS domain, explode(filter(split(IP4Records, ';'), x -> x <> '')) AS ip, ComputerName
|> AGGREGATE count(*) AS lookups, count(DISTINCT ComputerName) AS hosts GROUP BY domain, ip
|> ORDER BY lookups DESC

-- COMMAND ----------

-- 2. Pivot on the IPs: other domains that resolve to the same addresses. A small set of shared
--    domains is infrastructure; thousands would be a CDN.
WITH res AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
  |> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND IP4Records IS NOT NULL
  |> SELECT DomainName AS domain, explode(filter(split(IP4Records, ';'), x -> x <> '')) AS ip, ComputerName),
seed_ips AS (FROM res |> WHERE domain = 'c2.example.bad' |> SELECT DISTINCT ip)
FROM res
|> JOIN seed_ips USING (ip)
|> AGGREGATE collect_set(domain) AS domains, count(DISTINCT domain) AS n_domains,
             count(DISTINCT ComputerName) AS hosts
   GROUP BY ip
|> WHERE n_domains >= 2
|> ORDER BY hosts DESC

-- COMMAND ----------

-- 3. The cluster: every domain on a shared IP, and the internal hosts that resolved it.
WITH res AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
  |> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND IP4Records IS NOT NULL
  |> SELECT DomainName AS domain, explode(filter(split(IP4Records, ';'), x -> x <> '')) AS ip, ComputerName, time),
seed_ips AS (FROM res |> WHERE domain = 'c2.example.bad' |> SELECT DISTINCT ip),
shared_ips AS (FROM res |> JOIN seed_ips USING (ip) |> AGGREGATE count(DISTINCT domain) AS n GROUP BY ip |> WHERE n >= 2),
cluster AS (FROM res |> JOIN shared_ips USING (ip) |> SELECT DISTINCT domain)
FROM res
|> JOIN cluster USING (domain)
|> AGGREGATE count(DISTINCT ComputerName) AS hosts, collect_set(lower(split_part(ComputerName, '.', 1))) AS host_list,
             min(time) AS first_seen
   GROUP BY domain
|> ORDER BY first_seen

-- COMMAND ----------

-- 4. The payload: programs in user-writable folders that run with the same hash on several hosts,
--    on the hosts that resolved a cluster domain.
-- EXPECT: update.exe
WITH cluster_hosts AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_dns`')
  |> WHERE time >= current_timestamp() - INTERVAL 10 DAYS
     AND DomainName IN ('c2.example.bad', 'stage2.example.bad', 'update-cdn.example.bad', 'ns3.dns-resolver-svc.net')
  |> SELECT DISTINCT ComputerName)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`crowdstrike_process`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND SHA256HashData IS NOT NULL
   AND ImageFileName RLIKE '(?i)\\\\users\\\\public\\\\|\\\\appdata\\\\|\\\\temp\\\\|\\\\programdata\\\\'
|> JOIN cluster_hosts USING (ComputerName)
|> AGGREGATE count(DISTINCT ComputerName) AS hosts, collect_set(ImageFileName) AS paths, min(time) AS first_seen
   GROUP BY SHA256HashData
|> WHERE hosts >= 2
|> ORDER BY hosts DESC
