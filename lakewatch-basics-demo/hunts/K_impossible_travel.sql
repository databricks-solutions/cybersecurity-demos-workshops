-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt K: impossible travel
-- MAGIC
-- MAGIC **Start:** the alert `login_from_unseen_country` (Entra), or the MITRE T1078 (Valid Accounts)
-- MAGIC hypothesis without it.
-- MAGIC
-- MAGIC **Hypothesis:** IF someone else uses a person's account, THEN two successful sign-ins of that account
-- MAGIC come from places so far apart that nobody could travel between them in the time between.
-- MAGIC CONFIRMED: consecutive successful sign-ins faster than an airliner (> 1,000 km/h) over a long
-- MAGIC distance. REFUTED: the far sign-ins share an IP range of a VPN or a cloud egress.
-- MAGIC
-- MAGIC **Expected result:** a handful of users (for example `dorothy.torres`, `mary.martinez`) sign in
-- MAGIC from a US city and then from a city abroad (JP, CN, MX, ...) within a few hours; the speed is
-- MAGIC thousands of km/h. Hops inside one country are geo-IP noise in this data.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. The alerts: sign-ins from countries the account had not used before.
FROM IDENTIFIER('`' || :catalog || '`.`__lakewatch`.`signals`')
|> WHERE rule_name LIKE :catalog || '.' || :schema || '.login_from_unseen_country%'
   AND event_time >= current_timestamp() - INTERVAL 10 DAYS
|> SELECT rule_name, event_time, summary
|> ORDER BY event_time DESC

-- COMMAND ----------

-- 2. Consecutive successful sign-ins per account: distance (haversine, km), time and speed.
--    Only hops between countries: geo-IP places the same user in many US cities on one day (mobile
--    and ISP egress), which gives thousands of false "impossible" hops inside one country.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND statusErrorCode = 0
   AND locationLatitude IS NOT NULL AND locationLongitude IS NOT NULL
|> EXTEND lag(time) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_time,
          lag(locationCountryOrRegion) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_country, lag(locationLatitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lat,
          lag(locationLongitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lon, lag(locationCity) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_city,
          lag(ipAddress) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_ip
|> WHERE prev_time IS NOT NULL AND prev_country <> locationCountryOrRegion
|> EXTEND 2 * 6371 * asin(sqrt(pow(sin(radians(locationLatitude - prev_lat) / 2), 2)
          + cos(radians(prev_lat)) * cos(radians(locationLatitude))
          * pow(sin(radians(locationLongitude - prev_lon) / 2), 2))) AS km,
          (unix_timestamp(time) - unix_timestamp(prev_time)) / 3600.0 AS hours
|> EXTEND km / greatest(hours, 1 / 60.0) AS km_per_h
|> WHERE km > 500 AND km_per_h > 1000
|> SELECT userPrincipalName, prev_time, prev_city, prev_ip, time, locationCity, ipAddress,
          round(km) AS km, round(hours, 2) AS hours, round(km_per_h) AS km_per_h
|> ORDER BY time

-- COMMAND ----------

-- 3. Benign check: is the far (external) side a shared egress, many accounts on one IP as with a VPN?
--    The near side is the office (internal 10.x addresses).
WITH far AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
  |> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND statusErrorCode = 0
     AND locationLatitude IS NOT NULL
  |> EXTEND lag(locationCountryOrRegion) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_country,
            lag(locationLatitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lat, lag(locationLongitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lon,
            lag(time) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_time
  |> WHERE prev_time IS NOT NULL AND prev_country <> locationCountryOrRegion
  |> EXTEND 2 * 6371 * asin(sqrt(pow(sin(radians(locationLatitude - prev_lat) / 2), 2)
            + cos(radians(prev_lat)) * cos(radians(locationLatitude))
            * pow(sin(radians(locationLongitude - prev_lon) / 2), 2)))
            / greatest((unix_timestamp(time) - unix_timestamp(prev_time)) / 3600.0, 1 / 60.0) AS km_per_h
  |> WHERE km_per_h > 1000 AND NOT ipAddress RLIKE '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)'
  |> SELECT DISTINCT ipAddress)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS
|> JOIN far USING (ipAddress)
|> AGGREGATE count(DISTINCT userPrincipalName) AS accounts, count(*) AS signins,
             any_value(locationCity) AS city, any_value(locationCountryOrRegion) AS country
   GROUP BY ipAddress
|> ORDER BY accounts DESC

-- COMMAND ----------

-- 4. The case list: one row per account, with the impossible hop.
-- EXPECT: dorothy.torres
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`azure_signin`')
|> WHERE time >= current_timestamp() - INTERVAL 10 DAYS AND statusErrorCode = 0
   AND locationLatitude IS NOT NULL AND locationLongitude IS NOT NULL
|> EXTEND lag(time) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_time,
          lag(locationCountryOrRegion) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_country, lag(locationLatitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lat,
          lag(locationLongitude) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_lon, lag(locationCity) OVER (PARTITION BY userPrincipalName ORDER BY time) AS prev_city
|> WHERE prev_time IS NOT NULL AND prev_country <> locationCountryOrRegion
|> EXTEND 2 * 6371 * asin(sqrt(pow(sin(radians(locationLatitude - prev_lat) / 2), 2)
          + cos(radians(prev_lat)) * cos(radians(locationLatitude))
          * pow(sin(radians(locationLongitude - prev_lon) / 2), 2))) AS km,
          (unix_timestamp(time) - unix_timestamp(prev_time)) / 3600.0 AS hours
|> EXTEND km / greatest(hours, 1 / 60.0) AS km_per_h
|> WHERE km > 500 AND km_per_h > 1000
|> AGGREGATE max_by(prev_city || ' -> ' || locationCity, km_per_h) AS hop, round(max(km_per_h)) AS max_km_per_h,
             max(time) AS time
   GROUP BY userPrincipalName
|> ORDER BY max_km_per_h DESC
