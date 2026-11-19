-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt F: insider data theft (file share reads + mail to outside)
-- MAGIC
-- MAGIC **Start:** a hypothesis (no rule fires on it in this demo): an employee who plans to leave copies
-- MAGIC files and mails them out.
-- MAGIC
-- MAGIC **Hypothesis:** IF a user steals data, THEN the same user reads many files on a sensitive share AND
-- MAGIC sends many mails to external addresses over the same days. CONFIRMED: one account is high on both.
-- MAGIC REFUTED: the heavy share readers and the heavy external senders are different people.
-- MAGIC
-- MAGIC **Expected result:** `carol.exfil` reads 200 different files in `\\fileshare\quarterly-reports\`
-- MAGIC and sends 140 "Forwarded: doc #..." mails to `external.example.com`, spread over the history.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Who sends the most mail outside the company (outbound, last 14 days).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
|> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
|> AGGREGATE count(*) AS mails, count(DISTINCT RecipientEmailAddress) AS recipients,
             collect_set(lower(substring_index(RecipientEmailAddress, '@', -1))) AS domains
   GROUP BY lower(SenderFromAddress) AS sender
|> ORDER BY mails DESC
|> LIMIT 10

-- COMMAND ----------

-- 2. Who reads the most files on file shares (Defender FileRead, last 14 days).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
|> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND ActionType = 'FileRead'
   AND FolderPath LIKE '\\\\\\\\%'
|> AGGREGATE count(*) AS reads, count(DISTINCT FileName) AS files, collect_set(FolderPath) AS shares,
             min(time) AS first_read, max(time) AS last_read
   GROUP BY lower(AccountName) AS account
|> ORDER BY files DESC
|> LIMIT 10

-- COMMAND ----------

-- 3. The pattern over time: one row per day for the top external sender (reads and mails per day).
WITH mails AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
  |> AGGREGATE count(*) AS mails GROUP BY lower(split_part(SenderFromAddress, '@', 1)) AS account, date(time) AS day),
reads AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND ActionType = 'FileRead'
  |> AGGREGATE count(*) AS reads GROUP BY lower(AccountName) AS account, date(time) AS day)
FROM mails
|> FULL OUTER JOIN reads USING (account, day)
|> WHERE account = (FROM mails |> AGGREGATE sum(mails) AS n GROUP BY account |> ORDER BY n DESC |> LIMIT 1 |> SELECT account)
|> SELECT account, day, coalesce(reads, 0) AS reads, coalesce(mails, 0) AS mails
|> ORDER BY day

-- COMMAND ----------

-- 4. Both signals for one account: share reads AND external mail in the same 14 days.
-- EXPECT: carol.exfil
WITH mails AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND EmailDirection = 'Outbound'
  |> AGGREGATE count(*) AS external_mails GROUP BY lower(split_part(SenderFromAddress, '@', 1)) AS account),
reads AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_device_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 14 DAYS AND ActionType = 'FileRead'
  |> AGGREGATE count(DISTINCT FileName) AS share_files GROUP BY lower(AccountName) AS account)
FROM mails
|> JOIN reads USING (account)
|> WHERE external_mails >= 20 AND share_files >= 50
|> ORDER BY share_files DESC
