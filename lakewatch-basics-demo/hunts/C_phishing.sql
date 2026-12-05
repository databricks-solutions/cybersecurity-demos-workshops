-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Hunt C: phishing from a look-alike domain
-- MAGIC
-- MAGIC **Start:** a hypothesis (no rule covers it): attackers send mail from domains that look like ours.
-- MAGIC
-- MAGIC **Hypothesis:** IF a phishing campaign targets the company, THEN inbound mail comes from a sender
-- MAGIC domain one or two characters away from `contoso.com`, goes to many people at once, and some of them
-- MAGIC click its link. CONFIRMED: a look-alike sender, many recipients, and clicks on the URL.
-- MAGIC REFUTED: no look-alike domains, or no recipient clicks.
-- MAGIC
-- MAGIC **Expected result:** `payroll@contos0.com` sends "Urgent: Q4 Bonus Statement" to 12 people,
-- MAGIC including `bob.target`; 3 recipients click `https://bit.ly/contoso-q4-bonus`.
-- MAGIC
-- MAGIC Set the `catalog` and `schema` widgets to the demo schema.

-- COMMAND ----------

-- MAGIC %python
-- MAGIC # The queries read the catalog and schema of the demo from these widgets.
-- MAGIC dbutils.widgets.text("catalog", "", "Catalog")
-- MAGIC dbutils.widgets.text("schema", "soc_demo", "Schema")

-- COMMAND ----------

-- 1. Sender domains that look like ours (edit distance 1-2 from contoso.com).
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND EmailDirection = 'Inbound'
|> EXTEND lower(substring_index(SenderFromAddress, '@', -1)) AS domain   -- SenderFromDomain can be empty
|> WHERE domain <> 'contoso.com' AND levenshtein(domain, 'contoso.com') BETWEEN 1 AND 2
|> AGGREGATE count(*) AS messages, count(DISTINCT RecipientEmailAddress) AS recipients, min(time) AS first_seen
   GROUP BY domain, SenderFromAddress, Subject
|> ORDER BY recipients DESC

-- COMMAND ----------

-- 2. The campaign: every recipient of the look-alike mail and what the mail filter did.
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
|> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND lower(SenderFromAddress) LIKE '%@contos0.com'
|> SELECT time, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
|> ORDER BY time

-- COMMAND ----------

-- 3. The clicks: URL clicks by the campaign's recipients in the 24 hours after it arrived. Each
--    recipient's copy has its own NetworkMessageId, so join on the account and the time.
WITH recipients AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND lower(SenderFromAddress) LIKE '%@contos0.com'
  |> AGGREGATE min(time) AS received GROUP BY lower(RecipientEmailAddress) AS account)
FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_url_events`') AS c
|> JOIN recipients ON lower(c.AccountUpn) = recipients.account
   AND c.time BETWEEN recipients.received AND recipients.received + INTERVAL 24 HOURS
|> SELECT c.time, c.AccountUpn, c.ActionType, c.Url, c.IPAddress, c.time - recipients.received AS after_delivery
|> ORDER BY time

-- COMMAND ----------

-- 4. Who to contact: each recipient, and whether they clicked (clicked users first).
-- EXPECT: bob.target
WITH recipients AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_email_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS AND lower(SenderFromAddress) LIKE '%@contos0.com'
  |> AGGREGATE min(time) AS received GROUP BY lower(RecipientEmailAddress) AS account),
clicks AS (
  FROM IDENTIFIER('`' || :catalog || '`.`' || :schema || '`.`defender_url_events`')
  |> WHERE time >= current_timestamp() - INTERVAL 7 DAYS
  |> AGGREGATE min(time) AS clicked_at GROUP BY lower(AccountUpn) AS account)
FROM recipients
|> LEFT JOIN clicks ON clicks.account = recipients.account
   AND clicks.clicked_at BETWEEN recipients.received AND recipients.received + INTERVAL 24 HOURS
|> SELECT recipients.account, recipients.received, clicks.clicked_at
|> ORDER BY clicked_at IS NULL, account
