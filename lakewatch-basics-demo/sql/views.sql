-- Views for the Genie space and the dashboard: flat columns over the parsed tables (no VARIANT field
-- access). The socdemo CLI replaces ${schema} with `catalog`.`schema`, ${signals} and ${system_events}
-- with the Lakewatch views of the catalog, ${rule_prefix} with 'catalog.schema.', and
-- ${datasource_filter} with `resource_id IN (<ids of the demo's datasources>)`. The CLI also creates
-- the materialized view source_volume (events per parsed table and day) from datasources.yaml.

-- Lakewatch detection signals of the demo's rules. One event can have several identical signals
-- (every run of a rule over the same window raises it again).
CREATE OR REPLACE VIEW ${schema}.signals
COMMENT 'Lakewatch detection signals of the demo rules: rule (short name), time of the event, summary, severity, context (JSON).'
AS SELECT signal_id, event_time AS time, created_at, regexp_extract(rule_name, '([^.]+)$', 1) AS rule,
          split_part(regexp_extract(rule_name, '([^.]+)$', 1), '__', 1) AS base_rule,
          split_part(regexp_extract(rule_name, '([^.]+)$', 1), '__', 2) AS source,
          summary, severity, context, alert_id
   FROM ${signals}
   WHERE startswith(rule_name, ${rule_prefix});

-- One row per alert of the demo rules (for the dashboard). Signals with the same rule and summary
-- are one alert; repeated signals of one event count once. hosts and users come from the context
-- keys and from the summary ("on <host>", "by <user>"; not "to <name>", which is often a DNS name).
CREATE OR REPLACE VIEW ${schema}.alerts
COMMENT 'One row per Lakewatch alert of the demo rules: rule, severity, summary, first and last event time, distinct signals, newest context, hosts and users.'
AS SELECT alert_id, rule, base_rule, source, severity, summary, first_time, last_time, first_created_at,
          signals, context,
          array_distinct(filter(transform(concat(context_hosts, summary_hosts), h -> split_part(h, '.', 1)),
                                h -> h IS NOT NULL AND h NOT IN ('', 'null') AND NOT contains(h, ' '))) AS hosts,
          array_distinct(filter(summary_users, u -> u <> '')) AS users
   FROM (SELECT alert_id, max_by(rule, time) AS rule, max_by(base_rule, time) AS base_rule,
                max_by(source, time) AS source, max_by(severity, time) AS severity,
                max_by(summary, time) AS summary, min(time) AS first_time, max(time) AS last_time,
                min(created_at) AS first_created_at, count(DISTINCT time, summary) AS signals,
                max_by(context, time) AS context,
                flatten(collect_set(array(lower(get_json_object(context, '$.host')),
                                          lower(get_json_object(context, '$.src_host')),
                                          lower(get_json_object(context, '$.dst_host'))))) AS context_hosts,
                flatten(collect_set(regexp_extract_all(lower(summary),
                        '(?:on|from|access to|controller) ([a-z][a-z0-9-]*[0-9][a-z0-9-]*)', 1))) AS summary_hosts,
                flatten(collect_set(regexp_extract_all(lower(summary),
                        '(?:by|for|non-admin) ([a-z][a-z0-9_-]*\\.[a-z][a-z0-9_-]*)', 1))) AS summary_users
         FROM ${schema}.signals
         WHERE alert_id IS NOT NULL
         GROUP BY alert_id);

-- Lakewatch system events of the demo's rules and datasources: failed rule runs, unmatched records.
-- Datasources by id: another schema of the catalog can have datasources with the same names.
CREATE OR REPLACE VIEW ${schema}.lakewatch_events
COMMENT 'Lakewatch system events of the demo rules and datasources: time, Rule or Datasource, name, summary, details.'
AS SELECT event_time AS time, resource_type, resource_name,
          regexp_extract(resource_name, '([^.]+)$', 1) AS short_name, summary, details, severity
   FROM ${system_events}
   WHERE startswith(resource_name, ${rule_prefix}) OR ${datasource_filter};

-- Windows logons and Kerberos tickets (Security log on every host and the domain controller).
CREATE OR REPLACE VIEW ${schema}.win_logons
COMMENT 'Windows logons (4624 success, 4625 failure) and Kerberos tickets (4768 TGT, 4769 service ticket), one row per event.'
AS SELECT time, lower(split_part(Computer, '.', 1)) AS host, Computer AS host_fqdn,
          CAST(EventID AS INT) AS event_id,
          CASE EventID WHEN '4624' THEN 'logon success' WHEN '4625' THEN 'logon failure'
                       WHEN '4768' THEN 'kerberos TGT' WHEN '4769' THEN 'kerberos service ticket' END AS event,
          lower(m['TargetUserName']) AS user_name, m['TargetDomainName'] AS user_domain,
          try_cast(m['LogonType'] AS INT) AS logon_type,
          nullif(regexp_replace(m['IpAddress'], '^::ffff:', ''), '-') AS src_ip,
          nullif(m['WorkstationName'], '-') AS src_workstation,
          m['ServiceName'] AS service_name, m['TicketEncryptionType'] AS ticket_encryption,
          m['Status'] AS status
   FROM (SELECT *, ${schema}.win_event_data_map(EventData) AS m
         FROM ${schema}.windows_security_authentication
         WHERE EventID IN ('4624', '4625', '4768', '4769'));

-- Windows account and group changes (Security log): who did what to which account or group.
CREATE OR REPLACE VIEW ${schema}.win_account_events
COMMENT 'Windows account changes (4720 created, 4722 enabled, 4724 password reset, 4725 disabled, 4726 deleted, 4740 locked out) and security group additions (4728, 4732, 4756).'
AS SELECT time, lower(split_part(Computer, '.', 1)) AS host, CAST(EventID AS INT) AS event_id,
          CASE EventID WHEN '4720' THEN 'account created' WHEN '4722' THEN 'account enabled'
                       WHEN '4724' THEN 'password reset' WHEN '4725' THEN 'account disabled'
                       WHEN '4726' THEN 'account deleted' WHEN '4740' THEN 'account locked out' END AS action,
          lower(m['SubjectUserName']) AS actor, lower(m['TargetUserName']) AS account,
          CAST(NULL AS STRING) AS group_name
   FROM (SELECT *, ${schema}.win_event_data_map(EventData) AS m
         FROM ${schema}.windows_security_account_change
         WHERE EventID IN ('4720', '4722', '4724', '4725', '4726', '4740'))
   UNION ALL
   SELECT time, lower(split_part(Computer, '.', 1)), CAST(EventID AS INT), 'added to group',
          lower(m['SubjectUserName']), lower(m['MemberName']), m['TargetUserName']
   FROM (SELECT *, ${schema}.win_event_data_map(EventData) AS m
         FROM ${schema}.windows_security_group_management
         WHERE EventID IN ('4728', '4732', '4756'));

-- Sysmon process creation (event 1) on Windows hosts.
CREATE OR REPLACE VIEW ${schema}.sysmon_processes
COMMENT 'Sysmon process creation (event 1): host, user, program, command line and parent program.'
AS SELECT time, lower(split_part(Computer, '.', 1)) AS host, lower(regexp_extract(m['User'], '([^\\\\]+)$', 1)) AS user_name,
          m['Image'] AS image, regexp_extract(m['Image'], '([^\\\\]+)$', 1) AS process_name,
          m['CommandLine'] AS command_line, m['ParentImage'] AS parent_image,
          m['ParentCommandLine'] AS parent_command_line, m['Hashes'] AS hashes
   FROM (SELECT *, ${schema}.win_event_data_map(EventData) AS m
         FROM ${schema}.windows_sysmon_process
         WHERE EventID = '1');
