-- SQL helpers for the windows_* parsed tables (Windows Event Log XML read by Lakewatch).
--
-- The parsers keep EventData as a VARIANT, because a parser cannot pick an element of the
-- <Data Name="..."> array by its name. EventData has three shapes:
--   * an array of {_Name, _VALUE}           (normal case)
--   * an array of plain strings             (unnamed <Data> elements, for example NETLOGON)
--   * one {_Name, _VALUE} object            (an event with a single <Data> element)
-- _VALUE is a number or a string, so the functions return STRING; win_event_data_bigint returns
-- BIGINT (decimal or 0x hex). Read these EventData fields as numbers: ProcessId,
-- ParentProcessId, NewProcessId, SourceProcessId, TargetProcessId, CallerPID (BIGINT, hex in the
-- Security log) and LogonType, IpPort, SourcePort, DestPort, DestinationPort, Protocol,
-- QueryStatus, Status (INT). Cast them the same way in rules.
--
-- Usage: replace ${schema} and run on a SQL warehouse, for example
--   (the socdemo CLI replaces ${schema} with the demo catalog and schema)
--
-- Example:
--   SELECT Computer, win_event_data(EventData, 'TargetUserName') AS user,
--          win_event_data(EventData, 'IpAddress') AS src_ip,
--          win_event_data_bigint(EventData, 'ProcessId') AS pid
--   FROM windows_security_authentication
--   WHERE EventID = '4625'

-- All named fields as a map. Unnamed elements are skipped.
CREATE OR REPLACE FUNCTION ${schema}.win_event_data_map(event_data VARIANT)
RETURNS MAP<STRING, STRING>
COMMENT 'Named fields of a Windows EventData VARIANT (array of {_Name, _VALUE} or one object) as a map.'
RETURN map_from_entries(
  filter(
    coalesce(
      try_variant_get(event_data, '$', 'ARRAY<STRUCT<_Name: STRING, _VALUE: STRING>>'),
      CASE WHEN try_variant_get(event_data, '$._Name', 'STRING') IS NOT NULL
           THEN array(try_variant_get(event_data, '$', 'STRUCT<_Name: STRING, _VALUE: STRING>'))
      END,
      array()),
    x -> x._Name IS NOT NULL));

-- The value of one named field, or NULL.
CREATE OR REPLACE FUNCTION ${schema}.win_event_data(event_data VARIANT, field_name STRING)
RETURNS STRING
COMMENT 'Value of one named field of a Windows EventData VARIANT, or NULL.'
RETURN ${schema}.win_event_data_map(event_data)[field_name];

-- The numeric EventID, also for a legacy provider whose EventID column holds
-- {"_Qualifiers":..,"_VALUE":..}.
CREATE OR REPLACE FUNCTION ${schema}.win_event_id(event_id STRING)
RETURNS INT
COMMENT 'Numeric Windows EventID from the EventID column (plain or with Qualifiers).'
RETURN coalesce(try_cast(event_id AS INT),
                try_cast(get_json_object(event_id, '$._VALUE') AS INT));

-- A named field as BIGINT. Security-log values such as ProcessId, NewProcessId and
-- ParentProcessId are hex (0x1a4); Sysmon writes them in decimal. NULL when the value is not a
-- number.
CREATE OR REPLACE FUNCTION ${schema}.win_event_data_bigint(event_data VARIANT, field_name STRING)
RETURNS BIGINT
COMMENT 'Value of one named field of a Windows EventData VARIANT as BIGINT (decimal or 0x hex).'
RETURN CASE
  WHEN ${schema}.win_event_data(event_data, field_name) RLIKE '^(?i)0x[0-9a-f]+$'
    THEN try_cast(conv(substr(${schema}.win_event_data(event_data, field_name), 3), 16, 10) AS BIGINT)
  ELSE try_cast(${schema}.win_event_data(event_data, field_name) AS BIGINT)
END;
