"""Build dashboard/soc_operations.lvdash.json (the AI/BI dashboard "SOC demo operations").

    uv run --frozen python dashboard/build_dashboard.py            # write the JSON
    uv run --frozen python dashboard/build_dashboard.py --check    # fail when the committed JSON is old
    uv run --frozen python dashboard/build_dashboard.py --verify --profile P --catalog C --warehouse-id W
                                                                   # also run each dataset on the warehouse

Five pages: Overview and Detection health (SOC manager), Triage and Entity investigation (SOC analyst),
Data health. Dataset queries use bare names (alerts, rule_catalog, ...: the views and the table that
`socdemo` creates); the bundle sets dataset_catalog/dataset_schema. Time windows end at the newest data,
never at the wall clock: the generator writes the data once a day, so "now" in the data is its last run.
The `days` parameter (1, 7 or 14) sets the window on every page. The alerts view has one row per alert,
so a count of its rows is a count of distinct alerts.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

OUT = Path(__file__).with_name("soc_operations.lvdash.json")
TITLE = "SOC demo operations"

# keyword -> (display name, default)
PARAMS = {"days": ("Days", "7"), "entity": ("User, host or IP", "alice.suspect"),
          "alert_id": ("Alert ID", "newest")}
DAYS = ["1", "7", "14"]
STATIC_DATASETS = {"ds_days"}
# Datasets that can be empty on a healthy demo (no failed rule runs, no unmatched records).
ALLOWED_EMPTY = {"ds_rule_failures", "ds_datasource_events"}

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SEVERITY_COLORS = {"Critical": "#B42318", "High": "#E8590C", "Medium": "#F2B705", "Low": "#4C8BF5"}

THEME = {
    "canvasBackgroundColor": {"light": "#FCFCFC", "dark": "#1F272D"},
    "widgetBackgroundColor": {"light": "#FFFFFF", "dark": "#11171C"},
    "widgetBorderColor": {"light": "#FFFFFF", "dark": "#11171C"},
    "fontColor": {"light": "#11171C", "dark": "#E8ECF0"},
    "selectionColor": {"light": "#2272B4", "dark": "#8ACAFF"},
    "visualizationColors": ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#56B4E9", "#D55E00", "#5B3A8C",
                            "#8A939B"],
    "widgetHeaderAlignment": "LEFT",
}

# The window of the alerts: the `days` before the newest alert.
_ANCHOR = "anchor AS (SELECT max(first_time) AS t FROM alerts)"
_WINDOW = "a.first_time > anchor.t - make_interval(0, 0, 0, CAST(:days AS INT))"
_ENTITY = "e AS (SELECT lower(trim(:entity)) AS v)"

_RULE_HEALTH = f"""
WITH {_ANCHOR},
w AS (SELECT a.rule, count(*) AS alerts, max(a.first_time) AS last_alert
      FROM alerts a CROSS JOIN anchor WHERE {_WINDOW} GROUP BY a.rule),
health AS (
  SELECT r.rule, r.base_rule, r.source, IF(r.enabled, 'enabled', 'disabled') AS state, r.severity,
         replace(r.fidelity, 'FIDELITY_', '') AS fidelity, array_join(r.tactic, ', ') AS tactics,
         coalesce(w.alerts, 0) AS alerts, round(coalesce(w.alerts, 0) / CAST(:days AS INT), 1) AS alerts_per_day,
         w.last_alert, r.enabled AND w.alerts IS NULL AS silent
  FROM rule_catalog r LEFT JOIN w ON w.rule = r.rule
)"""


def _raw(view: str, columns: str, match: str) -> str:
    """Rows of a raw-activity view for the entity, in the window that ends at the view's newest row."""
    return f"""
WITH {_ENTITY}, newest AS (SELECT max(time) AS t FROM {view})
SELECT {columns}
FROM {view} x CROSS JOIN e CROSS JOIN newest
WHERE x.time > newest.t - make_interval(0, 0, 0, CAST(:days AS INT)) AND ({match})
ORDER BY x.time DESC
LIMIT 1000"""


DATASETS = {
    "ds_days": "SELECT days FROM VALUES " + ", ".join(f"('{d}')" for d in DAYS) + " AS v(days)",
    "ds_alerts": f"""
WITH {_ANCHOR}
SELECT a.alert_id, a.first_time, date(a.first_time) AS day, a.rule, a.base_rule, a.source, a.severity,
       a.summary, a.signals, array_join(a.hosts, ', ') AS hosts, array_join(a.users, ', ') AS users,
       IF(a.first_time > anchor.t - INTERVAL 24 HOURS, a.alert_id, NULL) AS last_24h,
       IF(a.severity IN ('Critical', 'High'), a.alert_id, NULL) AS critical_high
FROM alerts a CROSS JOIN anchor
WHERE {_WINDOW}
ORDER BY a.first_time DESC""",
    "ds_alert_entities": f"""
WITH {_ANCHOR}
SELECT h AS host, CAST(NULL AS STRING) AS user_name FROM alerts a CROSS JOIN anchor LATERAL VIEW explode(a.hosts) t AS h
WHERE {_WINDOW}
UNION ALL
SELECT NULL, u FROM alerts a CROSS JOIN anchor LATERAL VIEW explode(a.users) t AS u
WHERE {_WINDOW}""",
    "ds_top_rules": f"""
WITH {_ANCHOR}
SELECT a.rule, count(*) AS alerts
FROM alerts a CROSS JOIN anchor
WHERE {_WINDOW}
GROUP BY a.rule
ORDER BY alerts DESC
LIMIT 10""",
    "ds_alerts_by_tactic": f"""
WITH {_ANCHOR},
t AS (SELECT rule, explode_outer(tactic) AS tactic FROM rule_catalog)
SELECT coalesce(t.tactic, '(no tactic)') AS tactic, a.alert_id, a.severity
FROM alerts a CROSS JOIN anchor LEFT JOIN t ON t.rule = a.rule
WHERE {_WINDOW}""",
    "ds_rule_health": _RULE_HEALTH + "\nSELECT * FROM health ORDER BY alerts DESC, rule",
    "ds_silent_rules": _RULE_HEALTH + "\nSELECT rule, severity, fidelity, tactics FROM health WHERE silent ORDER BY rule",
    "ds_noisy_rules": _RULE_HEALTH + "\nSELECT rule, alerts_per_day FROM health WHERE alerts > 0 "
                                     "ORDER BY alerts_per_day DESC LIMIT 10",
    "ds_coverage": _RULE_HEALTH + """,
per_tactic AS (
  SELECT coalesce(t.tactic, '(no tactic)') AS tactic, h.rule, h.state = 'enabled' AS enabled, h.alerts > 0 AS fired
  FROM health h JOIN (SELECT rule, explode_outer(tactic) AS tactic FROM rule_catalog) t ON t.rule = h.rule
)
SELECT tactic, 'Enabled rules' AS kind, count_if(enabled) AS rules FROM per_tactic GROUP BY tactic
UNION ALL
SELECT tactic, 'Rules with alerts', count_if(enabled AND fired) FROM per_tactic GROUP BY tactic""",
    "ds_rule_failures": """
WITH newest AS (SELECT max(time) AS t FROM lakewatch_events)
SELECT l.time, l.short_name AS rule, l.summary, l.details
FROM lakewatch_events l CROSS JOIN newest
WHERE l.resource_type = 'Rule' AND l.time > newest.t - make_interval(0, 0, 0, CAST(:days AS INT))
ORDER BY l.time DESC""",
    "ds_alert_signals": """
WITH pick AS (
  SELECT CASE WHEN lower(trim(:alert_id)) IN ('newest', '')
              THEN (SELECT max_by(alert_id, first_time) FROM alerts WHERE severity = 'Critical')
              ELSE trim(:alert_id) END AS id
)
SELECT DISTINCT s.time, s.rule, s.severity, s.summary, s.context, s.alert_id
FROM signals s JOIN pick ON s.alert_id = pick.id
ORDER BY s.time""",
    "ds_entity_alerts": f"""
WITH {_ANCHOR}, {_ENTITY}
SELECT a.first_time, a.rule, a.severity, a.summary, array_join(a.hosts, ', ') AS hosts,
       array_join(a.users, ', ') AS users, a.alert_id
FROM alerts a CROSS JOIN anchor CROSS JOIN e
WHERE {_WINDOW}
  AND (array_contains(a.hosts, e.v) OR array_contains(a.users, e.v) OR contains(lower(a.summary), e.v)
       OR contains(lower(a.context), e.v))
ORDER BY a.first_time""",
    "ds_entity_logons": _raw("win_logons",
                             "x.time, x.event, x.user_name, x.host, x.src_ip, x.src_workstation, x.logon_type, "
                             "x.service_name",
                             "x.user_name = e.v OR x.host = e.v OR x.src_ip = e.v OR lower(x.src_workstation) = e.v"),
    "ds_entity_processes": _raw("sysmon_processes",
                                "x.time, x.host, x.user_name, x.process_name, x.command_line, x.parent_image",
                                "x.user_name = e.v OR x.host = e.v"),
    "ds_entity_account_changes": _raw("win_account_events",
                                      "x.time, x.host, x.action, x.actor, x.account, x.group_name",
                                      "x.actor = e.v OR x.account = e.v OR x.host = e.v"),
    "ds_source_volume": """
WITH newest AS (SELECT max(day) AS d FROM source_volume)
SELECT v.table_name, v.source, v.day, v.events
FROM source_volume v CROSS JOIN newest
WHERE v.day > date_sub(newest.d, CAST(:days AS INT))
ORDER BY v.day""",
    # Per source, not per table: some parsed tables only get the planted events, so they are behind by design.
    "ds_freshness": """
WITH d AS (SELECT source, day, sum(events) AS events, max(newest) AS newest FROM source_volume GROUP BY source, day),
s AS (SELECT source, max(newest) AS newest, max_by(events, day) AS events_newest_day FROM d GROUP BY source),
top AS (SELECT max(newest) AS n FROM s)
SELECT s.source, s.newest, s.events_newest_day,
       round((unix_timestamp(top.n) - unix_timestamp(s.newest)) / 3600, 1) AS hours_behind
FROM s CROSS JOIN top
ORDER BY hours_behind DESC, s.source""",
    "ds_datasource_events": """
WITH newest AS (SELECT max(time) AS t FROM lakewatch_events)
SELECT l.time, l.short_name AS datasource, l.summary, l.details
FROM lakewatch_events l CROSS JOIN newest
WHERE l.resource_type = 'Datasource' AND l.time > newest.t - make_interval(0, 0, 0, CAST(:days AS INT))
ORDER BY l.time DESC""",
}


def _lines(sql: str) -> list[str]:
    return [line + "\n" for line in sql.strip().splitlines()]


def _fields(names):
    return [{"name": n, "expression": f"`{n}`"} for n in names]


def _pos(x, y, w, h):
    return {"x": x, "y": y, "width": w, "height": h}


def _frame(title, desc=None):
    frame = {"showTitle": True, "title": title}
    if desc:
        frame.update(showDescription=True, description=desc)
    return frame


def text(name, lines, x, y, w, h):
    return {"widget": {"name": name, "multilineTextboxSpec": {"lines": lines}}, "position": _pos(x, y, w, h)}


def counter(name, title, dataset, column, x, y, w, h, desc=None):
    field = f"countdistinct({column})"
    return {"widget": {"name": name,
                       "queries": [{"name": "main_query", "query": {
                           "datasetName": dataset, "disaggregated": False,
                           "fields": [{"name": field, "expression": f"COUNT(DISTINCT `{column}`)"}]}}],
                       "spec": {"version": 2, "widgetType": "counter",
                                "encodings": {"value": {"fieldName": field, "displayName": title}},
                                "frame": _frame(title, desc)}},
            "position": _pos(x, y, w, h)}


def table(name, title, dataset, cols, x, y, w, h, desc=None):
    return {"widget": {"name": name,
                       "queries": [{"name": "main_query", "query": {"datasetName": dataset,
                                                                    "fields": _fields(c for c, _ in cols),
                                                                    "disaggregated": True}}],
                       "spec": {"version": 2, "widgetType": "table",
                                "encodings": {"columns": [{"fieldName": c, "displayName": d} for c, d in cols]},
                                "frame": _frame(title, desc)}},
            "position": _pos(x, y, w, h)}


def _severity_color():
    return {"fieldName": "severity", "displayName": "Severity",
            "scale": {"type": "categorical",
                      "mappings": [{"value": k, "color": v} for k, v in SEVERITY_COLORS.items()]}}


def bar(name, title, dataset, x_enc, y_enc, fields, x, y, w, h, color=None, desc=None, group=False):
    """A bar chart; x_enc/y_enc/color are encodings, fields the (name, expression) pairs of the query."""
    encodings = {"x": x_enc, "y": y_enc, **({"color": color} if color else {})}
    spec = {"version": 3, "widgetType": "bar", "encodings": encodings, "frame": _frame(title, desc)}
    if group:
        spec["mark"] = {"layout": "group"}
    return {"widget": {"name": name,
                       "queries": [{"name": "main_query", "query": {
                           "datasetName": dataset, "disaggregated": False,
                           "fields": [{"name": n, "expression": e} for n, e in fields]}}],
                       "spec": spec},
            "position": _pos(x, y, w, h)}


def _cat(field, title, sort_by_value=None):
    enc = {"fieldName": field, "displayName": title, "scale": {"type": "categorical"}}
    if sort_by_value:
        enc["scale"]["sort"] = {"by": sort_by_value}
    return enc


def _quant(field, title):
    return {"fieldName": field, "displayName": title, "scale": {"type": "quantitative"}}


def param_datasets(param: str, page_datasets: set[str]) -> list[str]:
    return sorted(n for n in page_datasets if f":{param}" in DATASETS[n])


def days_filter(name, page_datasets, x, y, w, h):
    """The days single-select: values from ds_days, bound to every windowed dataset of the page."""
    targets = param_datasets("days", page_datasets)
    queries = [{"name": "q_values", "query": {"datasetName": "ds_days", "fields": _fields(["days"]),
                                              "disaggregated": False}}]
    queries += [{"name": f"q_{ds}", "query": {"datasetName": ds, "parameters": [{"name": "days", "keyword": "days"}],
                                              "disaggregated": False}} for ds in targets]
    fields = [{"fieldName": "days", "displayName": "Days", "queryName": "q_values"}]
    fields += [{"parameterName": "days", "queryName": f"q_{ds}"} for ds in targets]
    return {"widget": {"name": name, "queries": queries,
                       "spec": {"version": 2, "widgetType": "filter-single-select", "encodings": {"fields": fields},
                                "selection": {"defaultSelection": {"values": {"dataType": "STRING",
                                                                              "values": [{"value": "7"}]}}},
                                "frame": _frame("Days", "Counted back from the newest data")}},
            "position": _pos(x, y, w, h)}


def text_param_filter(name, param, page_datasets, x, y, w, h, desc=None):
    targets = param_datasets(param, page_datasets)
    queries = [{"name": f"q_{ds}", "query": {"datasetName": ds, "parameters": [{"name": param, "keyword": param}],
                                             "disaggregated": False}} for ds in targets]
    fields = [{"parameterName": param, "queryName": f"q_{ds}"} for ds in targets]
    return {"widget": {"name": name, "queries": queries,
                       "spec": {"version": 2, "widgetType": "filter-text-entry", "encodings": {"fields": fields},
                                "frame": _frame(PARAMS[param][0], desc)}},
            "position": _pos(x, y, w, h)}


def field_filter(name, title, dataset, field, x, y, w, h):
    return {"widget": {"name": name,
                       "queries": [{"name": "q_field", "query": {"datasetName": dataset, "fields": _fields([field]),
                                                                 "disaggregated": False}}],
                       "spec": {"version": 2, "widgetType": "filter-multi-select",
                                "encodings": {"fields": [{"fieldName": field, "displayName": title,
                                                          "queryName": "q_field"}]},
                                "frame": _frame(title)}},
            "position": _pos(x, y, w, h)}


TIMELINE_FIELDS = ["first_time", "rule", "severity", "summary", "hosts", "users"]


def timeline_spec():
    return {
        "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
        "width": "container", "height": "container",
        "config": {"autosize": {"type": "fit", "contains": "padding"}},
        "data": {"name": "databricks_query"},
        "mark": {"type": "point", "filled": True, "size": 160, "opacity": 0.9, "stroke": "#11171C",
                 "strokeWidth": 0.5},
        "encoding": {
            "x": {"field": "first_time", "type": "temporal", "title": None, "scale": {"padding": 16},
                  "axis": {"format": "%b %d %H:%M", "labelAngle": 0}},
            "y": {"field": "rule", "type": "nominal", "title": None, "sort": {"field": "first_time", "op": "min"},
                  "axis": {"labelLimit": 320}},
            "color": {"field": "severity", "type": "nominal", "title": "Severity",
                      "scale": {"domain": SEVERITIES, "range": [SEVERITY_COLORS[s] for s in SEVERITIES]}},
            "tooltip": [{"field": "rule", "title": "Rule"}, {"field": "severity", "title": "Severity"},
                        {"field": "first_time", "type": "temporal", "format": "%b %d %H:%M:%S", "title": "Time"},
                        {"field": "summary", "title": "Summary"}, {"field": "hosts", "title": "Hosts"},
                        {"field": "users", "title": "Users"}],
        },
    }


def timeline(x, y, w, h):
    return {"widget": {"name": "entity_timeline",
                       "queries": [{"name": "main_query", "query": {"datasetName": "ds_entity_alerts",
                                                                    "fields": _fields(TIMELINE_FIELDS),
                                                                    "disaggregated": True}}],
                       "spec": {"version": 1, "widgetType": "custom-vega-viz",
                                "jsonSpec": {"type": "vega-lite", "spec": json.dumps(timeline_spec())},
                                "encodings": {"fields": [{"fieldName": f} for f in TIMELINE_FIELDS]},
                                "data": {"queryName": "main_query"},
                                "frame": _frame("Alerts about this entity, in time order",
                                                "One row per rule; color = severity. Times are in your "
                                                "browser's time zone")}},
            "position": _pos(x, y, w, h)}


def _page(name, title, layout):
    return {"name": name, "displayName": title, "pageType": "PAGE_TYPE_CANVAS", "layoutVersion": "GRID_V1",
            "layout": layout}


def _with_days(layout, x, y, w, h):
    """Add the days filter for every windowed dataset that the page reads."""
    used = {q["query"]["datasetName"] for item in layout for q in item["widget"].get("queries", [])}
    return [days_filter(f"days_{layout[0]['widget']['name']}", used, x, y, w, h)] + layout


def overview_page():
    count = [("countdistinct(alert_id)", "COUNT(DISTINCT `alert_id`)")]
    layout = [
        text("ov_title", ["## SOC demo operations: overview\n", "\n",
                          "Alerts of the demo rules in the last days of data. One alert can have several "
                          "signals; the counts are alerts."], 0, 0, 12, 2),
        text("ov_hint", ["**How to read this page.** Look at the trend first: a day with many more alerts than "
                         "the others needs an explanation. Then look at the top rules: a few rules often make "
                         "most of the work for the team."], 3, 2, 9, 2),
        counter("kpi_24h", "Alerts, last 24 hours", "ds_alerts", "last_24h", 0, 4, 2, 3),
        counter("kpi_window", "Alerts in the window", "ds_alerts", "alert_id", 2, 4, 2, 3),
        counter("kpi_crit_high", "Critical and High", "ds_alerts", "critical_high", 4, 4, 2, 3),
        counter("kpi_rules", "Rules with alerts", "ds_alerts", "rule", 6, 4, 2, 3),
        counter("kpi_hosts", "Hosts in alerts", "ds_alert_entities", "host", 8, 4, 2, 3),
        counter("kpi_users", "Users in alerts", "ds_alert_entities", "user_name", 10, 4, 2, 3),
        bar("alerts_per_day", "Alerts per day, by severity", "ds_alerts",
            {"fieldName": "day", "displayName": "Day", "scale": {"type": "temporal"}},
            _quant("countdistinct(alert_id)", "Alerts"),
            [("day", "`day`"), ("severity", "`severity`")] + count, 0, 7, 6, 6, color=_severity_color()),
        bar("top_rules", "Top 10 rules by alerts", "ds_top_rules",
            _quant("sum(alerts)", "Alerts"), _cat("rule", "Rule", "x-reversed"),
            [("rule", "`rule`"), ("sum(alerts)", "SUM(`alerts`)")], 6, 7, 6, 6),
        bar("alerts_by_tactic", "Alerts by MITRE ATT&CK tactic", "ds_alerts_by_tactic",
            _cat("tactic", "Tactic", "y-reversed"), _quant("countdistinct(alert_id)", "Alerts"),
            [("tactic", "`tactic`"), ("severity", "`severity`")] + count, 0, 13, 12, 6,
            color=_severity_color(), desc="An alert of a rule with two tactics counts in both"),
    ]
    return _page("overview", "Overview", _with_days(layout, 0, 2, 3, 2))


def detections_page():
    layout = [
        text("det_title", ["## Detection health\n", "\n",
                           "Which rules make the most work, which enabled rules never fire, and how the rules "
                           "cover the MITRE ATT&CK tactics."], 0, 0, 12, 2),
        text("det_hint", ["A quiet rule is not always a bad rule: the data may have no such activity. "
                          "`rules/REVIEW.md` in the repository gives the reason for each quiet rule."],
             3, 2, 9, 2),
        bar("noisy_rules", "Noisiest rules (alerts per day)", "ds_noisy_rules",
            _quant("sum(alerts_per_day)", "Alerts per day"), _cat("rule", "Rule", "x-reversed"),
            [("rule", "`rule`"), ("sum(alerts_per_day)", "SUM(`alerts_per_day`)")], 0, 4, 6, 6,
            desc="Candidates for tuning: a high rate with few true positives"),
        bar("coverage", "Coverage per tactic", "ds_coverage",
            _cat("tactic", "Tactic"), _quant("sum(rules)", "Rules"),
            [("tactic", "`tactic`"), ("kind", "`kind`"), ("sum(rules)", "SUM(`rules`)")], 6, 4, 6, 6,
            color={"fieldName": "kind", "displayName": "Rules",
                   "scale": {"type": "categorical",
                             "mappings": [{"value": "Enabled rules", "color": "#8A939B"},
                                          {"value": "Rules with alerts", "color": "#0072B2"}]}},
            group=True, desc="Enabled rules, and the enabled rules that raised alerts in the window"),
        table("silent_rules", "Enabled, but no alerts in the window", "ds_silent_rules",
              [("rule", "Rule"), ("severity", "Severity"), ("fidelity", "Fidelity"), ("tactics", "Tactics")],
              0, 10, 6, 6),
        table("rule_failures", "Failed rule runs", "ds_rule_failures",
              [("time", "Time"), ("rule", "Rule"), ("summary", "Summary"), ("details", "Details")],
              6, 10, 6, 6, "Lakewatch system events of the demo rules"),
        table("rule_table", "All rules", "ds_rule_health",
              [("rule", "Rule"), ("state", "State"), ("severity", "Severity"), ("fidelity", "Fidelity"),
               ("tactics", "Tactics"), ("alerts", "Alerts"), ("alerts_per_day", "Alerts per day"),
               ("last_alert", "Last alert")], 0, 16, 12, 8),
    ]
    return _page("detections", "Detection health", _with_days(layout, 0, 2, 3, 2))


def triage_page():
    layout = [
        text("tri_title", ["## Triage\n", "\n",
                           "The alert queue, newest first. Filter by severity, rule or source, then copy an "
                           "alert ID into the box below to see its signals."], 0, 0, 12, 2),
        field_filter("tri_severity", "Severity", "ds_alerts", "severity", 3, 2, 3, 2),
        field_filter("tri_rule", "Rule", "ds_alerts", "base_rule", 6, 2, 3, 2),
        field_filter("tri_source", "Source", "ds_alerts", "source", 9, 2, 3, 2),
        table("alert_queue", "Alert queue", "ds_alerts",
              [("first_time", "Time"), ("severity", "Severity"), ("rule", "Rule"), ("summary", "Summary"),
               ("hosts", "Hosts"), ("users", "Users"), ("signals", "Signals"), ("alert_id", "Alert ID")],
              0, 4, 12, 9),
        text_param_filter("tri_alert", "alert_id", {"ds_alert_signals"}, 0, 13, 3, 2,
                          "An alert ID from the queue; 'newest' = the newest Critical alert"),
        text("tri_hint", ["The signals of one alert, with the context that the rule wrote. The context has the "
                          "values to search for in the next step (an IP, a host, a file hash)."], 3, 13, 9, 2),
        table("alert_signals", "Signals of the alert", "ds_alert_signals",
              [("time", "Time"), ("rule", "Rule"), ("severity", "Severity"), ("summary", "Summary"),
               ("context", "Context")], 0, 15, 12, 6),
    ]
    return _page("triage", "Triage", _with_days(layout, 0, 2, 3, 2))


ENTITY_DATASETS = {"ds_entity_alerts", "ds_entity_logons", "ds_entity_processes", "ds_entity_account_changes"}


def entity_page():
    layout = [
        text("ent_title", ["## Entity investigation\n", "\n",
                           "Everything about one user, host or IP: the alerts that name it, and its raw "
                           "activity in the Windows logs."], 0, 0, 12, 2),
        text_param_filter("ent_entity", "entity", ENTITY_DATASETS, 3, 2, 3, 2,
                          "For example alice.suspect, srv-sql-01 or an IP address"),
        text("ent_hint", ["Start with **alice.suspect**: a Tor sign-in, encoded PowerShell, a pivot from "
                          "srv-sql-01 to the domain controller. Then type a host from the alerts, for example "
                          "srv-sql-01."], 6, 2, 6, 2),
        timeline(0, 4, 12, 6),
        table("ent_alerts", "Alerts", "ds_entity_alerts",
              [("first_time", "Time"), ("severity", "Severity"), ("rule", "Rule"), ("summary", "Summary"),
               ("hosts", "Hosts"), ("users", "Users"), ("alert_id", "Alert ID")], 0, 10, 12, 5),
        table("ent_logons", "Windows logons and Kerberos tickets", "ds_entity_logons",
              [("time", "Time"), ("event", "Event"), ("user_name", "User"), ("host", "Host"),
               ("src_ip", "Source IP"), ("src_workstation", "Source host"), ("logon_type", "Logon type"),
               ("service_name", "Service")], 0, 15, 12, 6, "Newest first, at most 1,000 rows"),
        table("ent_processes", "Processes (Sysmon)", "ds_entity_processes",
              [("time", "Time"), ("host", "Host"), ("user_name", "User"), ("process_name", "Process"),
               ("command_line", "Command line"), ("parent_image", "Parent")], 0, 21, 6, 6),
        table("ent_accounts", "Account and group changes", "ds_entity_account_changes",
              [("time", "Time"), ("host", "Host"), ("action", "Action"), ("actor", "By"),
               ("account", "Account"), ("group_name", "Group")], 6, 21, 6, 6),
    ]
    return _page("entity", "Entity investigation", _with_days(layout, 0, 2, 3, 2))


def data_page():
    layout = [
        text("data_title", ["## Data health\n", "\n",
                            "Is every source still sending data? Events per source and day, and how far each "
                            "source is behind the newest one."], 0, 0, 12, 2),
        text("data_hint", ["The numbers are refreshed once a day, after the ingestion. A source that is many hours "
                           "behind the others, or a day with no events, points to a broken source."], 3, 2, 9, 2),
        bar("events_per_day", "Events per day, by source", "ds_source_volume",
            {"fieldName": "day", "displayName": "Day", "scale": {"type": "temporal"}},
            _quant("sum(events)", "Events"),
            [("day", "`day`"), ("source", "`source`"), ("sum(events)", "SUM(`events`)")], 0, 4, 12, 6,
            color=_cat("source", "Source")),
        table("freshness", "Freshness per source", "ds_freshness",
              [("source", "Source"), ("newest", "Newest event"), ("hours_behind", "Hours behind"),
               ("events_newest_day", "Events on its newest day")],
              0, 10, 6, 7, "Hours behind the newest source"),
        table("datasource_events", "Datasource events", "ds_datasource_events",
              [("time", "Time"), ("datasource", "Datasource"), ("summary", "Summary"), ("details", "Details")],
              6, 10, 6, 7, "Unmatched records and failed ingestion runs"),
    ]
    return _page("data", "Data health", _with_days(layout, 0, 2, 3, 2))


def _parameter(param: str) -> dict:
    title, default = PARAMS[param]
    return {"displayName": title, "keyword": param, "dataType": "STRING",
            "defaultSelection": {"values": {"dataType": "STRING", "values": [{"value": default}]}}}


def build() -> dict:
    datasets = []
    for n, sql in DATASETS.items():
        ds = {"name": n, "displayName": n.removeprefix("ds_"), "queryLines": _lines(sql)}
        params = [_parameter(p) for p in PARAMS if f":{p}" in sql]
        if params:
            ds["parameters"] = params
        datasets.append(ds)
    return {"datasets": datasets,
            "pages": [overview_page(), detections_page(), triage_page(), entity_page(), data_page()],
            "uiSettings": {"theme": THEME}}


def render() -> str:
    return json.dumps(build(), indent=1) + "\n"


def verify(profile: str, warehouse: str, catalog: str, schema: str) -> int:
    """Run every dataset on the warehouse (parameters at their defaults); fail on an error, or on no rows
    (except ALLOWED_EMPTY)."""
    import time

    from databricks.sdk import WorkspaceClient
    from databricks.sdk.service.sql import StatementParameterListItem, StatementState
    w = WorkspaceClient(profile=profile)
    bad = 0
    for name, sql in DATASETS.items():
        params = [StatementParameterListItem(name=p, value=d[1]) for p, d in PARAMS.items() if f":{p}" in sql]
        started = time.time()
        r = w.statement_execution.execute_statement(statement=f"SELECT count(*) FROM (\n{sql}\n)",
                                                    warehouse_id=warehouse, catalog=catalog, schema=schema,
                                                    parameters=params, wait_timeout="50s")
        while r.status.state in (StatementState.PENDING, StatementState.RUNNING):
            time.sleep(2)
            r = w.statement_execution.get_statement(r.statement_id)
        ok = r.status.state == StatementState.SUCCEEDED
        total = int(r.result.data_array[0][0]) if ok and r.result and r.result.data_array else 0
        print(f"{name}: {r.status.state.value} rows={total} ({time.time() - started:.0f} s)"
              + ("" if ok else f" {r.status.error.message if r.status.error else ''}"))
        bad += 0 if ok and (total or name in ALLOWED_EMPTY) else 1
    return bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail when the committed JSON differs; write nothing")
    ap.add_argument("--verify", action="store_true", help="run each dataset query on the warehouse")
    ap.add_argument("--profile", help="Databricks CLI profile (with --verify)")
    ap.add_argument("--warehouse-id", help="SQL warehouse (with --verify)")
    ap.add_argument("--catalog", help="Catalog of the demo (with --verify)")
    ap.add_argument("--schema", default="soc_demo")
    args = ap.parse_args(argv)
    if args.verify and not (args.profile and args.warehouse_id and args.catalog):
        ap.error("--verify needs --profile, --warehouse-id and --catalog")
    if args.check:
        current = OUT.read_text() if OUT.exists() else ""
        if current != render():
            print(f"{OUT.name} is out of date: run dashboard/build_dashboard.py")
            return 1
        return 0
    OUT.write_text(render())
    print(f"wrote {OUT}")
    return verify(args.profile, args.warehouse_id, args.catalog, args.schema) if args.verify else 0


if __name__ == "__main__":
    raise SystemExit(main())
