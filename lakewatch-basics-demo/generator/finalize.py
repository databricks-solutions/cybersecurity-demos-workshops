# Databricks notebook source
# DBTITLE 1,Demo data generator: record the run for the next stream run
# MAGIC %md
# MAGIC After all generator tasks of the job succeeded: writes the run's `t0` to the raw volume, so the next
# MAGIC stream run (the daily job) writes only the time since then (`_state.py`). The tasks themselves do not
# MAGIC write it, so each of them reads the state of the run before.

# COMMAND ----------

dbutils.widgets.text("catalog", "main")
dbutils.widgets.text("schema", "soc_demo")
dbutils.widgets.text("volume", "raw")
dbutils.widgets.text("events_per_day", "100000")
dbutils.widgets.text("history_days", "10")
dbutils.widgets.text("t0", "")
dbutils.widgets.text("start_ms", "")

# COMMAND ----------

import config
import _params
import _state

_params.apply_params({name: dbutils.widgets.get(name)
                      for name in ("catalog", "schema", "volume", "events_per_day", "history_days")})
t0 = _state.resolve_t0(dbutils.widgets.get("t0"), dbutils.widgets.get("start_ms"))   # as the generator tasks
_state.write_state(config.VOLUME_BASE, t0)
print(f"state: t0 {t0.isoformat()} in {config.VOLUME_BASE}")
