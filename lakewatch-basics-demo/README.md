# Lakewatch SOC demo: planted incidents

A standalone demo for Lakewatch. It deploys into any workspace that has Lakewatch:

- a data generator for 7 security sources (Windows events, Microsoft Defender XDR, CrowdStrike
  Falcon FDR, Entra ID, Azure Activity, Zeek DHCP, Trivy). The data has a fake company
  (`contoso.com`) and 11 planted attacks.
- the parsers and datasources for these sources,
- 92 detection rules (50 enabled),
- 11 hunt notebooks, one for each planted incident,
- a Genie space and a dashboard for SOC managers and analysts.

The generator runs every day, so the planted attacks are always recent and the rules raise new
alerts every day.

![From raw logs to alerts, hunts and answers](images/architecture.png)

## Prerequisites

In the workspace:

- Lakewatch is enabled in the workspace, and the target catalog is onboarded to Lakewatch
  (the catalog has a `__lakewatch` schema).
- You can create a schema and a volume in that catalog, and you have CREATE_DATASOURCE,
  CREATE_RULE, READ_SECURITY_DATA and UPDATE_SECURITY_DATA in it.
- A serverless SQL warehouse for the rules and the hunts. Pass its ID to `socdemo` with
  `--warehouse-id`.

On your machine:

- The [Databricks CLI](https://docs.databricks.com/dev-tools/cli/install.html), version 1.24 or
  newer. It deploys the [Declarative Automation Bundle](https://docs.databricks.com/dev-tools/bundles/)
  (formerly Databricks Asset Bundles) of the demo. For example:

  ```bash
  # macOS or Linux, with Homebrew
  brew tap databricks/tap && brew install databricks
  # macOS or Linux, without Homebrew
  curl -fsSL https://raw.githubusercontent.com/databricks/setup-cli/main/install.sh | sh
  # Windows
  winget install Databricks.DatabricksCLI

  databricks --version
  ```

- A CLI profile for the workspace. With OAuth (U2M), this opens a browser and saves the
  profile in `~/.databrickscfg`:

  ```bash
  databricks auth login --host https://<workspace-url> --profile <profile>
  databricks current-user me -p <profile>   # check the profile
  ```

- [`uv`](https://docs.astral.sh/uv/getting-started/installation/), for the Python environment of
  the bundle and the `socdemo` CLI (Python 3.11 or newer; `uv` installs it when needed):

  ```bash
  curl -LsSf https://astral.sh/uv/install.sh | sh   # or: brew install uv
  ```

  The bundle defines the Genie space and the dashboard in Python
  ([`databricks-bundles`](https://pypi.org/project/databricks-bundles/)) and rewrites the catalog
  and schema names in the Genie space with the
  [`pydabs-genie-agent-retarget`](https://pypi.org/project/pydabs-genie-agent-retarget/) mutator.
  `uv sync --extra dev` (step 0 below) installs both into `.venv`, where the Databricks CLI looks
  for them.

`socdemo check` verifies what it can before anything is created.

## Deploy

The bundle has one target, `demo`. Pass your workspace profile and the catalog on the command
line (or add a target of your own to `databricks.yml`):

```bash
cd lakewatch-basics-demo

# 0. The Python environment of the bundle and the CLI (once).
uv sync --extra dev

# 1. Everything, from an empty schema: bundle deploy, seed run, helper functions, parsers,
#    datasources, first ingestion, rules (each with its backfill), views, Genie space and dashboard,
#    steps that can overlap run at the same time (`socdemo/fast.py`). 7 to 10 minutes.
#    Add --directory-listing (before `up`) where the volume's storage has no file events.
uv run socdemo --profile <profile> --catalog <catalog> up --warehouse-id <warehouse-id> --bundle-target demo

# 2. Rows per table and signals per rule.
uv run socdemo --profile <profile> --catalog <catalog> status --warehouse-id <warehouse-id>
```

`up` refuses a schema that has the demo's datasources, or a raw volume with files of an earlier seed
(the rows would be there twice): run `socdemo teardown` and `databricks bundle destroy` first, or
`socdemo deploy` to update a deployed demo. With the defaults (100,000 events per day and source),
`up` takes 7 to 10 minutes. How it is fast:

- The seed run is one job task per source and shard (`resources/generator.job.yml`). The shards
  write the same files as one task (each chunk of 50,000 events has its own seeded RNG). The JSON
  sources are gzipped; the XML stays plain (gzipped XML ingests slower). The tasks are written by
  `tools/gen_generator_job.py` from its `FANOUT` (change the shard counts there and run it).
- While the seed runs, `up` creates the parsers and datasources (several at once), patches their
  ingestion notebooks and cancels Lakewatch's first runs (they would read an empty folder).
- A datasource's ingestion starts as soon as its source is written. Windows events, CrowdStrike and
  Defender XDR have several datasources each, so that their ingestion runs in parallel (see
  [Several datasources for one source](#several-datasources-for-one-source)).
- The ingestion notebook ends a run after one drained pass (`socdemo/directory_listing.py`); `up`
  checks that the raw rows equal the parsed rows after each run.
- Each rule is created as soon as its tables are ingested, with the backfill lookback, so the run
  that the create starts is the backfill; then it gets its own lookback back.
- If a create fails with a server error, Lakewatch can keep the name without the object (also for a
  name deleted a moment ago). The rule or datasource is then created as `<name>_r2` (`_r3`, ...), and
  every lookup accepts the suffix (`socdemo/names.py`).
- Each step prints `== HH:MM:SS +M:SS what`.

The steps one by one (`deploy` also updates a deployed demo):

```bash
databricks bundle deploy -t demo -p <profile> --var catalog=<catalog>
databricks bundle run soc_demo_generator -t demo -p <profile> --var catalog=<catalog> --params mode=seed
uv run socdemo --profile <profile> --catalog <catalog> deploy --warehouse-id <warehouse-id>
databricks bundle deploy -t demo -p <profile> --var catalog=<catalog> \
  --var genie=true --var dashboard=true --var warehouse_id=<warehouse-id>
```

Keep `--var genie=true --var dashboard=true --var warehouse_id=...` on every later
`bundle deploy`; without them, the deploy removes the Genie space and the dashboard.

Every `socdemo` command can run alone and again: it creates what is missing, adds a parser
version only when a parser changed, and updates a rule only when a field changed. A second
`deploy` backfills only the rules it created (a backfill raises the signals of the history again;
`socdemo backfill` runs all of them on purpose). A datasource gets a new schedule in place; a new
volume or file format needs `teardown` first. The commands
are `check`, `helpers`, `parsers`, `datasources`, `rules`, `backfill`, `status`, `teardown`, `deploy`
(all of them in order, except `status` and `teardown`) and `up`. Run
`uv run socdemo --catalog x <command> --help` for the options. Rules are created several at a time
(`--rule-workers`, default 4; more makes Lakewatch fail more creates). The generator job has a `t0`
parameter (`up --t0`; ISO time, empty = now) to write the same data twice, for example to compare two
deployments.

The Lakewatch objects run as the identity of the CLI profile. To deploy with a service
principal, use a profile for that service principal, and set `run_as` on the target in
`databricks.yml` for the generator job.

### Several datasources for one source

The demo has 15 datasources for 7 sources. Entra ID, Azure Activity, Trivy and Zeek DHCP have one
datasource each. The three big sources have one datasource per group of events, each over a folder
of its own (`datasources.yaml`):

| Source | Datasources (folders) | Grouped by |
|---|---|---|
| Windows events (XML) | `security`, `sysmon`, `other` | event channel or provider |
| CrowdStrike Falcon FDR | `process`, `network`, `dns`, `other` | `event_simpleName` |
| Microsoft Defender XDR | `device`, `email`, `alert`, `tvm` | event category |

This split is only for the speed of the first ingestion. A datasource has several parsers, and
each parser writes its own table. On each pass of an ingestion run, Lakewatch starts the query of
every parser of the datasource, about 4 seconds per parser. With the 21 Windows parsers in one
datasource, the first ingestion of the seed takes several minutes. Three smaller datasources run
at the same time, so the first ingestion of all sources takes about 3 minutes.

The generator writes each event into the folder of the first parser that claims it, in the parser
order of the source. So each event lands in the same table as with one datasource per source
(`generator/tests/test_source_folders.py` checks this). The rules and the hunts read the tables,
so they do not see the split.

**Do not copy this layout for your own data.** In a real deployment, a log shipper (or an export
of the product) writes one source to one location. Use one datasource for that location, with all
the parsers of the source. A split like this one needs a step before Lakewatch that sends each
event to its own folder. That step is extra work, and it can lose events if it does not match the
parsers. With the daily data volumes of most sources, one datasource per source is fast enough.
Split a source only if its events already arrive in separate locations (for example, one export
per Windows event channel).

## Variables

| Variable | Default | What it does |
|---|---|---|
| `catalog` | (none) | Catalog onboarded to Lakewatch |
| `schema` | `soc_demo` | Schema of the volume, tables, functions and rules |
| `volume` | `raw` | Managed volume for the raw logs |
| `events_per_day` | `100000` | Generated events per day for each source |
| `history_days` | `10` | Days of history of the seed run |
| `generator_cron` | `0 50 16 * * ?` | Daily generator run (UTC); writes the last 24 hours |
| `daily_refresh_pause_status` | `UNPAUSED` | `PAUSED` stops the daily run (saves compute) |
| `genie` | `false` | `true` creates the Genie space (after `socdemo deploy`) |
| `dashboard` | `false` | `true` creates the dashboard "SOC demo operations" (after `socdemo deploy`) |
| `warehouse_id` | (empty) | SQL warehouse of the Genie space and the dashboard; needed when `genie` or `dashboard` is `true` |

The datasources ingest at 17:30 UTC and the rules run at 18:30 UTC, after the generator. To
change these times, pass `--datasource-cron` and `--rule-cron` (Quartz, UTC) to `socdemo`.

Some examples:

- A smaller demo: add `--var events_per_day=50000` to `databricks bundle deploy`. This changes
  alerts: the planted incidents are the same, but the statistical rules read the background (for
  example, `discovery_command_execution__crowdstrike` can raise no signal, and
  `anomalous_off_hours_login_rate__*` can flag other users).
- A longer history (four rules use a 14-day baseline, and incident F spans 14 days):
  `--var history_days=15` for the bundle, and `socdemo deploy --history-days 15` so that the
  backfill covers it.

## Explore the demo

### The story

1. An attacker signs in as `alice.suspect` from a Tor exit node, and runs a hidden (Base64
   encoded) PowerShell download on her laptop `win-ep05`.
2. From the laptop, the attacker requests service tickets that can be cracked offline
   (Kerberoasting), then moves from the file server to the SQL server to the domain
   controller, about 10 minutes per step.
3. On the domain controller, the attacker creates a backdoor account, `svc-adsync`, and adds
   it to Domain Admins.
4. The attacker also gives a second account, `bob.target`, the Global Administrator role in
   Entra ID and an Azure role assignment.

Some of these steps raise alerts. Others are found only with hunting or with Genie.

![One attack, from a stolen password to the cloud admin role](images/attack_story.png)

### Check that the data is ready

- The daily generator ran: in Jobs, the last run of `soc_demo_generator (demo)` is green. It
  runs at 16:50 UTC, so before that time the newest attacks are from the day before.
- The tables have data and the rules raised signals: `uv run --frozen socdemo --profile <profile>
  --catalog <catalog> status --warehouse-id <id>`. Many tables have rows, and 20 to 25 rules
  have signals.
- Every hunt finds its planted attack: `uv run --frozen python tools/run_hunts.py --profile
  <profile> --catalog <catalog> --warehouse-id <id>`. All 11 lines say `PASS`.

The hunt notebooks are in the bundle folder (`.bundle/lakewatch-basics-demo/demo/files/hunts`).
The first run of a notebook creates the `catalog` and `schema` widgets; set them and run all
cells again. A new bundle deploy resets the widgets.

The planted attacks move with the data, so their times change every day; the hunt results
show the current ones. Genie works best in Agent mode (the default): it decodes commands and
suggests next steps.

### Follow the main attack

1. **The alerts.** Open the Lakewatch alert list, filtered on the demo schema, and look at the
   alerts of `login_from_tor_exit_node`, `crown_jewel_access_by_non_admin`, and
   `lateral_pivot_to_domain_controller`. One detection runs over each source that can show the
   behavior: the Tor rule runs over Entra ID, CrowdStrike, Defender, and Windows, and all four
   see the same sign-in. A Tor alert has the user, the IP and the context. Genie gives the same
   overview with "Which alerts fired in the last 2 days, by rule?".
2. **Ask what happened next (Genie).** Ask "Who signed in from a Tor exit node, and what did
   they run in the hour after?". Genie finds `alice.suspect`, the IP `185.220.101.42`, the host
   `win-ep05`, and an encoded PowerShell command 3 minutes after the sign-in.
3. **Follow the attacker (hunt G).** Run `hunts/G_lateral_movement`. Its queries show: (1) the
   alerts that start the hunt; (2) Rubeus on the laptop, then service tickets with weak RC4
   encryption from the domain controller (Kerberoasting); (3) the same account logs on to 3
   servers, 10 minutes apart, the last one the domain controller over RDP; (4) on the domain
   controller, the attacker creates `svc-adsync` and adds it to Domain Admins. The attack is
   planted again every day, so each query has one copy per day of data.
4. **The same story with Genie.** Ask "Give a timeline of alice.suspect's credential tools,
   RC4 tickets, server logons and account changes in the last 7 days." Then ask "Who was added
   to a Global Administrator role this week, and by whom?": `alice.suspect` gave `bob.target`
   the role. No rule in the demo detects that grant; Genie finds it with one question.

### Look at other attacks

| Incident | Where | What to do and what to expect |
|---|---|---|
| G (triage) | Lakewatch alert list | Open the alert "Lateral pivot from srv-sql-01 to domain controller" and click **Triage with Genie** (it takes a few minutes). It gives a verdict (true positive), the attack chain from the Tor sign-in to the backdoor account, and a proposed comment with an evidence table and next steps. Nothing changes on the alert until you confirm. |
| G (entity) | Dashboard, **Entity investigation** | The default entity is `alice.suspect`: her alerts in time order and her raw Windows activity (Tor sign-in, hidden PowerShell, pivot to the DC). "Account and group changes" has `svc-adsync` added to Domain Admins. Type `srv-sql-01` to see the same page for a host. |
| C (phishing) | Genie, then `hunts/C_phishing` | Ask "Which senders used a domain that looks like contoso.com this week?": `payroll@contos0.com` (a zero instead of the letter o). Query 3 of the hunt finds 3 people who clicked the link within 2 hours. |
| K (impossible travel) | Genie | Ask "Which users signed in from two countries too far apart to travel between in time?": users who signed in from the US and from Asia minutes apart. |
| L (password guessing) | Genie | Ask "Which accounts had failed sign-ins and then a success from the same IP within 30 minutes?": one account with 8 failures and then a success. This is far below the rule threshold of 200, so it raised no alert. (The brute-force alerts in the list are for a different, noisier IP.) |
| J (beaconing) | `hunts/J_beaconing`, query 2, then Genie | The hunt measures the gaps between connections for each host and internet address: three hosts call home every 60 seconds, 5 minutes, and 1 hour, with almost no variation. Genie finds them with "Which hosts connect to an internet address at a fixed interval?". |
| I (attacker infrastructure) | `hunts/I_attacker_infra` | Start from one known bad domain, find its IP addresses, then the other domains on the same IPs. The same payload (one hash) runs on all the hosts that resolve them. |
| F (insider) | Genie | Ask "Who reads many files on the file share and also sends many e-mails outside the company?": `carol.exfil`, with hundreds of files read and many e-mails sent outside (the numbers grow every day). |
| Coverage and noise | Dashboard, **Overview** and **Detection health** | Alert volume and severity, the top 10 rules by alerts (the first ones to tune), enabled rules without alerts, MITRE ATT&CK coverage, and failed rule runs. [`rules/REVIEW.md`](rules/REVIEW.md) says why each quiet rule is quiet. |

All planted incidents and their hunts are in [The planted incidents](#the-planted-incidents).

### Genie space and dashboard

- The Genie space "SOC demo investigation": 8 recommended questions, and the data for your own
  questions. [`genie/BENCHMARKS.md`](genie/BENCHMARKS.md) has the test results.
  The space is written by `genie/build_space.py`; check it with
  `uv run --frozen python tools/genie_benchmark.py --profile <profile> --space-id <id>`.
- The dashboard "SOC demo operations", with 5 pages: **Overview** and **Detection health** for
  the SOC manager (alert volume, noisy and quiet rules, MITRE coverage, failed rule runs),
  **Triage** and **Entity investigation** for the SOC analyst (the alert queue, the signals of
  one alert, everything about one user, host or IP), and **Data health** (events per source
  and day, freshness). Every page has a `Days` filter (1, 7 or 14), counted back from the
  newest data. The JSON is written by `dashboard/build_dashboard.py`; check every dataset with
  `uv run --frozen python dashboard/build_dashboard.py --verify --profile <profile> --catalog <catalog> --warehouse-id <id>`.
  The dashboard reads the views `alerts`, `lakewatch_events`, the table `rule_catalog` (written
  by `socdemo rules` from the rules API), and the materialized view `source_volume`. That view
  is refreshed every day at 18:15 UTC, after the ingestion, and by every `socdemo views`.

### FAQ

- **Is this real data?** No. A generator writes synthetic logs in the real formats of each
  product, for a fictional company. The attacks are planted on purpose.
- **How does Lakewatch read the logs?** A datasource reads files from a volume. A parser for
  each log type gives the fields their names and types, and writes its own table. The demo has
  54 custom parsers and uses 3 built-in ones.
- **Why do Windows events, CrowdStrike and Defender have several datasources?** Only so that the
  first ingestion of the demo is fast. For your own data, use one datasource per source. See
  [Several datasources for one source](#several-datasources-for-one-source).
- **Do I need to convert my data to a common model?** No. Each table keeps the structure of
  its source. Rules and hunts read these tables directly.
- **Why do some rules have no alerts?** They are valid detections, but the generated data has
  no such activity for their source. [`rules/REVIEW.md`](rules/REVIEW.md) lists the reason for
  each.
- **Can Genie get it wrong?** Yes. Genie answers with SQL that you can see and check. The
  recommended questions are tested against expected answers (see
  [`genie/BENCHMARKS.md`](genie/BENCHMARKS.md)).

## The planted incidents

![Found with and without rules](images/coverage.png)

The incident letters are the scripted incidents in [`generator/README.md`](generator/README.md).
`rules/REVIEW.md` lists every rule, the signals it raised on the generated data, and why an
enabled rule raised none.

| Incident | What happened | Rules that fire | Hunt |
|---|---|---|---|
| A | `alice.suspect` signs in from a Tor exit, then runs encoded PowerShell | `login_from_tor_exit_node`, `encoded_powershell`, `anomalous_off_hours_login_rate` | `hunts/A_tor_login` |
| B | Defender and Azure alerts for exploited CVEs on important servers | `cve_detection_on_high_value_resources` | - |
| C | Phishing from `contos0.com` to 12 people, 3 clicks | none | `hunts/C_phishing` |
| D | Normal attacker-like commands on many endpoints | `discovery_command_execution` | - |
| E | Connections to three reported IPs | none (the C2-indicator rules are disabled) | `hunts/E_ioc_ips` |
| F | `carol.exfil` reads 200 share files and mails 140 times outside (each planted copy) | none | `hunts/F_insider_exfil` |
| G | Kerberoasting, pivot to the DC, backdoor account `svc-adsync` | `lateral_pivot_to_domain_controller`, `crown_jewel_access_by_non_admin` | `hunts/G_lateral_movement` |
| H | A payload on `bob.target`'s PC, then Global Administrator | `office_document_process_chain`, `encoded_powershell` (the payload step only) | `hunts/H_privilege_path` |
| I | Attacker domains on shared IPs, one payload on 8 hosts | none | `hunts/I_attacker_infra` |
| J | Three hosts beacon at 60 s, 5 min and 1 h | `potential_c2_beaconing`, `dns_c2_beaconing` | `hunts/J_beaconing` |
| K | Sign-ins from two continents within minutes | `login_from_unseen_country` | `hunts/K_impossible_travel` |
| L | 8 failed sign-ins, then a success, from one Tor IP | none (the brute-force rules need more than 200 failures) | `hunts/L_bruteforce_success` |
| M | MFA disabled for one account and not enabled again | none (the MFA rules are disabled) | `hunts/M_mfa_disabled` |

The hunts are SQL notebooks in the bundle folder (`files/hunts`). Set the `catalog` and `schema`
widgets and run them cell by cell. Each one starts with its hypothesis and the result to expect.
To check all of them against a workspace:

```bash
uv run python tools/run_hunts.py --profile <profile> --catalog <catalog> --warehouse-id <warehouse-id>
```

## Start again, or remove the demo

```bash
# Remove the rules, datasources, parsers, tables and helper functions.
uv run socdemo --profile <profile> --catalog <catalog> teardown --warehouse-id <warehouse-id> --yes
# Remove the schema, the volume (with the raw files) and the generator job.
databricks bundle destroy -t demo -p <profile> --var catalog=<catalog>
```

To keep the bundle and only start the data again, run `teardown`, then empty the raw volume
in the Catalog Explorer (deleting the files one by one with the CLI is slow), then do steps 2
and 3 again.

## Development

- **Tests:** `uv run --extra dev pytest` (the CLI, the rules and the hunt shape; the bundle test runs
  when `SOCDEMO_TEST_PROFILE` and `SOCDEMO_TEST_CATALOG` are set) and
  `cd generator && python -m pytest` (the generator).
- **Rule review:** after a seed run, `uv run python tools/rule_review.py ...` writes
  `rules/REVIEW.md` again.
