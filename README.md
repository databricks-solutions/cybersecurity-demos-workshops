# Demos and other assets about cybersecurity with Databricks using Lakewatch

This repository contains different assets related to [Databricks Lakewatch](https://lakewatch.com).

## Prerequisites

Most assets are deployed as [Declarative Automation
Bundles](https://docs.databricks.com/dev-tools/bundles/) (formerly Databricks Asset Bundles) and
need the following on your machine:

- The [Databricks CLI](https://docs.databricks.com/dev-tools/cli/install.html) (check the
  version that each asset needs in its README):

  ```bash
  # macOS or Linux, with Homebrew
  brew tap databricks/tap && brew install databricks
  # macOS or Linux, without Homebrew
  curl -fsSL https://raw.githubusercontent.com/databricks/setup-cli/main/install.sh | sh
  # Windows
  winget install Databricks.DatabricksCLI
  ```

- A CLI profile for your workspace. With OAuth (U2M), this opens a browser and saves the profile
  in `~/.databrickscfg`:

  ```bash
  databricks auth login --host https://<workspace-url> --profile <profile>
  ```

- [`uv`](https://docs.astral.sh/uv/getting-started/installation/) for the Python environment of
  the bundles that define resources in Python (`curl -LsSf https://astral.sh/uv/install.sh | sh`
  or `brew install uv`).

In the workspace, the assets need [Databricks Lakewatch](https://lakewatch.com) to be enabled;
each asset lists the permissions it needs.

## Available Assets

Instructions on installation and usage of specific assets are available in corresponding subdirectories:

- [lakewatch-basics-demo](lakewatch-basics-demo/): demonstration of basic Lakewatch
  functionality - data ingestion, detection rules, etc. using synthetic data with planted
  incidents. Also, it demonstrated the use of Databricks AI/BI dashboards and Genie Agent
  to analyze the data.

## How to get help

Databricks support doesn't cover this content. For questions or bugs, please open a GitHub
issue and the team will help on a best effort basis.


## License

&copy; 2026 Databricks, Inc. All rights reserved. The source code in this repository is subject to the Databricks License [https://databricks.com/db-license-source].  All included or referenced third party libraries are subject to the licenses set forth below.

| library                                | description             | license    | source                                              |
|----------------------------------------|-------------------------|------------|-----------------------------------------------------|
| databricks-sdk                         | Databricks SDK for Python | Apache 2.0 | https://github.com/databricks/databricks-sdk-py   |
| databricks-bundles                     | Python support for Declarative Automation Bundles | Databricks License | https://github.com/databricks/cli |
| pydabs-genie-agent-retarget            | Bundle mutator that retargets Genie spaces to another catalog and schema | Databricks License | https://github.com/alexott/pydabs-genie-agent-retarget |
| PyYAML                                 | YAML parser and emitter | MIT        | https://github.com/yaml/pyyaml                      |
| pytest                                 | Testing framework       | MIT        | https://github.com/pytest-dev/pytest                |
