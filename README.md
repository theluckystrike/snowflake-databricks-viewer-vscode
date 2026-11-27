# Snowflake & Databricks Viewer for VS Code

Inspect `databricks.yml`, `snowflake.yml`, `connections.toml` and `bundle.yml` files in VS Code without running `databricks`, `snow` or signing in to a data cloud workspace. Data platform configs often accumulate plaintext passwords or `dapi` personal access tokens, overly privileged `ACCOUNTADMIN` default roles, `mode: development` targets in production bundles, unencrypted HTTP workspace hosts, or unpinned runtime versions. This extension parses those manifests locally in plain JavaScript with zero network or CLI calls.

![Snowflake & Databricks Viewer showing bundle targets, Snowflake profiles and credential leak findings](images/screenshot.png)

## What it opens

- `databricks.yml` / `databricks.yaml` / `bundle.yml`: bundle metadata, `variables`, `resources` (`jobs`, `pipelines`, `clusters`), `targets` (`dev`, `staging`, `prod`), `run_as` service principals, and `workspace.host` checks.
- `snowflake.yml` / `snowflake.yaml`: `definition_version`, `entities` (Snowpark apps, Native Apps, Streamlit, procedures), `stage`, `warehouse`, and `role` bindings.
- `connections.toml`: Snowflake CLI connection profiles (`[default]`, `[prod]`), `account`, `user`, `role`, `warehouse`, `authenticator`, and plaintext credential detection.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`Databricks Asset Bundle`, `Snowflake Project YAML`, or `Snowflake Connections TOML`), line count, total entries, targets and profiles, resources and jobs, hygiene checks, and static findings.
- Entries table: lists every target, profile, job, entity, variable, and credential check with scope, value, and finding status.
- Targets & Profiles view: compares Databricks bundle targets and Snowflake connection profiles side by side.
- Resources & Jobs view: lists Databricks jobs, pipelines, clusters and Snowflake entities with runtime and role bindings.
- Hygiene Audit view: flags plaintext `password` / `token` / `dapi` PAT leaks, `ACCOUNTADMIN` / `SECURITYADMIN` default roles, production targets without `run_as.service_principal_name`, non-HTTPS workspace URLs, and `mode: development` on prod targets.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Snowflake and Databricks security audit for one file or a folder, compare two data cloud configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Data engineering repos spread workspace hosts, service principals, Snowflake roles and CI bundle targets across `databricks.yml`, `snowflake.yml`, `connections.toml` and `bundle.yml`, making it easy to miss a hardcoded `dapi` token or `role = "ACCOUNTADMIN"` before commit. A local inspector puts targets, resources and static findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-snowflake-databricks-viewer/](https://vscode.zovo.one/extensions/zovo-snowflake-databricks-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
