# Azure Bicep & Pipelines Viewer for VS Code

Inspect `*.bicep`, `*.bicepparam`, `azure-pipelines.yml` and `azuredeploy.json` files in VS Code without running `az`, `bicep` or signing in to an Azure subscription. Azure templates and CI pipelines often accumulate `allowBlobPublicAccess: true`, `minimumTlsVersion: 'TLS1_0'`, open `0.0.0.0/0` NSG rules, unsecured secret parameters missing `@secure()`, floating `ubuntu-latest` runners, or hardcoded pipeline secrets. This extension parses those manifests locally in plain JavaScript with zero network or CLI calls.

![Azure Bicep & Pipelines Viewer showing Azure resources, parameters and cloud security findings](images/screenshot.png)

## What it opens

- `*.bicep` and `*.bicepparam`: `targetScope`, `param` declarations with `@secure()` checks, `resource` providers and API versions, `module` references, and `output` bindings.
- `azure-pipelines.yml` / `azure-pipelines.yaml`: `trigger` and `pr` branch filters, `pool.vmImage` runner pinning, `stages`, `jobs`, `deployment` blocks, `task` versions, and `variables` secret hygiene.
- `azuredeploy.json`: ARM template `parameters` (`securestring` checks) and `resources` security posture.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`Azure Bicep Template`, `Azure Bicep Parameters`, `Azure Pipelines YAML`, or `Azure ARM Template`), line count, total entries, resources, stages and tasks, hygiene checks, and static findings.
- Entries table: lists every Azure resource, module, parameter, pipeline stage, task, or variable with scope, value, and finding status.
- Resources view: compares Bicep and ARM resources with Azure resource provider types, API versions, and security status.
- Stages & Tasks view: lists Azure Pipelines stages, jobs, deployments, and tasks side by side.
- Hygiene Audit view: flags `allowBlobPublicAccess: true`, `publicNetworkAccess: 'Enabled'`, weak TLS (`< TLS 1.2`), open `*` / `0.0.0.0/0` firewall rules, missing `@secure()` on secret parameters, floating `-latest` VM images, and hardcoded pipeline secrets.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Azure IaC and CI security audit for one file or a folder, compare two Azure Bicep, ARM or Pipelines files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Cloud infrastructure repos spread storage accounts, NSGs, modules and CI pipelines across `.bicep`, `.bicepparam`, `azuredeploy.json` and `azure-pipelines.yml`, making it easy to miss `allowBlobPublicAccess: true`, `TLS1_0`, or an unsecured `adminPassword` parameter. A local inspector puts resources, pipeline stages and static findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-azure-bicep-pipelines-viewer/](https://vscode.zovo.one/extensions/zovo-azure-bicep-pipelines-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
