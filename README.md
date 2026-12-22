# PowershellTools

Collection of Windows administration scripts.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.

## SAML notification emails (Entra ID)

**[Add-SamlNotificationEmail.ps1](Add-SamlNotificationEmail.ps1)** adds one or more addresses to the SAML signing-certificate notification list on Entra ID Enterprise Apps.

- Run with no parameters for a wizard: emails, tenant, Graph connect, app table, preview, apply
- `-WhatIf` / action-menu WhatIf preview PATCH payloads without writing
- `-Debug` / `-TraceGraph` write a timestamped debug log, optional transcript, and a Graph call CSV
- Select apps with `eligible`, `ready`, `all`, `grid` (Out-GridView), `/name`, or `1,3,5-9`
- CSV report of every SAML app evaluated (updated, skipped, already present, failed)

```powershell
# Interactive wizard
.\Add-SamlNotificationEmail.ps1

# WhatIf against every eligible SAML app
.\Add-SamlNotificationEmail.ps1 -EmailAddress 'iam-alerts@contoso.com' -WhatIf

# Wizard + Graph tracing and transcript
.\Add-SamlNotificationEmail.ps1 -Interactive -Debug -TraceGraph
```

Requires `Microsoft.Graph.Authentication` and `Application.ReadWrite.All` plus Cloud Application Administrator (or Application Administrator).
