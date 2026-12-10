# PowershellTools

Collection of Windows administration scripts.

## SharePoint service principal access

**[SharePoint-ServicePrincipalAccess.ps1](SharePoint-ServicePrincipalAccess.ps1)** is an interactive Microsoft Graph tool for Sites.Selected access on one SharePoint Online site.

- View every service principal currently granted on a site, then pick a row for details
- Grant, update, or remove `read` / `write` / `owner` / `fullcontrol`
- Requires Windows PowerShell 5.1, `Microsoft.Graph.Authentication`, and a SharePoint Administrator sign-in (`Sites.FullControl.All`). The target app must already have `Sites.Selected` with admin consent.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
