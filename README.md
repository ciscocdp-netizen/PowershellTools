# PowershellTools

Collection of Windows administration scripts.

## AD Password Recovery Studio

**[AD-PasswordRecoveryStudio.ps1](AD-PasswordRecoveryStudio.ps1)** is a commercial-grade WPF console for the read-only lag-DC password assessment engine.

- Discover every domain controller, then pick the **lag / source DC** (recovery from) and the **production DC** (compare against). Editable combos accept a hostname that is not in inventory (isolated lag DC).
- Search users, MSAs, and gMSAs on the selected DC; paste names; or import CSV (`SamAccountName`, `Username`, `User`, `LoginName`, or `Account`).
- Compare `unicodePwd` replication metadata (version + originating change time), not `pwdLastSet` alone.
- Color-coded results, KPI cards, HTML/CSV export, and an ntdsutil authoritative-restore **playbook**. The GUI never restores objects.

Launch (Windows, RSAT ActiveDirectory module, run as an account that can read both DCs):

```powershell
.\AD-PasswordRecoveryStudio.ps1
```

Interactive console edition: **[Invoke-ADPasswordRecoveryAssessment.ps1](Invoke-ADPasswordRecoveryAssessment.ps1)**. Sample import file: **[samples/PasswordRecoveryAccounts.sample.csv](samples/PasswordRecoveryAccounts.sample.csv)**.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
