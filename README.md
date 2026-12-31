# PowershellTools

Collection of Windows administration scripts.

## Computer account security assessment

**[Invoke-ComputerAccountSecurityAssessment.ps1](Invoke-ComputerAccountSecurityAssessment.ps1)** is a read-only Active Directory computer-identity assessment for incident response (configuration, memberships, candidate ACLs, delegation/gMSA, optional Security events). It does not retrieve passwords or tickets.

```powershell
.\Invoke-ComputerAccountSecurityAssessment.ps1 -SelfTest
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'APP01$' -Domain 'contoso.com'
```

The **GUI** (`Invoke-ComputerAccountSecurityAssessment.Gui.ps1`, or `-Gui`) queues one or many computer accounts from a typed list, CSV, or AD search and runs the engine in the background so the window stays responsive.

See **[Invoke-ComputerAccountSecurityAssessment.md](Invoke-ComputerAccountSecurityAssessment.md)** for coverage, interpretation, and operational precautions. Sample bulk input: `samples/ComputerAccountAssessment.sample.csv`.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
