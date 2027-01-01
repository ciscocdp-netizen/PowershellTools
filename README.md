# PowershellTools

Collection of Windows administration scripts.

## Computer account security assessment

**[Invoke-ComputerAccountSecurityAssessment.ps1](Invoke-ComputerAccountSecurityAssessment.ps1)** is a read-only check of a computer account, the directory ACLs applied to it and its OU, and Kerberos delegation on that object. It does not retrieve passwords or tickets.

```powershell
.\Invoke-ComputerAccountSecurityAssessment.ps1 -SelfTest
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'APP01$' -Domain 'contoso.com'
```

The **GUI** (`Invoke-ComputerAccountSecurityAssessment.Gui.ps1`, or `-Gui`) queues one or many computer accounts from a typed list, CSV, or AD search and runs the engine in the background so the window stays responsive.

See **[Invoke-ComputerAccountSecurityAssessment.md](Invoke-ComputerAccountSecurityAssessment.md)** for coverage, interpretation, and operational precautions. Sample bulk input: `samples/ComputerAccountAssessment.sample.csv`.

## AD computer security audit (LDAP-capable)

**[Invoke-ADComputerSecurityAudit.ps1](Invoke-ADComputerSecurityAudit.ps1)** is a single-file read-only HTML/CSV/JSON audit of one or many computer accounts (WinForms queue when you run it with no name). It covers configuration, group memberships, who can control the object (and its OU), rights the computer holds on the domain root / AdminSDHolder, and Kerberos delegation. If ADWS rejects the logon, it binds with LDAP/ADSI using the current Windows session.

```powershell
.\Invoke-ADComputerSecurityAudit.ps1
.\Invoke-ADComputerSecurityAudit.ps1 -SelfTest
.\Invoke-ADComputerSecurityAudit.ps1 -ComputerName APP01
.\Invoke-ADComputerSecurityAudit.ps1 -ComputerName APP01 -Server dc01.contoso.com
```

`-DeepAclScan` adds domain-wide GPO / MSA / DC / privileged-group ACL and outbound RBCD searches (slow). The GUI is in this same file; do not copy a second `.Gui.ps1`.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
