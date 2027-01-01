# PowershellTools

Collection of Windows administration scripts.

## Computer account security audit

**[Invoke-ADComputerSecurityAudit.ps1](Invoke-ADComputerSecurityAudit.ps1)** is a single-file read-only HTML/CSV/JSON audit of one or many computer accounts (WinForms queue when you run it with no name). It covers configuration, group memberships, who can control the object (and its OU), rights the computer holds on the domain root / AdminSDHolder, and Kerberos delegation. If ADWS rejects the logon, it binds with LDAP/ADSI using the current Windows session.

```powershell
.\Invoke-ADComputerSecurityAudit.ps1
.\Invoke-ADComputerSecurityAudit.ps1 -SelfTest
.\Invoke-ADComputerSecurityAudit.ps1 -ComputerName APP01
.\Invoke-ADComputerSecurityAudit.ps1 -ComputerName APP01 -Server dc01.contoso.com
```

Default coverage is the computer object, its OU ACL, memberships, and Kerberos delegation. The GUI runs several accounts at once (default 4). `-FullAudit` adds schema, trusts, gMSA, and replication metadata. `-DeepAclScan` adds domain-wide GPO / MSA / DC ACL searches.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
