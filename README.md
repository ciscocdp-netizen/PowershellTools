# PowershellTools

Collection of Windows administration scripts.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.

## CVE-2026-118148 domain controller audit

**[Test-CVE-2026-118148DomainControllers.ps1](Test-CVE-2026-118148DomainControllers.ps1)** checks each domain controller against the November 2026 AD DS elevation-of-privilege baselines (CVE-2026-118148).

- Interactive by default: pick one or more forest domains, then optionally pick which DCs to check
- Tries WinRM Kerberos, then WMI/DCOM (no TrustedHosts). If this PC is not joined to the target domain, enter that domain's admin credentials when prompted
- Writes a timestamped CSV and returns one object per DC (`Patched`, `BelowBaseline`, `PendingRestart`, …)
- Use `-NonInteractive` for scheduled runs; omit `-DomainName` to scan the whole forest. Pass `-Credential` when the logon account cannot reach the DCs

```powershell
.\Test-CVE-2026-118148DomainControllers.ps1
.\Test-CVE-2026-118148DomainControllers.ps1 -DomainName home.local -Verbose
.\Test-CVE-2026-118148DomainControllers.ps1 -NonInteractive -CsvPath C:\Reports\DC-Patch-Audit.csv
```

Requires RSAT ActiveDirectory. WinRM is preferred; WMI/DCOM (RPC) is used when Kerberos/WinRM cannot reach the DC. See [MSRC CVE-2026-118148](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-118148).
