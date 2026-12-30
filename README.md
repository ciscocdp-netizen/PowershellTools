# PowershellTools

Collection of Windows administration scripts.

## LAPS password rotation

**[Invoke-LapsPasswordRotation.ps1](Invoke-LapsPasswordRotation.ps1)** expires the LAPS-managed local administrator password in Active Directory (Windows LAPS or legacy Microsoft LAPS) and can optionally trigger an immediate rotation over WinRM.

- Run with no parameters for a full interactive wizard (computers, LAPS type, immediate vs scheduled, credentials, DC, verify timeout, CSV report)
- Or pass `-ComputerName` / pipeline input for non-interactive use
- The password itself is never read or displayed

```powershell
.\Invoke-LapsPasswordRotation.ps1
.\Invoke-LapsPasswordRotation.ps1 -ComputerName SRV-APP01 -Immediate
```

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
