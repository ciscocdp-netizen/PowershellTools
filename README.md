# PowershellTools

Collection of Windows administration scripts.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.

## Scheduled task inventory

**[Get-ScheduledTaskInventory.ps1](Get-ScheduledTaskInventory.ps1)** inventories Task Scheduler 2.0 tasks on Server **2008 and later**. It runs in Windows PowerShell 5.1 and falls back when `Get-ScheduledTask` is missing (2008 / 2008 R2):

WinRM `Get-ScheduledTask` → COM `Schedule.Service` → CIM `MSFT_ScheduledTask` → `schtasks.exe` → task XML under `System32\Tasks`.

Pass computer names, a CSV path, pipeline input, or run with no arguments / `-PickCsv` to choose a computer CSV from a file-picker dialog. Output is CSV plus an HTML dashboard (Excel too if ImportExcel is installed). See **[Get-ScheduledTaskInventory.md](Get-ScheduledTaskInventory.md)**.
