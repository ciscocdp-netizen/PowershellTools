# PowershellTools

Collection of Windows administration scripts.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx`, CSV copies, and JSON (Excel / HTML / SQL)

When WinRM is blocked, run **[Collect-LocalServerInventory.ps1](Collect-LocalServerInventory.ps1)** as a scheduled task on each server. It writes `LocalInventory_<COMPUTERNAME>.json` (software + roles + hardware) to a share. Point the report at that folder with `-LocalInventoryPath` and `-SkipWinRM`.

Shared paths and flags go in **`ServerInventory.control.json`** (`variables`, `collector`, `report`). Pass `-ControlFile`, or drop the file beside the scripts. Sample: `samples/ServerInventory.control.json`.

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, scheduled-task setup, and JSON/SQL examples. Sample files: `samples/Computers.sample.csv`, `samples/LocalInventory.sample.json`, `samples/ServerInventory.control.json`.
