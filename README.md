# PowershellTools

Collection of Windows administration scripts.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx`, CSV copies, and nested JSON (server name once; dates YY-MM-DD) for Excel / HTML / SQL
- Live inventory still runs when ICMP is blocked; WinRM is retried by IP, then WMI / Remote Registry

When WinRM is blocked, run the same script with **`-CollectLocal`** on each server (including as a scheduled task). That mode is non-interactive: it inventories **this box only** and writes `<ServerName>_YY-MM-DD.json` plus Software and Roles CSV files to a network share, then exits. Pass **`-SharePath`** on the command line, or use an optional control file that only needs `SharePath`. If the share cannot be reached, those files are written in the directory you ran the script from (not `%ProgramData%`). The combined report reads that same folder.

Sample control file: `samples/ServerInventory.control.json`.

Open **[ServerInventoryViewer.html](ServerInventoryViewer.html)** in a browser and click **Load JSON** to inspect those exports.

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, scheduled-task setup, and JSON/SQL examples. Sample files: `samples/Computers.sample.csv`, `samples/LocalInventory.sample.json`, `samples/ServerInventory.control.json`.
