# Get-ScheduledTaskInventory

Inventories **Task Scheduler 2.0** tasks on Windows Server **2008 and later** (and Windows Vista+). The script itself runs in **Windows PowerShell 5.1**.

`Get-ScheduledTask` does not exist on Server 2008 / 2008 R2 (it is an OS cmdlet from Server 2012, not part of WMF). This script therefore tries several collection methods until one works.

## Fallback order ( `-Method Auto` )

| Order | Method | Typical OS | How it talks to the target |
|---|---|---|---|
| 1 | **WinRM** `Get-ScheduledTask` + `Get-ScheduledTaskInfo` | Server 2012 / Windows 8+ | WinRM (HTTP 5985, then HTTPS 5986) |
| 2 | **COM** `Schedule.Service` | Server 2008 / Vista+ | RPC Task Scheduler 2.0 |
| 3 | **CIM** `MSFT_ScheduledTask` | Server 2012+ | CIM/WMI DCOM |
| 4 | **schtasks.exe** `/Query /FO CSV /V` | 2008+ | RPC (`/S` `/U` `/P`) |
| 5 | **Task XML** under `%SystemRoot%\System32\Tasks` | 2008+ | Local disk or `\\host\C$\Windows\System32\Tasks` |

Each task row includes `CollectionMethod` so you can see which path succeeded. Per-host outcome (ping, method, task count, error) is written to a second CSV.

Local hosts skip the WinRM hop and try `Get-ScheduledTask` in-process, then COM → CIM → schtasks → XML.

Hosts are pinged in parallel the same way **Command Prompt** does: IPv4 first, then `ping.exe -4` (DNS suffix, LLMNR, NetBIOS). A ping miss does **not** skip collection — ICMP is optional for WinRM/COM. Use `-SkipUnreachable` if you want the old skip-on-fail behavior. WinRM fans out (`-ThrottleLimit`, default 32). If WinRM is missing the cmdlet (typical on 2008), the script skips a useless HTTPS retry and runs **COM in parallel** across servers. COM reads each task’s XML in one call instead of walking Definition/Actions/Triggers over DCOM, so last-run and principal data stay accurate without the extra round-trips. CSV names like `SERVER$` or `\\SERVER` are normalized before connect.

## What you get

Timestamped files in `-OutputFolder` (defaults to the script directory):

| File | Contents |
|---|---|
| `ScheduledTasks_<stamp>.csv` | One row per task |
| `ScheduledTaskHosts_<stamp>.csv` | One row per computer (ping, method, errors) |
| `ScheduledTasks_<stamp>.html` | Filterable dashboard (opened unless `-NoLaunch`) |
| `ScheduledTasks_<stamp>.xlsx` | Excel workbook if the **ImportExcel** module is installed |

Task columns include name/path, state, enabled, last/next run, last result (HRESULT + friendly name), author, **run-as** (SID resolved to `NT AUTHORITY\SYSTEM`, `BUILTIN\Users (group)`, `DOMAIN\user`, … plus `RunAsSid` / `RunAsKind`), logon type / run level, actions, triggers, and common settings.

Many Microsoft tasks do not run as a named user. They use a **group principal** (often `S-1-5-32-545` / `BUILTIN\Users`). The report shows that group in full rather than the bare word `Users`. Hover the Run as cell for SID and logon type.

## Requirements

- Windows PowerShell **5.1** on the machine that runs the script
- Administrative rights on each target (or equivalent Task Scheduler access)
- For remote 2008: RPC (COM / schtasks) and/or admin share (XML). WinRM is optional.
- Optional: **ImportExcel** for `.xlsx` output

Server 2008 (non-R2) cannot host WMF 5.1. Inventory those boxes **from** a 2008 R2 / 2012+ / Windows 10+ management station.

## Computer list (CSV file picker)

With no computer names on the command line, the script asks how to choose targets:

1. **Import CSV file (file picker)** — Windows Open File dialog (CSV/TXT). Then pick the column that holds the name or DNS name (sample values shown).
2. **Enter computer names** — type a comma- or space-separated list.
3. **This computer only**

`-PickCsv` skips the menu and opens the file dialog immediately. The same CSV layout as `Get-ServerInventoryReport.ps1` works (`DNSHostName`, `Name`, `ComputerName`, …). A file with a single `Name` column is enough.

If the file dialog cannot run (no UI / WinForms missing) or you cancel it, the script falls back to asking for a path.

## Examples

```powershell
# Interactive: file picker, typed names, or local
.\Get-ScheduledTaskInventory.ps1

# File picker, then inventory every host in the CSV
.\Get-ScheduledTaskInventory.ps1 -PickCsv -ExcludeMicrosoftTasks -Credential (Get-Credential)

# Two remote servers; omit the large \Microsoft\ tree
.\Get-ScheduledTaskInventory.ps1 -ComputerName srv01, srv02.contoso.com -ExcludeMicrosoftTasks

# CSV of computers (same style as Get-ServerInventoryReport.ps1)
.\Get-ScheduledTaskInventory.ps1 -ComputerCsv .\Computers.csv -CsvKeyField DNSHostName -Credential (Get-Credential)

# Force the 2008-capable COM API
.\Get-ScheduledTaskInventory.ps1 -ComputerName old08.contoso.com -Method Com

# Names from a file; skip ICMP and collect over WinRM/COM
Get-Content .\servers.txt | .\Get-ScheduledTaskInventory.ps1 -SkipPing

# Optional: skip hosts that do not answer ping
.\Get-ScheduledTaskInventory.ps1 -PickCsv -SkipUnreachable
```

## Parameters worth knowing

| Parameter | Purpose |
|---|---|
| `-PickCsv` | Open a file picker and import the selected computer CSV |
| `-ComputerCsv` | Path to a computer CSV (skips the picker) |
| `-CsvKeyField` | CSV column to use as the host name (prompted if omitted) |
| `-Method` | `Auto`, `WinRM`, `Com`, `Cim`, `SchTasks`, `Xml` |
| `-ThrottleLimit` | Parallel WinRM / COM fan-out (default 32) |
| `-ExcludeMicrosoftTasks` | Drop `\Microsoft\...` OS maintenance tasks |
| `-TaskName` / `-TaskPath` | Wildcard filters after collection |
| `-Credential` | Used for WinRM, COM `Connect()`, CIM, schtasks, and the admin share |
| `-WinRMUseSSL` | HTTPS first (certificate errors are ignored either way) |
| `-SkipUnreachable` | Skip hosts that do not answer ping (default is still collect) |
| `-TryUnreachable` | Kept for compatibility; collection already continues after a ping miss |
| `-PingTimeoutMs` | ICMP timeout (default 4000, same as `ping.exe`) |
| `-PassThru` | Also emit task objects to the pipeline |

## Notes

- **Ping vs Command Prompt:** the script pings IPv4 first, then falls back to `ping.exe` (same resolver as `cmd`). A ping miss no longer skips the host; WinRM/COM still run. Pass `-SkipUnreachable` to skip ICMP-down hosts. Host status CSV includes `PingIP`.
- **schtasks** verbose CSV headers are localized. English Windows is the reliable case for that fallback; COM / WinRM / CIM / XML do not depend on UI language.
- **schtasks `/U` `/P`** puts the password on the process command line. Prefer COM or WinRM when you pass `-Credential`.
- Last run / next run are **not** stored in task XML, so the XML fallback has definition data only (actions, triggers, principal), not runtime status.
- Hidden tasks are included (COM `GetTasks(1)`).
