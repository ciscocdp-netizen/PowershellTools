# Get-ServerInventoryReport

Combines **AD computer reporting** (UAC / last logon / password metadata, formatted Excel template) with **live server inventory** (ping, hardware, installed software, Windows roles). Computers can come from a CSV, a name list, or an AD query.

When WinRM is blocked, run **`-CollectLocal` on each server**. It inventories that box only (no domain, no WinRM) and writes JSON to a network share. Point the combined report at the same folder.

## What you get

One timestamped Excel workbook, CSV copies, and a JSON file:

| Sheet / JSON | Contents |
|---|---|
| **Computers** | Template columns (Name, Enabled, UAC change, last logon, password, OU, DN, ...) plus CSV/AD extras and live data (ping, RAM, serial, disks, shares, installed roles, app count, ...) |
| **SoftwareInventory** | One row per installed application (Uninstall registry, not Win32_Product) |
| **RolesInventory** | One row per installed Windows role, role service, or feature (`Get-WindowsFeature`, with WMI `Win32_ServerFeature` fallback) |
| **ServerStatus** | Ping result, inventory method (Local / WinRM / WMI / RemoteRegistry), errors |
| **Summary** | Run totals and output paths |

The formatted template `ADComputerReportTemplateUAC.xlsx` is used for the Computers sheet. Extra columns are appended to the right so the original date highlighting still applies.

Excel and CSV stay **flat** (the server name is on every software/role row in the combined report). JSON nests `software` and `roles` **under each computer** so the server name appears once. Local collect Software/Roles CSV files omit the computer name (it is already in the file name). All JSON dates use **YY-MM-DD**. Load JSON into Excel / Power Query, [ServerInventoryViewer.html](ServerInventoryViewer.html), or SQL Server `OPENJSON`.

## Requirements

- Windows PowerShell 5.1
- RSAT **ActiveDirectory** module (unless you pass `-SkipAdLookup`)
- **ImportExcel** module for the workbook (`Install-Module ImportExcel`). CSV and JSON files are still written if Excel export fails.
- For remote live inventory: WinRM and/or Remote Registry + WMI
- For local software/role inventory (no WinRM): this script with `-CollectLocal` on each host, then `-LocalInventoryPath` on the management run

## Domain and CSV key field

Unless you pass them on the command line, the script **asks**:

1. **Which domain** to run against (lists forest domains, or you can type another DNS name). AD lookups and DC discovery use that domain.
2. **Which CSV column to key on** when you import a file (lists every header, with sample values). That column is the identity for AD matching, ping, and WinRM. Rows with a blank key are skipped.

```powershell
# Prompts for domain and CSV key column
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv

# No prompts for those two
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain mcgnt.org -CsvKeyField DNSHostName
```

Typical key columns: `Name`, `DNSHostName`, `SamAccountName`, `DistinguishedName`.

## CSV import

Pass any CSV of computer objects with `-ComputerCsv`. Headers from the full `Computers.csv` export are recognised:

`Name`, `DNSHostName`, `Enabled`, `LastLogon`, `PasswordLastSet`, `ActivityDate`, `ActivitySource`, `Activity`, `LastLogonDisplay`, `OperatingSystem`, `OSVersion`, `IPv4Address`, `Description`, `IsServer`, `IsDC`, `UnconstrainedDel`, `SIDHistoryCount`, `SPNs`, `MemberOfCount`, `MemberOf`, `PrimaryGroupID`, `HybridJoin`, `HasLaps`, `UacFlags`, `WhenCreated`, `DistinguishedName`, `OU`, `ObjectClass`, `HasCifsSpn`, `IsFileServer`

A file that only has `Name` or `ComputerName` also works. Unknown extra columns are carried through into the report. Missing fields are filled from AD unless you pass `-SkipAdLookup`.

A small example file is in `samples/Computers.sample.csv`.

## Examples

```powershell
# Guided prompts: source, domain, CSV key field, filters, live inventory
.\Get-ServerInventoryReport.ps1

# Import your Computers.csv; still asks which domain and which CSV column to key on
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv

# Fully specified: mcgnt.org, identity = DNSHostName
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain mcgnt.org -CsvKeyField DNSHostName

# Only enabled servers from that CSV (recommended on a mixed workstation export)
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -ServersOnly -EnabledOnly -Domain mcgnt.org -CsvKeyField Name

# Fast Excel report: keep CSV + live AD attributes, skip ping/WinRM and replication metadata
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -SkipReplicationMetadata -SkipLiveInventory

# Original software-inventory style: enabled servers in an OU
.\Get-ServerInventoryReport.ps1 -SearchBase "OU=Servers,DC=contoso,DC=com" -ServersOnly -EnabledOnly

# Two explicit hosts
.\Get-ServerInventoryReport.ps1 -ComputerName srv01, srv02.contoso.com -Credential (Get-Credential)

# WinRM blocked: AD + ping + software/roles from local scheduled-task JSON
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain contoso.com -CsvKeyField DNSHostName `
    -LocalInventoryPath '\\fileserver\ServerInventory$' -SkipWinRM -SkipRemoteFallback

# On each server: collect this box and write JSON to the share (no domain)
.\Get-ServerInventoryReport.ps1 -CollectLocal -SharePath '\\fileserver\ServerInventory$'

# On each server: install a daily SYSTEM task that runs -CollectLocal
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json -RunNow
```

## Live progress

While the script runs you get two indicators:

1. **Progress bar** at the top of the PowerShell window (overall run + current stage).
2. **Stage log** in the console: `[3/8] Ping`, then lines like `12/72  APP01 | up 10  pending 60  ETA 00:08`, and `done in 00:15` when that stage finishes.

Stages typically include: load computers, AD enrichment, filters, replication metadata, local JSON, ping, WinRM inventory, WMI/Remote Registry fallback, write reports. Skipped stages are omitted. Total runtime is printed at the end.

## How live inventory works

1. **Local JSON** (optional): load `<ServerName>_YY-MM-DD.json` from `-LocalInventoryPath`. Matching hosts get hardware, software, and roles from the snapshot (`InventoryMethod = Local`) and are not contacted over WinRM.
2. Parallel ICMP ping of every computer that has a DNS name, IP, or NetBIOS name. Ping is **informational**: hosts that time out are still inventoried (many DCs block ICMP). Pass `-RequirePing:$true` to restore the old ping-must-succeed gate.
3. Remaining enabled hosts (`-LiveEnabledOnly:$false` includes disabled) are inventoried over **WinRM** in parallel: hardware (CIM/WMI), Uninstall-hive software, and installed Windows roles/features in one hop. **Certificate errors are ignored** (self-signed, CN mismatch, untrusted CA). Failed hosts are retried by **IP (Negotiate)** then WinRM HTTPS. Use `-WinRMUseSSL` to go HTTPS on the first attempt. Pass `-SkipWinRM` to skip this step.
4. Hosts still missing software or roles fall back to **WMI** (hardware and `Win32_ServerFeature` roles) and **Remote Registry** (software), trying FQDN, ping IP, and AD IP. Remote Registry uses the current logon; it cannot use `-Credential`. Pass `-SkipRemoteFallback` when DCOM/RPC is also blocked. If WMI and RPC both return Access Denied, run `-CollectLocal` on that server.

Roles are listed individually on **RolesInventory** (`Name`, `DisplayName`, `FeatureType` of Role / Role Service / Feature, parent, path). The Computers sheet also has `InstalledRoles` (Role names only), `WindowsFeatures` (all installed feature names), `RoleCount`, and `FeatureCount`. Pass `-SkipRolesInventory` to omit this.

Disabled / stale objects stay in the Computers sheet with their AD/CSV data; they are not WinRM-scanned by default.

## Local collector (scheduled task)

Copy **[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** to each server and run `-CollectLocal`. That mode **never prompts**: it collects this computer (no domain, no AD, no WinRM) and writes JSON **directly** to the network share, then exits. The scheduled task uses `-NonInteractive -CollectLocal`.

```
\\fileserver\ServerInventory$\<ServerName>_YY-MM-DD.json
\\fileserver\ServerInventory$\<ServerName>_YY-MM-DD_Software.csv
\\fileserver\ServerInventory$\<ServerName>_YY-MM-DD_Roles.csv
```

```powershell
# No control file: pass the share on the command line
.\Get-ServerInventoryReport.ps1 -CollectLocal -SharePath '\\fileserver\ServerInventory$'

# With a control file (SharePath lives in the JSON)
.\Get-ServerInventoryReport.ps1 -CollectLocal -ControlFile .\ServerInventory.control.json

# Daily SYSTEM task, either style (run elevated)
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -SharePath '\\fileserver\ServerInventory$' -RunNow
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json -RunNow
```

Give SYSTEM (or a gMSA) write access to the share. The combined report reads the same folder (`SharePath` / `-LocalInventoryPath`).

A sample snapshot is in `samples/LocalInventory.sample.json`.

## JSON control file (optional)

The control file is optional. `-SharePath` on the command line is enough. Command-line values override the file when both are present.

For local collect the file only needs the share path. No domain.

```json
{
  "kind": "ServerInventoryControl",
  "SharePath": "\\\\fileserver\\ServerInventory$",
  "DailyAt": "02:00"
}
```

Sample: `samples/ServerInventory.control.json`. Copy it beside the script. **Do not put passwords in this file.**

```powershell
.\Get-ServerInventoryReport.ps1 -WriteControlFile -ControlFile .\ServerInventory.control.json -SharePath '\\fileserver\ServerInventory$'

.\Get-ServerInventoryReport.ps1 -CollectLocal -ControlFile .\ServerInventory.control.json
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json
```

Command-line parameters override the file. If `-ControlFile` is omitted, `ServerInventory.control.json` is still loaded when it sits next to the script or under `%ProgramData%\ServerInventory`.

## Output files

**Combined report** (`-OutputFolder`, script directory by default):

- `ServerInventory_<domain>_<timestamp>.xlsx`
- `ServerInventory_<domain>_<timestamp>.json`
- `Computers_<domain>_<timestamp>.csv`
- `SoftwareInventory_<domain>_<timestamp>.csv`
- `RolesInventory_<domain>_<timestamp>.csv`
- `ServerStatus_<domain>_<timestamp>.csv`

**Local collect** (`-CollectLocal`, writes to `-SharePath`):

- `<ServerName>_YY-MM-DD.json` on the network share (example: `MHC-MSASDSPMGT8_26-12-11.json`)
- `<ServerName>_YY-MM-DD_Software.csv` and `<ServerName>_YY-MM-DD_Roles.csv` in the same folder
- optional extra JSON (`-KeepHistory`) with `HHmmss` appended
- If the share is unreachable, the same files go in the directory from which you ran the script (or next to the `.ps1` when the working directory is `C:\Windows\System32`)

### Load JSON into Excel, HTML, or SQL

JSON is nested: the server name is on `computer` / each `computers[]` item once. Software and roles sit under that computer and **do not** repeat `ComputerName`. Dates are **YY-MM-DD** (for example `26-12-11`). Older files with top-level `software` / `roles` arrays and ISO timestamps still import.

**Excel / Power Query:** Data → Get Data → From File → From JSON. Expand `computers`, then `software` or `roles`.

**HTML viewer:** open [ServerInventoryViewer.html](ServerInventoryViewer.html) in a browser and click **Load JSON**. It reads `<ServerName>_YY-MM-DD.json` and `ServerInventory_*.json` (one file or several). Software and Roles tables do not repeat the computer name (that stays on Overview / Computers). No web server is required.

**SQL Server:**

```sql
DECLARE @json nvarchar(max) = (SELECT BulkColumn FROM OPENROWSET(BULK 'D:\Reports\ServerInventory_contoso.com_20261211_150000.json', SINGLE_CLOB) AS j);

-- Combined report: software nested under each computer
SELECT c.Name AS ComputerName, s.*
FROM OPENJSON(@json, '$.computers')
WITH (
    Name     nvarchar(256),
    software nvarchar(max) AS JSON
) AS c
CROSS APPLY OPENJSON(c.software)
WITH (
    DisplayName     nvarchar(512),
    DisplayVersion  nvarchar(128),
    Publisher       nvarchar(256),
    InstallDate     nvarchar(32),
    Architecture    nvarchar(16),
    Method          nvarchar(32)
) AS s;

-- Combined report: roles nested under each computer
SELECT c.Name AS ComputerName, r.*
FROM OPENJSON(@json, '$.computers')
WITH (
    Name  nvarchar(256),
    roles nvarchar(max) AS JSON
) AS c
CROSS APPLY OPENJSON(c.roles)
WITH (
    Name         nvarchar(256),
    DisplayName  nvarchar(512),
    FeatureType  nvarchar(64),
    Parent       nvarchar(256),
    InstallState nvarchar(64),
    Method       nvarchar(32)
) AS r;

-- Local collect file: software under the single computer object
SELECT JSON_VALUE(@json, '$.computer.Name') AS ComputerName, s.*
FROM OPENJSON(@json, '$.computer.software')
WITH (
    DisplayName     nvarchar(512),
    DisplayVersion  nvarchar(128),
    Publisher       nvarchar(256),
    InstallDate     nvarchar(32),
    Architecture    nvarchar(16)
) AS s;
```
