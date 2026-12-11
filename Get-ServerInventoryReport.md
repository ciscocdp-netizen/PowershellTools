# Get-ServerInventoryReport

Combines **AD computer reporting** (UAC / last logon / password metadata, formatted Excel template) with **live server inventory** (ping, hardware, installed software, Windows roles). Computers can come from a CSV, a name list, or an AD query.

When WinRM is blocked, collect software and Windows roles **on each server** with the same script (`-CollectLocal` as a scheduled task) and point the combined report at the JSON folder.

## What you get

One timestamped Excel workbook, CSV copies, and a JSON file with five sheets / arrays:

| Sheet / JSON array | Contents |
|---|---|
| **Computers** | Template columns (Name, Enabled, UAC change, last logon, password, OU, DN, ...) plus CSV/AD extras and live data (ping, RAM, serial, disks, shares, installed roles, app count, ...) |
| **SoftwareInventory** | One row per installed application (Uninstall registry, not Win32_Product) |
| **RolesInventory** | One row per installed Windows role, role service, or feature (`Get-WindowsFeature`, with WMI `Win32_ServerFeature` fallback) |
| **ServerStatus** | Ping result, inventory method (Local / WinRM / WMI / RemoteRegistry), errors |
| **Summary** | Run totals and output paths |

The formatted template `ADComputerReportTemplateUAC.xlsx` is used for the Computers sheet. Extra columns are appended to the right so the original date highlighting still applies.

The JSON file (`ServerInventory_<domain>_<timestamp>.json`) is the same data as flat arrays (`computers`, `software`, `roles`, `status`) plus a `summary` object. Load it into Excel / Power Query, an HTML template, or SQL Server `OPENJSON`.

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

# On each server: collect software and roles locally (no WinRM) and copy JSON to a share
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

1. **Local JSON** (optional): load `LocalInventory_*.json` from `-LocalInventoryPath`. Matching hosts get hardware, software, and roles from the snapshot (`InventoryMethod = Local`) and are not contacted over WinRM.
2. Parallel ICMP ping of every computer that has a DNS name, IP, or NetBIOS name.
3. Remaining enabled hosts that reply (override with `-LiveEnabledOnly:$false`) are inventoried over **WinRM** in parallel: hardware (CIM/WMI), Uninstall-hive software, and installed Windows roles/features in one hop. **Certificate errors are ignored** (self-signed, CN mismatch, untrusted CA). Hosts that still fail are retried over WinRM HTTPS (`-UseSSL`) with the same skip. Use `-WinRMUseSSL` to go HTTPS on the first attempt. Pass `-SkipWinRM` to skip this step.
4. Hosts still missing inventory fall back to **WMI** (hardware and `Win32_ServerFeature` roles) and **Remote Registry** (software). Remote Registry uses the current logon; it cannot use `-Credential`. Pass `-SkipRemoteFallback` when DCOM/RPC is also blocked.

Roles are listed individually on **RolesInventory** (`Name`, `DisplayName`, `FeatureType` of Role / Role Service / Feature, parent, path). The Computers sheet also has `InstalledRoles` (Role names only), `WindowsFeatures` (all installed feature names), `RoleCount`, and `FeatureCount`. Pass `-SkipRolesInventory` to omit this.

Disabled / stale objects stay in the Computers sheet with their AD/CSV data; they are not WinRM-scanned by default.

## Local collector (scheduled task)

Copy **[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** to each server and run it with `-CollectLocal`. It reads Uninstall registry keys and `Get-WindowsFeature` **on the box** (no WinRM) and writes:

```
%ProgramData%\ServerInventory\LocalInventory_<COMPUTERNAME>.json
```

```powershell
# One-shot collect, copy JSON to a share the report can read
.\Get-ServerInventoryReport.ps1 -CollectLocal -SharePath '\\fileserver\ServerInventory$'

# Install a daily 02:30 SYSTEM task (run elevated)
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -SharePath '\\fileserver\ServerInventory$' -DailyAt 02:30 -RunNow

# Optional CSV copies beside the JSON
.\Get-ServerInventoryReport.ps1 -CollectLocal -AlsoCsv -KeepHistory
```

The scheduled task runs `powershell.exe -File Get-ServerInventoryReport.ps1 -CollectLocal -ControlFile ...` as SYSTEM. Give the task (SYSTEM or a gMSA) write access to the share. Then run the combined report on a management host with `-LocalInventoryPath` and `-SkipWinRM`.

A sample snapshot is in `samples/LocalInventory.sample.json`.

## JSON control file (system variables)

Shared paths, domain, flags, and other settings live in **`ServerInventory.control.json`**. Put reusable values in `variables` and reference them as `%Name%` (Windows environment variables such as `%ProgramData%` also expand).

```json
{
  "kind": "ServerInventoryControl",
  "variables": {
    "InventoryShare": "\\\\fileserver\\ServerInventory$",
    "InventoryLocal": "%ProgramData%\\ServerInventory",
    "DomainDns": "contoso.com",
    "CsvPath": "D:\\Reports\\Computers.csv",
    "ReportFolder": "D:\\Reports\\ServerInventory"
  },
  "collector": {
    "OutputFolder": "%InventoryLocal%",
    "SharePath": "%InventoryShare%",
    "DailyAt": "02:00"
  },
  "report": {
    "ComputerCsv": "%CsvPath%",
    "Domain": "%DomainDns%",
    "CsvKeyField": "DNSHostName",
    "OutputFolder": "%ReportFolder%",
    "LocalInventoryPath": "%InventoryShare%",
    "SkipWinRM": true,
    "SkipRemoteFallback": true
  }
}
```

A complete sample is `samples/ServerInventory.control.json`. Copy it beside the script or to `%ProgramData%\ServerInventory`. **Do not put passwords in this file.**

```powershell
# Write a template from current defaults
.\Get-ServerInventoryReport.ps1 -WriteControlFile -ControlFile .\ServerInventory.control.json

# On each server: collect using the collector section (OutputFolder / SharePath)
.\Get-ServerInventoryReport.ps1 -CollectLocal -ControlFile .\ServerInventory.control.json
.\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json

# Combined report: no prompts for values already in the report section
.\Get-ServerInventoryReport.ps1 -ControlFile .\ServerInventory.control.json
```

Command-line parameters override the control file. If `-ControlFile` is omitted, the script still loads `ServerInventory.control.json` when it sits next to the script or under `%ProgramData%\ServerInventory`. `-CollectLocal` uses the `collector` section (so `OutputFolder` is `%InventoryLocal%`, not the report folder). The full report uses the `report` section.

## Output files

**Combined report** (`-OutputFolder`, script directory by default):

- `ServerInventory_<domain>_<timestamp>.xlsx`
- `ServerInventory_<domain>_<timestamp>.json`
- `Computers_<domain>_<timestamp>.csv`
- `SoftwareInventory_<domain>_<timestamp>.csv`
- `RolesInventory_<domain>_<timestamp>.csv`
- `ServerStatus_<domain>_<timestamp>.csv`

**Local collect** (`-CollectLocal`, default `%ProgramData%\ServerInventory`):

- `LocalInventory_<COMPUTERNAME>.json`
- optional timestamped JSON (`-KeepHistory`) and CSV copies (`-AlsoCsv`)
- copies of those files to `-SharePath` when set

### Load JSON into Excel, HTML, or SQL

**Excel / Power Query:** Data → Get Data → From File → From JSON. Expand `computers`, `software`, or `roles`.

**HTML template:** fetch or embed the file and bind `software` / `roles` arrays.

**SQL Server:**

```sql
DECLARE @json nvarchar(max) = (SELECT BulkColumn FROM OPENROWSET(BULK 'D:\Reports\ServerInventory_contoso.com_20261211_150000.json', SINGLE_CLOB) AS j);

SELECT *
FROM OPENJSON(@json, '$.software')
WITH (
    ComputerName    nvarchar(256),
    DNSHostName     nvarchar(256),
    DisplayName     nvarchar(512),
    DisplayVersion  nvarchar(128),
    Publisher       nvarchar(256),
    InstallDate     nvarchar(32),
    Architecture    nvarchar(16),
    Method          nvarchar(32),
    CollectedUtc    nvarchar(32)
);

SELECT *
FROM OPENJSON(@json, '$.roles')
WITH (
    ComputerName    nvarchar(256),
    Name            nvarchar(256),
    DisplayName     nvarchar(512),
    FeatureType     nvarchar(64),
    Parent          nvarchar(256),
    InstallState    nvarchar(64),
    Method          nvarchar(32)
);
```
