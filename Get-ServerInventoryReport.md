# Get-ServerInventoryReport

Combines **AD computer reporting** (UAC / last logon / password metadata, formatted Excel template) with **live server inventory** (ping, hardware, installed software, Windows roles). Computers can come from a CSV, a name list, or an AD query.

## What you get

One timestamped Excel workbook (plus CSV copies) with five sheets:

| Sheet | Contents |
|---|---|
| **Computers** | Template columns (Name, Enabled, UAC change, last logon, password, OU, DN, ...) plus CSV/AD extras and live data (ping, RAM, serial, disks, shares, installed roles, app count, ...) |
| **SoftwareInventory** | One row per installed application (Uninstall registry, not Win32_Product) |
| **RolesInventory** | One row per installed Windows role, role service, or feature (`Get-WindowsFeature`, with WMI `Win32_ServerFeature` fallback) |
| **ServerStatus** | Ping result, inventory method (WinRM / WMI / RemoteRegistry), errors |
| **Summary** | Run totals and output paths |

The formatted template `ADComputerReportTemplateUAC.xlsx` is used for the Computers sheet. Extra columns are appended to the right so the original date highlighting still applies.

## Requirements

- Windows PowerShell 5.1
- RSAT **ActiveDirectory** module (unless you pass `-SkipAdLookup`)
- **ImportExcel** module for the workbook (`Install-Module ImportExcel`). CSV files are still written if Excel export fails.
- WinRM and/or Remote Registry + WMI to reach servers for live inventory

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
```

## Live progress

While the script runs you get two indicators:

1. **Progress bar** at the top of the PowerShell window (overall run + current stage).
2. **Stage log** in the console: `[3/8] Ping`, then lines like `12/72  APP01 | up 10  pending 60  ETA 00:08`, and `done in 00:15` when that stage finishes.

Stages typically include: load computers, AD enrichment, filters, replication metadata, ping, WinRM inventory, WMI/Remote Registry fallback, write reports. Skipped stages are omitted. Total runtime is printed at the end.

## How live inventory works

1. Parallel ICMP ping of every computer that has a DNS name, IP, or NetBIOS name.
2. Enabled hosts that reply (override with `-LiveEnabledOnly:$false`) are inventoried over **WinRM** in parallel: hardware (CIM/WMI), Uninstall-hive software, and installed Windows roles/features in one hop. **Certificate errors are ignored** (self-signed, CN mismatch, untrusted CA). Hosts that still fail are retried over WinRM HTTPS (`-UseSSL`) with the same skip. Use `-WinRMUseSSL` to go HTTPS on the first attempt.
3. Hosts where WinRM fails fall back to **WMI** (hardware and `Win32_ServerFeature` roles) and **Remote Registry** (software). Remote Registry uses the current logon; it cannot use `-Credential`.

Roles are listed individually on **RolesInventory** (`Name`, `DisplayName`, `FeatureType` of Role / Role Service / Feature, parent, path). The Computers sheet also has `InstalledRoles` (Role names only), `WindowsFeatures` (all installed feature names), `RoleCount`, and `FeatureCount`. Pass `-SkipRolesInventory` to omit this.

Disabled / stale objects stay in the Computers sheet with their AD/CSV data; they are not WinRM-scanned by default.

## Output files

Written to `-OutputFolder` (script directory by default):

- `ServerInventory_<domain>_<timestamp>.xlsx`
- `Computers_<domain>_<timestamp>.csv`
- `SoftwareInventory_<domain>_<timestamp>.csv`
- `RolesInventory_<domain>_<timestamp>.csv`
- `ServerStatus_<domain>_<timestamp>.csv`
