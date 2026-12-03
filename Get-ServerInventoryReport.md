# Get-ServerInventoryReport

Combines **AD computer reporting** (UAC / last logon / password metadata, formatted Excel template) with **live server inventory** (ping, hardware, installed software). Computers can come from a CSV, a name list, or an AD query.

## What you get

One timestamped Excel workbook (plus CSV copies) with four sheets:

| Sheet | Contents |
|---|---|
| **Computers** | Template columns (Name, Enabled, UAC change, last logon, password, OU, DN, ...) plus CSV/AD extras and live data (ping, RAM, serial, disks, shares, roles, app count, ...) |
| **SoftwareInventory** | One row per installed application (Uninstall registry, not Win32_Product) |
| **ServerStatus** | Ping result, inventory method (WinRM / WMI / RemoteRegistry), errors |
| **Summary** | Run totals and output paths |

The formatted template `ADComputerReportTemplateUAC.xlsx` is used for the Computers sheet. Extra columns are appended to the right so the original date highlighting still applies.

## Requirements

- Windows PowerShell 5.1
- RSAT **ActiveDirectory** module (unless you pass `-SkipAdLookup`)
- **ImportExcel** module for the workbook (`Install-Module ImportExcel`). CSV files are still written if Excel export fails.
- WinRM and/or Remote Registry + WMI to reach servers for live inventory

## CSV import

Pass any CSV of computer objects with `-ComputerCsv`. Headers from the full `Computers.csv` export are recognised:

`Name`, `DNSHostName`, `Enabled`, `LastLogon`, `PasswordLastSet`, `ActivityDate`, `ActivitySource`, `Activity`, `LastLogonDisplay`, `OperatingSystem`, `OSVersion`, `IPv4Address`, `Description`, `IsServer`, `IsDC`, `UnconstrainedDel`, `SIDHistoryCount`, `SPNs`, `MemberOfCount`, `MemberOf`, `PrimaryGroupID`, `HybridJoin`, `HasLaps`, `UacFlags`, `WhenCreated`, `DistinguishedName`, `OU`, `ObjectClass`, `HasCifsSpn`, `IsFileServer`

A file that only has `Name` or `ComputerName` also works. Unknown extra columns are carried through into the report. Missing fields are filled from AD unless you pass `-SkipAdLookup`.

A small example file is in `samples/Computers.sample.csv`.

## Examples

```powershell
# Guided prompts: CSV or AD, then DC / filters / live inventory
.\Get-ServerInventoryReport.ps1

# Import your Computers.csv, enrich from AD, ping, hardware + software
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv

# Only enabled servers from that CSV (recommended on a mixed workstation export)
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -ServersOnly -EnabledOnly

# Fast Excel report: keep CSV + live AD attributes, skip ping/WinRM and replication metadata
.\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -SkipReplicationMetadata -SkipLiveInventory

# Original software-inventory style: enabled servers in an OU
.\Get-ServerInventoryReport.ps1 -SearchBase "OU=Servers,DC=contoso,DC=com" -ServersOnly -EnabledOnly

# Two explicit hosts
.\Get-ServerInventoryReport.ps1 -ComputerName srv01, srv02.contoso.com -Credential (Get-Credential)
```

## How live inventory works

1. Parallel ICMP ping of every computer that has a DNS name, IP, or NetBIOS name.
2. Enabled hosts that reply (override with `-LiveEnabledOnly:$false`) are inventoried over **WinRM** in parallel: hardware (CIM/WMI) and Uninstall-hive software in one hop.
3. Hosts where WinRM fails fall back to **WMI** (hardware) and **Remote Registry** (software). Remote Registry uses the current logon; it cannot use `-Credential`.

Disabled / stale objects stay in the Computers sheet with their AD/CSV data; they are not WinRM-scanned by default.

## Output files

Written to `-OutputFolder` (script directory by default):

- `ServerInventory_<domain>_<timestamp>.xlsx`
- `Computers_<domain>_<timestamp>.csv`
- `SoftwareInventory_<domain>_<timestamp>.csv`
- `ServerStatus_<domain>_<timestamp>.csv`
