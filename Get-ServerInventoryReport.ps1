#Requires -Version 5.1
<#
.SYNOPSIS
    Combined AD computer report and live server inventory, plus a local JSON
    collector. On a server, -CollectLocal reads this box only (no domain, no
    WinRM) and writes JSON to a network share. On a management host, the same
    script builds the Excel / CSV / JSON report.

.DESCRIPTION
    Best of both worlds from Get-ServerSoftwareInventory.ps1 and
    ADObjectReportExcelFormattedUAC:

      1. Source computers from a CSV, a name list, or an AD query.
      2. Enrich every object from Active Directory (attributes + optional
         replication metadata for UAC / lastLogonTimestamp / pwdLastSet).
      3. Parallel ICMP ping.
      4. Live inventory of reachable hosts:
           - Local JSON first (this script with -CollectLocal as a scheduled
             task on each server). Software and roles do not need WinRM.
           - WinRM next (hardware + installed software + Windows roles in one hop).
             Certificate errors are ignored (self-signed, CN mismatch, untrusted CA).
           - WMI/CIM DCOM fallback for hardware and Win32_ServerFeature roles
           - Remote Registry (RPC) fallback for software
         Software is read from Uninstall registry keys (not Win32_Product).
         Roles come from Get-WindowsFeature (Role / Role Service / Feature) when
         Server Manager is present, otherwise Win32_ServerFeature.
      5. Excel, CSV, and JSON output using ADComputerReportTemplateUAC.xlsx:
           Computers          - template columns plus live/AD extras
           SoftwareInventory  - one row per installed application
           RolesInventory     - one row per installed Windows role / feature
           ServerStatus       - ping / inventory outcome per computer
           Summary            - run totals
         The JSON file nests software and roles under each computer so the
         server name appears once; those child objects do not repeat
         ComputerName. Dates are YY-MM-DD. CSV and Excel stay flat
         (one row per application / role).

    CSV import is column-flexible. The sample Computers.csv headers are all
    recognised (Name, DNSHostName, Enabled, LastLogon, OperatingSystem, OU,
    DistinguishedName, UacFlags, SPNs, IsServer, HasLaps, ...). A file that
    only has ComputerName or Name also works; missing fields are filled from AD.

.PARAMETER ComputerCsv
    Path to a CSV of computer objects. When supplied, this is the source list.

.PARAMETER ComputerName
    One or more computer names, DNS names, or distinguished names.

.PARAMETER Domain
    DNS domain to query (for example mcgnt.org or mclaren.org). If omitted, the
    script lists forest domains and asks which one to use.

.PARAMETER Server
    Domain controller to use for AD reads. If omitted, a DC in the chosen domain
    is discovered and you are asked to confirm or override it.

.PARAMETER CsvKeyField
    CSV column to key on for identity (AD lookup and live inventory), for example
    Name, DNSHostName, SamAccountName, or DistinguishedName. If omitted while
    importing a CSV, the script lists the file's columns and asks which to use.

.PARAMETER SearchBase
    OU distinguished name. Blank = entire domain.

.PARAMETER OutputFolder
    Folder for the Excel workbook and CSV copies. Defaults to the script directory.

.PARAMETER TemplatePath
    Path to ADComputerReportTemplateUAC.xlsx. Defaults to the script directory.

.PARAMETER Credential
    Alternate credentials for AD, WinRM, and WMI.

.PARAMETER PingTimeoutMs
    ICMP timeout in milliseconds. Default 1000. Ping is informational: hosts
    that do not reply are still inventoried unless -RequirePing is set.

.PARAMETER RequirePing
    Only attempt WinRM / WMI / Remote Registry on hosts that replied to ICMP.
    Off by default because many servers (especially domain controllers) block
    ping but still accept WinRM or RPC.

.PARAMETER ThrottleLimit
    WinRM fan-out throttle. Default 32.

.PARAMETER ServersOnly
    Keep only server-class objects (OperatingSystem like *Server*, IsServer,
    domain controller, or AD server-trust account).

.PARAMETER EnabledOnly
    Keep only enabled computer accounts.

.PARAMETER SkipAdLookup
    Do not query AD; use CSV / name-list fields as-is.

.PARAMETER SkipReplicationMetadata
    Skip per-object Get-ADReplicationAttributeMetadata (UAC / logon / password
    originating change time and DC). Much faster on large lists.

.PARAMETER SkipLiveInventory
    Do not ping or collect hardware / software. AD + CSV report only.

.PARAMETER SkipSoftwareInventory
    Collect ping + hardware but skip installed-software enumeration.

.PARAMETER SkipHardwareInventory
    Collect ping + software but skip hardware / OS CIM data.

.PARAMETER SkipRolesInventory
    Collect ping + hardware/software but skip Windows Server roles / features.

.PARAMETER IncludeSystemComponents
    Include Uninstall keys with SystemComponent=1.

.PARAMETER LiveEnabledOnly
    Only attempt live inventory against enabled accounts (still reports everyone).
    Default: $true.

.PARAMETER WinRMUseSSL
    Use WinRM over HTTPS (port 5986). Certificate validation is skipped either way
    (self-signed, name mismatch, untrusted CA, revocation).

.PARAMETER LocalInventoryPath
    Folder (or a single file) of <ServerName>_YY-MM-DD.json snapshots written by
    this script with -CollectLocal on each server. Matching hosts get software,
    roles, and hardware from JSON instead of WinRM.

.PARAMETER CollectLocal
    Non-interactive collect on this computer only (scheduled-task mode).
    No prompts, no domain, no AD, no WinRM. Writes
    <ServerName>_YY-MM-DD.json plus Software and Roles CSV files
    (<ServerName>_YY-MM-DD_Software.csv / _Roles.csv) to -SharePath and exits.

.PARAMETER SharePath
    Network folder for -CollectLocal JSON (for example \\fileserver\ServerInventory$).
    This is the primary output, not a copy. The combined report reads the same path.
    If the share cannot be reached, JSON is written in the directory from which
    the script was run (or next to the script when that directory is System32).

.PARAMETER KeepHistory
    With -CollectLocal, also write a timestamped JSON copy.

.PARAMETER AlsoCsv
    With -CollectLocal, Software and Roles CSV files are written by default.
    Pass -AlsoCsv:$false to write JSON only.

.PARAMETER RegisterScheduledTask
    Install a daily SYSTEM task that runs this script with -CollectLocal,
    then exit. Uses -ControlFile when you pass one; otherwise the task
    command line includes -SharePath.

.PARAMETER UnregisterScheduledTask
    Remove the scheduled task named by -TaskName and exit.

.PARAMETER TaskName
    Scheduled task name. Default: Collect-LocalServerInventory

.PARAMETER DailyAt
    Daily start time for -RegisterScheduledTask. Default: 02:00

.PARAMETER RunNow
    After registering the task, start it immediately.

.PARAMETER LocalInventoryMaxAgeDays
    Ignore local JSON older than this many days. 0 (default) accepts any age
    (stale files still produce a warning after 14 days).

.PARAMETER SkipWinRM
    Do not call Invoke-Command / WinRM. Use this when WinRM is blocked and
    software / roles are collected locally. Ping and WMI fallback still run
    unless you also pass -SkipLiveInventory or -SkipRemoteFallback.

.PARAMETER SkipRemoteFallback
    Do not fall back to WMI / Remote Registry after WinRM (or when -SkipWinRM
    is set). Pair with -LocalInventoryPath when DCOM/RPC is also blocked.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1
    Interactive: choose CSV or AD, then generate the workbook.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv
    Import the CSV, then prompt for domain and which CSV column to key on.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain mcgnt.org -CsvKeyField DNSHostName
    Non-interactive: run against mcgnt.org using the DNSHostName column as identity.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -ServersOnly -EnabledOnly
    Report only enabled servers from the CSV (still prompts for domain and key field unless those are passed).

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -SkipReplicationMetadata -SkipLiveInventory
    Fast AD-style Excel report from CSV + live AD attributes, no ping/WinRM.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -SearchBase "OU=Servers,DC=contoso,DC=com" -ServersOnly -EnabledOnly
    Original software-inventory source: enabled servers in an OU.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerName srv01,srv02.contoso.com -Credential (Get-Credential)
    Inventory two hosts using explicit credentials.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain contoso.com -CsvKeyField DNSHostName -LocalInventoryPath '\\fileserver\ServerInventory$' -SkipWinRM
    AD + ping + local JSON software/roles. No WinRM (use when WinRM is blocked).

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -CollectLocal -SharePath '\\fileserver\ServerInventory$'
    On a server, no control file: collect this box and write <ServerName>_YY-MM-DD.json plus Software/Roles CSV to the share.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -CollectLocal -ControlFile .\ServerInventory.control.json
    Same collect, with SharePath (and DailyAt) read from the control file.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -SharePath '\\fileserver\ServerInventory$' -RunNow
    Daily SYSTEM task with no control file; the task command line has -SharePath.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json -RunNow
    Daily SYSTEM task that runs -CollectLocal using the control file.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ControlFile .\ServerInventory.control.json
    Non-interactive combined report from the JSON control file.

.PARAMETER ControlFile
    Optional. For local collect it only needs SharePath. You can omit it and
    pass -SharePath instead. If omitted, ServerInventory.control.json is still
    loaded when it sits next to the script or under %ProgramData%\ServerInventory.
    Command-line values override the file.

.PARAMETER WriteControlFile
    Write (or refresh) a control JSON with the current settings and exit.

.NOTES
    Requires    : RSAT ActiveDirectory module (unless -SkipAdLookup)
                  ImportExcel module (Excel output; CSV copies are always written)
    PowerShell  : 5.1
    Template    : ADComputerReportTemplateUAC.xlsx beside this script
    Local JSON  : -CollectLocal is non-interactive (scheduled task: collect, write JSON, exit)
    Control     : optional; SharePath on the command line is enough
#>

[CmdletBinding()]
param(
    [string]$ComputerCsv,

    [string[]]$ComputerName,

    [string]$Domain,

    [string]$Server,

    [string]$CsvKeyField,

    [string]$SearchBase,

    [string]$OutputFolder,

    [string]$TemplatePath,

    [System.Management.Automation.PSCredential]$Credential,

    [int]$PingTimeoutMs = 1000,

    [int]$ThrottleLimit = 32,

    [switch]$ServersOnly,

    [switch]$EnabledOnly,

    [switch]$SkipAdLookup,

    [switch]$SkipReplicationMetadata,

    [switch]$SkipLiveInventory,

    [switch]$SkipSoftwareInventory,

    [switch]$SkipHardwareInventory,

    [switch]$SkipRolesInventory,

    [switch]$IncludeSystemComponents,

    [bool]$LiveEnabledOnly = $true,

    [bool]$RequirePing = $false,

    [switch]$WinRMUseSSL,

    [string]$LocalInventoryPath,

    [int]$LocalInventoryMaxAgeDays = 0,

    [switch]$SkipWinRM,

    [switch]$SkipRemoteFallback,

    [string]$ControlFile,

    [switch]$WriteControlFile,

    [switch]$CollectLocal,

    [string]$SharePath,

    [switch]$KeepHistory,

    [switch]$AlsoCsv,

    [switch]$RegisterScheduledTask,

    [switch]$UnregisterScheduledTask,

    [string]$TaskName = 'Collect-LocalServerInventory',

    [string]$DailyAt = '02:00',

    [switch]$RunNow
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'
$script:BoundParams = @{}
foreach ($k in @($PSBoundParameters.Keys)) {
    $script:BoundParams[$k] = $PSBoundParameters[$k]
}
$script:ControlApplied = @{}
$script:ControlVariables = @{}
$script:ControlFileUsed = ''
$script:ControlObject = $null
$script:ReportOutputFolder = ''
$script:CollectorMode = $false
$script:CollectShareFailed = $false
$script:NonInteractiveHost = $false
$script:NonInteractiveHostChecked = $false

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Get-PropValue {
    param(
        $InputObject,
        [string[]]$Name,
        $Default = $null
    )
    if ($null -eq $InputObject) { return $Default }
    $props = $InputObject.PSObject.Properties
    foreach ($n in $Name) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $p = $null
        try { $p = $props[$n] } catch { $p = $null }
        if ($null -eq $p) {
            $p = $props | Where-Object { $_.Name -ieq $n } | Select-Object -First 1
        }
        if ($null -eq $p -or $null -eq $p.Value) { continue }
        $val = $p.Value
        if ($val -is [string] -and [string]::IsNullOrWhiteSpace($val)) { continue }
        if ($val -is [System.Collections.ICollection] -and $val.Count -eq 0) { continue }
        return $val
    }
    return $Default
}

function Convert-ADFileTime {
    param($ts)
    if ($null -eq $ts -or $ts -eq '') { return $null }
    if ($ts -is [datetime]) { return $ts }
    try {
        $n = [int64]$ts
        if ($n -gt 0) { return [datetime]::FromFileTime($n) }
    } catch { }
    return $null
}

function Convert-ToDate {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    $s = [string]$Value
    if ($s -match '^(\d{2})-(\d{2})-(\d{2})$') {
        try {
            return Get-Date -Year (2000 + [int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3])
        } catch { }
    }
    if ($s -match '^(\d{4})(\d{2})(\d{2})$') {
        try {
            return Get-Date -Year ([int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3])
        } catch { }
    }
    $dto = New-Object datetime
    if ([datetime]::TryParse($s, [ref]$dto)) { return $dto }
    return Convert-ADFileTime $Value
}

function Format-JsonDate {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return $null }
    $s = [string]$Value
    if ($s -match '^\d{2}-\d{2}-\d{2}$') { return $s }
    $dt = Convert-ToDate $Value
    if ($dt -is [datetime]) { return $dt.ToString('yy-MM-dd') }
    return $s
}

function New-JsonArray {
    param($List)
    if ($null -eq $List) { return ,(New-Object object[] 0) }
    $n = 0
    try { $n = [int]$List.Count } catch { $n = 0 }
    if ($n -le 0) { return ,(New-Object object[] 0) }
    return ,(@($List.ToArray()))
}

function Add-JsonChildIndex {
    param($Index, [string]$Key, $Row)
    if ([string]::IsNullOrWhiteSpace($Key) -or $null -eq $Row) { return }
    $k = $Key.Trim()
    if (-not $Index.ContainsKey($k)) {
        $Index[$k] = New-Object System.Collections.ArrayList
    }
    [void]$Index[$k].Add($Row)
}

function Get-JsonChildRows {
    param($Index, [string[]]$Keys)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($k in $Keys) {
        if ([string]::IsNullOrWhiteSpace($k)) { continue }
        $trim = $k.Trim()
        if (-not $seen.Add($trim)) { continue }
        if ($Index.ContainsKey($trim) -and $Index[$trim].Count -gt 0) {
            return ,(@($Index[$trim].ToArray()))
        }
    }
    return ,(New-Object object[] 0)
}

function Convert-ToBool {
    param($Value)
    if ($Value -is [bool]) { return $Value }
    if ($null -eq $Value -or $Value -eq '') { return $null }
    $s = [string]$Value
    if ($s -match '^(1|true|yes)$') { return $true }
    if ($s -match '^(0|false|no)$') { return $false }
    return $null
}

function Convert-ToExcelColumn {
    param([int]$Number)
    $s = ''
    $n = $Number
    while ($n -gt 0) {
        $m = ($n - 1) % 26
        $s = [char](65 + $m) + $s
        $n = [int][math]::Floor(($n - 1) / 26)
    }
    return $s
}

function Join-ADValue {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    $arr = @($Value | ForEach-Object { [string]$_ } | Where-Object { $_ })
    return ($arr -join '; ')
}

function Get-UacFlagNames {
    param($Uac)
    if ($null -eq $Uac -or $Uac -eq '') { return '' }
    try { $n = [int]$Uac } catch { return [string]$Uac }
    $flags = New-Object System.Collections.ArrayList
    $map = [ordered]@{
        0x0002     = 'Disabled'
        0x0008     = 'HomeDirRequired'
        0x0010     = 'Lockout'
        0x0020     = 'PasswordNotRequired'
        0x0040     = 'PasswordCantChange'
        0x0080     = 'EncryptedTextPwdAllowed'
        0x1000     = 'WorkstationTrust'
        0x2000     = 'ServerTrust'
        0x10000    = 'PasswordNeverExpires'
        0x20000    = 'MnsLogon'
        0x40000    = 'SmartcardRequired'
        0x80000    = 'UnconstrainedDelegation'
        0x100000   = 'NotDelegated'
        0x200000   = 'UseDesKeyOnly'
        0x400000   = 'DontReqPreauth'
        0x800000   = 'PasswordExpired'
        0x1000000  = 'TrustedToAuthForDelegation'
        0x4000000  = 'PartialSecretsAccount'
    }
    foreach ($bit in $map.Keys) {
        if (($n -band $bit) -eq $bit) { [void]$flags.Add($map[$bit]) }
    }
    return ($flags -join '; ')
}

function Get-OuPath {
    param($Object)
    $cn = Get-PropValue $Object 'CanonicalName'
    if ($cn) {
        $parts = @($cn -split '/')
        if ($parts.Length -ge 2) {
            return ($parts[0..($parts.Length - 2)] -join '/')
        }
        return $cn
    }
    $dn = [string](Get-PropValue $Object 'DistinguishedName' 'OU')
    if ($dn) {
        $ouParts = @($dn -split ',') | Where-Object { $_ -like 'OU=*' } | ForEach-Object { $_ -replace '^OU=', '' }
        if ($ouParts.Count -gt 0) { return ($ouParts -join '/') }
        return $dn
    }
    return ''
}

function Test-IsServerObject {
    param($Record)
    $isServer = Convert-ToBool (Get-PropValue $Record 'IsServer')
    if ($isServer -eq $true) { return $true }
    $os = [string](Get-PropValue $Record 'OperatingSystem')
    if ($os -like '*Server*') { return $true }
    $pg = Get-PropValue $Record 'PrimaryGroupID'
    if ($pg -and ([string]$pg -eq '516')) { return $true }
    $isDc = Convert-ToBool (Get-PropValue $Record 'IsDC')
    if ($isDc -eq $true) { return $true }
    $uac = Get-PropValue $Record 'userAccountControl'
    if ($uac) {
        try { if (([int]$uac -band 0x2000) -eq 0x2000) { return $true } } catch { }
    }
    $role = [string](Get-PropValue $Record 'DomainRole')
    if ($role -match 'Server|Domain Controller') { return $true }
    return $false
}

function New-ComputerRecord {
    [PSCustomObject][ordered]@{
        Name                          = ''
        Enabled                       = $null
        UACChangeTime                 = $null
        UACChangeServer               = $null
        OperatingSystem               = ''
        LastLogon                     = $null
        LastLogonChangeTime           = $null
        LastLogonChangeServer         = $null
        PasswordLastSet               = $null
        PasswordLastSetChangeTime     = $null
        PasswordLastSetChangeServer   = $null
        WhenChanged                   = $null
        OU                            = ''
        SamAccountName                = ''
        DistinguishedName             = ''
        DNSHostName                   = ''
        Description                   = ''
        OSVersion                     = ''
        ObjectClass                   = 'computer'
        IPv4Address                   = ''
        WhenCreated                   = $null
        LastLogonDisplay              = $null
        Activity                      = ''
        ActivityDate                  = $null
        ActivitySource                = ''
        UacFlags                      = ''
        userAccountControl            = $null
        PasswordNeverExpires          = $null
        LockedOut                     = $null
        AccountExpirationDate         = $null
        IsServer                      = $null
        IsDC                          = $null
        UnconstrainedDel              = $null
        TrustedToAuthForDelegation    = $null
        SIDHistoryCount               = $null
        SPNs                          = ''
        MemberOfCount                 = $null
        MemberOf                      = ''
        PrimaryGroupID                = $null
        HybridJoin                    = $null
        HasLaps                       = $null
        LapsExpiration                = $null
        HasCifsSpn                    = $null
        IsFileServer                  = $null
        ObjectSID                     = ''
        Location                      = ''
        ManagedBy                     = ''
        LogonCount                    = $null
        Ping                          = ''
        PingIP                        = ''
        LiveIPs                       = ''
        MACAddress                    = ''
        OSArchitecture                = ''
        Manufacturer                  = ''
        Model                         = ''
        SerialNumber                  = ''
        BIOSVersion                   = ''
        Processor                     = ''
        Cores                         = $null
        LogicalProcessors             = $null
        RAMGB                         = $null
        DiskC_SizeGB                  = $null
        DiskC_FreeGB                  = $null
        LastBootTime                  = $null
        UptimeDays                    = $null
        DomainRole                    = ''
        InstalledRoles                = ''
        WindowsFeatures               = ''
        RoleCount                     = $null
        FeatureCount                  = $null
        HotfixCount                   = $null
        Shares                        = ''
        InventoryMethod               = ''
        AppCount                      = $null
        InventoryError                = ''
        LocalInventoryCollected       = $null
        LocalInventoryFile            = ''
        Target                        = ''
        CsvKeyField                   = ''
        CsvKeyValue                   = ''
        CsvKeyKind                    = 'Name'
    }
}

$script:AdPropertyList = $null
$script:RunStart = Get-Date
$script:StageStart = Get-Date
$script:StageCount = 8
$script:StageIndex = 0
$script:LastProgressWrite = Get-Date
$script:WinRMSessionOption = $null
$script:PreviousPSSessionOption = $null
$script:AdLookupUnavailable = $false
$script:AdWarnedOptional = $false
$script:AdWarnedAuth = $false
$script:AdLookupError = ''
$script:AdLookupKind = ''

$script:TemplateColumns = @(
    'Name', 'Enabled', 'UACChangeTime', 'UACChangeServer', 'OperatingSystem',
    'LastLogon', 'LastLogonChangeTime', 'LastLogonChangeServer',
    'PasswordLastSet', 'PasswordLastSetChangeTime', 'PasswordLastSetChangeServer',
    'WhenChanged', 'OU', 'SamAccountName', 'DistinguishedName'
)

$script:ComputerColumns = $script:TemplateColumns + @(
    'DNSHostName', 'Description', 'OSVersion', 'ObjectClass', 'IPv4Address',
    'WhenCreated', 'LastLogonDisplay', 'Activity', 'ActivityDate', 'ActivitySource',
    'UacFlags', 'userAccountControl', 'PasswordNeverExpires', 'LockedOut',
    'AccountExpirationDate', 'IsServer', 'IsDC', 'UnconstrainedDel',
    'TrustedToAuthForDelegation', 'SIDHistoryCount', 'SPNs', 'MemberOfCount',
    'MemberOf', 'PrimaryGroupID', 'HybridJoin', 'HasLaps', 'LapsExpiration',
    'HasCifsSpn', 'IsFileServer', 'ObjectSID', 'Location', 'ManagedBy', 'LogonCount',
    'Ping', 'PingIP', 'LiveIPs', 'MACAddress', 'OSArchitecture',
    'Manufacturer', 'Model', 'SerialNumber', 'BIOSVersion', 'Processor',
    'Cores', 'LogicalProcessors', 'RAMGB', 'DiskC_SizeGB', 'DiskC_FreeGB',
    'LastBootTime', 'UptimeDays', 'DomainRole', 'InstalledRoles', 'WindowsFeatures',
    'RoleCount', 'FeatureCount', 'HotfixCount',
    'Shares', 'InventoryMethod', 'AppCount', 'InventoryError',
    'LocalInventoryCollected', 'LocalInventoryFile'
)

$script:DateColumns = @(
    'UACChangeTime', 'LastLogon', 'LastLogonChangeTime', 'PasswordLastSet',
    'PasswordLastSetChangeTime', 'WhenChanged', 'WhenCreated', 'LastLogonDisplay',
    'ActivityDate', 'AccountExpirationDate', 'LapsExpiration', 'LastBootTime',
    'LocalInventoryCollected'
)

$script:CsvAliasMap = @{
    Name                        = @('Name', 'ComputerName', 'CN', 'SamAccountName', 'sAMAccountName')
    Enabled                     = @('Enabled')
    OperatingSystem             = @('OperatingSystem', 'OS')
    LastLogon                   = @('LastLogon', 'LastLogonTimestamp', 'LastLogonDate')
    PasswordLastSet             = @('PasswordLastSet', 'PwdLastSet')
    WhenChanged                 = @('WhenChanged', 'Modified')
    OU                          = @('OU', 'CanonicalName')
    SamAccountName              = @('SamAccountName', 'sAMAccountName', 'ComputerName', 'Name')
    DistinguishedName           = @('DistinguishedName', 'DN')
    DNSHostName                 = @('DNSHostName', 'dNSHostName', 'FQDN', 'HostName')
    Description                 = @('Description')
    OSVersion                   = @('OSVersion', 'OperatingSystemVersion')
    ObjectClass                 = @('ObjectClass')
    IPv4Address                 = @('IPv4Address', 'IPAddress', 'IP')
    WhenCreated                 = @('WhenCreated', 'Created')
    LastLogonDisplay            = @('LastLogonDisplay')
    Activity                    = @('Activity')
    ActivityDate                = @('ActivityDate')
    ActivitySource              = @('ActivitySource')
    UacFlags                    = @('UacFlags', 'UserAccountControlFlags')
    userAccountControl          = @('userAccountControl', 'UAC')
    IsServer                    = @('IsServer')
    IsDC                        = @('IsDC')
    UnconstrainedDel            = @('UnconstrainedDel', 'TrustedForDelegation')
    SIDHistoryCount             = @('SIDHistoryCount')
    SPNs                        = @('SPNs', 'servicePrincipalName')
    MemberOfCount               = @('MemberOfCount')
    MemberOf                    = @('MemberOf')
    PrimaryGroupID              = @('PrimaryGroupID', 'primaryGroupID')
    HybridJoin                  = @('HybridJoin')
    HasLaps                     = @('HasLaps')
    HasCifsSpn                  = @('HasCifsSpn')
    IsFileServer                = @('IsFileServer')
    ObjectSID                   = @('ObjectSID', 'SID', 'objectSid')
    Location                    = @('Location')
    ManagedBy                   = @('ManagedBy')
}

function Merge-RecordProperty {
    param($Record, [string]$Property, $Value, [switch]$Overwrite)
    if ($null -eq $Value) { return }
    if ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value)) { return }
    $cur = $Record.$Property
    $empty = $null -eq $cur -or ($cur -is [string] -and [string]::IsNullOrWhiteSpace($cur))
    if ($Overwrite -or $empty) {
        $Record.$Property = $Value
    }
}

function Import-ComputerCsvFile {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "CSV not found: $Path"
    }

    $rows = @(Import-Csv -LiteralPath $Path)
    if ($rows.Count -gt 0) {
        $rename = @{}
        foreach ($h in $rows[0].PSObject.Properties.Name) {
            $n = Get-NormalizedCsvHeader $h
            if ($n -and $n -ne $h) { $rename[$h] = $n }
        }
        if ($rename.Count -gt 0) {
            $cleaned = New-Object System.Collections.Generic.List[object]
            foreach ($row in $rows) {
                $h = [ordered]@{}
                foreach ($p in $row.PSObject.Properties) {
                    $name = if ($rename.ContainsKey($p.Name)) { $rename[$p.Name] } else { $p.Name }
                    $h[$name] = $p.Value
                }
                $cleaned.Add([pscustomobject]$h)
            }
            $rows = @($cleaned)
        }
    }
    $list = New-Object System.Collections.Generic.List[object]
    $knownLookup = @{}
    foreach ($c in $script:ComputerColumns) { $knownLookup[$c.ToLowerInvariant()] = $true }
    $aliasLower = @{
        'computername' = $true; 'cn' = $true; 'fqdn' = $true; 'hostname' = $true
        'dn' = $true; 'os' = $true; 'ip' = $true; 'ipaddress' = $true
        'samaccountname' = $true; 'dnshostname' = $true; 'uac' = $true
        'sid' = $true; 'lastlogontimestamp' = $true; 'lastlogondate' = $true
        'pwdlastset' = $true; 'created' = $true; 'modified' = $true
        'operatingsystemversion' = $true; 'canonicalname' = $true
        'serviceprincipalname' = $true; 'trustedfordelegation' = $true
        'useraccountcontrolflags' = $true; 'objectsid' = $true
    }

    $extraHeaders = New-Object System.Collections.Generic.List[string]
    if ($rows.Count -gt 0) {
        foreach ($h in $rows[0].PSObject.Properties.Name) {
            $key = $h.ToLowerInvariant()
            if (-not $knownLookup.ContainsKey($key) -and -not $aliasLower.ContainsKey($key)) {
                $extraHeaders.Add($h)
            }
        }
    }

    foreach ($row in $rows) {
        $rec = New-ComputerRecord
        foreach ($prop in $script:CsvAliasMap.Keys) {
            $aliases = @($script:CsvAliasMap[$prop])
            $raw = Get-PropValue $row $aliases
            if ($null -eq $raw) { continue }
            if ($prop -in $script:DateColumns) {
                $rec.$prop = Convert-ToDate $raw
            } elseif ($prop -in @('Enabled', 'IsServer', 'IsDC', 'UnconstrainedDel', 'HybridJoin', 'HasLaps', 'HasCifsSpn', 'IsFileServer', 'PasswordNeverExpires', 'LockedOut', 'TrustedToAuthForDelegation')) {
                $b = Convert-ToBool $raw
                if ($null -ne $b) { $rec.$prop = $b } else { $rec.$prop = $raw }
            } else {
                $rec.$prop = $raw
            }
        }

        if ([string]::IsNullOrWhiteSpace($rec.Name)) {
            $rec.Name = [string](Get-PropValue $row @('Name', 'ComputerName', 'SamAccountName', 'DNSHostName'))
        }
        if ([string]::IsNullOrWhiteSpace($rec.SamAccountName) -and $rec.Name) {
            $rec.SamAccountName = $rec.Name
        }

        foreach ($h in $extraHeaders) {
            Add-Member -InputObject $rec -NotePropertyName $h -NotePropertyValue (Get-PropValue $row $h) -Force
        }

        Add-Member -InputObject $rec -NotePropertyName '_CsvRow' -NotePropertyValue $row -Force
        $list.Add($rec)
    }

    $headers = @()
    if ($rows.Count -gt 0) {
        $headers = @($rows[0].PSObject.Properties.Name)
    } else {
        $line = Get-Content -LiteralPath $Path -TotalCount 1 -ErrorAction SilentlyContinue
        if ($line) {
            $headers = @($line -split ',' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
        }
    }

    return @{ Records = $list; ExtraHeaders = @($extraHeaders); Headers = $headers }
}

function Test-LooksLikeDn {
    param($Value)
    return ([string]$Value -match '^\s*(CN|OU|DC)=')
}

function Get-CsvKeyFieldKind {
    param([string]$Header)
    if ([string]::IsNullOrWhiteSpace($Header)) { return 'Name' }
    $h = $Header.ToLowerInvariant()
    switch -Regex ($h) {
        '^(distinguishedname|dn)$' { return 'DN' }
        '^(dnshostname|dnshost|fqdn|hostname)$' { return 'DNS' }
        '^(samaccountname|sam)$' { return 'SAM' }
        '^(ipv4address|ipaddress|ip)$' { return 'IP' }
        default { return 'Name' }
    }
}

function Get-RecordCsvValue {
    param($Record, [string]$Header)
    if ($null -eq $Record -or [string]::IsNullOrWhiteSpace($Header)) { return $null }
    $row = $null
    try { $row = $Record._CsvRow } catch { $row = $null }
    $v = Get-PropValue $row $Header
    if ($null -eq $v) { $v = Get-PropValue $Record $Header }
    return $v
}

function Set-RecordTarget {
    param($Record, [string]$KeyKind)
    $dns = [string]$Record.DNSHostName
    $ip  = [string]$Record.IPv4Address
    $nm  = [string]$Record.Name
    $key = [string](Get-PropValue $Record 'CsvKeyValue')

    $candidates = New-Object System.Collections.ArrayList
    if (-not [string]::IsNullOrWhiteSpace($dns)) { [void]$candidates.Add($dns.Trim()) }
    if (-not [string]::IsNullOrWhiteSpace($key) -and $KeyKind -ne 'DN' -and -not (Test-LooksLikeDn $key)) {
        [void]$candidates.Add($key.Trim())
    }
    if (-not [string]::IsNullOrWhiteSpace($ip)) { [void]$candidates.Add($ip.Trim()) }
    if (-not [string]::IsNullOrWhiteSpace($nm) -and -not (Test-LooksLikeDn $nm)) { [void]$candidates.Add($nm.Trim()) }

    $Record.Target = ''
    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace([string]$c)) {
            $Record.Target = [string]$c
            break
        }
    }
}

function Get-AdComputerProperties {
    param([switch]$IncludeOptional)
    $core = @(
        'DNSHostName', 'Enabled', 'LastLogonTimestamp', 'LastLogonDate', 'LastLogon',
        'PwdLastSet', 'PasswordLastSet', 'whenChanged', 'whenCreated',
        'CanonicalName', 'OperatingSystem', 'OperatingSystemVersion', 'OperatingSystemServicePack',
        'IPv4Address', 'Description', 'DistinguishedName', 'SamAccountName',
        'userAccountControl', 'servicePrincipalName', 'MemberOf', 'PrimaryGroupID', 'SIDHistory',
        'TrustedForDelegation', 'TrustedToAuthForDelegation', 'PasswordNeverExpires',
        'LockedOut', 'AccountExpirationDate', 'logonCount', 'Location', 'ManagedBy',
        'ObjectSID', 'ObjectClass'
    )
    if (-not $IncludeOptional) { return $core }
    return $core + @(
        'ms-Mcs-AdmPwdExpirationTime',
        'msLAPS-PasswordExpirationTime',
        'msDS-ExternalDirectoryObjectId'
    )
}

function Get-AdErrorKind {
    param($ErrorRecord)
    $msg = ''
    try { $msg = [string]$ErrorRecord.Exception.Message } catch { $msg = [string]$ErrorRecord }
    if ($msg -match 'rejected the client credentials|invalid credentials|logon failure|access is denied|authentication|Logon failure') {
        return 'Auth'
    }
    if ($msg -match 'one or more properties are invalid|Parameter name:') {
        return 'Property'
    }
    if ($msg -match 'unable to contact the server|directory web services|server does not exist|currently down|RPC server is unavailable') {
        return 'Connect'
    }
    return 'Other'
}

function Invoke-GetADComputer {
    param([hashtable]$Parameters)

    if ($script:AdLookupUnavailable) { return @() }

    $p = [hashtable]$Parameters.Clone()
    $sets = New-Object System.Collections.ArrayList
    if ($script:AdPropertyList) {
        [void]$sets.Add($script:AdPropertyList)
    } else {
        [void]$sets.Add((Get-AdComputerProperties -IncludeOptional))
        [void]$sets.Add((Get-AdComputerProperties))
    }

    $lastErr = $null
    $setIndex = 0
    foreach ($set in $sets) {
        $setIndex++
        $p['Properties'] = @($set)
        try {
            $result = @(Get-ADComputer @p)
            $script:AdPropertyList = @($set)
            return $result
        } catch {
            $lastErr = $_
            $kind = Get-AdErrorKind $_
            $script:AdLookupError = $_.Exception.Message
            $script:AdLookupKind = $kind

            if ($kind -eq 'Auth' -or $kind -eq 'Connect') {
                $script:AdLookupUnavailable = $true
                $script:AdPropertyList = $null
                if (-not $script:AdWarnedAuth) {
                    $script:AdWarnedAuth = $true
                    Write-Warning ("AD lookup failed on {0}: {1}" -f $p['Server'], $_.Exception.Message)
                    if ($kind -eq 'Auth') {
                        Write-Warning "The current logon was rejected. Use -Credential with an account in $Domain, or continue with CSV data only."
                    }
                }
                return @()
            }

            if ($kind -eq 'Property' -and $setIndex -lt $sets.Count) {
                $script:AdPropertyList = $null
                if (-not $script:AdWarnedOptional) {
                    $script:AdWarnedOptional = $true
                    Write-Warning 'AD does not support one or more optional attributes. Retrying with the core property set.'
                }
                continue
            }

            $script:AdPropertyList = $null
            break
        }
    }
    if ($lastErr) { throw $lastErr.Exception }
    return @()
}

function Get-OriginatingServerName {
    param($IdentityDn)
    if ([string]::IsNullOrWhiteSpace([string]$IdentityDn)) { return $null }
    $parts = @([string]$IdentityDn -split ',')
    if ($parts.Count -ge 2) {
        return ($parts[1] -replace '^CN=', '')
    }
    return ($parts[0] -replace '^CN=', '')
}

function Add-AdAttributesToRecord {
    param($Record, $AdComputer)

    if ($null -eq $AdComputer) { return }

    Merge-RecordProperty $Record 'Name'              $AdComputer.Name -Overwrite
    Merge-RecordProperty $Record 'SamAccountName'    $AdComputer.SamAccountName -Overwrite
    Merge-RecordProperty $Record 'DistinguishedName' $AdComputer.DistinguishedName -Overwrite
    Merge-RecordProperty $Record 'DNSHostName'       (Get-PropValue $AdComputer 'DNSHostName') -Overwrite
    Merge-RecordProperty $Record 'Enabled'           $AdComputer.Enabled -Overwrite
    Merge-RecordProperty $Record 'OperatingSystem'   (Get-PropValue $AdComputer 'OperatingSystem') -Overwrite
    Merge-RecordProperty $Record 'OSVersion'         (Get-PropValue $AdComputer 'OperatingSystemVersion') -Overwrite
    Merge-RecordProperty $Record 'Description'       (Get-PropValue $AdComputer 'Description') -Overwrite
    Merge-RecordProperty $Record 'IPv4Address'       (Get-PropValue $AdComputer 'IPv4Address') -Overwrite
    Merge-RecordProperty $Record 'ObjectClass'       (Get-PropValue $AdComputer 'ObjectClass') -Overwrite
    Merge-RecordProperty $Record 'ObjectSID'         ([string](Get-PropValue $AdComputer 'ObjectSID')) -Overwrite
    Merge-RecordProperty $Record 'Location'          (Get-PropValue $AdComputer 'Location') -Overwrite
    Merge-RecordProperty $Record 'ManagedBy'         (Get-PropValue $AdComputer 'ManagedBy') -Overwrite
    Merge-RecordProperty $Record 'PrimaryGroupID'    (Get-PropValue $AdComputer 'PrimaryGroupID') -Overwrite
    Merge-RecordProperty $Record 'PasswordNeverExpires' (Get-PropValue $AdComputer 'PasswordNeverExpires') -Overwrite
    Merge-RecordProperty $Record 'LockedOut'         (Get-PropValue $AdComputer 'LockedOut') -Overwrite
    Merge-RecordProperty $Record 'AccountExpirationDate' (Convert-ToDate (Get-PropValue $AdComputer 'AccountExpirationDate')) -Overwrite
    Merge-RecordProperty $Record 'LogonCount'        (Get-PropValue $AdComputer 'logonCount') -Overwrite

    $uac = Get-PropValue $AdComputer 'userAccountControl'
    if ($null -ne $uac) {
        $Record.userAccountControl = $uac
        $decoded = Get-UacFlagNames $uac
        if ($decoded) { $Record.UacFlags = $decoded }
        try {
            $n = [int]$uac
            $Record.UnconstrainedDel = (($n -band 0x80000) -eq 0x80000)
            $Record.TrustedToAuthForDelegation = (($n -band 0x1000000) -eq 0x1000000)
            $Record.IsDC = (($n -band 0x2000) -eq 0x2000)
        } catch { }
    }

    $lastLogon = Convert-ADFileTime (Get-PropValue $AdComputer 'LastLogonTimestamp')
    if ($null -eq $lastLogon) { $lastLogon = Convert-ToDate (Get-PropValue $AdComputer 'LastLogonDate') }
    if ($null -ne $lastLogon) { $Record.LastLogon = $lastLogon }

    $pwd = Get-PropValue $AdComputer 'PasswordLastSet'
    if ($null -eq $pwd) { $pwd = Convert-ADFileTime (Get-PropValue $AdComputer 'PwdLastSet') }
    if ($null -ne $pwd) { $Record.PasswordLastSet = Convert-ToDate $pwd }

    $whenChanged = Get-PropValue $AdComputer @('whenChanged', 'Modified')
    if ($null -ne $whenChanged) { $Record.WhenChanged = Convert-ToDate $whenChanged }

    $whenCreated = Get-PropValue $AdComputer @('whenCreated', 'Created')
    if ($null -ne $whenCreated) { $Record.WhenCreated = Convert-ToDate $whenCreated }

    $ou = Get-OuPath $AdComputer
    if ($ou) { $Record.OU = $ou }

    $spns = Get-PropValue $AdComputer 'servicePrincipalName'
    if ($null -ne $spns) {
        $Record.SPNs = Join-ADValue $spns
        $spnArr = @($spns | ForEach-Object { [string]$_ })
        $Record.HasCifsSpn = [bool]($spnArr | Where-Object { $_ -like 'cifs/*' })
        if ($Record.HasCifsSpn) { $Record.IsFileServer = $true }
    }

    $memberOf = Get-PropValue $AdComputer 'MemberOf'
    if ($null -ne $memberOf) {
        $Record.MemberOf = Join-ADValue $memberOf
        $Record.MemberOfCount = @($memberOf).Count
    }

    $sidHist = Get-PropValue $AdComputer 'SIDHistory'
    if ($null -ne $sidHist) {
        $Record.SIDHistoryCount = @($sidHist).Count
    } elseif ($null -eq $Record.SIDHistoryCount) {
        $Record.SIDHistoryCount = 0
    }

    $laps = Get-PropValue $AdComputer @('msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime')
    if ($null -ne $laps -and $laps -ne '') {
        $Record.HasLaps = $true
        $Record.LapsExpiration = Convert-ToDate $laps
    } elseif ($null -eq $Record.HasLaps) {
        $Record.HasLaps = $false
    }

    $hybrid = Get-PropValue $AdComputer 'msDS-ExternalDirectoryObjectId'
    if ($null -ne $hybrid -and $hybrid -ne '') {
        $Record.HybridJoin = $true
    } elseif ($null -eq $Record.HybridJoin) {
        $Record.HybridJoin = $false
    }

    if ($null -eq $Record.IsServer -or $Record.IsServer -eq $false) {
        $Record.IsServer = Test-IsServerObject $Record
    }

    if ($Record.PrimaryGroupID -and ([string]$Record.PrimaryGroupID -eq '516')) {
        $Record.IsDC = $true
    }
}

function Add-ReplicationMetadataToRecord {
    param($Record, $DomainController, $AdCredential)

    $dn = [string]$Record.DistinguishedName
    if ([string]::IsNullOrWhiteSpace($dn)) { return }

    $mdParams = @{
        Server        = $DomainController
        Object        = $dn
        ErrorAction   = 'SilentlyContinue'
    }
    if ($AdCredential) { $mdParams['Credential'] = $AdCredential }

    $meta = $null
    try { $meta = @(Get-ADReplicationAttributeMetadata @mdParams) } catch { return }
    if ($null -eq $meta -or $meta.Count -eq 0) { return }

    $uacMeta = $meta | Where-Object { $_.AttributeName -eq 'userAccountControl' }  | Select-Object -First 1
    $logMeta = $meta | Where-Object { $_.AttributeName -eq 'lastLogonTimestamp' } | Select-Object -First 1
    $pwdMeta = $meta | Where-Object { $_.AttributeName -eq 'pwdLastSet' }          | Select-Object -First 1

    if ($uacMeta) {
        $Record.UACChangeTime   = $uacMeta.LastOriginatingChangeTime
        $Record.UACChangeServer = Get-OriginatingServerName $uacMeta.LastOriginatingChangeDirectoryServerIdentity
    }
    if ($logMeta) {
        $Record.LastLogonChangeTime   = $logMeta.LastOriginatingChangeTime
        $Record.LastLogonChangeServer = Get-OriginatingServerName $logMeta.LastOriginatingChangeDirectoryServerIdentity
    }
    if ($pwdMeta) {
        $Record.PasswordLastSetChangeTime   = $pwdMeta.LastOriginatingChangeTime
        $Record.PasswordLastSetChangeServer = Get-OriginatingServerName $pwdMeta.LastOriginatingChangeDirectoryServerIdentity
    }
}

function Test-NonInteractiveHost {
    if ($script:NonInteractiveHostChecked) { return [bool]$script:NonInteractiveHost }
    $ni = $false
    try {
        if (-not [Environment]::UserInteractive) { $ni = $true }
    } catch { }
    if (-not $ni) {
        foreach ($a in [Environment]::GetCommandLineArgs()) {
            if ($a -eq '-NonInteractive' -or $a -eq '-noninteractive') { $ni = $true; break }
        }
    }
    if (-not $ni) {
        try {
            if ([Console]::IsInputRedirected) { $ni = $true }
        } catch { }
    }
    $script:NonInteractiveHost = $ni
    $script:NonInteractiveHostChecked = $true
    return $ni
}

function Get-CsvPathInteractive {
    if (Test-NonInteractiveHost) {
        throw 'No interactive console. Pass -ComputerCsv or use -CollectLocal to inventory this server.'
    }
    $path = $null
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
        $dlg.Title = 'Select a computer CSV'
        $dlg.Multiselect = $false
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $path = $dlg.FileName
        }
    } catch { }
    if ([string]::IsNullOrWhiteSpace($path)) {
        $path = Read-Host 'Enter path to computer CSV'
    }
    return $path
}

function Confirm-Yes {
    param([string]$Prompt, [bool]$DefaultYes = $true)
    if (Test-NonInteractiveHost) { return $DefaultYes }
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    $a = Read-Host "$Prompt [$hint]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $DefaultYes }
    return [bool]($a -match '^(?i:y(es)?)$')
}

function Format-Duration {
    param($TimeSpan)
    if ($null -eq $TimeSpan) { return '00:00' }
    $hours = [int][math]::Floor($TimeSpan.TotalHours)
    if ($hours -gt 0) {
        return ('{0:00}:{1:00}:{2:00}' -f $hours, $TimeSpan.Minutes, $TimeSpan.Seconds)
    }
    return ('{0:00}:{1:00}' -f $TimeSpan.Minutes, $TimeSpan.Seconds)
}

function Get-EnumerableCount {
    param($InputObject)
    if ($null -eq $InputObject) { return 0 }
    try {
        $c = $InputObject.Count
        if ($null -ne $c) { return [int]$c }
    } catch { }
    $n = 0
    foreach ($item in $InputObject) { $n++ }
    return $n
}

function Get-NormalizedCsvHeader {
    param([string]$Header)
    if ([string]::IsNullOrWhiteSpace($Header)) { return $Header }
    $h = $Header.Trim().Trim([char]0xFEFF)
    $h = [regex]::Replace($h, '[\u21C5\u2191\u2193\u2195\u21A8\s]+$', '')
    return $h.Trim()
}

function Get-RemoteConnectNames {
    param($Record)
    $list = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @(
        [string]$Record.Target
        [string]$Record.PingIP
        [string]$Record.IPv4Address
        [string]$Record.DNSHostName
        [string]$Record.Name
        [string](Get-PropValue $Record 'CsvKeyValue')
    )) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        foreach ($part in @($n -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            if ($seen.ContainsKey($part)) { continue }
            $seen[$part] = $true
            $list.Add($part)
        }
    }
    return ,$list.ToArray()
}

function Add-InventoryTargetMapKey {
    param($Index, [string]$Key, $Record)
    if ([string]::IsNullOrWhiteSpace($Key) -or $null -eq $Record) { return }
    $k = $Key.Trim()
    if ($k.Contains(';')) {
        foreach ($part in @($k -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            Add-InventoryTargetMapKey $Index $part $Record
        }
        return
    }
    if (-not $Index.ContainsKey($k)) { $Index[$k] = $Record }
    if ($k -like '*.*') {
        $short = ($k -split '\.')[0]
        if ($short -and -not $Index.ContainsKey($short)) { $Index[$short] = $Record }
    }
}

function Register-InventoryTargetMap {
    param($Index, $Records)
    foreach ($rec in $Records) {
        foreach ($k in @(Get-RemoteConnectNames $rec)) {
            Add-InventoryTargetMapKey $Index $k $rec
        }
    }
}

function Resolve-WinRMRecord {
    param($Item, $TargetMap)
    if ($null -eq $Item -or $null -eq $TargetMap) { return $null }
    foreach ($k in @(
        [string](Get-PropValue $Item 'PSComputerName')
        [string](Get-PropValue $Item 'Name')
        [string](Get-PropValue $Item 'DNSHostName')
    )) {
        if ([string]::IsNullOrWhiteSpace($k)) { continue }
        if ($TargetMap.ContainsKey($k)) { return $TargetMap[$k] }
        if ($k -like '*.*') {
            $short = ($k -split '\.')[0]
            if ($TargetMap.ContainsKey($short)) { return $TargetMap[$short] }
        }
    }
    return $null
}

function Test-InventoryIncomplete {
    param($Record, [bool]$DoSoftware, [bool]$DoRoles, [bool]$DoHardware)
    $method = [string]$Record.InventoryMethod
    if ([string]::IsNullOrWhiteSpace($method) -or $method -eq 'Failed') { return $true }
    if ($DoSoftware -and -not $Record.AppCount) { return $true }
    if ($DoRoles -and -not $Record.RoleCount) { return $true }
    if ($DoHardware -and -not $Record.Manufacturer -and $null -eq $Record.RAMGB) { return $true }
    return $false
}

function Get-WinRMTargetNames {
    param($Records, [switch]$IpOnly)
    $names = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($rec in $Records) {
        $candidates = @()
        if ($IpOnly) {
            $candidates = @($rec.PingIP, $rec.IPv4Address)
        } else {
            $candidates = @($rec.Target)
        }
        foreach ($raw in $candidates) {
            if ([string]::IsNullOrWhiteSpace([string]$raw)) { continue }
            foreach ($t in @([string]$raw -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                if ($IpOnly -and $t -notmatch '^\d+\.\d+\.\d+\.\d+$') { continue }
                if ($seen.ContainsKey($t)) { continue }
                $seen[$t] = $true
                $names.Add($t)
            }
        }
    }
    return ,$names.ToArray()
}

function Write-WinRMErrorSummary {
    param($ErrorRecords, $CaughtMessage)

    $unique = New-Object System.Collections.Generic.List[string]
    if ($CaughtMessage) { $unique.Add(([string]$CaughtMessage -replace '\s+', ' ')) }
    foreach ($e in @($ErrorRecords)) {
        $msg = ''
        try { $msg = [string]$e.Exception.Message } catch { $msg = [string]$e }
        $msg = $msg -replace '\s+', ' '
        if ([string]::IsNullOrWhiteSpace($msg)) { continue }
        $exists = $false
        foreach ($u in $unique) { if ($u -ieq $msg) { $exists = $true; break } }
        if (-not $exists) { $unique.Add($msg) }
    }
    if ($unique.Count -eq 0) {
        Write-Warning 'WinRM returned no data. Check WinRM on the targets, firewall, or pass -Credential for the destination domain.'
        return
    }
    Write-Warning ("WinRM error(s) ({0}):" -f $unique.Count)
    foreach ($u in $unique) {
        Write-Warning ("  {0}" -f $u)
    }
}

function Start-RunProgress {
    param([int]$Stages = 8)
    $script:RunStart = Get-Date
    $script:StageStart = Get-Date
    $script:StageCount = [Math]::Max(1, $Stages)
    $script:StageIndex = 0
    $script:LastProgressWrite = [datetime]::MinValue
    Write-Host ''
    Write-Host ('Live progress: {0} stage(s). Watch the progress bar at the top of the window.' -f $script:StageCount) -ForegroundColor DarkCyan
    Write-Progress -Id 1 -Activity 'Server inventory' -Status 'Starting' -PercentComplete 0
}

function Write-RunStage {
    param(
        [string]$Name,
        [string]$Detail
    )
    $script:StageIndex++
    $script:StageStart = Get-Date
    $script:LastProgressWrite = [datetime]::MinValue
    $elapsed = (Get-Date) - $script:RunStart
    $pct = [int]((($script:StageIndex - 1) / $script:StageCount) * 100)
    if ($pct -gt 99) { $pct = 99 }
    Write-Host ''
    Write-Host ('[{0}/{1}] {2}' -f $script:StageIndex, $script:StageCount, $Name) -ForegroundColor Cyan
    if ($Detail) { Write-Host ('        {0}' -f $Detail) -ForegroundColor DarkGray }
    Write-Host ('        elapsed {0}' -f (Format-Duration $elapsed)) -ForegroundColor DarkGray
    Write-Progress -Id 1 -Activity ('Server inventory  elapsed {0}' -f (Format-Duration $elapsed)) -Status $Name -PercentComplete $pct
    Write-Progress -Id 2 -ParentId 1 -Activity $Name -Status 'Starting...' -PercentComplete 0
}

function Update-RunProgress {
    param(
        [string]$Stage,
        [int]$Current,
        [int]$Total,
        [string]$Item,
        [string]$Stats
    )
    if ($Total -lt 1) { $Total = 1 }
    if ($Current -lt 0) { $Current = 0 }
    if ($Current -gt $Total) { $Current = $Total }

    $pct = [int](($Current / $Total) * 100)
    $elapsed = (Get-Date) - $script:RunStart
    $stageElapsed = (Get-Date) - $script:StageStart
    $etaText = ''
    if ($Current -gt 0 -and $Current -lt $Total -and $stageElapsed.TotalSeconds -ge 1) {
        $rate = $Current / $stageElapsed.TotalSeconds
        if ($rate -gt 0) {
            $remain = [TimeSpan]::FromSeconds(($Total - $Current) / $rate)
            $etaText = '  ETA ' + (Format-Duration $remain)
        }
    }

    $overallPct = [int]((($script:StageIndex - 1) + ($pct / 100.0)) / $script:StageCount * 100)
    if ($overallPct -gt 99) { $overallPct = 99 }
    if ($overallPct -lt 0) { $overallPct = 0 }

    $itemText = if ($Item) { [string]$Item } else { '' }
    $statsText = if ($Stats) { ' | ' + $Stats } else { '' }
    $status = '{0}/{1} {2}{3}{4}' -f $Current, $Total, $itemText, $statsText, $etaText

    Write-Progress -Id 1 -Activity ('Server inventory  elapsed {0}' -f (Format-Duration $elapsed)) -Status $Stage -PercentComplete $overallPct
    Write-Progress -Id 2 -ParentId 1 -Activity $Stage -Status $status -PercentComplete $pct -CurrentOperation $itemText

    $now = Get-Date
    $emit = $false
    if ($Current -le 1 -or $Current -eq $Total) { $emit = $true }
    elseif ($Current % 5 -eq 0) { $emit = $true }
    elseif (($now - $script:LastProgressWrite).TotalSeconds -ge 2) { $emit = $true }

    if ($emit) {
        $script:LastProgressWrite = $now
        Write-Host ('        {0}/{1}  {2}{3}{4}' -f $Current, $Total, $itemText, $statsText, $etaText) -ForegroundColor DarkGray
    }
}

function Complete-RunStage {
    param(
        [string]$Name,
        [string]$Detail
    )
    $stageElapsed = [TimeSpan]::Zero
    if ($script:StageStart) { $stageElapsed = (Get-Date) - $script:StageStart }
    try { Write-Progress -Id 2 -Activity $Name -Completed } catch { }
    $msg = '        done in {0}' -f (Format-Duration $stageElapsed)
    if ($Detail) { $msg = "$msg  |  $Detail" }
    Write-Host $msg -ForegroundColor Green
}

function Stop-RunProgress {
    try { Write-Progress -Id 2 -Activity 'Stage' -Completed } catch { }
    try { Write-Progress -Id 1 -Activity 'Server inventory' -Completed } catch { }
}

function Get-ForestDomainNames {
    $list = New-Object System.Collections.Generic.List[string]
    $add = {
        param($n)
        if ([string]::IsNullOrWhiteSpace([string]$n)) { return }
        foreach ($existing in $list) {
            if ($existing -ieq $n) { return }
        }
        $list.Add([string]$n)
    }

    if ($env:USERDNSDOMAIN) { & $add $env:USERDNSDOMAIN }

    try {
        $forest = Get-ADForest -ErrorAction Stop
        foreach ($d in @($forest.Domains)) { & $add $d }
        if ($forest.Name) { & $add $forest.Name }
        if ($forest.RootDomain) { & $add $forest.RootDomain }
    } catch { }

    try {
        $netForest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
        foreach ($d in @($netForest.Domains)) { & $add $d.Name }
        if ($netForest.Name) { & $add $netForest.Name }
    } catch { }

    return @($list)
}

function Resolve-DomainControllerName {
    param(
        [string]$DomainName,
        [System.Management.Automation.PSCredential]$AdCredential
    )
    if ([string]::IsNullOrWhiteSpace($DomainName)) { return $null }

    try {
        $dc = Get-ADDomainController -Discover -DomainName $DomainName -ErrorAction Stop
        $hn = Get-PropValue $dc @('HostName', 'Name')
        if ($hn) { return [string]$hn }
    } catch { }

    try {
        $domParams = @{ Identity = $DomainName; ErrorAction = 'Stop' }
        if ($AdCredential) { $domParams['Credential'] = $AdCredential }
        $d = Get-ADDomain @domParams
        $pdc = Get-PropValue $d @('PDCEmulator', 'InfrastructureMaster', 'RIDMaster')
        if ($pdc) { return [string]$pdc }
    } catch { }

    try {
        $ctx = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $DomainName)
        $dom = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx)
        $dc = $dom.FindDomainController()
        if ($dc -and $dc.Name) { return [string]$dc.Name }
    } catch { }

    return $DomainName
}

function Select-DomainInteractive {
    param([string]$Current)

    if (Test-NonInteractiveHost) {
        throw 'No interactive console. Pass -Domain for a report, or use -CollectLocal to inventory this server (no domain needed).'
    }

    $domains = @(Get-ForestDomainNames)
    Write-Host ''
    Write-Host 'Select the domain to run against:' -ForegroundColor Cyan
    if ($domains.Count -eq 0) {
        $typed = Read-Host 'Enter the DNS domain name (e.g. contoso.com)'
        return $typed
    }

    for ($i = 0; $i -lt $domains.Count; $i++) {
        $mark = ''
        if ($Current -and ($domains[$i] -ieq $Current)) { $mark = '  [current logon]' }
        Write-Host ("  {0,2}. {1}{2}" -f ($i + 1), $domains[$i], $mark)
    }
    $otherN = $domains.Count + 1
    Write-Host ("  {0,2}. Enter another domain name" -f $otherN)

    $defaultHint = if ($Current) { $Current } elseif ($domains.Count -gt 0) { $domains[0] } else { '' }
    $raw = Read-Host "Enter number or domain DNS name [$defaultHint]"
    if ([string]::IsNullOrWhiteSpace($raw)) { return $defaultHint }

    $n = 0
    if ([int]::TryParse($raw, [ref]$n)) {
        if ($n -ge 1 -and $n -le $domains.Count) { return $domains[$n - 1] }
        if ($n -eq $otherN) {
            return (Read-Host 'Enter the DNS domain name')
        }
    }

    $hit = $domains | Where-Object { $_ -ieq $raw } | Select-Object -First 1
    if ($hit) { return $hit }
    return $raw.Trim()
}

function Get-RecommendedCsvKeyField {
    param($Headers)
    $headerList = New-Object System.Collections.ArrayList
    foreach ($h in $Headers) {
        if ($null -ne $h -and -not [string]::IsNullOrWhiteSpace([string]$h)) {
            [void]$headerList.Add([string]$h)
        }
    }
    $preferred = @(
        'DNSHostName', 'dNSHostName', 'FQDN', 'HostName',
        'Name', 'ComputerName', 'CN',
        'SamAccountName', 'sAMAccountName',
        'DistinguishedName', 'DN'
    )
    foreach ($p in $preferred) {
        foreach ($h in $headerList) {
            if ($h -ieq $p) { return $h }
        }
    }
    if ($headerList.Count -gt 0) { return [string]$headerList[0] }
    return 'Name'
}

function Select-CsvKeyFieldInteractive {
    param(
        $Headers,
        $Records,
        [string]$Default
    )

    $headerList = New-Object System.Collections.ArrayList
    foreach ($h in $Headers) {
        if ($null -ne $h -and -not [string]::IsNullOrWhiteSpace([string]$h)) {
            [void]$headerList.Add([string]$h)
        }
    }
    if ($headerList.Count -eq 0) {
        throw 'CSV has no header row to key on.'
    }
    if ([string]::IsNullOrWhiteSpace($Default)) {
        $Default = Get-RecommendedCsvKeyField -Headers $headerList
    }

    Write-Host ''
    Write-Host 'Select the CSV field to key on (identity for AD lookup and inventory):' -ForegroundColor Cyan
    for ($i = 0; $i -lt $headerList.Count; $i++) {
        $h = [string]$headerList[$i]
        $mark = ''
        if ($h -ieq $Default) { $mark = '  [recommended]' }
        $samples = New-Object System.Collections.ArrayList
        if ($null -ne $Records) {
            foreach ($rec in $Records) {
                $v = Get-RecordCsvValue -Record $rec -Header $h
                if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)) {
                    [void]$samples.Add([string]$v)
                }
                if ($samples.Count -ge 2) { break }
            }
        }
        $sampleText = ''
        if ($samples.Count -gt 0) { $sampleText = '  e.g. ' + ($samples -join ', ') }
        Write-Host ('  {0,2}. {1}{2}{3}' -f ($i + 1), $h, $mark, $sampleText)
    }

    $raw = Read-Host "Enter number or field name [$Default]"
    if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }

    $n = 0
    if ([int]::TryParse($raw, [ref]$n)) {
        if ($n -ge 1 -and $n -le $headerList.Count) { return [string]$headerList[$n - 1] }
    }

    foreach ($h in $headerList) {
        if ($h -ieq $raw) { return [string]$h }
    }

    throw "CSV field '$raw' was not found in the file. Choose one of: $($headerList -join ', ')"
}

function Resolve-AdComputerByKey {
    param(
        $Record,
        [string]$KeyKind,
        $ByDn,
        $BySam,
        $ByDns,
        $ByName
    )

    $key = [string](Get-PropValue $Record 'CsvKeyValue')
    if ([string]::IsNullOrWhiteSpace($key)) { return $null }

    switch ($KeyKind) {
        'DN' {
            if ($ByDn.ContainsKey($key)) { return $ByDn[$key] }
        }
        'DNS' {
            if ($ByDns.ContainsKey($key)) { return $ByDns[$key] }
            $short = ($key -split '\.')[0]
            if ($short -and $ByName.ContainsKey($short)) { return $ByName[$short] }
            if ($short -and $BySam.ContainsKey("$short$")) { return $BySam["$short$"] }
        }
        'SAM' {
            if ($BySam.ContainsKey($key)) { return $BySam[$key] }
            if ($BySam.ContainsKey("$key$")) { return $BySam["$key$"] }
            $trim = $key.TrimEnd('$')
            if ($trim -and $ByName.ContainsKey($trim)) { return $ByName[$trim] }
        }
        'IP' {
            if ($ByName.ContainsKey($key)) { return $ByName[$key] }
        }
        default {
            if ($ByName.ContainsKey($key)) { return $ByName[$key] }
            if ($BySam.ContainsKey($key)) { return $BySam[$key] }
            if ($BySam.ContainsKey("$key$")) { return $BySam["$key$"] }
            if ($ByDns.ContainsKey($key)) { return $ByDns[$key] }
            $short = ($key -split '\.')[0]
            if ($short -and $short -ne $key -and $ByName.ContainsKey($short)) { return $ByName[$short] }
        }
    }
    return $null
}

function Write-WorksheetFromObjects {
    param(
        $Worksheet,
        $Objects,
        [string[]]$Columns,
        [string[]]$DateColumns,
        [string]$ActivityName
    )

    if ($null -eq $Columns -or $Columns.Count -eq 0) {
        if ($Objects.Count -gt 0) {
            $Columns = @($Objects[0].PSObject.Properties.Name)
        } else {
            return
        }
    }

    for ($c = 0; $c -lt $Columns.Count; $c++) {
        $cell = $Worksheet.Cells.Item(1, $c + 1)
        $cell.Value = $Columns[$c]
        $cell.Style.Font.Bold = $true
    }

    $total = Get-EnumerableCount $Objects
    $row = 2
    $i = 0
    foreach ($obj in $Objects) {
        $i++
        if ($ActivityName -and ($i % 20 -eq 0 -or $i -eq $total -or $i -eq 1)) {
            Update-RunProgress -Stage $ActivityName -Current $i -Total $total -Item ('row {0}' -f $i)
        }
        for ($c = 0; $c -lt $Columns.Count; $c++) {
            $name = $Columns[$c]
            $val = Get-PropValue $obj $name
            if ($null -eq $val) { continue }
            if ($DateColumns -and ($DateColumns -contains $name)) {
                $val = Convert-ToDate $val
            }
            $Worksheet.Cells.Item($row, $c + 1).Value = $val
        }
        $row++
    }

    # Parent stage progress bar is completed by Complete-RunStage.

    if ($DateColumns) {
        for ($c = 0; $c -lt $Columns.Count; $c++) {
            if ($DateColumns -notcontains $Columns[$c]) { continue }
            for ($r = 2; $r -lt $row; $r++) {
                $Worksheet.Cells.Item($r, $c + 1).Style.Numberformat.Format = 'yyyy-mm-dd hh:mm'
            }
        }
    }

    $endCol = Convert-ToExcelColumn $Columns.Count
    $endRow = [Math]::Max(1, $row - 1)
    try {
        $Worksheet.Cells.Item(1, 1, 1, $Columns.Count).AutoFilter = $true
    } catch {
        try { $Worksheet.Cells["A1:${endCol}${endRow}"].AutoFilter = $true } catch { }
    }
    try { $Worksheet.View.FreezePanes(2, 1) } catch { }
}

# Remote inventory: hardware + Uninstall-hive software + Server Manager roles in one hop
$script:RemoteInventoryBlock = {
    param(
        [bool]$IncludeSys,
        [bool]$DoSoftware,
        [bool]$DoHardware,
        [bool]$DoRoles
    )

    function Get-CimOrWmi {
        param([string]$Class, [string]$Filter)
        $useCim = $null -ne (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)
        if ($useCim) {
            if ($Filter) { return Get-CimInstance -ClassName $Class -Filter $Filter -ErrorAction Stop }
            return Get-CimInstance -ClassName $Class -ErrorAction Stop
        }
        if ($Filter) { return Get-WmiObject -Class $Class -Filter $Filter -ErrorAction Stop }
        return Get-WmiObject -Class $Class -ErrorAction Stop
    }

    function Convert-WmiDateLocal {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return $null }
        if ($Value -is [datetime]) { return $Value }
        try { return [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$Value) } catch { return $null }
    }

    $marker = @{
        __Marker          = $true
        Name              = $env:COMPUTERNAME
        DNSHostName       = ''
        Domain            = ''
        AppCount          = 0
        Manufacturer      = ''
        Model             = ''
        SerialNumber      = ''
        BIOSVersion       = ''
        Processor         = ''
        Cores             = $null
        LogicalProcessors = $null
        RAMGB             = $null
        DiskC_SizeGB      = $null
        DiskC_FreeGB      = $null
        LastBootTime      = $null
        UptimeDays        = $null
        DomainRole        = ''
        LiveOS            = ''
        OSVersion         = ''
        OSArchitecture    = ''
        LiveIPs           = ''
        MACAddress        = ''
        InstalledRoles    = ''
        WindowsFeatures   = ''
        RoleCount         = $null
        FeatureCount      = $null
        HotfixCount       = $null
        Shares            = ''
        HardwareError     = ''
    }

    if ($DoHardware) {
        try {
            $cs = Get-CimOrWmi -Class 'Win32_ComputerSystem'
            if ($cs.Name) { $marker.Name = [string]$cs.Name }
            $marker.Manufacturer = [string]$cs.Manufacturer
            $marker.Model = [string]$cs.Model
            $csDomain = ''
            try { $csDomain = [string]$cs.Domain } catch { $csDomain = '' }
            $csDns = ''
            try { $csDns = [string]$cs.DNSHostName } catch { $csDns = '' }
            if ($csDomain) { $marker.Domain = $csDomain }
            if ($csDns -and $csDns -like '*.*') {
                $marker.DNSHostName = $csDns
            } elseif ($csDns -and $csDomain -and $csDomain -notmatch '^(WORKGROUP|)$') {
                $marker.DNSHostName = "$csDns.$csDomain"
            } elseif ($cs.Name -and $csDomain -and $csDomain -notmatch '^(WORKGROUP|)$') {
                $marker.DNSHostName = "$($cs.Name).$csDomain"
            }
            if ($cs.TotalPhysicalMemory) {
                $marker.RAMGB = [math]::Round(([double]$cs.TotalPhysicalMemory) / 1GB, 2)
            }
            $marker.LogicalProcessors = $cs.NumberOfLogicalProcessors
            $roles = @{
                0 = 'Standalone Workstation'
                1 = 'Member Workstation'
                2 = 'Standalone Server'
                3 = 'Member Server'
                4 = 'Backup Domain Controller'
                5 = 'Primary Domain Controller'
            }
            $dr = [int]$cs.DomainRole
            if ($roles.ContainsKey($dr)) { $marker.DomainRole = $roles[$dr] } else { $marker.DomainRole = [string]$dr }
        } catch {
            $marker.HardwareError = 'ComputerSystem: ' + ($_.Exception.Message -replace '\s+', ' ')
        }

        try {
            $os = Get-CimOrWmi -Class 'Win32_OperatingSystem'
            $marker.LiveOS = [string]$os.Caption
            $marker.OSVersion = [string]$os.Version
            $marker.OSArchitecture = [string]$os.OSArchitecture
            $boot = Convert-WmiDateLocal $os.LastBootUpTime
            $marker.LastBootTime = $boot
            if ($boot) {
                $marker.UptimeDays = [math]::Round(((Get-Date) - $boot).TotalDays, 1)
            }
        } catch { }

        try {
            $bios = Get-CimOrWmi -Class 'Win32_BIOS'
            $marker.SerialNumber = [string]$bios.SerialNumber
            $marker.BIOSVersion = [string]$bios.SMBIOSBIOSVersion
        } catch { }

        try {
            $cpu = @(Get-CimOrWmi -Class 'Win32_Processor') | Select-Object -First 1
            if ($cpu) {
                $marker.Processor = ([string]$cpu.Name).Trim()
                $marker.Cores = $cpu.NumberOfCores
            }
        } catch { }

        try {
            $disk = Get-CimOrWmi -Class 'Win32_LogicalDisk' -Filter "DeviceID='C:'"
            if ($disk -and $disk.Size) {
                $marker.DiskC_SizeGB = [math]::Round(([double]$disk.Size) / 1GB, 1)
                $marker.DiskC_FreeGB = [math]::Round(([double]$disk.FreeSpace) / 1GB, 1)
            }
        } catch { }

        try {
            $nics = @(Get-CimOrWmi -Class 'Win32_NetworkAdapterConfiguration' -Filter 'IPEnabled=TRUE')
            $ips = New-Object System.Collections.ArrayList
            $macs = New-Object System.Collections.ArrayList
            foreach ($nic in $nics) {
                if ($nic.MACAddress) { [void]$macs.Add([string]$nic.MACAddress) }
                foreach ($ip in @($nic.IPAddress)) {
                    if ($ip -match '^\d+\.\d+\.\d+\.\d+$') { [void]$ips.Add($ip) }
                }
            }
            $marker.LiveIPs = (@($ips) | Select-Object -Unique) -join '; '
            $marker.MACAddress = (@($macs) | Select-Object -Unique) -join '; '
        } catch { }

        try {
            $marker.HotfixCount = @(Get-HotFix -ErrorAction SilentlyContinue).Count
        } catch { }

        try {
            $shareObjs = @(Get-CimOrWmi -Class 'Win32_Share') | Where-Object { $_.Name -notmatch '\$$' }
            $marker.Shares = ($shareObjs | ForEach-Object { $_.Name }) -join '; '
        } catch { }
    }

    $apps = New-Object System.Collections.ArrayList
    if ($DoSoftware) {
        $paths = @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';             Arch = 'x64' },
            @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x86' }
        )
        foreach ($p in $paths) {
            if (-not (Test-Path $p.Path)) { continue }
            foreach ($k in (Get-ChildItem -Path $p.Path -ErrorAction SilentlyContinue)) {
                $v = $null
                try { $v = Get-ItemProperty -Path $k.PSPath -ErrorAction Stop } catch { continue }
                $dn = $null
                if ($v.PSObject.Properties['DisplayName']) { $dn = [string]$v.DisplayName }
                if ([string]::IsNullOrWhiteSpace($dn)) { continue }
                $sys = 0
                if ($v.PSObject.Properties['SystemComponent']) {
                    try { $sys = [int]$v.SystemComponent } catch { $sys = 0 }
                }
                if (-not $IncludeSys -and $sys -eq 1) { continue }
                $get = {
                    param($n)
                    if ($v.PSObject.Properties[$n]) { [string]$v.$n } else { '' }
                }
                [void]$apps.Add([PSCustomObject]@{
                    Kind            = 'Software'
                    DisplayName     = $dn.Trim()
                    DisplayVersion  = & $get 'DisplayVersion'
                    Publisher       = & $get 'Publisher'
                    InstallDate     = & $get 'InstallDate'
                    InstallLocation = & $get 'InstallLocation'
                    Architecture    = $p.Arch
                    KeyName         = $k.PSChildName
                })
            }
        }
        $marker.AppCount = $apps.Count
    }

    $roleRows = New-Object System.Collections.ArrayList
    if ($DoRoles) {
        function Get-RemoteProp {
            param($Object, [string]$Name)
            if ($null -eq $Object) { return '' }
            try {
                $p = $Object.PSObject.Properties[$Name]
                if ($p -and $null -ne $p.Value) { return [string]$p.Value }
            } catch { }
            return ''
        }

        try { Import-Module ServerManager -ErrorAction SilentlyContinue | Out-Null } catch { }

        $gotFeatures = $false
        try {
            if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
                $installed = @(Get-WindowsFeature -ErrorAction SilentlyContinue | Where-Object { $_.Installed })
                foreach ($f in $installed) {
                    $nm = Get-RemoteProp $f 'Name'
                    $dn = Get-RemoteProp $f 'DisplayName'
                    if (-not $nm -and -not $dn) { continue }
                    [void]$roleRows.Add([PSCustomObject]@{
                        Kind         = 'Role'
                        Name         = $nm
                        DisplayName  = $dn
                        FeatureType  = Get-RemoteProp $f 'FeatureType'
                        Parent       = Get-RemoteProp $f 'Parent'
                        Path         = Get-RemoteProp $f 'Path'
                        InstallState = Get-RemoteProp $f 'InstallState'
                    })
                }
                $gotFeatures = $true
            }
        } catch { }

        if (-not $gotFeatures -or $roleRows.Count -eq 0) {
            try {
                $sf = @(Get-CimOrWmi -Class 'Win32_ServerFeature')
                foreach ($f in $sf) {
                    $dn = Get-RemoteProp $f 'Name'
                    $id = Get-RemoteProp $f 'ID'
                    if (-not $dn -and -not $id) { continue }
                    [void]$roleRows.Add([PSCustomObject]@{
                        Kind         = 'Role'
                        Name         = $(if ($id) { $id } else { $dn })
                        DisplayName  = $dn
                        FeatureType  = 'ServerFeature'
                        Parent       = Get-RemoteProp $f 'ParentID'
                        Path         = ''
                        InstallState = 'Installed'
                    })
                }
            } catch { }
        }

        $roleNames = New-Object System.Collections.ArrayList
        $allNames = New-Object System.Collections.ArrayList
        foreach ($r in $roleRows) {
            $label = if ($r.Name) { [string]$r.Name } else { [string]$r.DisplayName }
            if ($label) { [void]$allNames.Add($label) }
            if ([string]$r.FeatureType -eq 'Role' -and $label) { [void]$roleNames.Add($label) }
        }
        if ($roleNames.Count -gt 0) {
            $marker.InstalledRoles = (@($roleNames) | Select-Object -Unique) -join '; '
            $marker.RoleCount = $roleNames.Count
        } else {
            $marker.InstalledRoles = (@($allNames) | Select-Object -Unique) -join '; '
            $marker.RoleCount = $roleRows.Count
        }
        $marker.WindowsFeatures = (@($allNames) | Select-Object -Unique) -join '; '
        $marker.FeatureCount = $roleRows.Count
    }

    [PSCustomObject]$marker
    $apps
    $roleRows
}

function Invoke-ParallelPing {
    param(
        $Records,
        [int]$TimeoutMs
    )

    $count = Get-EnumerableCount $Records
    Write-Host "Pinging $count computer(s) (timeout ${TimeoutMs}ms)..." -ForegroundColor Cyan
    $jobs = New-Object System.Collections.ArrayList
    $skipped = 0
    $launch = 0
    foreach ($rec in $Records) {
        $launch++
        $t = [string]$rec.Target
        if ([string]::IsNullOrWhiteSpace($t)) {
            $rec.Ping = 'NoTarget'
            $skipped++
            continue
        }
        $p = New-Object System.Net.NetworkInformation.Ping
        try {
            $task = $p.SendPingAsync($t, $TimeoutMs)
            [void]$jobs.Add([PSCustomObject]@{ Record = $rec; Task = $task; Ping = $p })
        } catch {
            $rec.Ping = 'Error'
            $rec.InventoryError = $_.Exception.Message
            $p.Dispose()
        }
        if ($launch % 25 -eq 0 -or $launch -eq $count) {
            Update-RunProgress -Stage 'Ping' -Current $launch -Total $count -Item $t -Stats 'sending ICMP'
        }
    }

    $pending = New-Object System.Collections.ArrayList
    foreach ($j in $jobs) { [void]$pending.Add($j) }
    $total = $pending.Count
    $done = 0
    $success = 0
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs + 8000)

    while ($pending.Count -gt 0) {
        $still = New-Object System.Collections.ArrayList
        foreach ($j in @($pending)) {
            $finished = $false
            try { $finished = [bool]$j.Task.IsCompleted } catch { $finished = $true }
            if (-not $finished) {
                [void]$still.Add($j)
                continue
            }
            try {
                if (-not $j.Task.IsCompleted) { [void]$j.Task.Wait(1) }
                if ($j.Task.IsFaulted) { throw $j.Task.Exception }
                $r = $j.Task.Result
                $status = Get-PropValue $r 'Status'
                if ($status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $j.Record.Ping = 'Success'
                    $addr = Get-PropValue $r 'Address'
                    if ($addr) { $j.Record.PingIP = $addr.ToString() }
                    $success++
                } elseif ($null -ne $status) {
                    $j.Record.Ping = [string]$status
                } else {
                    $j.Record.Ping = 'Error'
                    $j.Record.InventoryError = 'Ping completed with no Status'
                }
            } catch {
                $msg = $_.Exception.Message
                if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
                if ($_.Exception.InnerException -and $_.Exception.InnerException.InnerException) {
                    $msg = $_.Exception.InnerException.InnerException.Message
                }
                $j.Record.Ping = 'Error'
                $j.Record.InventoryError = $msg
            } finally {
                try { $j.Ping.Dispose() } catch { }
            }
            $done++
            $name = [string]$j.Record.Target
            if (-not $name) { $name = [string]$j.Record.Name }
            Update-RunProgress -Stage 'Ping' -Current $done -Total $total -Item $name -Stats ("up $success  pending $($still.Count)")
        }
        $pending = $still
        if ($pending.Count -gt 0) {
            if ((Get-Date) -gt $deadline) {
                foreach ($j in $pending) {
                    $j.Record.Ping = 'Error'
                    $j.Record.InventoryError = 'Ping wait timed out'
                    try { $j.Ping.Dispose() } catch { }
                    $done++
                }
                $pending.Clear()
                Update-RunProgress -Stage 'Ping' -Current $done -Total $total -Item 'timeout' -Stats ("up $success")
                break
            }
            Start-Sleep -Milliseconds 150
            Update-RunProgress -Stage 'Ping' -Current $done -Total $total -Item 'waiting for replies' -Stats ("up $success  pending $($pending.Count)")
        }
    }
    return @{ Done = $done; Success = $success; Skipped = $skipped }
}

function Enable-WinRMSkipCertificateErrors {
    if ($null -eq $script:WinRMSessionOption) {
        try {
            $script:WinRMSessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
        } catch {
            $script:WinRMSessionOption = $null
        }
    }

    if ($script:WinRMSessionOption) {
        try { $script:PreviousPSSessionOption = $PSSessionOption } catch { $script:PreviousPSSessionOption = $null }
        $PSSessionOption = $script:WinRMSessionOption
    }

    try {
        if (-not ([System.Management.Automation.PSTypeName]'ServerInventoryTrustAllCerts').Type) {
            Add-Type -TypeDefinition @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class ServerInventoryTrustAllCerts : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int problem) {
        return true;
    }
}
"@
        }
        [System.Net.ServicePointManager]::CertificatePolicy = New-Object ServerInventoryTrustAllCerts
    } catch { }

    try {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
            param($sender, $certificate, $chain, $sslPolicyErrors)
            return $true
        }
    } catch { }

    try {
        $tls12 = [System.Net.SecurityProtocolType]::Tls12
        $current = [System.Net.ServicePointManager]::SecurityProtocol
        if (($current -band $tls12) -ne $tls12) {
            [System.Net.ServicePointManager]::SecurityProtocol = $current -bor $tls12
        }
    } catch { }
}

function Import-WinRMInventoryRaw {
    param(
        $RawItems,
        $TargetMap,
        $SoftwareList,
        $RolesList,
        [bool]$DoSoftware,
        [bool]$DoRoles,
        [int]$AliveCount,
        [int]$AlreadyDone
    )

    $done = [int]$AlreadyDone
    foreach ($item in @($RawItems)) {
        $rec = Resolve-WinRMRecord -Item $item -TargetMap $TargetMap
        if ($null -eq $rec) { continue }
        $isMarker = $false
        $mp = $item.PSObject.Properties['__Marker']
        if ($mp -and $mp.Value) { $isMarker = $true }
        if ($isMarker) {
            $rec.InventoryMethod = 'WinRM'
            $rec.InventoryError = ''
            Apply-HardwareMarker -Record $rec -Item $item
            $done++
            $stats = "apps $($rec.AppCount)"
            if ($null -ne $rec.RoleCount) { $stats = "$stats  roles $($rec.RoleCount)" }
            Update-RunProgress -Stage 'WinRM inventory' -Current $done -Total $AliveCount -Item $rec.Name -Stats $stats
            continue
        }
        $kind = [string](Get-PropValue $item 'Kind')
        if ($DoRoles -and $kind -eq 'Role') {
            [void]$RolesList.Add([PSCustomObject]@{
                ComputerName    = $rec.Name
                DNSHostName     = $rec.DNSHostName
                IPAddress       = $rec.PingIP
                OperatingSystem = $rec.OperatingSystem
                Name            = Get-PropValue $item 'Name'
                DisplayName     = Get-PropValue $item 'DisplayName'
                FeatureType     = Get-PropValue $item 'FeatureType'
                Parent          = Get-PropValue $item 'Parent'
                Path            = Get-PropValue $item 'Path'
                InstallState    = Get-PropValue $item 'InstallState'
                Method          = 'WinRM'
            })
            continue
        }
        if ($DoSoftware -and (Get-PropValue $item 'DisplayName')) {
            [void]$SoftwareList.Add([PSCustomObject]@{
                ComputerName    = $rec.Name
                DNSHostName     = $rec.DNSHostName
                IPAddress       = $rec.PingIP
                OperatingSystem = $rec.OperatingSystem
                DisplayName     = Get-PropValue $item 'DisplayName'
                DisplayVersion  = Get-PropValue $item 'DisplayVersion'
                Publisher       = Get-PropValue $item 'Publisher'
                InstallDate     = Get-PropValue $item 'InstallDate'
                InstallLocation = Get-PropValue $item 'InstallLocation'
                Architecture    = Get-PropValue $item 'Architecture'
                KeyName         = Get-PropValue $item 'KeyName'
                Method          = 'WinRM'
            })
        }
    }
    return $done
}

function Set-WinRMInventoryErrors {
    param($ErrorRecords, $TargetMap)

    if (-not $ErrorRecords) { return }
    foreach ($e in @($ErrorRecords)) {
        $t = $null
        if ($e.TargetObject) { $t = [string]$e.TargetObject }
        if (-not $t -and $e.OriginInfo) { $t = [string]$e.OriginInfo.PSComputerName }
        $rec = $null
        if ($t -and $TargetMap.ContainsKey($t)) { $rec = $TargetMap[$t] }
        elseif ($t) {
            $rec = Resolve-WinRMRecord -Item ([pscustomobject]@{ PSComputerName = $t }) -TargetMap $TargetMap
        }
        if ($rec -and -not $rec.InventoryMethod) {
            $rec.InventoryError = 'WinRM: ' + ($e.Exception.Message -replace '\s+', ' ')
        }
    }
}

function Invoke-WinRMInventoryPass {
    param(
        $Records,
        $TargetMap,
        $SoftwareList,
        $RolesList,
        [bool]$DoSoftware,
        [bool]$DoHardware,
        [bool]$DoRoles,
        [int]$AliveCount,
        [int]$AlreadyDone,
        [switch]$UseSSL,
        [switch]$IpOnly
    )

    $names = @(Get-WinRMTargetNames -Records $Records -IpOnly:$IpOnly)
    if ($names.Count -eq 0) { return @{ Done = $AlreadyDone; Caught = $null } }

    $icParams = @{
        ComputerName  = $names
        ScriptBlock   = $script:RemoteInventoryBlock
        ArgumentList  = @([bool]$IncludeSystemComponents, [bool]$DoSoftware, [bool]$DoHardware, [bool]$DoRoles)
        ThrottleLimit = $ThrottleLimit
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'wsmanErrors'
    }
    if ($Credential) { $icParams['Credential'] = $Credential }
    if ($script:WinRMSessionOption) { $icParams['SessionOption'] = $script:WinRMSessionOption }
    if ($UseSSL) { $icParams['UseSSL'] = $true }
    if ($IpOnly) { $icParams['Authentication'] = 'Negotiate' }

    $wsmanErrors = $null
    $raw = @()
    $caught = $null
    try { $raw = @(Invoke-Command @icParams) } catch { $caught = $_.Exception.Message; $raw = @() }
    $done = Import-WinRMInventoryRaw -RawItems $raw -TargetMap $TargetMap -SoftwareList $SoftwareList -RolesList $RolesList -DoSoftware $DoSoftware -DoRoles $DoRoles -AliveCount $AliveCount -AlreadyDone $AlreadyDone
    Set-WinRMInventoryErrors -ErrorRecords $wsmanErrors -TargetMap $TargetMap
    return @{ Done = $done; Caught = $caught; Errors = $wsmanErrors }
}

function Invoke-WmiHardwareFallback {
    param($Record, $Credential)

    $wmi = $null
    $cs = $null
    $lastMsg = ''
    foreach ($t in @(Get-RemoteConnectNames $Record)) {
        $tryWmi = @{ ComputerName = $t; ErrorAction = 'Stop' }
        if ($Credential) { $tryWmi['Credential'] = $Credential }
        try {
            $cs = Get-WmiObject -Class Win32_ComputerSystem @tryWmi
            $wmi = $tryWmi
            break
        } catch {
            $lastMsg = $_.Exception.Message -replace '\s+', ' '
        }
    }
    if ($null -eq $cs -or $null -eq $wmi) {
        $prev = [string]$Record.InventoryError
        $msg = 'WMI: ' + $(if ($lastMsg) { $lastMsg } else { 'no reachable name' })
        $Record.InventoryError = if ($prev) { "$prev | $msg" } else { $msg }
        return $false
    }

    $Record.Manufacturer = [string]$cs.Manufacturer
    $Record.Model = [string]$cs.Model
    if ($cs.TotalPhysicalMemory) {
        $Record.RAMGB = [math]::Round(([double]$cs.TotalPhysicalMemory) / 1GB, 2)
    }
    $Record.LogicalProcessors = $cs.NumberOfLogicalProcessors
    $roles = @{
        0 = 'Standalone Workstation'; 1 = 'Member Workstation'
        2 = 'Standalone Server'; 3 = 'Member Server'
        4 = 'Backup Domain Controller'; 5 = 'Primary Domain Controller'
    }
    $dr = [int]$cs.DomainRole
    if ($roles.ContainsKey($dr)) { $Record.DomainRole = $roles[$dr] }

    try {
        $os = Get-WmiObject -Class Win32_OperatingSystem @wmi
        if ($os.Caption -and [string]::IsNullOrWhiteSpace([string]$Record.OperatingSystem)) {
            $Record.OperatingSystem = [string]$os.Caption
        }
        $Record.OSArchitecture = [string]$os.OSArchitecture
        if ($os.Version) { $Record.OSVersion = [string]$os.Version }
        try {
            $boot = [System.Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)
            $Record.LastBootTime = $boot
            $Record.UptimeDays = [math]::Round(((Get-Date) - $boot).TotalDays, 1)
        } catch { }
    } catch { }

    try {
        $bios = Get-WmiObject -Class Win32_BIOS @wmi
        $Record.SerialNumber = [string]$bios.SerialNumber
        $Record.BIOSVersion = [string]$bios.SMBIOSBIOSVersion
    } catch { }

    try {
        $cpu = @(Get-WmiObject -Class Win32_Processor @wmi) | Select-Object -First 1
        if ($cpu) {
            $Record.Processor = ([string]$cpu.Name).Trim()
            $Record.Cores = $cpu.NumberOfCores
        }
    } catch { }

    try {
        $disk = Get-WmiObject -Class Win32_LogicalDisk -Filter "DeviceID='C:'" @wmi
        if ($disk -and $disk.Size) {
            $Record.DiskC_SizeGB = [math]::Round(([double]$disk.Size) / 1GB, 1)
            $Record.DiskC_FreeGB = [math]::Round(([double]$disk.FreeSpace) / 1GB, 1)
        }
    } catch { }

    return $true
}

function Invoke-WmiRolesFallback {
    param($Record, $Credential, $Results)

    $feats = $null
    foreach ($t in @(Get-RemoteConnectNames $Record)) {
        $wmi = @{ ComputerName = $t; ErrorAction = 'Stop' }
        if ($Credential) { $wmi['Credential'] = $Credential }
        try {
            $feats = @(Get-WmiObject -Class Win32_ServerFeature @wmi)
            break
        } catch {
            $feats = $null
        }
    }
    if ($null -eq $feats) { return $false }

    $allNames = New-Object System.Collections.ArrayList
    foreach ($f in $feats) {
        $dn = [string]$f.Name
        $id = $null
        try { $id = [string]$f.ID } catch { $id = '' }
        if ([string]::IsNullOrWhiteSpace($dn) -and [string]::IsNullOrWhiteSpace($id)) { continue }
        $parent = ''
        try { $parent = [string]$f.ParentID } catch { $parent = '' }
        [void]$Results.Add([PSCustomObject]@{
            ComputerName    = $Record.Name
            DNSHostName     = $Record.DNSHostName
            IPAddress       = $Record.PingIP
            OperatingSystem = $Record.OperatingSystem
            Name            = $(if ($id) { $id } else { $dn })
            DisplayName     = $dn
            FeatureType     = 'ServerFeature'
            Parent          = $parent
            Path            = ''
            InstallState    = 'Installed'
            Method          = 'WMI'
        })
        $label = if ($dn) { $dn } else { $id }
        if ($label) { [void]$allNames.Add($label) }
    }

    $joined = (@($allNames) | Select-Object -Unique) -join '; '
    if ($joined) {
        $Record.InstalledRoles = $joined
        $Record.WindowsFeatures = $joined
    }
    $Record.RoleCount = $allNames.Count
    $Record.FeatureCount = $allNames.Count
    return $true
}

function Invoke-RemoteRegistrySoftware {
    param($Record, [bool]$IncludeSys, $Results)

    $regViews = @(
        @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';             Arch = 'x64' },
        @{ Sub = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x86' }
    )
    $lastMsg = ''
    foreach ($t in @(Get-RemoteConnectNames $Record)) {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $t)
            $count = 0
            foreach ($view in $regViews) {
                $uk = $base.OpenSubKey($view.Sub)
                if (-not $uk) { continue }
                try {
                    foreach ($name in $uk.GetSubKeyNames()) {
                        $ak = $uk.OpenSubKey($name)
                        if (-not $ak) { continue }
                        try {
                            $dn = [string]$ak.GetValue('DisplayName')
                            if ([string]::IsNullOrWhiteSpace($dn)) { continue }
                            $sys = $ak.GetValue('SystemComponent')
                            if (-not $IncludeSys -and $null -ne $sys -and [int]$sys -eq 1) { continue }
                            [void]$Results.Add([PSCustomObject]@{
                                ComputerName    = $Record.Name
                                DNSHostName     = $Record.DNSHostName
                                IPAddress       = $Record.PingIP
                                OperatingSystem = $Record.OperatingSystem
                                DisplayName     = $dn.Trim()
                                DisplayVersion  = [string]$ak.GetValue('DisplayVersion')
                                Publisher       = [string]$ak.GetValue('Publisher')
                                InstallDate     = [string]$ak.GetValue('InstallDate')
                                InstallLocation = [string]$ak.GetValue('InstallLocation')
                                Architecture    = $view.Arch
                                KeyName         = $name
                                Method          = 'RemoteRegistry'
                            })
                            $count++
                        } finally { $ak.Close() }
                    }
                } finally { $uk.Close() }
            }
            $Record.InventoryMethod = if ($Record.InventoryMethod) { "$($Record.InventoryMethod)+RemoteRegistry" } else { 'RemoteRegistry' }
            $Record.AppCount = $count
            return $true
        } catch {
            $lastMsg = $_.Exception.Message -replace '\s+', ' '
        } finally {
            if ($base) { $base.Close() }
        }
    }
    $prev = [string]$Record.InventoryError
    $msg = 'RPC: ' + $(if ($lastMsg) { $lastMsg } else { 'no reachable name' })
    $Record.InventoryError = if ($prev) { "$prev | $msg" } else { $msg }
    return $false
}

function Apply-HardwareMarker {
    param($Record, $Item)

    $map = @{
        Manufacturer      = 'Manufacturer'
        Model             = 'Model'
        SerialNumber      = 'SerialNumber'
        BIOSVersion       = 'BIOSVersion'
        Processor         = 'Processor'
        Cores             = 'Cores'
        LogicalProcessors = 'LogicalProcessors'
        RAMGB             = 'RAMGB'
        DiskC_SizeGB      = 'DiskC_SizeGB'
        DiskC_FreeGB      = 'DiskC_FreeGB'
        LastBootTime      = 'LastBootTime'
        UptimeDays        = 'UptimeDays'
        DomainRole        = 'DomainRole'
        OSArchitecture    = 'OSArchitecture'
        LiveIPs           = 'LiveIPs'
        MACAddress        = 'MACAddress'
        InstalledRoles    = 'InstalledRoles'
        WindowsFeatures   = 'WindowsFeatures'
        HotfixCount       = 'HotfixCount'
        Shares            = 'Shares'
    }
    foreach ($k in $map.Keys) {
        $val = Get-PropValue $Item $k
        if ($null -ne $val -and $val -ne '') { $Record.($map[$k]) = $val }
    }
    $liveOs = Get-PropValue $Item 'LiveOS'
    if ($liveOs) { Merge-RecordProperty $Record 'OperatingSystem' $liveOs }
    $osVer = Get-PropValue $Item 'OSVersion'
    if ($osVer) { Merge-RecordProperty $Record 'OSVersion' $osVer }
    $appCount = Get-PropValue $Item 'AppCount'
    if ($null -ne $appCount) { $Record.AppCount = [int]$appCount }
    $roleCount = Get-PropValue $Item 'RoleCount'
    if ($null -ne $roleCount) { $Record.RoleCount = [int]$roleCount }
    $featureCount = Get-PropValue $Item 'FeatureCount'
    if ($null -ne $featureCount) { $Record.FeatureCount = [int]$featureCount }
    $hwErr = Get-PropValue $Item 'HardwareError'
    if ($hwErr) {
        $prev = [string]$Record.InventoryError
        $Record.InventoryError = if ($prev) { "$prev | $hwErr" } else { [string]$hwErr }
    }
}

function Test-InventorySucceeded {
    param($Record)
    $m = [string](Get-PropValue $Record 'InventoryMethod')
    if ([string]::IsNullOrWhiteSpace($m)) { return $false }
    if ($m -eq 'Failed') { return $false }
    return $true
}

function ConvertFrom-JsonToken {
    param($Token)
    if ($null -eq $Token) { return $null }
    if ($Token -is [System.Collections.IDictionary]) {
        $o = New-Object PSObject
        foreach ($k in @($Token.Keys)) {
            Add-Member -InputObject $o -NotePropertyName ([string]$k) -NotePropertyValue (ConvertFrom-JsonToken $Token[$k]) -Force
        }
        return $o
    }
    if ($Token -is [System.Collections.IEnumerable] -and $Token -isnot [string]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($item in $Token) { [void]$list.Add((ConvertFrom-JsonToken $item)) }
        return @($list.ToArray())
    }
    return $Token
}

function ConvertFrom-Utf8JsonFile {
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $ser.RecursionLimit = 100
        $raw = $ser.DeserializeObject($text)
        return (ConvertFrom-JsonToken $raw)
    } catch {
        return ($text | ConvertFrom-Json)
    }
}

function Test-JsonChildArrayName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return ($Name -eq 'software' -or $Name -eq 'roles')
}

function Test-JsonArrayName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return @('software', 'roles', 'computers', 'status') -contains $Name
}

function Remove-JsonChildHostFields {
    param($Plain)
    if ($null -eq $Plain) { return $null }
    if ($Plain -isnot [System.Collections.IDictionary]) { return $Plain }
    $drop = @(
        'ComputerName', 'Computer', 'DNSHostName', 'IPAddress',
        'OperatingSystem', 'PSComputerName', 'Target'
    )
    $keysToDrop = @($Plain.Keys | Where-Object { $drop -contains [string]$_ })
    foreach ($k in $keysToDrop) { $null = $Plain.Remove($k) }
    return $Plain
}

function Convert-JsonChildCollection {
    param($Plain)
    $list = New-Object System.Collections.ArrayList
    if ($null -ne $Plain) {
        if ($Plain -is [System.Collections.IDictionary]) {
            [void]$list.Add((Remove-JsonChildHostFields $Plain))
        } elseif ($Plain -is [System.Collections.IEnumerable] -and $Plain -isnot [string]) {
            foreach ($item in $Plain) {
                [void]$list.Add((Remove-JsonChildHostFields $item))
            }
        } else {
            [void]$list.Add((Remove-JsonChildHostFields $Plain))
        }
    }
    Write-Output -NoEnumerate $list
    return
}

function Convert-ToPlainNamedValue {
    param([string]$Name, $Value)
    $plain = Convert-ToPlainObject $Value
    if (Test-JsonChildArrayName $Name) {
        $children = Convert-JsonChildCollection $plain
        Write-Output -NoEnumerate $children
        return
    }
    if (Test-JsonArrayName $Name) {
        $list = New-Object System.Collections.ArrayList
        if ($null -ne $plain) {
            if ($plain -is [System.Collections.IDictionary]) {
                [void]$list.Add($plain)
            } elseif ($plain -is [System.Collections.IEnumerable] -and $plain -isnot [string]) {
                foreach ($item in $plain) { [void]$list.Add($item) }
            } else {
                [void]$list.Add($plain)
            }
        }
        Write-Output -NoEnumerate $list
        return
    }
    return $plain
}

function Convert-ToPlainObject {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [string] -or $InputObject -is [bool] -or $InputObject -is [char]) {
        return $InputObject
    }
    if ($InputObject -is [byte] -or $InputObject -is [int16] -or $InputObject -is [uint16] -or
        $InputObject -is [int] -or $InputObject -is [uint32] -or $InputObject -is [int64] -or
        $InputObject -is [uint64] -or $InputObject -is [double] -or $InputObject -is [decimal] -or
        $InputObject -is [single]) {
        return $InputObject
    }
    if ($InputObject -is [datetime]) {
        return (Format-JsonDate $InputObject)
    }
    if ($InputObject -is [enum]) { return [string]$InputObject }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in $InputObject.Keys) {
            $name = [string]$k
            $h[$name] = Convert-ToPlainNamedValue -Name $name -Value $InputObject[$k]
        }
        return $h
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($item in $InputObject) {
            [void]$list.Add((Convert-ToPlainObject $item))
        }
        # Empty enumerables unroll to $null on return; keep a real JSON array.
        Write-Output -NoEnumerate $list
        return
    }
    $h = @{}
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -like '_*') { continue }
        if ($p.MemberType -ne 'NoteProperty' -and $p.MemberType -ne 'Property') { continue }
        try { $h[$p.Name] = Convert-ToPlainNamedValue -Name $p.Name -Value $p.Value } catch { }
    }
    return $h
}

function Format-JsonString {
    param([string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { return $Json }
    $indent = 0
    $sb = New-Object System.Text.StringBuilder
    $inString = $false
    $escaped = $false
    foreach ($ch in $Json.ToCharArray()) {
        if ($inString) {
            [void]$sb.Append($ch)
            if ($escaped) { $escaped = $false }
            elseif ($ch -eq '\') { $escaped = $true }
            elseif ($ch -eq '"') { $inString = $false }
            continue
        }
        switch ($ch) {
            '"' { $inString = $true; [void]$sb.Append($ch) }
            '{' {
                [void]$sb.Append($ch)
                $indent++
                [void]$sb.AppendLine()
                [void]$sb.Append(('  ' * $indent))
            }
            '[' {
                [void]$sb.Append($ch)
                $indent++
                [void]$sb.AppendLine()
                [void]$sb.Append(('  ' * $indent))
            }
            '}' {
                $indent--
                [void]$sb.AppendLine()
                [void]$sb.Append(('  ' * $indent))
                [void]$sb.Append($ch)
            }
            ']' {
                $indent--
                [void]$sb.AppendLine()
                [void]$sb.Append(('  ' * $indent))
                [void]$sb.Append($ch)
            }
            ',' {
                [void]$sb.Append($ch)
                [void]$sb.AppendLine()
                [void]$sb.Append(('  ' * $indent))
            }
            ':' { [void]$sb.Append(': ') }
            default {
                if ($ch -notmatch '\s') { [void]$sb.Append($ch) }
            }
        }
    }
    return $sb.ToString()
}

function Convert-PlainToCompactJson {
    param($Plain)
    if ($null -eq $Plain) { return 'null' }
    if ($Plain -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $Plain.ToCharArray()) {
            switch ($ch) {
                '"' { [void]$sb.Append('\"') }
                '\' { [void]$sb.Append('\\') }
                "`b" { [void]$sb.Append('\b') }
                "`f" { [void]$sb.Append('\f') }
                "`n" { [void]$sb.Append('\n') }
                "`r" { [void]$sb.Append('\r') }
                "`t" { [void]$sb.Append('\t') }
                default {
                    $code = [int]$ch
                    if ($code -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
                    else { [void]$sb.Append($ch) }
                }
            }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    if ($Plain -is [bool]) {
        if ($Plain) { return 'true' } else { return 'false' }
    }
    if ($Plain -is [byte] -or $Plain -is [int16] -or $Plain -is [uint16] -or
        $Plain -is [int] -or $Plain -is [uint32] -or $Plain -is [int64] -or
        $Plain -is [uint64] -or $Plain -is [double] -or $Plain -is [decimal] -or
        $Plain -is [single]) {
        return ([string]$Plain)
    }
    if ($Plain -is [System.Collections.IDictionary]) {
        $parts = New-Object System.Collections.ArrayList
        foreach ($k in $Plain.Keys) {
            $keyJson = Convert-PlainToCompactJson ([string]$k)
            $valJson = Convert-PlainToCompactJson $Plain[$k]
            [void]$parts.Add($keyJson + ':' + $valJson)
        }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Plain -is [System.Collections.IEnumerable]) {
        $parts = New-Object System.Collections.ArrayList
        foreach ($item in $Plain) {
            [void]$parts.Add((Convert-PlainToCompactJson $item))
        }
        return '[' + ($parts -join ',') + ']'
    }
    return (Convert-PlainToCompactJson ([string]$Plain))
}

function ConvertTo-Utf8Json {
    param($InputObject)
    $plain = Convert-ToPlainObject $InputObject
    $json = $null
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $ser.RecursionLimit = 100
        $json = $ser.Serialize($plain)
    } catch {
        $json = Convert-PlainToCompactJson $plain
    }
    return (Format-JsonString $json)
}

function Write-Utf8File {
    param([string]$Path, [string]$Content)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Get-LocalInventoryCollectedTime {
    param($Snapshot)
    $raw = Get-PropValue $Snapshot @('collected', 'Collected', 'collectedUtc', 'CollectedUtc', 'collectedLocal', 'CollectedLocal')
    $computer = Get-PropValue $Snapshot @('computer', 'Computer')
    if ($null -eq $raw) { $raw = Get-PropValue $computer @('Collected', 'collected', 'CollectedUtc', 'collectedUtc') }
    return Convert-ToDate $raw
}

function Convert-LocalInventoryItems {
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [string]) { return @() }
    return @($Value)
}

function Import-LocalInventorySnapshots {
    param(
        [string]$Path,
        [int]$MaxAgeDays
    )

    $files = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $files.Add((Resolve-Path -LiteralPath $Path).Path)
    } elseif (Test-Path -LiteralPath $Path -PathType Container) {
        Get-ChildItem -LiteralPath $Path -Filter '*.json' -File -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object { $files.Add($_.FullName) }
    } else {
        throw "Local inventory path not found: $Path"
    }

    $cutoff = $null
    if ($MaxAgeDays -gt 0) {
        $cutoff = (Get-Date).AddDays(-$MaxAgeDays)
    }
    $warnAge = (Get-Date).AddDays(-14)
    $list = New-Object System.Collections.Generic.List[object]
    $skippedKind = 0
    $skippedAge = 0
    $failed = 0
    $idx = 0
    $total = $files.Count
    foreach ($file in $files) {
        $idx++
        if ($idx % 10 -eq 0 -or $idx -eq $total -or $idx -eq 1) {
            Update-RunProgress -Stage 'Local JSON inventory' -Current $idx -Total ([Math]::Max(1, $total)) -Item (Split-Path -Leaf $file)
        }
        $obj = $null
        try { $obj = ConvertFrom-Utf8JsonFile -Path $file } catch { $failed++; continue }
        if ($null -eq $obj) { $failed++; continue }
        $kind = [string](Get-PropValue $obj @('kind', 'Kind'))
        if ($kind -and $kind -ne 'LocalServerInventory') {
            $skippedKind++
            continue
        }
        $computer = Get-PropValue $obj @('computer', 'Computer')
        if ($null -eq $computer) { $failed++; continue }
        $when = Get-LocalInventoryCollectedTime $obj
        if ($cutoff -and $when -and $when -lt $cutoff) {
            $skippedAge++
            continue
        }
        if ($when -and $when -lt $warnAge) {
            Write-Warning ("Local inventory for {0} is older than 14 days ({1}): {2}" -f (Get-PropValue $computer 'Name'), $when, $file)
        }
        Add-Member -InputObject $obj -NotePropertyName 'SourceFile' -NotePropertyValue $file -Force
        $list.Add($obj)
    }
    return @{
        Snapshots   = $list
        FileCount   = $files.Count
        SkippedKind = $skippedKind
        SkippedAge  = $skippedAge
        Failed      = $failed
    }
}

function Add-LocalInventoryIndexKey {
    param($Index, [string]$Key, $Snapshot)
    if ([string]::IsNullOrWhiteSpace($Key)) { return }
    $k = $Key.Trim()
    if ([string]::IsNullOrWhiteSpace($k)) { return }
    if ($Index.ContainsKey($k)) {
        $existingWhen = Get-LocalInventoryCollectedTime $Index[$k]
        $newWhen = Get-LocalInventoryCollectedTime $Snapshot
        if ($newWhen -and (-not $existingWhen -or $newWhen -gt $existingWhen)) {
            $Index[$k] = $Snapshot
        }
        return
    }
    $Index[$k] = $Snapshot
}

function Build-LocalInventoryIndex {
    param($Snapshots)
    $index = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($snap in $Snapshots) {
        $computer = Get-PropValue $snap @('computer', 'Computer')
        $name = [string](Get-PropValue $computer @('Name', 'ComputerName'))
        $dns = [string](Get-PropValue $computer @('DNSHostName', 'dNSHostName'))
        Add-LocalInventoryIndexKey $index $name $snap
        Add-LocalInventoryIndexKey $index $dns $snap
        if ($dns -like '*.*') {
            Add-LocalInventoryIndexKey $index (($dns -split '\.')[0]) $snap
        }
        $ips = [string](Get-PropValue $computer @('LiveIPs', 'IPAddress'))
        if ($ips) {
            foreach ($ip in @($ips -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                Add-LocalInventoryIndexKey $index $ip $snap
            }
        }
    }
    return $index
}

function Resolve-LocalInventorySnapshot {
    param($Record, $Index)
    $candidates = @(
        [string]$Record.DNSHostName
        [string]$Record.Target
        [string]$Record.Name
        [string]$Record.SamAccountName
        [string](Get-PropValue $Record 'CsvKeyValue')
        [string]$Record.PingIP
        [string]$Record.IPv4Address
    )
    foreach ($c in $candidates) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $trim = $c.Trim().TrimEnd('$')
        if ($Index.ContainsKey($trim)) { return $Index[$trim] }
        if ($trim -like '*.*' ) {
            $short = ($trim -split '\.')[0]
            if ($Index.ContainsKey($short)) { return $Index[$short] }
        }
    }
    return $null
}

function Apply-LocalInventorySnapshot {
    param(
        $Record,
        $Snapshot,
        $SoftwareList,
        $RolesList,
        [bool]$DoSoftware,
        [bool]$DoHardware,
        [bool]$DoRoles
    )

    $computer = Get-PropValue $Snapshot @('computer', 'Computer')
    if ($null -eq $computer) { return $false }

    if ($DoHardware) {
        Apply-HardwareMarker -Record $Record -Item $computer
        $err = Get-PropValue $computer 'InventoryError'
        if ($err) {
            $prev = [string]$Record.InventoryError
            $Record.InventoryError = if ($prev) { "$prev | $err" } else { [string]$err }
        }
    }

    $Record.InventoryMethod = 'Local'
    $Record.LocalInventoryCollected = Get-LocalInventoryCollectedTime $Snapshot
    $Record.LocalInventoryFile = [string](Get-PropValue $Snapshot 'SourceFile')

    $name = [string](Get-PropValue $computer 'Name')
    $dns = [string](Get-PropValue $computer 'DNSHostName')
    $os = [string](Get-PropValue $computer 'OperatingSystem')
    $ip = [string](Get-PropValue $computer @('LiveIPs', 'IPAddress'))
    if ($ip -and $ip.Contains(';')) { $ip = ($ip -split ';' | Select-Object -First 1).Trim() }
    if ([string]::IsNullOrWhiteSpace($Record.Name) -and $name) { $Record.Name = $name }
    if ([string]::IsNullOrWhiteSpace($Record.DNSHostName) -and $dns) { $Record.DNSHostName = $dns }

    $collected = Format-JsonDate $Record.LocalInventoryCollected

    $swSource = Get-PropValue $computer @('software', 'Software')
    if ($null -eq $swSource) { $swSource = Get-PropValue $Snapshot @('software', 'Software') }
    $roleSource = Get-PropValue $computer @('roles', 'Roles')
    if ($null -eq $roleSource) { $roleSource = Get-PropValue $Snapshot @('roles', 'Roles') }

    if ($DoSoftware) {
        foreach ($item in (Convert-LocalInventoryItems $swSource)) {
            [void]$SoftwareList.Add([PSCustomObject]@{
                ComputerName    = $(if ($Record.Name) { $Record.Name } else { Get-PropValue $item 'ComputerName' })
                DNSHostName     = $(if ($Record.DNSHostName) { $Record.DNSHostName } else { Get-PropValue $item 'DNSHostName' })
                IPAddress       = $(if ($Record.PingIP) { $Record.PingIP } elseif ($ip) { $ip } else { Get-PropValue $item 'IPAddress' })
                OperatingSystem = $(if ($Record.OperatingSystem) { $Record.OperatingSystem } elseif ($os) { $os } else { Get-PropValue $item 'OperatingSystem' })
                DisplayName     = Get-PropValue $item 'DisplayName'
                DisplayVersion  = Get-PropValue $item 'DisplayVersion'
                Publisher       = Get-PropValue $item 'Publisher'
                InstallDate     = Get-PropValue $item 'InstallDate'
                InstallLocation = Get-PropValue $item 'InstallLocation'
                Architecture    = Get-PropValue $item 'Architecture'
                KeyName         = Get-PropValue $item 'KeyName'
                Method          = 'Local'
                CollectedUtc    = $(if (Get-PropValue $item 'CollectedUtc') { Get-PropValue $item 'CollectedUtc' } else { $collected })
            })
        }
    }

    if ($DoRoles) {
        foreach ($item in (Convert-LocalInventoryItems $roleSource)) {
            [void]$RolesList.Add([PSCustomObject]@{
                ComputerName    = $(if ($Record.Name) { $Record.Name } else { Get-PropValue $item 'ComputerName' })
                DNSHostName     = $(if ($Record.DNSHostName) { $Record.DNSHostName } else { Get-PropValue $item 'DNSHostName' })
                IPAddress       = $(if ($Record.PingIP) { $Record.PingIP } elseif ($ip) { $ip } else { Get-PropValue $item 'IPAddress' })
                OperatingSystem = $(if ($Record.OperatingSystem) { $Record.OperatingSystem } elseif ($os) { $os } else { Get-PropValue $item 'OperatingSystem' })
                Name            = Get-PropValue $item 'Name'
                DisplayName     = Get-PropValue $item 'DisplayName'
                FeatureType     = Get-PropValue $item 'FeatureType'
                Parent          = Get-PropValue $item 'Parent'
                Path            = Get-PropValue $item 'Path'
                InstallState    = Get-PropValue $item 'InstallState'
                Method          = 'Local'
                CollectedUtc    = $(if (Get-PropValue $item 'CollectedUtc') { Get-PropValue $item 'CollectedUtc' } else { $collected })
            })
        }
    }

    return $true
}

function Select-ExportObject {
    param(
        $InputObject,
        [string[]]$Columns
    )
    $h = [ordered]@{}
    foreach ($c in $Columns) {
        $val = Get-PropValue $InputObject $c
        if ($c -in $script:DateColumns -or $c -eq 'InstallDate' -or $c -eq 'CollectedUtc' -or $c -eq 'CollectedLocal' -or $c -eq 'Collected') {
            $fmt = Format-JsonDate $val
            if ($fmt) { $val = $fmt }
        }
        $h[$c] = $val
    }
    return [PSCustomObject]$h
}

function Test-ParamProvided {
    param([string]$Name)
    if ($script:BoundParams -and $script:BoundParams.ContainsKey($Name)) { return $true }
    if ($script:ControlApplied -and $script:ControlApplied.ContainsKey($Name)) { return $true }
    return $false
}

function Expand-ControlString {
    param([string]$Value, [int]$Passes = 6)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    $s = $Value
    for ($i = 0; $i -lt $Passes; $i++) {
        $s = [Environment]::ExpandEnvironmentVariables($s)
        $guard = 0
        while ($s -match '%([A-Za-z0-9_]+)%' -and $guard -lt 20) {
            $guard++
            $token = $Matches[1]
            $rep = [Environment]::GetEnvironmentVariable($token)
            if ([string]::IsNullOrEmpty($rep)) { break }
            $s = $s.Replace(('%' + $token + '%'), $rep)
        }
        $next = [Environment]::ExpandEnvironmentVariables($s)
        if ($next -eq $s) { break }
        $s = $next
    }
    return $s
}

function Set-ControlVariables {
    param($Variables)
    $map = [ordered]@{}
    if ($null -ne $Variables) {
        if ($Variables -is [System.Collections.IDictionary]) {
            foreach ($k in $Variables.Keys) { $map[[string]$k] = [string]$Variables[$k] }
        } else {
            foreach ($p in $Variables.PSObject.Properties) {
                if ($p.Name -like '_*') { continue }
                $map[$p.Name] = [string]$p.Value
            }
        }
    }
    foreach ($pass in 1..4) {
        foreach ($k in @($map.Keys)) {
            $map[$k] = Expand-ControlString $map[$k]
            [Environment]::SetEnvironmentVariable($k, $map[$k], 'Process')
        }
    }
    $script:ControlVariables = $map
}

function Resolve-ControlFilePath {
    param(
        [string]$Explicit,
        [string]$ScriptDir,
        [switch]$ForWrite
    )
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        return (Expand-ControlString $Explicit)
    }
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($ScriptDir) { $candidates.Add((Join-Path $ScriptDir 'ServerInventory.control.json')) }
    $prog = Join-Path $env:ProgramData 'ServerInventory'
    $candidates.Add((Join-Path $prog 'ServerInventory.control.json'))
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    if ($ForWrite) {
        if ($OutputFolder) { return (Join-Path $OutputFolder 'ServerInventory.control.json') }
        return (Join-Path $prog 'ServerInventory.control.json')
    }
    return $null
}

function Get-ControlSection {
    param($Root, [string]$Name)
    if ($null -eq $Root) { return $null }
    return (Get-PropValue $Root $Name)
}

function Apply-ReportControlSection {
    param($Section)
    if ($null -eq $Section) { return }

    $strings = @(
        'ComputerCsv', 'Domain', 'Server', 'CsvKeyField', 'SearchBase',
        'OutputFolder', 'TemplatePath', 'LocalInventoryPath'
    )
    foreach ($name in $strings) {
        if ($script:BoundParams.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $name
        if ($null -eq $raw -or ($raw -is [string] -and [string]::IsNullOrWhiteSpace([string]$raw))) { continue }
        Set-Variable -Name $name -Value (Expand-ControlString ([string]$raw)) -Scope Script
        $script:ControlApplied[$name] = $true
    }

    if (-not $script:BoundParams.ContainsKey('ComputerName')) {
        $rawNames = Get-PropValue $Section 'ComputerName'
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($n in @($rawNames)) {
            $s = Expand-ControlString ([string]$n)
            if (-not [string]::IsNullOrWhiteSpace($s)) { $names.Add($s) }
        }
        if ($names.Count -gt 0) {
            Set-Variable -Name ComputerName -Value @($names.ToArray()) -Scope Script
            $script:ControlApplied['ComputerName'] = $true
        }
    }

    $ints = @('PingTimeoutMs', 'ThrottleLimit', 'LocalInventoryMaxAgeDays')
    foreach ($name in $ints) {
        if ($script:BoundParams.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $name
        if ($null -eq $raw -or $raw -eq '') { continue }
        try {
            Set-Variable -Name $name -Value ([int]$raw) -Scope Script
            $script:ControlApplied[$name] = $true
        } catch { }
    }

    $bools = @(
        'ServersOnly', 'EnabledOnly', 'SkipAdLookup', 'SkipReplicationMetadata',
        'SkipLiveInventory', 'SkipSoftwareInventory', 'SkipHardwareInventory',
        'SkipRolesInventory', 'IncludeSystemComponents', 'LiveEnabledOnly',
        'WinRMUseSSL', 'SkipWinRM', 'SkipRemoteFallback', 'RequirePing'
    )
    foreach ($name in $bools) {
        if ($script:BoundParams.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $name
        $b = Convert-ToBool $raw
        if ($null -eq $b) { continue }
        Set-Variable -Name $name -Value $b -Scope Script
        $script:ControlApplied[$name] = $true
    }
}

function Get-ControlSharePath {
    $raw = Get-PropValue $script:ControlObject 'SharePath'
    if ([string]::IsNullOrWhiteSpace([string]$raw)) {
        $col = Get-ControlSection $script:ControlObject 'collector'
        $raw = Get-PropValue $col 'SharePath'
    }
    if ([string]::IsNullOrWhiteSpace([string]$raw) -and $script:ControlVariables) {
        $raw = $script:ControlVariables['InventoryShare']
    }
    if ([string]::IsNullOrWhiteSpace([string]$raw)) { return '' }
    return (Expand-ControlString ([string]$raw))
}

function Get-DefaultControlObject {
    $share = $SharePath
    if ([string]::IsNullOrWhiteSpace($share)) { $share = Get-ControlSharePath }
    if ([string]::IsNullOrWhiteSpace($share)) { $share = '\\fileserver\ServerInventory$' }
    $at = $DailyAt
    if ([string]::IsNullOrWhiteSpace($at)) { $at = '02:00' }
    $obj = [ordered]@{
        kind      = 'ServerInventoryControl'
        readme    = 'SharePath is the network folder each server writes <ServerName>_YY-MM-DD.json (plus Software/Roles CSV) to. No domain and no credentials. Command-line parameters override this file.'
        SharePath = $share
        DailyAt   = $at
    }
    if ($TaskName -and $TaskName -ne 'Collect-LocalServerInventory') {
        $obj['TaskName'] = $TaskName
    }
    if ($script:BoundParams.ContainsKey('ComputerCsv') -and $ComputerCsv) { $obj['ComputerCsv'] = [string]$ComputerCsv }
    if ($script:BoundParams.ContainsKey('Domain') -and $Domain) { $obj['Domain'] = [string]$Domain }
    if ($script:BoundParams.ContainsKey('CsvKeyField') -and $CsvKeyField) { $obj['CsvKeyField'] = [string]$CsvKeyField }
    if ($script:BoundParams.ContainsKey('LocalInventoryPath') -and $LocalInventoryPath) {
        $obj['LocalInventoryPath'] = [string]$LocalInventoryPath
    }
    return $obj
}

function Apply-CollectorControlSection {
    param($Section)
    if ($null -eq $Section) { return }

    $strings = @{
        OutputFolder = @('OutputFolder')
        SharePath    = @('SharePath', 'InventoryShare')
        TaskName     = @('TaskName')
        DailyAt      = @('DailyAt')
    }
    foreach ($name in $strings.Keys) {
        if ($script:BoundParams.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $strings[$name]
        if ($null -eq $raw -or ($raw -is [string] -and [string]::IsNullOrWhiteSpace([string]$raw))) { continue }
        Set-Variable -Name $name -Value (Expand-ControlString ([string]$raw)) -Scope Script
        $script:ControlApplied[$name] = $true
    }

    $boolMap = @{
        IncludeSystemComponents = @('IncludeSystemComponents')
        KeepHistory             = @('KeepHistory')
        AlsoCsv                 = @('AlsoCsv')
        SkipSoftwareInventory   = @('SkipSoftwareInventory', 'SkipSoftware')
        SkipHardwareInventory   = @('SkipHardwareInventory', 'SkipHardware')
        SkipRolesInventory      = @('SkipRolesInventory', 'SkipRoles')
    }
    foreach ($name in $boolMap.Keys) {
        if ($script:BoundParams.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $boolMap[$name]
        $b = Convert-ToBool $raw
        if ($null -eq $b) { continue }
        Set-Variable -Name $name -Value $b -Scope Script
        $script:ControlApplied[$name] = $true
    }
}

function Get-QuotedArg {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '""' }
    if ($Value -match '[\s"]') {
        return '"' + ($Value -replace '"', '\"') + '"'
    }
    return $Value
}

function Get-LocalCollectTaskArguments {
    param(
        [string]$ScriptPath,
        [string]$ControlPath
    )
    $parts = New-Object System.Collections.ArrayList
    [void]$parts.Add('-NoProfile')
    [void]$parts.Add('-NonInteractive')
    [void]$parts.Add('-WindowStyle')
    [void]$parts.Add('Hidden')
    [void]$parts.Add('-ExecutionPolicy')
    [void]$parts.Add('Bypass')
    [void]$parts.Add('-File')
    [void]$parts.Add((Get-QuotedArg $ScriptPath))
    [void]$parts.Add('-CollectLocal')
    if ($ControlPath) {
        [void]$parts.Add('-ControlFile')
        [void]$parts.Add((Get-QuotedArg $ControlPath))
    }
    if ($script:BoundParams.ContainsKey('OutputFolder') -and $OutputFolder) {
        [void]$parts.Add('-OutputFolder')
        [void]$parts.Add((Get-QuotedArg $OutputFolder))
    }
    $includeShare = $SharePath -and (
        (-not $ControlPath) -or $script:BoundParams.ContainsKey('SharePath')
    )
    if ($includeShare) {
        [void]$parts.Add('-SharePath')
        [void]$parts.Add((Get-QuotedArg $SharePath))
    }
    foreach ($sw in @('KeepHistory', 'AlsoCsv', 'IncludeSystemComponents', 'SkipSoftwareInventory', 'SkipHardwareInventory', 'SkipRolesInventory')) {
        if ($script:BoundParams.ContainsKey($sw) -and (Get-Variable -Name $sw -ValueOnly)) {
            [void]$parts.Add("-$sw")
        }
    }
    return ($parts -join ' ')
}

function Unregister-LocalInventoryTask {
    param([string]$Name)
    try {
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop
        Write-Host "Removed scheduled task '$Name'." -ForegroundColor Green
        return
    } catch { }
    $psi = Start-Process -FilePath 'schtasks.exe' -ArgumentList @('/Delete', '/TN', $Name, '/F') -Wait -PassThru -NoNewWindow
    if ($psi.ExitCode -eq 0) {
        Write-Host "Removed scheduled task '$Name'." -ForegroundColor Green
    } else {
        throw "Could not remove scheduled task '$Name'."
    }
}

function Register-LocalInventoryTask {
    param(
        [string]$Name,
        [string]$ScriptPath,
        [string]$At,
        [bool]$StartNow,
        [string]$ControlPath
    )
    if (-not (Test-Path -LiteralPath $ScriptPath)) {
        throw "Script not found: $ScriptPath"
    }
    $time = $null
    if (-not [datetime]::TryParse($At, [ref]$time)) {
        throw "Cannot parse -DailyAt '$At'. Use a time such as 02:00 or 14:30."
    }
    $arg = Get-LocalCollectTaskArguments -ScriptPath $ScriptPath -ControlPath $ControlPath
    $workDir = Split-Path -Parent $ScriptPath
    $registered = $false
    try {
        $action = $null
        try {
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $workDir
        } catch {
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
        }
        $trigger = New-ScheduledTaskTrigger -Daily -At $time
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
        $registered = $true
    } catch {
        Write-Warning "Register-ScheduledTask failed: $($_.Exception.Message)"
        Write-Warning 'Falling back to schtasks.exe.'
    }
    if (-not $registered) {
        $tr = $time.ToString('HH:mm')
        $psi = Start-Process -FilePath 'schtasks.exe' -ArgumentList @(
            '/Create', '/TN', $Name, '/SC', 'DAILY', '/ST', $tr,
            '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/F',
            '/TR', "powershell.exe $arg"
        ) -Wait -PassThru -NoNewWindow
        if ($psi.ExitCode -ne 0) {
            throw "schtasks.exe failed with exit code $($psi.ExitCode). Run this script elevated."
        }
    }
    Write-Host "Scheduled task '$Name' registered." -ForegroundColor Green
    Write-Host "  Runs daily at $($time.ToString('HH:mm')) as SYSTEM"
    Write-Host "  powershell.exe $arg"
    if ($StartNow) {
        try {
            Start-ScheduledTask -TaskName $Name -ErrorAction Stop
            Write-Host "Task '$Name' started." -ForegroundColor Green
        } catch {
            Start-Process -FilePath 'schtasks.exe' -ArgumentList @('/Run', '/TN', $Name) -Wait -NoNewWindow | Out-Null
            Write-Host "Task '$Name' start requested via schtasks." -ForegroundColor Green
        }
    }
}

function Test-FolderExists {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { return [bool](Test-Path -LiteralPath $Path -ErrorAction Stop) }
    catch { return $false }
}

function Get-CollectLocalFallbackFolder {
    if (-not [string]::IsNullOrWhiteSpace($OutputFolder)) { return $OutputFolder.Trim() }
    $cwd = ''
    try { $cwd = ([string](Get-Location).Path).Trim() } catch { $cwd = '' }
    if ($cwd -and $cwd -notmatch '(?i)[\\/]Windows[\\/](System32|SysWOW64)$') {
        return $cwd
    }
    if (-not [string]::IsNullOrWhiteSpace($ScriptDir)) { return $ScriptDir.Trim() }
    if ($env:ProgramData) { return (Join-Path $env:ProgramData 'ServerInventory') }
    return '.'
}

function Resolve-CollectOutputFolder {
    if (-not [string]::IsNullOrWhiteSpace($SharePath)) {
        $share = $SharePath.Trim()
        if (Test-FolderExists $share) { return $share }
        # Do not New-Item UNC roots such as \\server\share$ — that path is not a
        # legal local directory and throws "The path is not of a legal form."
        if ($share -notmatch '^\\\\') {
            try { New-Item -ItemType Directory -Path $share -Force | Out-Null } catch { }
            if (Test-FolderExists $share) { return $share }
        }
        $fallback = Get-CollectLocalFallbackFolder
        Write-Warning "Share path is not reachable: $share. Writing to '$fallback' instead."
        $script:CollectShareFailed = $true
        return $fallback
    }
    return (Get-CollectLocalFallbackFolder)
}

function Invoke-LocalInventoryCollect {
    $doSw = -not $SkipSoftwareInventory
    $doHw = -not $SkipHardwareInventory
    $doRoles = -not $SkipRolesInventory
    $collectedLocal = Get-Date
    $computerName = $env:COMPUTERNAME
    if ([string]::IsNullOrWhiteSpace($computerName)) {
        try { $computerName = [System.Net.Dns]::GetHostName() } catch { $computerName = '' }
    }
    if ([string]::IsNullOrWhiteSpace($computerName)) { $computerName = 'computer' }

    $destFolder = Resolve-CollectOutputFolder
    if (-not (Test-Path -LiteralPath $destFolder)) {
        New-Item -ItemType Directory -Path $destFolder -Force | Out-Null
    }

    $exitCode = 0
    if ($script:CollectShareFailed) { $exitCode = 2 }
    try {
        Write-Host ("Collecting local inventory on {0} at {1:yyyy-MM-dd HH:mm:ss}" -f $computerName, $collectedLocal) -ForegroundColor Cyan
        Write-Host ("  Hardware, software, and Windows roles -> {0}" -f $destFolder)
        $raw = @(& $script:RemoteInventoryBlock $IncludeSystemComponents $doSw $doHw $doRoles)

        $marker = $null
        $apps = New-Object System.Collections.ArrayList
        $roleRows = New-Object System.Collections.ArrayList
        foreach ($item in $raw) {
            $isMarker = $false
            try {
                $mp = $item.PSObject.Properties['__Marker']
                if ($mp -and $mp.Value) { $isMarker = $true }
            } catch { }
            if ($isMarker) { $marker = $item; continue }
            $kind = [string](Get-PropValue $item 'Kind')
            if ($kind -eq 'Role') { [void]$roleRows.Add($item); continue }
            if (Get-PropValue $item 'DisplayName') { [void]$apps.Add($item) }
        }
        if ($null -eq $marker) {
            $marker = [PSCustomObject]@{ Name = $computerName; HardwareError = '' }
        }

        $hostName = [string](Get-PropValue $marker 'Name')
        if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = $computerName }
        if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = 'computer' }
        $dns = [string](Get-PropValue $marker 'DNSHostName')
        if ([string]::IsNullOrWhiteSpace($dns) -and $env:USERDNSDOMAIN) {
            $dns = "$hostName.$($env:USERDNSDOMAIN)"
        }
        if ([string]::IsNullOrWhiteSpace($dns)) { $dns = $hostName }
        $os = [string](Get-PropValue $marker @('LiveOS', 'OperatingSystem'))
        $ip = [string](Get-PropValue $marker @('LiveIPs', 'IPAddress'))
        if ($ip -and $ip.Contains(';')) { $ip = ($ip -split ';' | Select-Object -First 1).Trim() }
        $hardwareError = [string](Get-PropValue $marker @('HardwareError', 'InventoryError'))
        $iso = Format-JsonDate $collectedLocal

        $softwareOut = New-Object System.Collections.ArrayList
        $softwareJson = New-Object System.Collections.ArrayList
        foreach ($app in $apps) {
            $installDate = Format-JsonDate (Get-PropValue $app 'InstallDate')
            if (-not $installDate) { $installDate = Get-PropValue $app 'InstallDate' }
            $jsonApp = [PSCustomObject]@{
                DisplayName     = Get-PropValue $app 'DisplayName'
                DisplayVersion  = Get-PropValue $app 'DisplayVersion'
                Publisher       = Get-PropValue $app 'Publisher'
                InstallDate     = $installDate
                InstallLocation = Get-PropValue $app 'InstallLocation'
                Architecture    = Get-PropValue $app 'Architecture'
                KeyName         = Get-PropValue $app 'KeyName'
            }
            [void]$softwareJson.Add($jsonApp)
            [void]$softwareOut.Add([PSCustomObject]@{
                ComputerName    = $hostName
                DNSHostName     = $dns
                IPAddress       = $ip
                OperatingSystem = $os
                DisplayName     = $jsonApp.DisplayName
                DisplayVersion  = $jsonApp.DisplayVersion
                Publisher       = $jsonApp.Publisher
                InstallDate     = $jsonApp.InstallDate
                InstallLocation = $jsonApp.InstallLocation
                Architecture    = $jsonApp.Architecture
                KeyName         = $jsonApp.KeyName
                Method          = 'Local'
                CollectedUtc    = $iso
            })
        }
        $rolesOut = New-Object System.Collections.ArrayList
        $rolesJson = New-Object System.Collections.ArrayList
        foreach ($r in $roleRows) {
            $jsonRole = [PSCustomObject]@{
                Name         = Get-PropValue $r 'Name'
                DisplayName  = Get-PropValue $r 'DisplayName'
                FeatureType  = Get-PropValue $r 'FeatureType'
                Parent       = Get-PropValue $r 'Parent'
                Path         = Get-PropValue $r 'Path'
                InstallState = Get-PropValue $r 'InstallState'
            }
            [void]$rolesJson.Add($jsonRole)
            [void]$rolesOut.Add([PSCustomObject]@{
                ComputerName    = $hostName
                DNSHostName     = $dns
                IPAddress       = $ip
                OperatingSystem = $os
                Name            = $jsonRole.Name
                DisplayName     = $jsonRole.DisplayName
                FeatureType     = $jsonRole.FeatureType
                Parent          = $jsonRole.Parent
                Path            = $jsonRole.Path
                InstallState    = $jsonRole.InstallState
                Method          = 'Local'
                CollectedUtc    = $iso
            })
        }

        $lastBoot = Get-PropValue $marker 'LastBootTime'
        $computer = [ordered]@{
            Name              = $hostName
            DNSHostName       = $dns
            Domain            = Get-PropValue $marker 'Domain'
            OperatingSystem   = $os
            OSVersion         = Get-PropValue $marker 'OSVersion'
            OSArchitecture    = Get-PropValue $marker 'OSArchitecture'
            DomainRole        = Get-PropValue $marker 'DomainRole'
            Manufacturer      = Get-PropValue $marker 'Manufacturer'
            Model             = Get-PropValue $marker 'Model'
            SerialNumber      = Get-PropValue $marker 'SerialNumber'
            BIOSVersion       = Get-PropValue $marker 'BIOSVersion'
            Processor         = Get-PropValue $marker 'Processor'
            Cores             = Get-PropValue $marker 'Cores'
            LogicalProcessors = Get-PropValue $marker 'LogicalProcessors'
            RAMGB             = Get-PropValue $marker 'RAMGB'
            DiskC_SizeGB      = Get-PropValue $marker 'DiskC_SizeGB'
            DiskC_FreeGB      = Get-PropValue $marker 'DiskC_FreeGB'
            LastBootTime      = Format-JsonDate $lastBoot
            UptimeDays        = Get-PropValue $marker 'UptimeDays'
            LiveIPs           = Get-PropValue $marker 'LiveIPs'
            MACAddress        = Get-PropValue $marker 'MACAddress'
            HotfixCount       = Get-PropValue $marker 'HotfixCount'
            Shares            = Get-PropValue $marker 'Shares'
            InstalledRoles    = Get-PropValue $marker 'InstalledRoles'
            WindowsFeatures   = Get-PropValue $marker 'WindowsFeatures'
            RoleCount         = Get-PropValue $marker 'RoleCount'
            FeatureCount      = $(if ($null -ne (Get-PropValue $marker 'FeatureCount')) { Get-PropValue $marker 'FeatureCount' } else { $rolesOut.Count })
            AppCount          = $softwareOut.Count
            InventoryMethod   = 'Local'
            InventoryError    = $hardwareError
            Collected         = $iso
            software          = (New-JsonArray $softwareJson)
            roles             = (New-JsonArray $rolesJson)
        }

        $payload = [ordered]@{
            schemaVersion = '1.1'
            kind          = 'LocalServerInventory'
            collected     = $iso
            computer      = [PSCustomObject]$computer
        }

        $safeName = ($hostName -replace '[^A-Za-z0-9\.\-]', '_')
        if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = 'computer' }
        $dateStamp = $collectedLocal.ToString('yy-MM-dd')
        $exportBase = '{0}_{1}' -f $safeName, $dateStamp
        $jsonPath = Join-Path $destFolder ("{0}.json" -f $exportBase)
        $json = ConvertTo-Utf8Json $payload
        Write-Utf8File -Path $jsonPath -Content $json
        Write-Host "Wrote $jsonPath" -ForegroundColor Green

        if ($KeepHistory) {
            $histPath = Join-Path $destFolder ("{0}_{1}.json" -f $exportBase, $collectedLocal.ToString('HHmmss'))
            Write-Utf8File -Path $histPath -Content $json
            Write-Host "Wrote $histPath"
        }

        $writeCsv = $true
        if ($script:BoundParams.ContainsKey('AlsoCsv') -and -not $AlsoCsv) { $writeCsv = $false }
        $swCsv = ''
        $roleCsv = ''
        if ($writeCsv) {
            $swCsv = Join-Path $destFolder ("{0}_Software.csv" -f $exportBase)
            $roleCsv = Join-Path $destFolder ("{0}_Roles.csv" -f $exportBase)
            try {
                $swRows = @($softwareJson | Where-Object { $_ })
                if ($swRows.Count -gt 0) {
                    $swRows | Export-Csv -LiteralPath $swCsv -NoTypeInformation -Encoding UTF8
                    Write-Host "Wrote $swCsv"
                } else {
                    $swCsv = ''
                }
                $roleRowsCsv = @($rolesJson | Where-Object { $_ })
                if ($roleRowsCsv.Count -gt 0) {
                    $roleRowsCsv | Export-Csv -LiteralPath $roleCsv -NoTypeInformation -Encoding UTF8
                    Write-Host "Wrote $roleCsv"
                } else {
                    $roleCsv = ''
                }
            } catch {
                Write-Warning "Could not write CSV copies: $($_.Exception.Message)"
                $swCsv = ''; $roleCsv = ''
            }
        }

        Write-Host ''
        Write-Host ("Computer           : {0}" -f $hostName)
        Write-Host ("DNS host name      : {0}" -f $dns)
        Write-Host ("Operating system   : {0}" -f $os)
        Write-Host ("Software rows      : {0}" -f $softwareOut.Count)
        Write-Host ("Role / feature rows: {0}" -f $rolesOut.Count)
        Write-Host ("JSON               : {0}" -f $jsonPath)
        if ($swCsv) { Write-Host ("Software CSV       : {0}" -f $swCsv) }
        if ($roleCsv) { Write-Host ("Roles CSV          : {0}" -f $roleCsv) }
        if ($script:ControlFileUsed) {
            Write-Host ("Control file       : {0}" -f $script:ControlFileUsed)
        }
        if ($hardwareError) {
            Write-Warning $hardwareError
            if ($exitCode -eq 0) { $exitCode = 1 }
        }
    } catch {
        Write-Warning $_.Exception.Message
        $exitCode = 1
    }
    return $exitCode
}

# ---------------------------------------------------------------------------
# Paths / defaults
# ---------------------------------------------------------------------------

$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
}

$collectorMode = [bool]($CollectLocal -or $RegisterScheduledTask -or $UnregisterScheduledTask)
$script:CollectorMode = $collectorMode

$resolvedControl = $null
try {
    $resolvedControl = Resolve-ControlFilePath -Explicit $ControlFile -ScriptDir $ScriptDir
} catch { $resolvedControl = $null }
if ($resolvedControl -and (Test-Path -LiteralPath $resolvedControl)) {
    $script:ControlObject = ConvertFrom-Utf8JsonFile -Path $resolvedControl
    $kind = [string](Get-PropValue $script:ControlObject @('kind', 'Kind'))
    if ($kind -and $kind -ne 'ServerInventoryControl') {
        Write-Warning "Control file kind is '$kind' (expected ServerInventoryControl). Loading anyway."
    }
    $script:ControlFileUsed = $resolvedControl
    Set-ControlVariables -Variables (Get-PropValue $script:ControlObject @('variables', 'Variables'))
    if ($collectorMode) {
        Apply-CollectorControlSection -Section $script:ControlObject
        $collectorSection = Get-ControlSection $script:ControlObject 'collector'
        if ($collectorSection) { Apply-CollectorControlSection -Section $collectorSection }
        if (-not $script:BoundParams.ContainsKey('SharePath') -and [string]::IsNullOrWhiteSpace($SharePath)) {
            $fromFile = Get-ControlSharePath
            if ($fromFile) {
                $SharePath = $fromFile
                $script:ControlApplied['SharePath'] = $true
            }
        }
    } else {
        $reportSection = Get-ControlSection $script:ControlObject 'report'
        if ($null -eq $reportSection) { $reportSection = $script:ControlObject }
        Apply-ReportControlSection -Section $reportSection
        if (-not $script:BoundParams.ContainsKey('LocalInventoryPath') -and [string]::IsNullOrWhiteSpace($LocalInventoryPath)) {
            $fromFile = Get-ControlSharePath
            if ($fromFile) {
                $LocalInventoryPath = $fromFile
                $script:ControlApplied['LocalInventoryPath'] = $true
            }
        }
        if (-not $script:BoundParams.ContainsKey('SharePath') -and [string]::IsNullOrWhiteSpace($SharePath)) {
            $fromFile = Get-ControlSharePath
            if ($fromFile) { $SharePath = $fromFile }
        }
        $script:ReportOutputFolder = $OutputFolder
    }
    Write-Host "Control file      : $resolvedControl" -ForegroundColor Cyan
} elseif ($ControlFile -and -not $WriteControlFile -and -not $RegisterScheduledTask) {
    throw "Control file not found: $ControlFile"
}

if ($WriteControlFile) {
    $writePath = Resolve-ControlFilePath -Explicit $ControlFile -ScriptDir $ScriptDir -ForWrite
    $parent = Split-Path -Parent $writePath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Write-Utf8File -Path $writePath -Content (ConvertTo-Utf8Json (Get-DefaultControlObject))
    Write-Host "Wrote control file $writePath" -ForegroundColor Green
    return
}

$wantsReport = $false
foreach ($n in @('ComputerCsv', 'ComputerName', 'SearchBase', 'Domain')) {
    if ($script:BoundParams.ContainsKey($n)) { $wantsReport = $true; break }
}
if (-not $CollectLocal -and -not $RegisterScheduledTask -and -not $UnregisterScheduledTask -and -not $WriteControlFile) {
    if ((Test-NonInteractiveHost) -and -not $wantsReport -and -not [string]::IsNullOrWhiteSpace($SharePath)) {
        $CollectLocal = $true
        $collectorMode = $true
        $script:CollectorMode = $true
    } elseif ((Test-NonInteractiveHost) -and -not $wantsReport) {
        throw "No interactive console. For a scheduled task pass -CollectLocal and -SharePath (or a control file with SharePath). The script will not prompt."
    }
}

if ($collectorMode -and -not $UnregisterScheduledTask -and -not $WriteControlFile) {
    if ([string]::IsNullOrWhiteSpace($SharePath) -and [string]::IsNullOrWhiteSpace($OutputFolder)) {
        throw "Local collect writes JSON to a network share. Pass -SharePath '\\\\server\\share' or put SharePath in the control file."
    }
}

if ($UnregisterScheduledTask) {
    Unregister-LocalInventoryTask -Name $TaskName
    return
}

if ($RegisterScheduledTask) {
    $scriptPath = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($scriptPath)) { $scriptPath = $MyInvocation.MyCommand.Path }
    if ([string]::IsNullOrWhiteSpace($scriptPath)) { $scriptPath = Join-Path $ScriptDir 'Get-ServerInventoryReport.ps1' }
    $taskControl = $script:ControlFileUsed
    if ([string]::IsNullOrWhiteSpace($taskControl) -and $ControlFile) {
        $taskControl = Resolve-ControlFilePath -Explicit $ControlFile -ScriptDir $ScriptDir -ForWrite
    }
    if ($taskControl) {
        $taskParent = Split-Path -Parent $taskControl
        if ($taskParent -and -not (Test-Path -LiteralPath $taskParent)) {
            New-Item -ItemType Directory -Path $taskParent -Force | Out-Null
        }
        Write-Utf8File -Path $taskControl -Content (ConvertTo-Utf8Json (Get-DefaultControlObject))
        Write-Host "Control file      : $taskControl" -ForegroundColor Cyan
    } else {
        Write-Host 'Control file      : none (using command-line -SharePath)' -ForegroundColor Cyan
    }
    Register-LocalInventoryTask -Name $TaskName -ScriptPath $scriptPath -At $DailyAt -StartNow ([bool]$RunNow) -ControlPath $taskControl
    return
}

if ($CollectLocal) {
    $collectCode = Invoke-LocalInventoryCollect
    exit $collectCode
}

if ([string]::IsNullOrWhiteSpace($OutputFolder)) { $OutputFolder = $ScriptDir }
if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
    $TemplatePath = Join-Path $ScriptDir 'ADComputerReportTemplateUAC.xlsx'
}

$logonDomain = $env:USERDNSDOMAIN
$defaultDC = $null
if ($env:LOGONSERVER) {
    $ls = $env:LOGONSERVER -replace '^\\\\', ''
    if ($ls -and $logonDomain) { $defaultDC = "$ls.$logonDomain" }
    elseif ($ls) { $defaultDC = $ls }
}

# ---------------------------------------------------------------------------
# Source selection
# ---------------------------------------------------------------------------

$source = 'Interactive'
if ($ComputerCsv) { $source = 'Csv' }
elseif ($ComputerName) { $source = 'Names' }
elseif ((Test-ParamProvided 'SearchBase') -or $SearchBase) { $source = 'AD' }

$fullWizard = ($source -eq 'Interactive')

if ((Test-NonInteractiveHost) -and $source -eq 'Interactive') {
    throw "No interactive console. For a scheduled task pass -CollectLocal and -SharePath. The script will not prompt."
}

if ($source -eq 'Interactive') {
    Write-Host ''
    Write-Host 'Select computer source:' -ForegroundColor Cyan
    Write-Host '  1. Import CSV file'
    Write-Host '  2. Query Active Directory'
    Write-Host '  3. Enter computer names'
    $sel = Read-Host 'Enter 1, 2, or 3'
    switch ($sel) {
        '1' { $source = 'Csv' }
        '2' { $source = 'AD' }
        '3' { $source = 'Names' }
        default { throw 'Invalid selection. Enter 1, 2, or 3.' }
    }
}

if ($source -eq 'Csv' -and [string]::IsNullOrWhiteSpace($ComputerCsv)) {
    $ComputerCsv = Get-CsvPathInteractive
    if ([string]::IsNullOrWhiteSpace($ComputerCsv)) { throw 'No CSV path provided.' }
}

if ($source -eq 'Names' -and ($null -eq $ComputerName -or @($ComputerName).Count -eq 0)) {
    $raw = Read-Host 'Enter computer names (comma or space separated)'
    $ComputerName = @($raw -split '[,;\s]+' | Where-Object { $_ })
    if ($ComputerName.Count -eq 0) { throw 'No computer names provided.' }
}

# Load AD module early so forest domain discovery works
$adAvailable = $false
if (-not $SkipAdLookup) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adAvailable = $true
    } catch {
        Write-Warning "ActiveDirectory module not available: $($_.Exception.Message)"
        if ($source -eq 'AD') { throw }
        Write-Warning 'Continuing without AD enrichment.'
        $SkipAdLookup = $true
    }
}

# Domain picker (always, unless -Domain was passed or set in the control file)
if (-not (Test-ParamProvided 'Domain') -or [string]::IsNullOrWhiteSpace($Domain)) {
    $Domain = Select-DomainInteractive -Current $logonDomain
}
if ([string]::IsNullOrWhiteSpace($Domain)) { $Domain = $logonDomain }
if ([string]::IsNullOrWhiteSpace($Domain)) {
    throw 'No domain selected. Pass -Domain, set it in the control file, or choose a domain when prompted.'
}

# DC in the chosen domain (unless -Server was passed or set in the control file)
if (-not (Test-ParamProvided 'Server') -or [string]::IsNullOrWhiteSpace($Server)) {
    $discoveredDc = $null
    if (-not $SkipAdLookup) {
        $discoveredDc = Resolve-DomainControllerName -DomainName $Domain -AdCredential $Credential
    }
    if ([string]::IsNullOrWhiteSpace($discoveredDc)) { $discoveredDc = $defaultDC }
    if ([string]::IsNullOrWhiteSpace($discoveredDc)) { $discoveredDc = $Domain }

    if (Test-ParamProvided 'Domain') {
        $Server = $discoveredDc
        Write-Host "Domain controller : $Server (discovered for $Domain)" -ForegroundColor Cyan
    } else {
        $useDc = Confirm-Yes "Use domain controller ${discoveredDc} for domain ${Domain}?" $true
        if ($useDc) {
            $Server = $discoveredDc
        } else {
            $Server = Read-Host 'Enter the domain controller (FQDN or IP)'
            if ([string]::IsNullOrWhiteSpace($Server)) { $Server = $discoveredDc }
        }
    }
}

if ($fullWizard -or $source -eq 'AD') {
    if ($source -eq 'AD' -and -not (Test-ParamProvided 'SearchBase')) {
        $sb = Read-Host 'Enter the distinguished name of the OU (blank = entire domain)'
        if ($sb) { $SearchBase = $sb }
    }
}

if ($fullWizard) {
    if ($source -eq 'Csv') {
        if (-not (Test-ParamProvided 'SkipAdLookup')) {
            $SkipAdLookup = -not (Confirm-Yes 'Enrich CSV rows from Active Directory?' $true)
        }
        if (-not (Test-ParamProvided 'ServersOnly')) {
            $ServersOnly = Confirm-Yes 'Limit to server objects?' $false
        }
        if (-not (Test-ParamProvided 'EnabledOnly')) {
            $EnabledOnly = Confirm-Yes 'Enabled accounts only?' $false
        }
    }
    if ($source -eq 'AD') {
        if (-not (Test-ParamProvided 'ServersOnly')) {
            $ServersOnly = Confirm-Yes 'Limit to server objects?' $true
        }
        if (-not (Test-ParamProvided 'EnabledOnly')) {
            $EnabledOnly = Confirm-Yes 'Enabled accounts only?' $true
        }
    }
    if (-not $SkipAdLookup -and -not (Test-ParamProvided 'SkipReplicationMetadata')) {
        $SkipReplicationMetadata = -not (Confirm-Yes 'Include AD replication metadata (UAC/logon/password change DC)? Slow on large lists.' $true)
    }
    if (-not (Test-ParamProvided 'LocalInventoryPath')) {
        if (Confirm-Yes 'Load software/role JSON collected locally on each server (scheduled task)?' $false) {
            $LocalInventoryPath = Read-Host 'Enter folder path containing inventory JSON files (<ServerName>_YY-MM-DD.json)'
        }
    }
    if (-not (Test-ParamProvided 'SkipLiveInventory')) {
        $SkipLiveInventory = -not (Confirm-Yes 'Ping hosts and collect live hardware, software, and Windows-role inventory?' $true)
    }
    if (-not $SkipLiveInventory -and -not (Test-ParamProvided 'SkipWinRM')) {
        $SkipWinRM = -not (Confirm-Yes 'Attempt WinRM inventory of reachable hosts? Choose No if WinRM is blocked and you use local JSON collectors.' $true)
    }
}

if ([string]::IsNullOrWhiteSpace($OutputFolder)) { $OutputFolder = (Get-Location).Path }

Write-Host ''
Write-Host "Domain            : $Domain" -ForegroundColor Cyan
Write-Host "Domain controller : $Server" -ForegroundColor Cyan
Write-Host "Output folder     : $OutputFolder" -ForegroundColor Cyan
if ($script:ControlFileUsed) {
    Write-Host "Control file      : $($script:ControlFileUsed)" -ForegroundColor Cyan
}
if ($LocalInventoryPath) {
    Write-Host "Local JSON        : $LocalInventoryPath" -ForegroundColor Cyan
}
if ($SkipWinRM) {
    Write-Host 'WinRM             : skipped' -ForegroundColor Yellow
}

$stageTotal = 2
if ($ServersOnly -or $EnabledOnly) { $stageTotal++ }
if ($adAvailable -and -not $SkipAdLookup -and ($source -eq 'Csv' -or $source -eq 'Names' -or $ComputerCsv -or $ComputerName)) { $stageTotal++ }
if ($adAvailable -and $source -eq 'AD') { $stageTotal++ }
if ($adAvailable -and -not $SkipAdLookup -and -not $SkipReplicationMetadata) { $stageTotal++ }
if ($LocalInventoryPath) { $stageTotal++ }
if (-not $SkipLiveInventory) { $stageTotal += 3 }
Start-RunProgress -Stages $stageTotal

# ---------------------------------------------------------------------------
# 1. Load computer list
# ---------------------------------------------------------------------------

$records = New-Object System.Collections.Generic.List[object]
$extraHeaders = @()
$sourceLabel = $source

$csvKeyKind = 'Name'

if ($source -eq 'Csv' -or $ComputerCsv) {
    Write-RunStage -Name 'Load computers from CSV' -Detail $ComputerCsv
    Write-Host "Importing CSV: $ComputerCsv" -ForegroundColor Cyan
    $imported = Import-ComputerCsvFile -Path $ComputerCsv
    foreach ($r in $imported.Records) { $records.Add($r) }
    $extraHeaders = @($imported.ExtraHeaders)
    $csvHeaders = @($imported.Headers)
    Write-Host ("Loaded {0} computer row(s) from CSV." -f $records.Count)

    if ([string]::IsNullOrWhiteSpace($CsvKeyField) -or -not (Test-ParamProvided 'CsvKeyField')) {
        $CsvKeyField = Select-CsvKeyFieldInteractive -Headers $csvHeaders -Records $records -Default (Get-RecommendedCsvKeyField -Headers $csvHeaders)
    } else {
        $want = Get-NormalizedCsvHeader $CsvKeyField
        $resolvedKey = @($csvHeaders | Where-Object { $_ -ieq $CsvKeyField -or $_ -ieq $want } | Select-Object -First 1)
        if ($resolvedKey.Count -eq 0 -or -not $resolvedKey[0]) {
            throw "CSV field '$CsvKeyField' was not found. Available: $($csvHeaders -join ', ')"
        }
        $CsvKeyField = [string]$resolvedKey[0]
    }

    $csvKeyKind = Get-CsvKeyFieldKind -Header $CsvKeyField
    Write-Host "Key field         : $CsvKeyField ($csvKeyKind)" -ForegroundColor Cyan

    $keyed = New-Object System.Collections.Generic.List[object]
    $emptyKey = 0
    foreach ($rec in $records) {
        $kv = Get-RecordCsvValue -Record $rec -Header $CsvKeyField
        $rec.CsvKeyField = $CsvKeyField
        $rec.CsvKeyKind = $csvKeyKind
        $rec.CsvKeyValue = if ($null -eq $kv) { '' } else { [string]$kv }
        if ([string]::IsNullOrWhiteSpace($rec.CsvKeyValue)) {
            $emptyKey++
            continue
        }
        switch ($csvKeyKind) {
            'DN'  { if ([string]::IsNullOrWhiteSpace($rec.DistinguishedName)) { $rec.DistinguishedName = $rec.CsvKeyValue } }
            'DNS' { if ([string]::IsNullOrWhiteSpace($rec.DNSHostName)) { $rec.DNSHostName = $rec.CsvKeyValue } }
            'SAM' {
                if ([string]::IsNullOrWhiteSpace($rec.SamAccountName)) { $rec.SamAccountName = $rec.CsvKeyValue }
                if ([string]::IsNullOrWhiteSpace($rec.Name)) { $rec.Name = $rec.CsvKeyValue.TrimEnd('$') }
            }
            'IP'  { if ([string]::IsNullOrWhiteSpace($rec.IPv4Address)) { $rec.IPv4Address = $rec.CsvKeyValue } }
            default {
                if ([string]::IsNullOrWhiteSpace($rec.Name)) { $rec.Name = $rec.CsvKeyValue }
            }
        }
        $keyed.Add($rec)
    }
    if ($emptyKey -gt 0) {
        Write-Warning "$emptyKey CSV row(s) had a blank '$CsvKeyField' value and were skipped."
    }
    $records = $keyed
    $sourceLabel = "CSV: $ComputerCsv (key=$CsvKeyField, domain=$Domain)"
    Write-Host ("Using {0} row(s) keyed on {1}." -f $records.Count, $CsvKeyField)
    Complete-RunStage -Name 'Load computers from CSV' -Detail ("{0} row(s), key=$CsvKeyField" -f $records.Count)
} elseif ($source -eq 'Names' -or $ComputerName) {
    Write-RunStage -Name 'Load computer names' -Detail ('{0} name(s)' -f @($ComputerName).Count)
    foreach ($n in @($ComputerName)) {
        $rec = New-ComputerRecord
        $trimmed = $n.Trim()
        $rec.CsvKeyValue = $trimmed
        if ($trimmed -like '*=*') {
            $rec.DistinguishedName = $trimmed
            $rec.Name = ($trimmed -split ',')[0] -replace '^CN=', ''
            $rec.CsvKeyField = 'DistinguishedName'
            $rec.CsvKeyKind = 'DN'
            $csvKeyKind = 'DN'
        } elseif ($trimmed -like '*.*') {
            $rec.DNSHostName = $trimmed
            $rec.Name = ($trimmed -split '\.')[0]
            $rec.CsvKeyField = 'DNSHostName'
            $rec.CsvKeyKind = 'DNS'
            $csvKeyKind = 'DNS'
        } else {
            $rec.Name = $trimmed
            $rec.SamAccountName = $trimmed
            $rec.CsvKeyField = 'Name'
            $rec.CsvKeyKind = 'Name'
            $csvKeyKind = 'Name'
        }
        $records.Add($rec)
    }
    $sourceLabel = "Name list (domain=$Domain)"
    Complete-RunStage -Name 'Load computer names' -Detail ('{0} name(s)' -f $records.Count)
} else {
    $sourceLabel = "AD query $Domain ($Server)"
    Write-RunStage -Name 'Query Active Directory' -Detail "$Domain on $Server"
}

$adParamsBase = @{
    Server      = $Server
    ErrorAction = 'Stop'
}
if ($SearchBase) { $adParamsBase['SearchBase'] = $SearchBase }
if ($Credential) { $adParamsBase['Credential'] = $Credential }
if ($Domain -and -not $Server) { $adParamsBase['Server'] = $Domain }

if ($records.Count -eq 0 -and ($source -eq 'Csv' -or $source -eq 'Names')) {
    Write-Warning 'No computer rows remained after applying the identity key. Check the CSV key field and try again.'
    Stop-RunProgress
    return
}

if ($adAvailable -and $records.Count -eq 0 -and $source -eq 'AD') {
    Write-Host "Querying AD computer objects in $Domain on $Server ..." -ForegroundColor Cyan
    $filter = '*'
    if ($ServersOnly -and $EnabledOnly) {
        $filter = "OperatingSystem -like '*Server*' -and Enabled -eq 'True'"
    } elseif ($ServersOnly) {
        $filter = "OperatingSystem -like '*Server*'"
    } elseif ($EnabledOnly) {
        $filter = "Enabled -eq 'True'"
    }
    $adParams = [hashtable]$adParamsBase.Clone()
    $adParams['Filter'] = $filter
    $adObjects = @(Invoke-GetADComputer -Parameters $adParams)
    Write-Host ("Found {0} AD computer object(s)." -f $adObjects.Count)
    $adIdx = 0
    foreach ($obj in $adObjects) {
        $adIdx++
        $rec = New-ComputerRecord
        Add-AdAttributesToRecord -Record $rec -AdComputer $obj
        $records.Add($rec)
        if ($adIdx % 25 -eq 0 -or $adIdx -eq $adObjects.Count) {
            Update-RunProgress -Stage 'Query Active Directory' -Current $adIdx -Total $adObjects.Count -Item $obj.Name
        }
    }
    Complete-RunStage -Name 'Query Active Directory' -Detail ('{0} object(s)' -f $records.Count)
}

if ($records.Count -eq 0) {
    Write-Warning 'No computer objects to report.'
    Stop-RunProgress
    return
}

# Optional AD enrichment for CSV / name-list rows
if ($adAvailable -and -not $SkipAdLookup -and ($source -eq 'Csv' -or $source -eq 'Names' -or $ComputerCsv -or $ComputerName)) {
    Write-RunStage -Name 'AD enrichment' -Detail ("matching {0} object(s) in {1}" -f $records.Count, $Domain)
    Write-Host 'Building AD computer index for enrichment...' -ForegroundColor Cyan
    Update-RunProgress -Stage 'AD enrichment' -Current 0 -Total $records.Count -Item 'querying domain index'
    $indexParams = [hashtable]$adParamsBase.Clone()
    $indexParams['Filter'] = '*'
    if ($indexParams.ContainsKey('SearchBase')) { $indexParams.Remove('SearchBase') }
    $allAd = @()
    try {
        $allAd = @(Invoke-GetADComputer -Parameters $indexParams)
    } catch {
        Write-Warning "AD index query failed: $($_.Exception.Message)"
        $script:AdLookupUnavailable = $true
        $script:AdLookupError = $_.Exception.Message
    }

    if ($script:AdLookupUnavailable -and $script:AdLookupKind -eq 'Auth' -and -not $Credential) {
        if (Test-NonInteractiveHost) {
            Write-Warning "AD on $Server rejected the current logon. Pass -Credential; will not prompt."
            $retryCred = $null
        } else {
        Write-Host ''
        Write-Host "AD on $Server rejected the current logon. Enter credentials for $Domain," -ForegroundColor Yellow
        Write-Host 'or cancel to continue using CSV data only (no AD enrichment).' -ForegroundColor Yellow
        $retryCred = $null
        try { $retryCred = Get-Credential -Message "Credentials for $Domain" } catch { $retryCred = $null }
        }
        if ($retryCred) {
            $Credential = $retryCred
            $adParamsBase['Credential'] = $Credential
            $indexParams['Credential'] = $Credential
            $script:AdLookupUnavailable = $false
            $script:AdWarnedAuth = $false
            $script:AdLookupKind = ''
            try {
                $allAd = @(Invoke-GetADComputer -Parameters $indexParams)
            } catch {
                Write-Warning "AD index query failed with the supplied credentials: $($_.Exception.Message)"
                $script:AdLookupUnavailable = $true
            }
        }
    }

    $byDn  = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $bySam = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $byDns = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $byName = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)

    foreach ($obj in $allAd) {
        if ($obj.DistinguishedName -and -not $byDn.ContainsKey($obj.DistinguishedName)) { $byDn[$obj.DistinguishedName] = $obj }
        if ($obj.SamAccountName -and -not $bySam.ContainsKey($obj.SamAccountName)) { $bySam[$obj.SamAccountName] = $obj }
        $dns = Get-PropValue $obj 'DNSHostName'
        if ($dns -and -not $byDns.ContainsKey([string]$dns)) { $byDns[[string]$dns] = $obj }
        if ($obj.Name -and -not $byName.ContainsKey($obj.Name)) { $byName[$obj.Name] = $obj }
    }

    Write-Host "Matching CSV/name identities to AD using key '$CsvKeyField' in domain $Domain ..." -ForegroundColor Cyan
    $matched = 0
    $missed = 0
    $idx = 0
    $total = $records.Count
    foreach ($rec in $records) {
        $idx++
        Update-RunProgress -Stage 'AD enrichment' -Current $idx -Total $total -Item $rec.CsvKeyValue -Stats ("matched $matched  missed $missed")
        $kind = [string](Get-PropValue $rec 'CsvKeyKind')
        if ([string]::IsNullOrWhiteSpace($kind)) { $kind = $csvKeyKind }
        $adObj = Resolve-AdComputerByKey -Record $rec -KeyKind $kind -ByDn $byDn -BySam $bySam -ByDns $byDns -ByName $byName

        if ($null -eq $adObj -and -not $script:AdLookupUnavailable) {
            $identity = [string]$rec.CsvKeyValue
            if ([string]::IsNullOrWhiteSpace($identity)) { $identity = [string]$rec.Name }
            if ($kind -eq 'DNS' -and $identity -like '*.*') {
                $filterVal = $identity.Replace("'", "''")
                try {
                    $fltParams = @{
                        Filter      = "DNSHostName -eq '$filterVal'"
                        Server      = $Server
                        ErrorAction = 'Stop'
                    }
                    if ($Credential) { $fltParams['Credential'] = $Credential }
                    $adObj = @(Invoke-GetADComputer -Parameters $fltParams) | Select-Object -First 1
                } catch { $adObj = $null }
            }
            if ($null -eq $adObj -and $identity -and $kind -ne 'IP') {
                try {
                    $idParams = @{ Identity = $identity; Server = $Server; ErrorAction = 'Stop' }
                    if ($Credential) { $idParams['Credential'] = $Credential }
                    $adObj = @(Invoke-GetADComputer -Parameters $idParams) | Select-Object -First 1
                } catch { $adObj = $null }
            }
        }

        if ($adObj) {
            Add-AdAttributesToRecord -Record $rec -AdComputer $adObj
            $matched++
        } else {
            $missed++
        }
    }
    Complete-RunStage -Name 'AD enrichment' -Detail ("matched $matched  not found $missed")
    Write-Host "AD match: $matched   not found: $missed"
    if ($script:AdLookupUnavailable) {
        Write-Host 'Continuing with CSV data only. Pass -Credential for the target domain if AD enrichment is required.' -ForegroundColor Yellow
    }
}

# Filters
if ($ServersOnly -or $EnabledOnly) {
    Write-RunStage -Name 'Apply filters' -Detail ("ServersOnly={0}, EnabledOnly={1}" -f [bool]$ServersOnly, [bool]$EnabledOnly)
    $filtered = New-Object System.Collections.Generic.List[object]
    $filterIdx = 0
    $filterTotal = $records.Count
    foreach ($rec in $records) {
        $filterIdx++
        if ($filterIdx % 25 -eq 0 -or $filterIdx -eq $filterTotal) {
            Update-RunProgress -Stage 'Apply filters' -Current $filterIdx -Total $filterTotal -Item $rec.Name
        }
        if ($ServersOnly -and -not (Test-IsServerObject $rec)) { continue }
        if ($EnabledOnly) {
            $en = Convert-ToBool $rec.Enabled
            if ($en -eq $false) { continue }
        }
        $filtered.Add($rec)
    }
    Write-Host ("Filter applied: {0} -> {1} computer(s) (ServersOnly={2}, EnabledOnly={3})" -f $records.Count, $filtered.Count, [bool]$ServersOnly, [bool]$EnabledOnly)
    Complete-RunStage -Name 'Apply filters' -Detail ("{0} -> {1}" -f $records.Count, $filtered.Count)
    $records = $filtered
}

if ($records.Count -eq 0) {
    Write-Warning 'No computer objects remain after filtering.'
    Stop-RunProgress
    return
}

foreach ($rec in $records) {
    $kind = [string](Get-PropValue $rec 'CsvKeyKind')
    if ([string]::IsNullOrWhiteSpace($kind)) { $kind = $csvKeyKind }
    Set-RecordTarget -Record $rec -KeyKind $kind
}

# Replication metadata (optional, per object)
if ($adAvailable -and -not $SkipAdLookup -and -not $SkipReplicationMetadata -and -not $script:AdLookupUnavailable) {
    Write-RunStage -Name 'AD replication metadata' -Detail 'UAC / lastLogonTimestamp / pwdLastSet originating DC'
    Write-Host 'Collecting AD replication metadata (UAC / lastLogonTimestamp / pwdLastSet)...' -ForegroundColor Cyan
    $idx = 0
    $total = $records.Count
    foreach ($rec in $records) {
        $idx++
        Update-RunProgress -Stage 'AD replication metadata' -Current $idx -Total $total -Item $rec.Name
        Add-ReplicationMetadataToRecord -Record $rec -DomainController $Server -AdCredential $Credential
    }
    Complete-RunStage -Name 'AD replication metadata' -Detail ('{0} object(s)' -f $total)
}

# ---------------------------------------------------------------------------
# 2. Local JSON + live ping / inventory
# ---------------------------------------------------------------------------

$software = New-Object System.Collections.ArrayList
$roles = New-Object System.Collections.ArrayList
$doSw = -not $SkipSoftwareInventory
$doHw = -not $SkipHardwareInventory
$doRoles = -not $SkipRolesInventory
$localMatched = 0

if ($LocalInventoryPath) {
    Write-RunStage -Name 'Local JSON inventory' -Detail $LocalInventoryPath
    Write-Host "Loading local inventory JSON from $LocalInventoryPath ..." -ForegroundColor Cyan
    $importedLocal = $null
    try {
        $importedLocal = Import-LocalInventorySnapshots -Path $LocalInventoryPath -MaxAgeDays $LocalInventoryMaxAgeDays
    } catch {
        Write-Warning $_.Exception.Message
        $importedLocal = @{
            Snapshots   = New-Object System.Collections.Generic.List[object]
            FileCount   = 0
            SkippedKind = 0
            SkippedAge  = 0
            Failed      = 0
        }
    }
    $localIndex = Build-LocalInventoryIndex -Snapshots $importedLocal.Snapshots
    $idx = 0
    $total = $records.Count
    foreach ($rec in $records) {
        $idx++
        $snap = Resolve-LocalInventorySnapshot -Record $rec -Index $localIndex
        if ($null -eq $snap) {
            if ($idx % 25 -eq 0 -or $idx -eq $total) {
                Update-RunProgress -Stage 'Local JSON inventory' -Current $idx -Total $total -Item $rec.Name -Stats ("matched $localMatched")
            }
            continue
        }
        if (Apply-LocalInventorySnapshot -Record $rec -Snapshot $snap -SoftwareList $software -RolesList $roles -DoSoftware $doSw -DoHardware $doHw -DoRoles $doRoles) {
            $localMatched++
            Update-RunProgress -Stage 'Local JSON inventory' -Current $idx -Total $total -Item $rec.Name -Stats ("matched $localMatched")
        }
    }
    Complete-RunStage -Name 'Local JSON inventory' -Detail ("matched $localMatched of $($importedLocal.Snapshots.Count) snapshot(s)")
    Write-Host ("Local JSON: {0} file(s), {1} snapshot(s), matched {2} computer(s)." -f $importedLocal.FileCount, $importedLocal.Snapshots.Count, $localMatched)
    if ($importedLocal.SkippedKind -gt 0) {
        Write-Host ("  skipped {0} JSON file(s) that were not LocalServerInventory snapshots." -f $importedLocal.SkippedKind) -ForegroundColor DarkGray
    }
    if ($importedLocal.SkippedAge -gt 0) {
        Write-Warning ("Skipped {0} local inventory file(s) older than {1} day(s)." -f $importedLocal.SkippedAge, $LocalInventoryMaxAgeDays)
    }
    if ($importedLocal.Failed -gt 0) {
        Write-Warning ("Failed to parse {0} JSON file(s)." -f $importedLocal.Failed)
    }
}

if (-not $SkipLiveInventory) {
    $liveCandidates = $records
    if ($LiveEnabledOnly) {
        $enabledLive = New-Object System.Collections.Generic.List[object]
        foreach ($rec in $records) {
            if ((Convert-ToBool $rec.Enabled) -ne $false) { $enabledLive.Add($rec) }
        }
        $liveCandidates = $enabledLive
    }

    Write-RunStage -Name 'Ping' -Detail ("{0} computer(s), timeout {1}ms" -f $records.Count, $PingTimeoutMs)
    Invoke-ParallelPing -Records $records -TimeoutMs $PingTimeoutMs | Out-Null
    $alive = New-Object System.Collections.Generic.List[object]
    $pingOkCount = 0
    foreach ($rec in $records) {
        if ($rec.Ping -eq 'Success') { $pingOkCount++ }
    }
    foreach ($rec in $liveCandidates) {
        if (-not $rec.Target) { continue }
        if ($RequirePing -and $rec.Ping -ne 'Success') { continue }
        $alive.Add($rec)
    }
    $noIcmp = @($alive | Where-Object { $_.Ping -ne 'Success' }).Count
    if ($RequirePing) {
        Write-Host ("{0} of {1} computer(s) replied to ping ({2} selected for live inventory)." -f $pingOkCount, $records.Count, $alive.Count)
    } else {
        Write-Host ("{0} of {1} computer(s) replied to ping. Trying live inventory on {2} host(s) ({3} with no ICMP reply)." -f $pingOkCount, $records.Count, $alive.Count, $noIcmp)
    }
    Complete-RunStage -Name 'Ping' -Detail ("up {0}/{1}" -f $pingOkCount, $records.Count)

    $aliveRemote = New-Object System.Collections.Generic.List[object]
    foreach ($rec in $alive) {
        if (-not $rec.InventoryMethod) { $aliveRemote.Add($rec) }
    }

    if ($SkipWinRM) {
        Write-RunStage -Name 'WinRM inventory' -Detail 'skipped (-SkipWinRM)'
        Complete-RunStage -Name 'WinRM inventory' -Detail 'skipped'
    } elseif ($aliveRemote.Count -gt 0 -and ($doSw -or $doHw -or $doRoles)) {
        Write-RunStage -Name 'WinRM inventory' -Detail ("{0} host(s), throttle {1}, certificate errors ignored" -f $aliveRemote.Count, $ThrottleLimit)
        Write-Host 'Collecting live inventory over WinRM (certificate errors ignored)...' -ForegroundColor Cyan
        Enable-WinRMSkipCertificateErrors
        Update-RunProgress -Stage 'WinRM inventory' -Current 0 -Total $aliveRemote.Count -Item 'Invoke-Command running (this can take several minutes)'
        $targetToRecord = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        Register-InventoryTargetMap $targetToRecord $aliveRemote

        $winRmStart = Get-Date
        $pass = Invoke-WinRMInventoryPass -Records $aliveRemote -TargetMap $targetToRecord -SoftwareList $software -RolesList $roles -DoSoftware $doSw -DoHardware $doHw -DoRoles $doRoles -AliveCount $aliveRemote.Count -AlreadyDone 0 -UseSSL:$WinRMUseSSL
        $winRmDone = [int]$pass.Done
        Update-RunProgress -Stage 'WinRM inventory' -Current $winRmDone -Total $aliveRemote.Count -Item 'processing results' -Stats ('returned in {0}' -f (Format-Duration ((Get-Date) - $winRmStart)))
        if ($winRmDone -eq 0) {
            Write-WinRMErrorSummary -ErrorRecords $pass.Errors -CaughtMessage $pass.Caught
        }

        $remain = New-Object System.Collections.Generic.List[object]
        foreach ($rec in $aliveRemote) {
            if (-not $rec.InventoryMethod) { $remain.Add($rec) }
        }
        if ($remain.Count -gt 0) {
            $ipNames = @(Get-WinRMTargetNames -Records $remain -IpOnly)
            if ($ipNames.Count -gt 0) {
                Write-Host ("Retrying {0} host(s) over WinRM by IP (Negotiate)..." -f $remain.Count) -ForegroundColor Yellow
                Update-RunProgress -Stage 'WinRM inventory' -Current $winRmDone -Total $aliveRemote.Count -Item 'IP retry (Negotiate)'
                Register-InventoryTargetMap $targetToRecord $remain
                $beforeRetry = $winRmDone
                $pass = Invoke-WinRMInventoryPass -Records $remain -TargetMap $targetToRecord -SoftwareList $software -RolesList $roles -DoSoftware $doSw -DoHardware $doHw -DoRoles $doRoles -AliveCount $aliveRemote.Count -AlreadyDone $winRmDone -IpOnly
                $winRmDone = [int]$pass.Done
                if ($winRmDone -eq $beforeRetry) {
                    Write-WinRMErrorSummary -ErrorRecords $pass.Errors -CaughtMessage $pass.Caught
                }
            }
        }

        $sslRetry = New-Object System.Collections.Generic.List[object]
        foreach ($rec in $aliveRemote) {
            if (-not $rec.InventoryMethod) { $sslRetry.Add($rec) }
        }
        if ($sslRetry.Count -gt 0 -and -not $WinRMUseSSL) {
            Write-Host ("Retrying {0} host(s) over WinRM HTTPS, ignoring certificate errors..." -f $sslRetry.Count) -ForegroundColor Yellow
            Update-RunProgress -Stage 'WinRM inventory' -Current $winRmDone -Total $aliveRemote.Count -Item 'HTTPS retry (skip certificate checks)'
            $beforeRetry = $winRmDone
            $pass = Invoke-WinRMInventoryPass -Records $sslRetry -TargetMap $targetToRecord -SoftwareList $software -RolesList $roles -DoSoftware $doSw -DoHardware $doHw -DoRoles $doRoles -AliveCount $aliveRemote.Count -AlreadyDone $winRmDone -UseSSL
            $winRmDone = [int]$pass.Done
            if ($winRmDone -eq $beforeRetry) {
                Write-WinRMErrorSummary -ErrorRecords $pass.Errors -CaughtMessage $pass.Caught
            }
        }

        Complete-RunStage -Name 'WinRM inventory' -Detail ("{0}/{1} host(s) via WinRM" -f $winRmDone, $aliveRemote.Count)
    } else {
        Write-RunStage -Name 'WinRM inventory' -Detail $(if ($aliveRemote.Count -eq 0) { 'no remaining hosts' } else { 'no reachable hosts' })
        Complete-RunStage -Name 'WinRM inventory' -Detail 'skipped'
    }

    $fallback = New-Object System.Collections.Generic.List[object]
    foreach ($rec in $alive) {
        if (Test-InventoryIncomplete -Record $rec -DoSoftware $doSw -DoRoles $doRoles -DoHardware $doHw) {
            $fallback.Add($rec)
        }
    }
    if ($SkipRemoteFallback) {
        Write-RunStage -Name 'Fallback inventory' -Detail 'skipped (-SkipRemoteFallback)'
        Complete-RunStage -Name 'Fallback inventory' -Detail 'skipped'
    } elseif ($fallback.Count -gt 0 -and ($doSw -or $doHw -or $doRoles)) {
        Write-RunStage -Name 'Fallback inventory' -Detail ("{0} host(s) via WMI / Remote Registry" -f $fallback.Count)
        Write-Host ("WinRM/local inventory missing software/roles on {0} host(s); trying WMI / Remote Registry..." -f $fallback.Count) -ForegroundColor Yellow
        $fbIndex = 0
        foreach ($rec in $fallback) {
            $fbIndex++
            Update-RunProgress -Stage 'Fallback inventory' -Current $fbIndex -Total $fallback.Count -Item $rec.Target
            Write-Host ("  Fallback {0}/{1}: {2}" -f $fbIndex, $fallback.Count, $rec.Target)
            $hwOk = $false
            $swOk = $false
            $roleOk = $false
            if ($doHw -and -not $rec.Manufacturer -and $null -eq $rec.RAMGB) {
                $hwOk = Invoke-WmiHardwareFallback -Record $rec -Credential $Credential
            }
            if ($doSw -and -not $rec.AppCount) {
                $swOk = Invoke-RemoteRegistrySoftware -Record $rec -IncludeSys $IncludeSystemComponents -Results $software
            }
            if ($doRoles -and -not $rec.RoleCount) {
                $roleOk = Invoke-WmiRolesFallback -Record $rec -Credential $Credential -Results $roles
            }
            if ($hwOk -and -not $rec.InventoryMethod) { $rec.InventoryMethod = 'WMI' }
            elseif ($roleOk -and -not $rec.InventoryMethod) { $rec.InventoryMethod = 'WMI' }
            if (-not $hwOk -and -not $swOk -and -not $roleOk -and -not $rec.InventoryMethod) { $rec.InventoryMethod = 'Failed' }
        }
        Complete-RunStage -Name 'Fallback inventory' -Detail ("{0} host(s)" -f $fallback.Count)
    } else {
        Write-RunStage -Name 'Fallback inventory' -Detail $(if ($fallback.Count -eq 0) { 'none needed' } else { 'no reachable hosts' })
        Complete-RunStage -Name 'Fallback inventory' -Detail 'skipped'
    }

    foreach ($rec in $alive) {
        if (-not $rec.InventoryMethod) { $rec.InventoryMethod = 'Failed' }
    }
} else {
    Write-Host 'Live ping / WinRM inventory skipped.' -ForegroundColor Yellow
}

if ($script:WinRMSessionOption) {
    try { $PSSessionOption = $script:PreviousPSSessionOption } catch { }
}

# ---------------------------------------------------------------------------
# 3. Output
# ---------------------------------------------------------------------------

Write-RunStage -Name 'Write reports' -Detail $OutputFolder

if (-not (Test-Path -LiteralPath $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder | Out-Null
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$domainTag = if ($Domain) { ($Domain -replace '[^A-Za-z0-9\.\-]', '_') } else { 'report' }
$excelPath  = Join-Path $OutputFolder ("ServerInventory_{0}_{1}.xlsx" -f $domainTag, $stamp)
$jsonPath   = Join-Path $OutputFolder ("ServerInventory_{0}_{1}.json" -f $domainTag, $stamp)
$compCsvOut = Join-Path $OutputFolder ("Computers_{0}_{1}.csv" -f $domainTag, $stamp)
$invCsvOut  = Join-Path $OutputFolder ("SoftwareInventory_{0}_{1}.csv" -f $domainTag, $stamp)
$rolesCsvOut = Join-Path $OutputFolder ("RolesInventory_{0}_{1}.csv" -f $domainTag, $stamp)
$statusCsvOut = Join-Path $OutputFolder ("ServerStatus_{0}_{1}.csv" -f $domainTag, $stamp)

$exportColumns = New-Object 'System.Collections.Generic.List[string]'
foreach ($c in $script:ComputerColumns) { [void]$exportColumns.Add($c) }
foreach ($h in $extraHeaders) {
    if (-not ($exportColumns | Where-Object { $_ -ieq $h })) { [void]$exportColumns.Add($h) }
}

$computerExportCols = @($exportColumns.ToArray() + @('Target'))
$swNames = @(
    'ComputerName', 'DNSHostName', 'IPAddress', 'OperatingSystem',
    'DisplayName', 'DisplayVersion', 'Publisher', 'InstallDate',
    'InstallLocation', 'Architecture', 'KeyName', 'Method', 'CollectedUtc'
)
$roleColNames = @(
    'ComputerName', 'DNSHostName', 'IPAddress', 'OperatingSystem',
    'Name', 'DisplayName', 'FeatureType', 'Parent', 'Path', 'InstallState', 'Method', 'CollectedUtc'
)

Update-RunProgress -Stage 'Write reports' -Current 1 -Total 7 -Item 'Computers CSV'
$records | Select-Object -Property $computerExportCols |
    Export-Csv -Path $compCsvOut -NoTypeInformation -Encoding UTF8

Update-RunProgress -Stage 'Write reports' -Current 2 -Total 7 -Item 'Software CSV'
$software | Export-Csv -Path $invCsvOut -NoTypeInformation -Encoding UTF8

Update-RunProgress -Stage 'Write reports' -Current 3 -Total 7 -Item 'Roles CSV'
$roles | Export-Csv -Path $rolesCsvOut -NoTypeInformation -Encoding UTF8

$statusRows = @(
    $records | ForEach-Object {
        [PSCustomObject]@{
            ComputerName    = $_.Name
            Target          = $_.Target
            OperatingSystem = $_.OperatingSystem
            IPAddress       = $_.PingIP
            Ping            = $_.Ping
            Method          = $_.InventoryMethod
            AppCount        = $_.AppCount
            RoleCount       = $_.RoleCount
            Error           = $_.InventoryError
            Enabled         = $_.Enabled
            IsServer        = $_.IsServer
        }
    }
)
Update-RunProgress -Stage 'Write reports' -Current 4 -Total 7 -Item 'Status CSV'
$statusRows | Export-Csv -Path $statusCsvOut -NoTypeInformation -Encoding UTF8

$pingOk   = @($records | Where-Object { $_.Ping -eq 'Success' }).Count
$invOk    = @($records | Where-Object { Test-InventorySucceeded $_ }).Count
$invFail  = @($records | Where-Object { $_.InventoryMethod -eq 'Failed' }).Count
$localN   = @($records | Where-Object { $_.InventoryMethod -eq 'Local' }).Count
$enabledN = @($records | Where-Object { (Convert-ToBool $_.Enabled) -eq $true }).Count
$serverN  = @($records | Where-Object { Test-IsServerObject $_ }).Count

$jsonOk = $false
try {
    Update-RunProgress -Stage 'Write reports' -Current 5 -Total 7 -Item 'JSON'
    $jsonSwCols = @(
        'DisplayName', 'DisplayVersion', 'Publisher', 'InstallDate',
        'InstallLocation', 'Architecture', 'KeyName', 'Method', 'CollectedUtc'
    )
    $jsonRoleCols = @(
        'Name', 'DisplayName', 'FeatureType', 'Parent', 'Path', 'InstallState', 'Method', 'CollectedUtc'
    )
    $swIndex = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $software) {
        $row = Select-ExportObject -InputObject $s -Columns $jsonSwCols
        Add-JsonChildIndex $swIndex ([string]$s.ComputerName) $row
        if ($s.DNSHostName -and [string]$s.DNSHostName -ne [string]$s.ComputerName) {
            Add-JsonChildIndex $swIndex ([string]$s.DNSHostName) $row
        }
    }
    $roleIndex = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($role in $roles) {
        $row = Select-ExportObject -InputObject $role -Columns $jsonRoleCols
        Add-JsonChildIndex $roleIndex ([string]$role.ComputerName) $row
        if ($role.DNSHostName -and [string]$role.DNSHostName -ne [string]$role.ComputerName) {
            Add-JsonChildIndex $roleIndex ([string]$role.DNSHostName) $row
        }
    }
    $jsonComputers = New-Object System.Collections.ArrayList
    foreach ($r in $records) {
        $obj = Select-ExportObject -InputObject $r -Columns $computerExportCols
        $keys = @(
            [string]$r.Name
            [string]$r.DNSHostName
            [string]$r.Target
        )
        Add-Member -InputObject $obj -NotePropertyName 'software' -NotePropertyValue (Get-JsonChildRows $swIndex $keys) -Force
        Add-Member -InputObject $obj -NotePropertyName 'roles' -NotePropertyValue (Get-JsonChildRows $roleIndex $keys) -Force
        [void]$jsonComputers.Add($obj)
    }
    $jsonPayload = [ordered]@{
        schemaVersion = '1.1'
        kind          = 'ServerInventoryReport'
        generated     = (Format-JsonDate (Get-Date))
        summary       = [ordered]@{
            Generated                 = (Format-JsonDate (Get-Date))
            Runtime                   = (Format-Duration ((Get-Date) - $script:RunStart))
            Source                    = $sourceLabel
            Domain                    = $Domain
            DomainController          = $Server
            CsvKeyField               = $CsvKeyField
            SearchBase                = $SearchBase
            ControlFile               = $script:ControlFileUsed
            LocalInventoryPath        = $LocalInventoryPath
            Computers                 = $records.Count
            Enabled                   = $enabledN
            Servers                   = $serverN
            PingSuccess               = $pingOk
            Inventoried               = $invOk
            LocalInventoried          = $localN
            PingedButFailed           = $invFail
            SoftwareRows              = $software.Count
            RoleRows                  = $roles.Count
            ServersOnly               = [bool]$ServersOnly
            EnabledOnly               = [bool]$EnabledOnly
            SkipAdLookup              = [bool]$SkipAdLookup
            SkipReplicationMetadata   = [bool]$SkipReplicationMetadata
            SkipLiveInventory         = [bool]$SkipLiveInventory
            SkipWinRM                 = [bool]$SkipWinRM
            SkipRemoteFallback        = [bool]$SkipRemoteFallback
            SkipRolesInventory        = [bool]$SkipRolesInventory
        }
        control       = [ordered]@{
            file      = $script:ControlFileUsed
            variables = $script:ControlVariables
        }
        computers     = (New-JsonArray $jsonComputers)
    }
    Write-Utf8File -Path $jsonPath -Content (ConvertTo-Utf8Json $jsonPayload)
    $jsonOk = $true
    Write-Host "Wrote JSON $jsonPath" -ForegroundColor Green
} catch {
    Write-Warning "JSON export failed: $($_.Exception.Message)"
}

$excelOk = $false
try {
    Import-Module ImportExcel -ErrorAction Stop

    $package = $null
    if (Test-Path -LiteralPath $TemplatePath) {
        Write-Host "Loading Excel template: $TemplatePath" -ForegroundColor Cyan
        Copy-Item -LiteralPath $TemplatePath -Destination $excelPath -Force
        $package = Open-ExcelPackage -Path $excelPath
    } else {
        Write-Warning "Template not found ($TemplatePath). Creating a new workbook."
        $package = Open-ExcelPackage -Path $excelPath -Create
    }

    $ws = $package.Workbook.Worksheets['Computers']
    if (-not $ws) {
        $ws = $package.Workbook.Worksheets.Add('Computers')
    }

    if ($ws.Dimension -and $ws.Dimension.End.Row -gt 1) {
        $ws.DeleteRow(2, $ws.Dimension.End.Row - 1)
    }

    Update-RunProgress -Stage 'Write reports' -Current 6 -Total 7 -Item 'Excel Computers sheet'
    Write-Host 'Writing Computers worksheet...' -ForegroundColor Cyan
    $colNames = @($exportColumns)
    # Keep template header cells 1-15; fill / extend the rest
    for ($c = 0; $c -lt $colNames.Count; $c++) {
        $cell = $ws.Cells.Item(1, $c + 1)
        $existing = [string]$cell.Value
        if ([string]::IsNullOrWhiteSpace($existing) -or $c -ge 15) {
            $cell.Value = $colNames[$c]
        }
        $cell.Style.Font.Bold = $true
    }

    $rowIndex = 2
    $writeIndex = 0
    $totalWrite = $records.Count
    foreach ($r in $records) {
        $writeIndex++
        if ($writeIndex % 10 -eq 0 -or $writeIndex -eq $totalWrite -or $writeIndex -eq 1) {
            Update-RunProgress -Stage 'Write reports' -Current 6 -Total 7 -Item $r.Name -Stats ("Excel row $writeIndex/$totalWrite")
        }
        for ($c = 0; $c -lt $colNames.Count; $c++) {
            $name = $colNames[$c]
            $val = Get-PropValue $r $name
            if ($null -eq $val) { continue }
            if ($script:DateColumns -contains $name) { $val = Convert-ToDate $val }
            $ws.Cells.Item($rowIndex, $c + 1).Value = $val
        }
        $rowIndex++
    }
    Update-RunProgress -Stage 'Write reports' -Current 7 -Total 7 -Item 'Excel save'

    for ($c = 0; $c -lt $colNames.Count; $c++) {
        if ($script:DateColumns -notcontains $colNames[$c]) { continue }
        for ($rr = 2; $rr -lt $rowIndex; $rr++) {
            $ws.Cells.Item($rr, $c + 1).Style.Numberformat.Format = 'yyyy-mm-dd hh:mm'
        }
    }

    # Original template formatted these as date-only
    foreach ($cc in 3, 6, 7, 9, 10, 12) {
        for ($rr = 2; $rr -lt $rowIndex; $rr++) {
            $ws.Cells.Item($rr, $cc).Style.Numberformat.Format = 'yyyy-mm-dd'
        }
    }

    try {
        $lastColLetter = Convert-ToExcelColumn $colNames.Count
        $lastRow = [Math]::Max(1, $rowIndex - 1)
        $ws.Cells["A1:${lastColLetter}${lastRow}"].AutoFilter = $true
    } catch { }

    $existingSoft = $package.Workbook.Worksheets['SoftwareInventory']
    if ($existingSoft) { $package.Workbook.Worksheets.Delete('SoftwareInventory') }
    $wsSoft = $package.Workbook.Worksheets.Add('SoftwareInventory')
    Write-WorksheetFromObjects -Worksheet $wsSoft -Objects $software -Columns $swNames -DateColumns @() -ActivityName 'Writing software rows'

    $existingRoles = $package.Workbook.Worksheets['RolesInventory']
    if ($existingRoles) { $package.Workbook.Worksheets.Delete('RolesInventory') }
    $wsRoles = $package.Workbook.Worksheets.Add('RolesInventory')
    Write-WorksheetFromObjects -Worksheet $wsRoles -Objects $roles -Columns $roleColNames -DateColumns @() -ActivityName 'Writing role rows'

    $stNames = @('ComputerName', 'Target', 'OperatingSystem', 'IPAddress', 'Ping', 'Method', 'AppCount', 'RoleCount', 'Error', 'Enabled', 'IsServer')
    $existingStatus = $package.Workbook.Worksheets['ServerStatus']
    if ($existingStatus) { $package.Workbook.Worksheets.Delete('ServerStatus') }
    $wsStatus = $package.Workbook.Worksheets.Add('ServerStatus')
    Write-WorksheetFromObjects -Worksheet $wsStatus -Objects $statusRows -Columns $stNames -DateColumns @() -ActivityName 'Writing status rows'

    $existingSum = $package.Workbook.Worksheets['Summary']
    if ($existingSum) { $package.Workbook.Worksheets.Delete('Summary') }
    $wsSum = $package.Workbook.Worksheets.Add('Summary')
    $summaryRows = @(
        [PSCustomObject]@{ Property = 'Generated';              Value = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
        [PSCustomObject]@{ Property = 'Runtime';                Value = (Format-Duration ((Get-Date) - $script:RunStart)) }
        [PSCustomObject]@{ Property = 'Source';                 Value = $sourceLabel }
        [PSCustomObject]@{ Property = 'Domain';                 Value = $Domain }
        [PSCustomObject]@{ Property = 'DomainController';       Value = $Server }
        [PSCustomObject]@{ Property = 'CsvKeyField';            Value = $CsvKeyField }
        [PSCustomObject]@{ Property = 'SearchBase';             Value = $SearchBase }
        [PSCustomObject]@{ Property = 'Computers';              Value = $records.Count }
        [PSCustomObject]@{ Property = 'Enabled';                Value = $enabledN }
        [PSCustomObject]@{ Property = 'Servers';                Value = $serverN }
        [PSCustomObject]@{ Property = 'PingSuccess';            Value = $pingOk }
        [PSCustomObject]@{ Property = 'Inventoried';            Value = $invOk }
        [PSCustomObject]@{ Property = 'LocalInventoried';       Value = $localN }
        [PSCustomObject]@{ Property = 'PingedButFailed';        Value = $invFail }
        [PSCustomObject]@{ Property = 'SoftwareRows';           Value = $software.Count }
        [PSCustomObject]@{ Property = 'RoleRows';               Value = $roles.Count }
        [PSCustomObject]@{ Property = 'ServersOnly';            Value = [bool]$ServersOnly }
        [PSCustomObject]@{ Property = 'EnabledOnly';            Value = [bool]$EnabledOnly }
        [PSCustomObject]@{ Property = 'SkipAdLookup';           Value = [bool]$SkipAdLookup }
        [PSCustomObject]@{ Property = 'SkipReplicationMetadata'; Value = [bool]$SkipReplicationMetadata }
        [PSCustomObject]@{ Property = 'SkipLiveInventory';      Value = [bool]$SkipLiveInventory }
        [PSCustomObject]@{ Property = 'SkipWinRM';              Value = [bool]$SkipWinRM }
        [PSCustomObject]@{ Property = 'SkipRemoteFallback';     Value = [bool]$SkipRemoteFallback }
        [PSCustomObject]@{ Property = 'SkipRolesInventory';     Value = [bool]$SkipRolesInventory }
        [PSCustomObject]@{ Property = 'ControlFile';            Value = $script:ControlFileUsed }
        [PSCustomObject]@{ Property = 'LocalInventoryPath';     Value = $LocalInventoryPath }
        [PSCustomObject]@{ Property = 'Workbook';               Value = $excelPath }
        [PSCustomObject]@{ Property = 'Json';                   Value = $jsonPath }
        [PSCustomObject]@{ Property = 'ComputersCsv';           Value = $compCsvOut }
        [PSCustomObject]@{ Property = 'SoftwareCsv';            Value = $invCsvOut }
        [PSCustomObject]@{ Property = 'RolesCsv';               Value = $rolesCsvOut }
        [PSCustomObject]@{ Property = 'StatusCsv';              Value = $statusCsvOut }
    )
    Write-WorksheetFromObjects -Worksheet $wsSum -Objects $summaryRows -Columns @('Property', 'Value') -DateColumns @() -ActivityName $null
    try { $wsSum.Column(1).Width = 28; $wsSum.Column(2).Width = 80 } catch { }

    Close-ExcelPackage $package
    $excelOk = $true
} catch {
    Write-Warning "Excel export failed: $($_.Exception.Message)"
    Write-Warning 'CSV copies were still written.'
    if ($package) {
        try { $package.Dispose() } catch { }
    }
}

Complete-RunStage -Name 'Write reports' -Detail $(if ($excelOk) { $excelPath } elseif ($jsonOk) { $jsonPath } else { 'CSV only' })
Stop-RunProgress

$ok     = $invOk
$failed = $invFail
$noPing = @($records | Where-Object { $_.Ping -ne 'Success' }).Count
$runElapsed = Format-Duration ((Get-Date) - $script:RunStart)

Write-Host ''
Write-Host "Total runtime       : $runElapsed" -ForegroundColor Green
Write-Host "Domain              : $Domain"
if ($CsvKeyField) { Write-Host "CSV key field       : $CsvKeyField" }
Write-Host "Computers in report : $($records.Count)"
Write-Host "No ping reply       : $noPing"
Write-Host "Inventoried         : $ok"
Write-Host "From local JSON     : $localN"
Write-Host "Pinged but failed   : $failed"
Write-Host "Software rows       : $($software.Count)"
Write-Host "Role rows           : $($roles.Count)"
Write-Host "Computers CSV       : $compCsvOut"
Write-Host "Software CSV        : $invCsvOut"
Write-Host "Roles CSV           : $rolesCsvOut"
Write-Host "Status CSV          : $statusCsvOut"
if ($jsonOk) {
    Write-Host "JSON                : $jsonPath" -ForegroundColor Green
} else {
    Write-Host "JSON                : (not written)" -ForegroundColor Yellow
}
if ($excelOk) {
    Write-Host "Excel workbook      : $excelPath" -ForegroundColor Green
} else {
    Write-Host "Excel workbook      : (not written — install the ImportExcel module)" -ForegroundColor Yellow
}
Write-Host 'Done.' -ForegroundColor Green
