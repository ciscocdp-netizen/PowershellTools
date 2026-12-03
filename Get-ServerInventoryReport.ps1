#Requires -Version 5.1
<#
.SYNOPSIS
    Combined AD computer report and live server inventory (software, hardware, ping)
    with optional CSV import. Writes a formatted Excel workbook from the UAC template.

.DESCRIPTION
    Best of both worlds from Get-ServerSoftwareInventory.ps1 and
    ADObjectReportExcelFormattedUAC:

      1. Source computers from a CSV, a name list, or an AD query.
      2. Enrich every object from Active Directory (attributes + optional
         replication metadata for UAC / lastLogonTimestamp / pwdLastSet).
      3. Parallel ICMP ping.
      4. Live inventory of reachable hosts:
           - WinRM first (hardware + installed software in one hop)
           - WMI/CIM DCOM fallback for hardware
           - Remote Registry (RPC) fallback for software
         Software is read from Uninstall registry keys (not Win32_Product).
      5. Excel output using ADComputerReportTemplateUAC.xlsx:
           Computers          - template columns plus live/AD extras
           SoftwareInventory  - one row per installed application
           ServerStatus       - ping / inventory outcome per computer
           Summary            - run totals

    CSV import is column-flexible. The sample Computers.csv headers are all
    recognised (Name, DNSHostName, Enabled, LastLogon, OperatingSystem, OU,
    DistinguishedName, UacFlags, SPNs, IsServer, HasLaps, ...). A file that
    only has ComputerName or Name also works; missing fields are filled from AD.

.PARAMETER ComputerCsv
    Path to a CSV of computer objects. When supplied, this is the source list.

.PARAMETER ComputerName
    One or more computer names, DNS names, or distinguished names.

.PARAMETER Domain
    DNS domain to query. Defaults to $env:USERDNSDOMAIN.

.PARAMETER Server
    Domain controller to use for AD reads.

.PARAMETER SearchBase
    OU distinguished name. Blank = entire domain.

.PARAMETER OutputFolder
    Folder for the Excel workbook and CSV copies. Defaults to the script directory.

.PARAMETER TemplatePath
    Path to ADComputerReportTemplateUAC.xlsx. Defaults to the script directory.

.PARAMETER Credential
    Alternate credentials for AD, WinRM, and WMI.

.PARAMETER PingTimeoutMs
    ICMP timeout in milliseconds. Default 1000.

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

.PARAMETER IncludeSystemComponents
    Include Uninstall keys with SystemComponent=1.

.PARAMETER LiveEnabledOnly
    Only attempt live inventory against enabled accounts (still reports everyone).
    Default: $true.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1
    Interactive: choose CSV or AD, then generate the workbook.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv
    Import the sample (or any) CSV, enrich from AD, ping, inventory, Excel.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -ServersOnly -EnabledOnly
    Report only enabled servers from the CSV.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -SkipReplicationMetadata -SkipLiveInventory
    Fast AD-style Excel report from CSV + live AD attributes, no ping/WinRM.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -SearchBase "OU=Servers,DC=contoso,DC=com" -ServersOnly -EnabledOnly
    Original software-inventory source: enabled servers in an OU.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerName srv01,srv02.contoso.com -Credential (Get-Credential)
    Inventory two hosts using explicit credentials.

.NOTES
    Requires    : RSAT ActiveDirectory module (unless -SkipAdLookup)
                  ImportExcel module (Excel output; CSV copies are always written)
    PowerShell  : 5.1
    Template    : ADComputerReportTemplateUAC.xlsx beside this script
#>

[CmdletBinding()]
param(
    [string]$ComputerCsv,

    [string[]]$ComputerName,

    [string]$Domain = $env:USERDNSDOMAIN,

    [string]$Server,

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

    [switch]$IncludeSystemComponents,

    [bool]$LiveEnabledOnly = $true
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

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
    $dto = New-Object datetime
    if ([datetime]::TryParse([string]$Value, [ref]$dto)) { return $dto }
    return Convert-ADFileTime $Value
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
        WindowsFeatures               = ''
        HotfixCount                   = $null
        Shares                        = ''
        InventoryMethod               = ''
        AppCount                      = $null
        InventoryError                = ''
        Target                        = ''
    }
}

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
    'LastBootTime', 'UptimeDays', 'DomainRole', 'WindowsFeatures', 'HotfixCount',
    'Shares', 'InventoryMethod', 'AppCount', 'InventoryError'
)

$script:DateColumns = @(
    'UACChangeTime', 'LastLogon', 'LastLogonChangeTime', 'PasswordLastSet',
    'PasswordLastSetChangeTime', 'WhenChanged', 'WhenCreated', 'LastLogonDisplay',
    'ActivityDate', 'AccountExpirationDate', 'LapsExpiration', 'LastBootTime'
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

        if (-not [string]::IsNullOrWhiteSpace($rec.Name) -or -not [string]::IsNullOrWhiteSpace($rec.DNSHostName) -or -not [string]::IsNullOrWhiteSpace($rec.DistinguishedName)) {
            $list.Add($rec)
        }
    }

    return @{ Records = $list; ExtraHeaders = @($extraHeaders) }
}

function Set-RecordTarget {
    param($Record)
    $dns = [string]$Record.DNSHostName
    $ip  = [string]$Record.IPv4Address
    $nm  = [string]$Record.Name
    if (-not [string]::IsNullOrWhiteSpace($dns)) {
        $Record.Target = $dns.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($ip)) {
        $Record.Target = $ip.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($nm)) {
        $Record.Target = $nm.Trim()
    } else {
        $Record.Target = ''
    }
}

function Get-AdComputerProperties {
    @(
        'DNSHostName', 'Enabled', 'LastLogonTimestamp', 'LastLogonDate', 'LastLogon',
        'PwdLastSet', 'PasswordLastSet', 'whenChanged', 'whenCreated', 'Created', 'Modified',
        'CanonicalName', 'OperatingSystem', 'OperatingSystemVersion', 'OperatingSystemServicePack',
        'IPv4Address', 'Description', 'DistinguishedName', 'SamAccountName',
        'userAccountControl', 'servicePrincipalName', 'MemberOf', 'PrimaryGroupID', 'SIDHistory',
        'TrustedForDelegation', 'TrustedToAuthForDelegation', 'PasswordNeverExpires',
        'LockedOut', 'AccountExpirationDate', 'logonCount', 'Location', 'ManagedBy',
        'ObjectSID', 'ObjectClass',
        'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime',
        'msDS-ExternalDirectoryObjectId'
    )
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

function Get-CsvPathInteractive {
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
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    $a = Read-Host "$Prompt [$hint]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $DefaultYes }
    return [bool]($a -match '^(?i:y(es)?)$')
}

function Write-WorksheetFromObjects {
    param(
        $Worksheet,
        [object[]]$Objects,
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

    $total = $Objects.Count
    $row = 2
    $i = 0
    foreach ($obj in $Objects) {
        $i++
        if ($ActivityName -and ($i % 50 -eq 0 -or $i -eq $total)) {
            $pct = if ($total -gt 0) { [int](($i / $total) * 100) } else { 100 }
            Write-Progress -Activity $ActivityName -Status "Row $i of $total" -PercentComplete $pct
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

    if ($ActivityName) { Write-Progress -Activity $ActivityName -Completed }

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

# Remote inventory: hardware + Uninstall-hive software in one hop
$script:RemoteInventoryBlock = {
    param(
        [bool]$IncludeSys,
        [bool]$DoSoftware,
        [bool]$DoHardware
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
        WindowsFeatures   = ''
        HotfixCount       = $null
        Shares            = ''
        HardwareError     = ''
    }

    if ($DoHardware) {
        try {
            $cs = Get-CimOrWmi -Class 'Win32_ComputerSystem'
            $marker.Manufacturer = [string]$cs.Manufacturer
            $marker.Model = [string]$cs.Model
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
            if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
                $installed = @(Get-WindowsFeature -ErrorAction SilentlyContinue | Where-Object { $_.Installed })
                $marker.WindowsFeatures = ($installed | ForEach-Object { $_.Name }) -join '; '
            }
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

    [PSCustomObject]$marker
    $apps
}

function Invoke-ParallelPing {
    param(
        [object[]]$Records,
        [int]$TimeoutMs
    )

    Write-Host "Pinging $($Records.Count) computer(s) (timeout ${TimeoutMs}ms)..." -ForegroundColor Cyan
    $jobs = New-Object System.Collections.ArrayList
    foreach ($rec in $Records) {
        $t = [string]$rec.Target
        if ([string]::IsNullOrWhiteSpace($t)) {
            $rec.Ping = 'NoTarget'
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
    }

    foreach ($j in $jobs) {
        try {
            [void]$j.Task.Wait()
            $r = $j.Task.Result
            if ($r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                $j.Record.Ping = 'Success'
                $j.Record.PingIP = $r.Address.ToString()
            } else {
                $j.Record.Ping = $r.Status.ToString()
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
            $j.Ping.Dispose()
        }
    }
}

function Invoke-WmiHardwareFallback {
    param($Record, $Credential)

    $t = $Record.Target
    $wmi = @{ ComputerName = $t; ErrorAction = 'Stop' }
    if ($Credential) { $wmi['Credential'] = $Credential }

    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem @wmi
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
    } catch {
        $prev = [string]$Record.InventoryError
        $msg = 'WMI: ' + ($_.Exception.Message -replace '\s+', ' ')
        $Record.InventoryError = if ($prev) { "$prev | $msg" } else { $msg }
        return $false
    }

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

function Invoke-RemoteRegistrySoftware {
    param($Record, [bool]$IncludeSys, $Results)

    $t = $Record.Target
    $regViews = @(
        @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';             Arch = 'x64' },
        @{ Sub = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x86' }
    )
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
        $prev = [string]$Record.InventoryError
        $msg = 'RPC: ' + ($_.Exception.Message -replace '\s+', ' ')
        $Record.InventoryError = if ($prev) { "$prev | $msg" } else { $msg }
        return $false
    } finally {
        if ($base) { $base.Close() }
    }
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
    $hwErr = Get-PropValue $Item 'HardwareError'
    if ($hwErr) {
        $prev = [string]$Record.InventoryError
        $Record.InventoryError = if ($prev) { "$prev | $hwErr" } else { [string]$hwErr }
    }
}

# ---------------------------------------------------------------------------
# Paths / defaults
# ---------------------------------------------------------------------------

$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
}
if ([string]::IsNullOrWhiteSpace($OutputFolder)) { $OutputFolder = $ScriptDir }
if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
    $TemplatePath = Join-Path $ScriptDir 'ADComputerReportTemplateUAC.xlsx'
}

$defaultDC = 'flt-msasdc01.mclaren.org'
if ($env:LOGONSERVER) {
    $ls = $env:LOGONSERVER -replace '^\\\\', ''
    if ($ls -and $env:USERDNSDOMAIN) { $defaultDC = "$ls.$($env:USERDNSDOMAIN)" }
    elseif ($ls) { $defaultDC = $ls }
}

# ---------------------------------------------------------------------------
# Interactive source selection
# ---------------------------------------------------------------------------

$source = 'Interactive'
if ($ComputerCsv) { $source = 'Csv' }
elseif ($ComputerName) { $source = 'Names' }
elseif ($PSBoundParameters.ContainsKey('SearchBase') -or $PSBoundParameters.ContainsKey('Domain')) { $source = 'AD' }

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

    if ($source -eq 'Csv') {
        $ComputerCsv = Get-CsvPathInteractive
        if ([string]::IsNullOrWhiteSpace($ComputerCsv)) { throw 'No CSV path provided.' }
        if (-not $PSBoundParameters.ContainsKey('SkipAdLookup')) {
            $SkipAdLookup = -not (Confirm-Yes 'Enrich CSV rows from Active Directory?' $true)
        }
        if (-not $PSBoundParameters.ContainsKey('ServersOnly')) {
            $ServersOnly = Confirm-Yes 'Limit to server objects?' $false
        }
        if (-not $PSBoundParameters.ContainsKey('EnabledOnly')) {
            $EnabledOnly = Confirm-Yes 'Enabled accounts only?' $false
        }
    }

    if ($source -eq 'Names') {
        $raw = Read-Host 'Enter computer names (comma or space separated)'
        $ComputerName = @($raw -split '[,;\s]+' | Where-Object { $_ })
        if ($ComputerName.Count -eq 0) { throw 'No computer names provided.' }
    }

    if ($source -eq 'AD') {
        $useDefault = Confirm-Yes "Use default DC ($defaultDC)?" $true
        if ($useDefault) { $Server = $defaultDC }
        else { $Server = Read-Host 'Enter the domain controller' }
        $sb = Read-Host 'Enter the distinguished name of the OU (blank = entire domain)'
        if ($sb) { $SearchBase = $sb }
        if (-not $PSBoundParameters.ContainsKey('ServersOnly')) {
            $ServersOnly = Confirm-Yes 'Limit to server objects?' $true
        }
        if (-not $PSBoundParameters.ContainsKey('EnabledOnly')) {
            $EnabledOnly = Confirm-Yes 'Enabled accounts only?' $true
        }
    }

    if (-not $SkipAdLookup -and -not $PSBoundParameters.ContainsKey('SkipReplicationMetadata')) {
        $SkipReplicationMetadata = -not (Confirm-Yes 'Include AD replication metadata (UAC/logon/password change DC)? Slow on large lists.' $true)
    }
    if (-not $PSBoundParameters.ContainsKey('SkipLiveInventory')) {
        $SkipLiveInventory = -not (Confirm-Yes 'Ping hosts and collect live hardware/software inventory?' $true)
    }
}

if ([string]::IsNullOrWhiteSpace($Server)) { $Server = $defaultDC }
if ([string]::IsNullOrWhiteSpace($Domain)) { $Domain = $env:USERDNSDOMAIN }
if ([string]::IsNullOrWhiteSpace($OutputFolder)) { $OutputFolder = (Get-Location).Path }

Write-Host ''
Write-Host "Domain controller : $Server" -ForegroundColor Cyan
Write-Host "Output folder     : $OutputFolder" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# 1. Load computer list
# ---------------------------------------------------------------------------

$records = New-Object System.Collections.Generic.List[object]
$extraHeaders = @()
$sourceLabel = $source

if ($source -eq 'Csv' -or $ComputerCsv) {
    Write-Host "Importing CSV: $ComputerCsv" -ForegroundColor Cyan
    $imported = Import-ComputerCsvFile -Path $ComputerCsv
    foreach ($r in $imported.Records) { $records.Add($r) }
    $extraHeaders = @($imported.ExtraHeaders)
    $sourceLabel = "CSV: $ComputerCsv"
    Write-Host ("Loaded {0} computer row(s) from CSV." -f $records.Count)
} elseif ($source -eq 'Names' -or $ComputerName) {
    foreach ($n in @($ComputerName)) {
        $rec = New-ComputerRecord
        $trimmed = $n.Trim()
        if ($trimmed -like '*=*') {
            $rec.DistinguishedName = $trimmed
            $rec.Name = ($trimmed -split ',')[0] -replace '^CN=', ''
        } elseif ($trimmed -like '*.*') {
            $rec.DNSHostName = $trimmed
            $rec.Name = ($trimmed -split '\.')[0]
        } else {
            $rec.Name = $trimmed
            $rec.SamAccountName = $trimmed
        }
        $records.Add($rec)
    }
    $sourceLabel = 'Name list'
} else {
    $sourceLabel = "AD query ($Server)"
}

# AD query as the source (not just enrichment)
$adAvailable = $false
if (-not $SkipAdLookup) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adAvailable = $true
    } catch {
        Write-Warning "ActiveDirectory module not available: $($_.Exception.Message)"
        if ($records.Count -eq 0) { throw }
        Write-Warning 'Continuing with CSV/name data only.'
        $SkipAdLookup = $true
    }
}

$adParamsBase = @{
    Server     = $Server
    Properties = Get-AdComputerProperties
    ErrorAction = 'Stop'
}
if ($SearchBase) { $adParamsBase['SearchBase'] = $SearchBase }
if ($Credential) { $adParamsBase['Credential'] = $Credential }
if ($Domain -and -not $Server) { $adParamsBase['Server'] = $Domain }

if ($adAvailable -and $records.Count -eq 0) {
    Write-Host "Querying AD computer objects on $Server ..." -ForegroundColor Cyan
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
    $adObjects = @(Get-ADComputer @adParams)
    Write-Host ("Found {0} AD computer object(s)." -f $adObjects.Count)
    foreach ($obj in $adObjects) {
        $rec = New-ComputerRecord
        Add-AdAttributesToRecord -Record $rec -AdComputer $obj
        $records.Add($rec)
    }
}

if ($records.Count -eq 0) {
    Write-Warning 'No computer objects to report.'
    return
}

# Optional AD enrichment for CSV / name-list rows
if ($adAvailable -and -not $SkipAdLookup -and ($source -eq 'Csv' -or $source -eq 'Names' -or $ComputerCsv -or $ComputerName)) {
    Write-Host 'Building AD computer index for enrichment...' -ForegroundColor Cyan
    $indexParams = [hashtable]$adParamsBase.Clone()
    $indexParams['Filter'] = '*'
    if ($indexParams.ContainsKey('SearchBase')) { $indexParams.Remove('SearchBase') }
    $allAd = @()
    try {
        $allAd = @(Get-ADComputer @indexParams)
    } catch {
        Write-Warning "AD index query failed: $($_.Exception.Message)"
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

    $matched = 0
    $missed = 0
    $idx = 0
    $total = $records.Count
    foreach ($rec in $records) {
        $idx++
        if ($idx % 25 -eq 0 -or $idx -eq $total) {
            Write-Progress -Activity 'Enriching from AD' -Status "$idx of $total" -PercentComplete ([int](($idx / $total) * 100))
        }
        $adObj = $null
        $dn = [string]$rec.DistinguishedName
        $sam = [string]$rec.SamAccountName
        $dns = [string]$rec.DNSHostName
        $nm = [string]$rec.Name
        if ($dn -and $byDn.ContainsKey($dn)) { $adObj = $byDn[$dn] }
        elseif ($sam -and $bySam.ContainsKey($sam)) { $adObj = $bySam[$sam] }
        elseif ($sam -and $bySam.ContainsKey("$sam$")) { $adObj = $bySam["$sam$"] }
        elseif ($dns -and $byDns.ContainsKey($dns)) { $adObj = $byDns[$dns] }
        elseif ($nm -and $byName.ContainsKey($nm)) { $adObj = $byName[$nm] }
        elseif ($nm -and $bySam.ContainsKey("$nm$")) { $adObj = $bySam["$nm$"] }

        if ($null -eq $adObj -and ($dn -or $sam -or $nm)) {
            $identity = if ($dn) { $dn } elseif ($sam) { $sam } else { $nm }
            try {
                $idParams = @{ Identity = $identity; Server = $Server; Properties = Get-AdComputerProperties; ErrorAction = 'Stop' }
                if ($Credential) { $idParams['Credential'] = $Credential }
                $adObj = Get-ADComputer @idParams
            } catch { $adObj = $null }
        }

        if ($adObj) {
            Add-AdAttributesToRecord -Record $rec -AdComputer $adObj
            $matched++
        } else {
            $missed++
        }
    }
    Write-Progress -Activity 'Enriching from AD' -Completed
    Write-Host "AD match: $matched   not found: $missed"
}

# Filters
if ($ServersOnly -or $EnabledOnly) {
    $filtered = New-Object System.Collections.Generic.List[object]
    foreach ($rec in $records) {
        if ($ServersOnly -and -not (Test-IsServerObject $rec)) { continue }
        if ($EnabledOnly) {
            $en = Convert-ToBool $rec.Enabled
            if ($en -eq $false) { continue }
        }
        $filtered.Add($rec)
    }
    Write-Host ("Filter applied: {0} -> {1} computer(s) (ServersOnly={2}, EnabledOnly={3})" -f $records.Count, $filtered.Count, [bool]$ServersOnly, [bool]$EnabledOnly)
    $records = $filtered
}

if ($records.Count -eq 0) {
    Write-Warning 'No computer objects remain after filtering.'
    return
}

foreach ($rec in $records) { Set-RecordTarget $rec }

# Replication metadata (optional, per object)
if ($adAvailable -and -not $SkipAdLookup -and -not $SkipReplicationMetadata) {
    Write-Host 'Collecting AD replication metadata (UAC / lastLogonTimestamp / pwdLastSet)...' -ForegroundColor Cyan
    $idx = 0
    $total = $records.Count
    foreach ($rec in $records) {
        $idx++
        $pct = [int](($idx / $total) * 100)
        Write-Progress -Activity 'AD replication metadata' -Status "Processing $idx of ${total}: $($rec.Name)" -PercentComplete $pct
        Add-ReplicationMetadataToRecord -Record $rec -DomainController $Server -AdCredential $Credential
    }
    Write-Progress -Activity 'AD replication metadata' -Completed
}

# ---------------------------------------------------------------------------
# 2. Live ping + inventory
# ---------------------------------------------------------------------------

$software = New-Object System.Collections.ArrayList

if (-not $SkipLiveInventory) {
    $liveCandidates = @($records)
    if ($LiveEnabledOnly) {
        $liveCandidates = @($records | Where-Object { (Convert-ToBool $_.Enabled) -ne $false })
    }

    Invoke-ParallelPing -Records $records -TimeoutMs $PingTimeoutMs

    $alive = @($liveCandidates | Where-Object { $_.Ping -eq 'Success' -and $_.Target })
    Write-Host ("{0} of {1} computer(s) replied to ping ({2} selected for live inventory)." -f @($records | Where-Object { $_.Ping -eq 'Success' }).Count, $records.Count, $alive.Count)

    $doSw = -not $SkipSoftwareInventory
    $doHw = -not $SkipHardwareInventory

    if ($alive.Count -gt 0 -and ($doSw -or $doHw)) {
        Write-Host 'Collecting live inventory over WinRM...' -ForegroundColor Cyan
        $targetToRecord = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($rec in $alive) {
            foreach ($k in @($rec.Target, $rec.DNSHostName, $rec.Name, $rec.PingIP)) {
                if ($k -and -not $targetToRecord.ContainsKey([string]$k)) { $targetToRecord[[string]$k] = $rec }
            }
        }

        $icParams = @{
            ComputerName  = @($alive | ForEach-Object { $_.Target } | Select-Object -Unique)
            ScriptBlock   = $script:RemoteInventoryBlock
            ArgumentList  = @([bool]$IncludeSystemComponents, [bool]$doSw, [bool]$doHw)
            ThrottleLimit = $ThrottleLimit
            ErrorAction   = 'SilentlyContinue'
            ErrorVariable = 'wsmanErrors'
        }
        if ($Credential) { $icParams['Credential'] = $Credential }

        $wsmanErrors = $null
        $raw = @()
        try { $raw = @(Invoke-Command @icParams) } catch { $raw = @() }

        foreach ($item in $raw) {
            $t = [string](Get-PropValue $item 'PSComputerName')
            if (-not $t -or -not $targetToRecord.ContainsKey($t)) { continue }
            $rec = $targetToRecord[$t]
            $isMarker = $false
            $mp = $item.PSObject.Properties['__Marker']
            if ($mp -and $mp.Value) { $isMarker = $true }
            if ($isMarker) {
                $rec.InventoryMethod = 'WinRM'
                Apply-HardwareMarker -Record $rec -Item $item
                continue
            }
            if ($doSw -and (Get-PropValue $item 'DisplayName')) {
                [void]$software.Add([PSCustomObject]@{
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

        if ($wsmanErrors) {
            foreach ($e in @($wsmanErrors)) {
                $t = $null
                if ($e.TargetObject) { $t = [string]$e.TargetObject }
                if (-not $t -and $e.OriginInfo) { $t = [string]$e.OriginInfo.PSComputerName }
                if ($t -and $targetToRecord.ContainsKey($t) -and -not $targetToRecord[$t].InventoryMethod) {
                    $targetToRecord[$t].InventoryError = 'WinRM: ' + ($e.Exception.Message -replace '\s+', ' ')
                }
            }
        }

        $fallback = @($alive | Where-Object { -not $_.InventoryMethod })
        if ($fallback.Count -gt 0) {
            Write-Host ("WinRM failed on {0} host(s); trying WMI / Remote Registry..." -f $fallback.Count) -ForegroundColor Yellow
        }
        $fbIndex = 0
        foreach ($rec in $fallback) {
            $fbIndex++
            Write-Host ("  Fallback {0}/{1}: {2}" -f $fbIndex, $fallback.Count, $rec.Target)
            $hwOk = $false
            $swOk = $false
            if ($doHw) { $hwOk = Invoke-WmiHardwareFallback -Record $rec -Credential $Credential }
            if ($doSw) { $swOk = Invoke-RemoteRegistrySoftware -Record $rec -IncludeSys $IncludeSystemComponents -Results $software }
            if ($hwOk -and -not $rec.InventoryMethod) { $rec.InventoryMethod = 'WMI' }
            if (-not $hwOk -and -not $swOk -and -not $rec.InventoryMethod) { $rec.InventoryMethod = 'Failed' }
        }

        foreach ($rec in $alive) {
            if (-not $rec.InventoryMethod) { $rec.InventoryMethod = 'Failed' }
        }
    }
} else {
    Write-Host 'Live inventory skipped.' -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# 3. Output
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder | Out-Null
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$domainTag = if ($Domain) { ($Domain -replace '[^A-Za-z0-9\.\-]', '_') } else { 'report' }
$excelPath  = Join-Path $OutputFolder ("ServerInventory_{0}_{1}.xlsx" -f $domainTag, $stamp)
$compCsvOut = Join-Path $OutputFolder ("Computers_{0}_{1}.csv" -f $domainTag, $stamp)
$invCsvOut  = Join-Path $OutputFolder ("SoftwareInventory_{0}_{1}.csv" -f $domainTag, $stamp)
$statusCsvOut = Join-Path $OutputFolder ("ServerStatus_{0}_{1}.csv" -f $domainTag, $stamp)

$exportColumns = New-Object 'System.Collections.Generic.List[string]'
foreach ($c in $script:ComputerColumns) { [void]$exportColumns.Add($c) }
foreach ($h in $extraHeaders) {
    if (-not ($exportColumns | Where-Object { $_ -ieq $h })) { [void]$exportColumns.Add($h) }
}

$records | Select-Object -Property @($exportColumns.ToArray() + @('Target')) |
    Export-Csv -Path $compCsvOut -NoTypeInformation -Encoding UTF8

$software | Export-Csv -Path $invCsvOut -NoTypeInformation -Encoding UTF8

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
            Error           = $_.InventoryError
            Enabled         = $_.Enabled
            IsServer        = $_.IsServer
        }
    }
)
$statusRows | Export-Csv -Path $statusCsvOut -NoTypeInformation -Encoding UTF8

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
        if ($writeIndex % 25 -eq 0 -or $writeIndex -eq $totalWrite) {
            Write-Progress -Activity 'Writing Excel rows' -Status "Row $writeIndex of $totalWrite" -PercentComplete ([int](($writeIndex / $totalWrite) * 100))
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
    Write-Progress -Activity 'Writing Excel rows' -Completed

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

    $swNames = @(
        'ComputerName', 'DNSHostName', 'IPAddress', 'OperatingSystem',
        'DisplayName', 'DisplayVersion', 'Publisher', 'InstallDate',
        'InstallLocation', 'Architecture', 'KeyName', 'Method'
    )
    $existingSoft = $package.Workbook.Worksheets['SoftwareInventory']
    if ($existingSoft) { $package.Workbook.Worksheets.Delete('SoftwareInventory') }
    $wsSoft = $package.Workbook.Worksheets.Add('SoftwareInventory')
    Write-WorksheetFromObjects -Worksheet $wsSoft -Objects @($software) -Columns $swNames -DateColumns @() -ActivityName 'Writing software rows'

    $stNames = @('ComputerName', 'Target', 'OperatingSystem', 'IPAddress', 'Ping', 'Method', 'AppCount', 'Error', 'Enabled', 'IsServer')
    $existingStatus = $package.Workbook.Worksheets['ServerStatus']
    if ($existingStatus) { $package.Workbook.Worksheets.Delete('ServerStatus') }
    $wsStatus = $package.Workbook.Worksheets.Add('ServerStatus')
    Write-WorksheetFromObjects -Worksheet $wsStatus -Objects $statusRows -Columns $stNames -DateColumns @() -ActivityName 'Writing status rows'

    $pingOk   = @($records | Where-Object { $_.Ping -eq 'Success' }).Count
    $invOk    = @($records | Where-Object { $_.InventoryMethod -eq 'WinRM' -or $_.InventoryMethod -like '*RemoteRegistry*' -or $_.InventoryMethod -eq 'WMI' }).Count
    $invFail  = @($records | Where-Object { $_.InventoryMethod -eq 'Failed' }).Count
    $enabledN = @($records | Where-Object { (Convert-ToBool $_.Enabled) -eq $true }).Count
    $serverN  = @($records | Where-Object { Test-IsServerObject $_ }).Count

    $existingSum = $package.Workbook.Worksheets['Summary']
    if ($existingSum) { $package.Workbook.Worksheets.Delete('Summary') }
    $wsSum = $package.Workbook.Worksheets.Add('Summary')
    $summaryRows = @(
        [PSCustomObject]@{ Property = 'Generated';              Value = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
        [PSCustomObject]@{ Property = 'Source';                 Value = $sourceLabel }
        [PSCustomObject]@{ Property = 'Domain';                 Value = $Domain }
        [PSCustomObject]@{ Property = 'DomainController';       Value = $Server }
        [PSCustomObject]@{ Property = 'SearchBase';             Value = $SearchBase }
        [PSCustomObject]@{ Property = 'Computers';              Value = $records.Count }
        [PSCustomObject]@{ Property = 'Enabled';                Value = $enabledN }
        [PSCustomObject]@{ Property = 'Servers';                Value = $serverN }
        [PSCustomObject]@{ Property = 'PingSuccess';            Value = $pingOk }
        [PSCustomObject]@{ Property = 'Inventoried';            Value = $invOk }
        [PSCustomObject]@{ Property = 'PingedButFailed';        Value = $invFail }
        [PSCustomObject]@{ Property = 'SoftwareRows';           Value = $software.Count }
        [PSCustomObject]@{ Property = 'ServersOnly';            Value = [bool]$ServersOnly }
        [PSCustomObject]@{ Property = 'EnabledOnly';            Value = [bool]$EnabledOnly }
        [PSCustomObject]@{ Property = 'SkipAdLookup';           Value = [bool]$SkipAdLookup }
        [PSCustomObject]@{ Property = 'SkipReplicationMetadata'; Value = [bool]$SkipReplicationMetadata }
        [PSCustomObject]@{ Property = 'SkipLiveInventory';      Value = [bool]$SkipLiveInventory }
        [PSCustomObject]@{ Property = 'Workbook';               Value = $excelPath }
        [PSCustomObject]@{ Property = 'ComputersCsv';           Value = $compCsvOut }
        [PSCustomObject]@{ Property = 'SoftwareCsv';            Value = $invCsvOut }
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

$ok     = @($records | Where-Object { $_.InventoryMethod -eq 'WinRM' -or $_.InventoryMethod -like '*RemoteRegistry*' -or $_.InventoryMethod -eq 'WMI' }).Count
$failed = @($records | Where-Object { $_.InventoryMethod -eq 'Failed' }).Count
$noPing = @($records | Where-Object { $_.Ping -ne 'Success' }).Count

Write-Host ''
Write-Host "Computers in report : $($records.Count)"
Write-Host "No ping reply       : $noPing"
Write-Host "Inventoried         : $ok"
Write-Host "Pinged but failed   : $failed"
Write-Host "Software rows       : $($software.Count)"
Write-Host "Computers CSV       : $compCsvOut"
Write-Host "Software CSV        : $invCsvOut"
Write-Host "Status CSV          : $statusCsvOut"
if ($excelOk) {
    Write-Host "Excel workbook      : $excelPath" -ForegroundColor Green
} else {
    Write-Host "Excel workbook      : (not written — install the ImportExcel module)" -ForegroundColor Yellow
}
Write-Host 'Done.' -ForegroundColor Green
