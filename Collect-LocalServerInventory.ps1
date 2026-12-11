#Requires -Version 5.1
<#
.SYNOPSIS
    Collects hardware, installed software, and Windows roles/features on the
    local computer and writes a JSON snapshot for scheduled-task use.

.DESCRIPTION
    Run this on each server (manually or as a scheduled task) so software and
    role inventory does not depend on WinRM. The JSON is shaped for Excel /
    Power Query, HTML templates, and SQL Server OPENJSON.

    Software is read from Uninstall registry keys (not Win32_Product).
    Roles come from Get-WindowsFeature when Server Manager is present,
    otherwise Win32_ServerFeature.

    By default the script overwrites one stable file per host:

        LocalInventory_<COMPUTERNAME>.json

    Pass -KeepHistory to also keep timestamped copies. Pass -SharePath to copy
    the file to a central share that Get-ServerInventoryReport.ps1 can read
    with -LocalInventoryPath.

    Settings can live in a JSON control file (variables + collector/report
    sections). Use -ControlFile, or place ServerInventory.control.json beside
    this script or under %ProgramData%\ServerInventory. Command-line values
    override the file. A sample is samples/ServerInventory.control.json.

.PARAMETER ControlFile
    Path to ServerInventory.control.json. If omitted, the script loads one
    from the script directory or %ProgramData%\ServerInventory when present.

.PARAMETER WriteControlFile
    Write (or refresh) a control JSON with the current settings and exit.
    Uses -ControlFile if supplied, otherwise %ProgramData%\ServerInventory.

.PARAMETER OutputFolder
    Folder for the JSON file. Default: %ProgramData%\ServerInventory

.PARAMETER SharePath
    Optional UNC or local folder. After a successful write the JSON is copied
    here so a central report can pick it up without WinRM.

.PARAMETER IncludeSystemComponents
    Include Uninstall keys with SystemComponent=1.

.PARAMETER SkipSoftware
    Do not enumerate installed applications.

.PARAMETER SkipHardware
    Do not collect CIM/WMI hardware and OS data.

.PARAMETER SkipRoles
    Do not enumerate Windows roles / features.

.PARAMETER KeepHistory
    Also write LocalInventory_<COMPUTERNAME>_yyyyMMdd_HHmmss.json.

.PARAMETER AlsoCsv
    Write Computers / Software / Roles CSV copies beside the JSON.

.PARAMETER RegisterScheduledTask
    Register (or update) a daily scheduled task that runs this script, then
    exit unless -RunNow is also passed.

.PARAMETER UnregisterScheduledTask
    Remove the scheduled task named by -TaskName and exit.

.PARAMETER TaskName
    Scheduled task name. Default: Collect-LocalServerInventory

.PARAMETER DailyAt
    Daily start time (24-hour or DateTime-parseable). Default: 02:00

.PARAMETER RunNow
    After registering the task, start it immediately.

.EXAMPLE
    .\Collect-LocalServerInventory.ps1
    Collect once and write JSON under %ProgramData%\ServerInventory.

.EXAMPLE
    .\Collect-LocalServerInventory.ps1 -SharePath '\\fileserver\ServerInventory$'
    Collect locally and copy the JSON to a central share.

.EXAMPLE
    .\Collect-LocalServerInventory.ps1 -ControlFile .\ServerInventory.control.json
    Collect using paths and flags from the JSON control file.

.EXAMPLE
    .\Collect-LocalServerInventory.ps1 -RegisterScheduledTask -ControlFile .\ServerInventory.control.json
    Install a SYSTEM daily task that reads the control file (short command line).

.EXAMPLE
    .\Collect-LocalServerInventory.ps1 -RegisterScheduledTask -SharePath '\\fileserver\ServerInventory$' -DailyAt 02:30
    Install a SYSTEM daily task that writes JSON to the share.

.EXAMPLE
    .\Get-ServerInventoryReport.ps1 -ComputerCsv .\Computers.csv -Domain contoso.com -CsvKeyField DNSHostName -LocalInventoryPath '\\fileserver\ServerInventory$' -SkipWinRM
    Build the combined report from AD plus the local JSON files, with no WinRM.

.NOTES
    PowerShell  : 5.1 (Windows PowerShell)
    Privileges  : local Administrators (or SYSTEM) to read Uninstall hives and
                  Server Manager features; registering the task requires admin.
    Companion   : Get-ServerInventoryReport.ps1 -LocalInventoryPath
#>

[CmdletBinding()]
param(
    [string]$ControlFile,

    [switch]$WriteControlFile,

    [string]$OutputFolder,

    [string]$SharePath,

    [switch]$IncludeSystemComponents,

    [switch]$SkipSoftware,

    [switch]$SkipHardware,

    [switch]$SkipRoles,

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
$script:SchemaVersion = '1.0'
$script:Kind = 'LocalServerInventory'
$script:ControlApplied = @{}
$script:ControlVariables = @{}
$script:ControlFileUsed = ''
$script:ControlObject = $null

function Get-ScriptDirectory {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { return $PSScriptRoot }
    return (Split-Path -Parent $MyInvocation.MyCommand.Definition)
}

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
        return $val
    }
    return $Default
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

function Import-JsonObject {
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $raw = $ser.DeserializeObject($text)
        return (ConvertFrom-JsonToken $raw)
    } catch {
        return ($text | ConvertFrom-Json)
    }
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
        return (Join-Path $prog 'ServerInventory.control.json')
    }
    return $null
}

function Get-ControlSection {
    param($Root, [string]$Name)
    if ($null -eq $Root) { return $null }
    $sec = Get-PropValue $Root $Name
    if ($null -ne $sec) { return $sec }
    return $null
}

function Get-DefaultControlObject {
    $vars = [ordered]@{}
    if ($script:ControlVariables -and $script:ControlVariables.Count -gt 0) {
        foreach ($k in $script:ControlVariables.Keys) { $vars[$k] = $script:ControlVariables[$k] }
    } else {
        $vars['InventoryShare'] = '\\fileserver\ServerInventory$'
        $vars['InventoryLocal'] = '%ProgramData%\ServerInventory'
        $vars['DomainDns'] = 'contoso.com'
        $vars['CsvPath'] = 'D:\Reports\Computers.csv'
        $vars['CsvKeyField'] = 'DNSHostName'
        $vars['ReportFolder'] = 'D:\Reports\ServerInventory'
    }
    $existingReport = $null
    if ($script:ControlObject) { $existingReport = Get-ControlSection $script:ControlObject 'report' }
    $report = [ordered]@{
        ComputerCsv               = '%CsvPath%'
        ComputerName              = @()
        Domain                    = '%DomainDns%'
        Server                    = ''
        CsvKeyField               = '%CsvKeyField%'
        SearchBase                = ''
        OutputFolder              = '%ReportFolder%'
        TemplatePath              = ''
        PingTimeoutMs             = 1000
        ThrottleLimit             = 32
        ServersOnly               = $true
        EnabledOnly               = $true
        SkipAdLookup              = $false
        SkipReplicationMetadata   = $false
        SkipLiveInventory         = $false
        SkipSoftwareInventory     = $false
        SkipHardwareInventory     = $false
        SkipRolesInventory        = $false
        IncludeSystemComponents   = $false
        LiveEnabledOnly           = $true
        WinRMUseSSL               = $false
        LocalInventoryPath        = '%InventoryShare%'
        LocalInventoryMaxAgeDays  = 0
        SkipWinRM                 = $true
        SkipRemoteFallback        = $true
    }
    if ($existingReport) {
        foreach ($p in $existingReport.PSObject.Properties) {
            $report[$p.Name] = $p.Value
        }
    }
    [ordered]@{
        schemaVersion = '1.0'
        kind          = 'ServerInventoryControl'
        readme        = 'Put shared paths and names in variables, then reference them as %Name%. Command-line parameters override this file. Do not store passwords or credentials here.'
        variables     = $vars
        collector     = [ordered]@{
            OutputFolder              = $(if ($OutputFolder) { $OutputFolder } else { '%InventoryLocal%' })
            SharePath                 = [string]$SharePath
            IncludeSystemComponents   = [bool]$IncludeSystemComponents
            SkipSoftware              = [bool]$SkipSoftware
            SkipHardware              = [bool]$SkipHardware
            SkipRoles                 = [bool]$SkipRoles
            KeepHistory               = [bool]$KeepHistory
            AlsoCsv                   = [bool]$AlsoCsv
            TaskName                  = $(if ($TaskName) { $TaskName } else { 'Collect-LocalServerInventory' })
            DailyAt                   = $(if ($DailyAt) { $DailyAt } else { '02:00' })
        }
        report        = $report
    }
}

function Apply-CollectorControlSection {
    param($Section)
    if ($null -eq $Section) { return }

    $strings = @{
        OutputFolder = @('OutputFolder')
        SharePath    = @('SharePath')
        TaskName     = @('TaskName')
        DailyAt      = @('DailyAt')
    }
    foreach ($name in $strings.Keys) {
        if ($PSBoundParameters.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $strings[$name]
        if ($null -eq $raw -or ($raw -is [string] -and [string]::IsNullOrWhiteSpace($raw))) { continue }
        Set-Variable -Name $name -Value (Expand-ControlString ([string]$raw)) -Scope Script
        $script:ControlApplied[$name] = $true
    }

    $bools = @{
        IncludeSystemComponents = @('IncludeSystemComponents')
        SkipSoftware            = @('SkipSoftware')
        SkipHardware            = @('SkipHardware')
        SkipRoles               = @('SkipRoles')
        KeepHistory             = @('KeepHistory')
        AlsoCsv                 = @('AlsoCsv')
    }
    foreach ($name in $bools.Keys) {
        if ($PSBoundParameters.ContainsKey($name)) { continue }
        $raw = Get-PropValue $Section $bools[$name]
        $b = Convert-ToBool $raw
        if ($null -eq $b) { continue }
        Set-Variable -Name $name -Value $b -Scope Script
        $script:ControlApplied[$name] = $true
    }
}

function Import-AndApplyControlFile {
    param(
        [string]$Path,
        [string]$SectionName
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Control file not found: $Path"
    }
    $obj = Import-JsonObject -Path $Path
    $kind = [string](Get-PropValue $obj @('kind', 'Kind'))
    if ($kind -and $kind -ne 'ServerInventoryControl') {
        Write-Warning "Control file kind is '$kind' (expected ServerInventoryControl). Loading anyway."
    }
    $script:ControlObject = $obj
    $script:ControlFileUsed = $Path
    Set-ControlVariables -Variables (Get-PropValue $obj @('variables', 'Variables'))
    $section = Get-ControlSection $obj $SectionName
    if ($null -eq $section) { $section = $obj }
    if ($SectionName -eq 'collector') {
        Apply-CollectorControlSection -Section $section
    }
    Write-Host "Control file      : $Path" -ForegroundColor Cyan
}

function Convert-WmiDateLocal {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    try { return [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$Value) } catch { return $null }
}

function Convert-ToIsoDate {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return $null }
    if ($Value -is [datetime]) {
        return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    return [string]$Value
}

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
        return Convert-ToIsoDate $InputObject
    }
    if ($InputObject -is [enum]) { return [string]$InputObject }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in $InputObject.Keys) {
            $h[[string]$k] = Convert-ToPlainObject $InputObject[$k]
        }
        return $h
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($item in $InputObject) {
            [void]$list.Add((Convert-ToPlainObject $item))
        }
        return $list
    }
    $h = @{}
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -like '_*') { continue }
        if ($p.MemberType -ne 'NoteProperty' -and $p.MemberType -ne 'Property') { continue }
        try {
            $h[$p.Name] = Convert-ToPlainObject $p.Value
        } catch { }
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
        $json = $plain | ConvertTo-Json -Depth 8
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

function Get-UninstallSoftware {
    param([bool]$IncludeSys)

    $apps = New-Object System.Collections.ArrayList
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
                Method          = 'Local'
            })
        }
    }
    return ,$apps
}

function Get-LocalWindowsRoles {
    $roleRows = New-Object System.Collections.ArrayList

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
                    Name         = $nm
                    DisplayName  = $dn
                    FeatureType  = Get-RemoteProp $f 'FeatureType'
                    Parent       = Get-RemoteProp $f 'Parent'
                    Path         = Get-RemoteProp $f 'Path'
                    InstallState = Get-RemoteProp $f 'InstallState'
                    Method       = 'Local'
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
                    Name         = $(if ($id) { $id } else { $dn })
                    DisplayName  = $dn
                    FeatureType  = 'ServerFeature'
                    Parent       = Get-RemoteProp $f 'ParentID'
                    Path         = ''
                    InstallState = 'Installed'
                    Method       = 'Local'
                })
            }
        } catch { }
    }

    return ,$roleRows
}

function Get-LocalHardware {
    $marker = [ordered]@{
        Name              = $env:COMPUTERNAME
        DNSHostName       = ''
        Domain            = ''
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
        OperatingSystem   = ''
        OSVersion         = ''
        OSArchitecture    = ''
        LiveIPs           = ''
        MACAddress        = ''
        HotfixCount       = $null
        Shares            = ''
        HardwareError     = ''
    }

    $errors = New-Object System.Collections.ArrayList

    try {
        $cs = Get-CimOrWmi -Class 'Win32_ComputerSystem'
        $marker.Name = [string]$cs.Name
        $marker.Manufacturer = [string]$cs.Manufacturer
        $marker.Model = [string]$cs.Model
        if ($cs.TotalPhysicalMemory) {
            $marker.RAMGB = [math]::Round(([double]$cs.TotalPhysicalMemory) / 1GB, 2)
        }
        $marker.LogicalProcessors = $cs.NumberOfLogicalProcessors
        $csDomain = [string](Get-PropValue $cs 'Domain')
        $csDns = [string](Get-PropValue $cs 'DNSHostName')
        if ($csDomain) { $marker.Domain = $csDomain }
        if ($csDns -and $csDns -like '*.*') {
            $marker.DNSHostName = $csDns
        } elseif ($csDns -and $csDomain -and $csDomain -notmatch '^(WORKGROUP|)$') {
            $marker.DNSHostName = "$csDns.$csDomain"
        } elseif ($cs.Name -and $csDomain -and $csDomain -notmatch '^(WORKGROUP|)$') {
            $marker.DNSHostName = "$($cs.Name).$csDomain"
        }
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
        [void]$errors.Add('ComputerSystem: ' + ($_.Exception.Message -replace '\s+', ' '))
    }

    if ([string]::IsNullOrWhiteSpace($marker.DNSHostName)) {
        try {
            $fqdn = [System.Net.Dns]::GetHostEntry('localhost').HostName
            if ($fqdn) { $marker.DNSHostName = [string]$fqdn }
        } catch { }
    }
    if ([string]::IsNullOrWhiteSpace($marker.Domain) -and $env:USERDNSDOMAIN) {
        $marker.Domain = $env:USERDNSDOMAIN
    }
    if ([string]::IsNullOrWhiteSpace($marker.Name)) {
        $marker.Name = $env:COMPUTERNAME
    }

    try {
        $os = Get-CimOrWmi -Class 'Win32_OperatingSystem'
        $marker.OperatingSystem = [string]$os.Caption
        $marker.OSVersion = [string]$os.Version
        $marker.OSArchitecture = [string]$os.OSArchitecture
        $boot = Convert-WmiDateLocal $os.LastBootUpTime
        $marker.LastBootTime = $boot
        if ($boot) {
            $marker.UptimeDays = [math]::Round(((Get-Date) - $boot).TotalDays, 1)
        }
    } catch {
        [void]$errors.Add('OperatingSystem: ' + ($_.Exception.Message -replace '\s+', ' '))
    }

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

    if ($errors.Count -gt 0) {
        $marker.HardwareError = ($errors -join ' | ')
    }
    return [PSCustomObject]$marker
}

function Get-QuotedArg {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '""' }
    if ($Value -match '[\s"]') {
        return '"' + ($Value -replace '"', '\"') + '"'
    }
    return $Value
}

function Get-CollectorTaskArguments {
    param(
        [string]$ScriptPath,
        [string]$OutFolder,
        [string]$Share,
        [bool]$IncludeSys,
        [bool]$NoSoftware,
        [bool]$NoHardware,
        [bool]$NoRoles,
        [bool]$History,
        [bool]$Csv,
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
    if ($ControlPath) {
        [void]$parts.Add('-ControlFile')
        [void]$parts.Add((Get-QuotedArg $ControlPath))
        return ($parts -join ' ')
    }
    if ($OutFolder) {
        [void]$parts.Add('-OutputFolder')
        [void]$parts.Add((Get-QuotedArg $OutFolder))
    }
    if ($Share) {
        [void]$parts.Add('-SharePath')
        [void]$parts.Add((Get-QuotedArg $Share))
    }
    if ($IncludeSys) { [void]$parts.Add('-IncludeSystemComponents') }
    if ($NoSoftware) { [void]$parts.Add('-SkipSoftware') }
    if ($NoHardware) { [void]$parts.Add('-SkipHardware') }
    if ($NoRoles) { [void]$parts.Add('-SkipRoles') }
    if ($History) { [void]$parts.Add('-KeepHistory') }
    if ($Csv) { [void]$parts.Add('-AlsoCsv') }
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
        [string]$OutFolder,
        [string]$Share,
        [string]$At,
        [bool]$IncludeSys,
        [bool]$NoSoftware,
        [bool]$NoHardware,
        [bool]$NoRoles,
        [bool]$History,
        [bool]$Csv,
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

    $arg = Get-CollectorTaskArguments -ScriptPath $ScriptPath -OutFolder $OutFolder -Share $Share `
        -IncludeSys $IncludeSys -NoSoftware $NoSoftware -NoHardware $NoHardware -NoRoles $NoRoles `
        -History $History -Csv $Csv -ControlPath $ControlPath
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
        $cmd = 'powershell.exe'
        $psi = Start-Process -FilePath 'schtasks.exe' -ArgumentList @(
            '/Create', '/TN', $Name, '/SC', 'DAILY', '/ST', $tr,
            '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/F',
            '/TR', "$cmd $arg"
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

# ---------------------------------------------------------------------------
# Task registration / removal (no collection)
# ---------------------------------------------------------------------------

$scriptPath = $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($scriptPath)) {
    $scriptPath = Join-Path (Get-ScriptDirectory) 'Collect-LocalServerInventory.ps1'
}
$scriptDir = Get-ScriptDirectory

$resolvedControl = $null
try {
    $resolvedControl = Resolve-ControlFilePath -Explicit $ControlFile -ScriptDir $scriptDir
} catch { $resolvedControl = $null }
if ($resolvedControl -and (Test-Path -LiteralPath $resolvedControl)) {
    Import-AndApplyControlFile -Path $resolvedControl -SectionName 'collector'
} elseif ($ControlFile -and -not $WriteControlFile) {
    throw "Control file not found: $ControlFile"
}

if ([string]::IsNullOrWhiteSpace($OutputFolder)) {
    $OutputFolder = Join-Path $env:ProgramData 'ServerInventory'
}

if ($WriteControlFile) {
    $writePath = Resolve-ControlFilePath -Explicit $ControlFile -ScriptDir $scriptDir -ForWrite
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $writePath))) {
        New-Item -ItemType Directory -Path (Split-Path -Parent $writePath) -Force | Out-Null
    }
    $json = ConvertTo-Utf8Json (Get-DefaultControlObject)
    Write-Utf8File -Path $writePath -Content $json
    Write-Host "Wrote control file $writePath" -ForegroundColor Green
    return
}

if ($UnregisterScheduledTask) {
    Unregister-LocalInventoryTask -Name $TaskName
    return
}

if ($RegisterScheduledTask) {
    $taskControl = $script:ControlFileUsed
    if ([string]::IsNullOrWhiteSpace($taskControl)) {
        $taskControl = Join-Path $OutputFolder 'ServerInventory.control.json'
    }
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $taskControl))) {
        New-Item -ItemType Directory -Path (Split-Path -Parent $taskControl) -Force | Out-Null
    }
    Write-Utf8File -Path $taskControl -Content (ConvertTo-Utf8Json (Get-DefaultControlObject))
    Write-Host "Control file      : $taskControl" -ForegroundColor Cyan
    Register-LocalInventoryTask -Name $TaskName -ScriptPath $scriptPath -OutFolder $OutputFolder `
        -Share $SharePath -At $DailyAt -IncludeSys $IncludeSystemComponents `
        -NoSoftware $SkipSoftware -NoHardware $SkipHardware -NoRoles $SkipRoles `
        -History $KeepHistory -Csv $AlsoCsv -StartNow $RunNow -ControlPath $taskControl
    return
}

# ---------------------------------------------------------------------------
# Collect
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
}

$collectedLocal = Get-Date
$collectedUtc = $collectedLocal.ToUniversalTime()
$computerName = $env:COMPUTERNAME
$logDir = Join-Path $OutputFolder 'Logs'
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}
$logPath = Join-Path $logDir ("Collect-LocalServerInventory_{0}_{1}.log" -f $computerName, $collectedLocal.ToString('yyyyMMdd_HHmmss'))
try { Start-Transcript -Path $logPath -Append -ErrorAction SilentlyContinue | Out-Null } catch { }

$exitCode = 0
try {
    Write-Host ("Collecting local inventory on {0} at {1:yyyy-MM-dd HH:mm:ss}" -f $computerName, $collectedLocal) -ForegroundColor Cyan

    $hardware = $null
    $hardwareError = ''
    if (-not $SkipHardware) {
        Write-Host '  Hardware / OS...'
        $hardware = Get-LocalHardware
        $hardwareError = [string](Get-PropValue $hardware 'HardwareError')
    } else {
        $hardware = [PSCustomObject]@{
            Name            = $computerName
            DNSHostName     = ''
            Domain          = $env:USERDNSDOMAIN
            OperatingSystem = ''
        }
    }

    $apps = New-Object System.Collections.ArrayList
    if (-not $SkipSoftware) {
        Write-Host '  Installed software (Uninstall registry)...'
        $apps = Get-UninstallSoftware -IncludeSys $IncludeSystemComponents
    }

    $roleRows = New-Object System.Collections.ArrayList
    if (-not $SkipRoles) {
        Write-Host '  Windows roles / features...'
        $roleRows = Get-LocalWindowsRoles
    }

    $roleNames = New-Object System.Collections.ArrayList
    $allNames = New-Object System.Collections.ArrayList
    foreach ($r in $roleRows) {
        $label = if ($r.Name) { [string]$r.Name } else { [string]$r.DisplayName }
        if ($label) { [void]$allNames.Add($label) }
        if ([string]$r.FeatureType -eq 'Role' -and $label) { [void]$roleNames.Add($label) }
    }

    $hostName = [string](Get-PropValue $hardware 'Name')
    if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = $computerName }
    $dns = [string](Get-PropValue $hardware 'DNSHostName')
    $os = [string](Get-PropValue $hardware 'OperatingSystem')
    $ip = [string](Get-PropValue $hardware 'LiveIPs')
    if ($ip -and $ip.Contains(';')) { $ip = ($ip -split ';' | Select-Object -First 1).Trim() }

    $softwareOut = New-Object System.Collections.ArrayList
    foreach ($app in $apps) {
        [void]$softwareOut.Add([PSCustomObject]@{
            ComputerName    = $hostName
            DNSHostName     = $dns
            IPAddress       = $ip
            OperatingSystem = $os
            DisplayName     = $app.DisplayName
            DisplayVersion  = $app.DisplayVersion
            Publisher       = $app.Publisher
            InstallDate     = $app.InstallDate
            InstallLocation = $app.InstallLocation
            Architecture    = $app.Architecture
            KeyName         = $app.KeyName
            Method          = 'Local'
            CollectedUtc    = (Convert-ToIsoDate $collectedUtc)
        })
    }

    $rolesOut = New-Object System.Collections.ArrayList
    foreach ($r in $roleRows) {
        [void]$rolesOut.Add([PSCustomObject]@{
            ComputerName    = $hostName
            DNSHostName     = $dns
            IPAddress       = $ip
            OperatingSystem = $os
            Name            = $r.Name
            DisplayName     = $r.DisplayName
            FeatureType     = $r.FeatureType
            Parent          = $r.Parent
            Path            = $r.Path
            InstallState    = $r.InstallState
            Method          = 'Local'
            CollectedUtc    = (Convert-ToIsoDate $collectedUtc)
        })
    }

    $installedRoles = ''
    $roleCount = 0
    if ($roleNames.Count -gt 0) {
        $installedRoles = (@($roleNames) | Select-Object -Unique) -join '; '
        $roleCount = $roleNames.Count
    } else {
        $installedRoles = (@($allNames) | Select-Object -Unique) -join '; '
        $roleCount = $roleRows.Count
    }
    $windowsFeatures = (@($allNames) | Select-Object -Unique) -join '; '

    $computer = [ordered]@{
        Name              = $hostName
        DNSHostName       = $dns
        Domain            = [string](Get-PropValue $hardware 'Domain')
        OperatingSystem   = $os
        OSVersion         = Get-PropValue $hardware 'OSVersion'
        OSArchitecture    = Get-PropValue $hardware 'OSArchitecture'
        DomainRole        = Get-PropValue $hardware 'DomainRole'
        Manufacturer      = Get-PropValue $hardware 'Manufacturer'
        Model             = Get-PropValue $hardware 'Model'
        SerialNumber      = Get-PropValue $hardware 'SerialNumber'
        BIOSVersion       = Get-PropValue $hardware 'BIOSVersion'
        Processor         = Get-PropValue $hardware 'Processor'
        Cores             = Get-PropValue $hardware 'Cores'
        LogicalProcessors = Get-PropValue $hardware 'LogicalProcessors'
        RAMGB             = Get-PropValue $hardware 'RAMGB'
        DiskC_SizeGB      = Get-PropValue $hardware 'DiskC_SizeGB'
        DiskC_FreeGB      = Get-PropValue $hardware 'DiskC_FreeGB'
        LastBootTime      = Convert-ToIsoDate (Get-PropValue $hardware 'LastBootTime')
        UptimeDays        = Get-PropValue $hardware 'UptimeDays'
        LiveIPs           = Get-PropValue $hardware 'LiveIPs'
        MACAddress        = Get-PropValue $hardware 'MACAddress'
        HotfixCount       = Get-PropValue $hardware 'HotfixCount'
        Shares            = Get-PropValue $hardware 'Shares'
        InstalledRoles    = $installedRoles
        WindowsFeatures   = $windowsFeatures
        RoleCount         = $roleCount
        FeatureCount      = $roleRows.Count
        AppCount          = $softwareOut.Count
        InventoryMethod   = 'Local'
        InventoryError    = $hardwareError
        CollectedUtc      = Convert-ToIsoDate $collectedUtc
        CollectedLocal    = $collectedLocal.ToString('yyyy-MM-ddTHH:mm:ss')
    }

    $controlMeta = [ordered]@{
        file      = $script:ControlFileUsed
        variables = $script:ControlVariables
    }
    $payload = [ordered]@{
        schemaVersion  = $script:SchemaVersion
        kind           = $script:Kind
        collectedUtc   = Convert-ToIsoDate $collectedUtc
        collectedLocal = $collectedLocal.ToString('yyyy-MM-ddTHH:mm:ss')
        control        = [PSCustomObject]$controlMeta
        computer       = [PSCustomObject]$computer
        software       = @($softwareOut.ToArray())
        roles          = @($rolesOut.ToArray())
    }

    $safeName = ($hostName -replace '[^A-Za-z0-9\.\-]', '_')
    if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = 'computer' }
    $jsonName = "LocalInventory_$safeName.json"
    $jsonPath = Join-Path $OutputFolder $jsonName
    $json = ConvertTo-Utf8Json $payload
    Write-Utf8File -Path $jsonPath -Content $json
    Write-Host "Wrote $jsonPath" -ForegroundColor Green

    $written = New-Object System.Collections.ArrayList
    [void]$written.Add($jsonPath)

    if ($KeepHistory) {
        $histName = "LocalInventory_{0}_{1}.json" -f $safeName, $collectedLocal.ToString('yyyyMMdd_HHmmss')
        $histPath = Join-Path $OutputFolder $histName
        Write-Utf8File -Path $histPath -Content $json
        [void]$written.Add($histPath)
        Write-Host "Wrote $histPath"
    }

    if ($AlsoCsv) {
        $compCsv = Join-Path $OutputFolder ("Computers_{0}.csv" -f $safeName)
        $swCsv = Join-Path $OutputFolder ("SoftwareInventory_{0}.csv" -f $safeName)
        $roleCsv = Join-Path $OutputFolder ("RolesInventory_{0}.csv" -f $safeName)
        [PSCustomObject]$computer | Export-Csv -Path $compCsv -NoTypeInformation -Encoding UTF8
        $softwareOut | Export-Csv -Path $swCsv -NoTypeInformation -Encoding UTF8
        $rolesOut | Export-Csv -Path $roleCsv -NoTypeInformation -Encoding UTF8
        [void]$written.Add($compCsv)
        [void]$written.Add($swCsv)
        [void]$written.Add($roleCsv)
        Write-Host "Wrote CSV copies in $OutputFolder"
    }

    if (-not [string]::IsNullOrWhiteSpace($SharePath)) {
        if (-not (Test-Path -LiteralPath $SharePath)) {
            try {
                New-Item -ItemType Directory -Path $SharePath -Force | Out-Null
            } catch {
                Write-Warning "Share path is not reachable: $SharePath ($($_.Exception.Message))"
                $exitCode = 2
            }
        }
        if (Test-Path -LiteralPath $SharePath) {
            foreach ($f in $written) {
                try {
                    Copy-Item -LiteralPath $f -Destination $SharePath -Force
                    Write-Host ("Copied {0} -> {1}" -f (Split-Path -Leaf $f), $SharePath)
                } catch {
                    Write-Warning "Copy to share failed for $f : $($_.Exception.Message)"
                    $exitCode = 2
                }
            }
        }
    }

    Write-Host ''
    Write-Host ("Computer           : {0}" -f $hostName)
    Write-Host ("DNS host name      : {0}" -f $dns)
    Write-Host ("Operating system   : {0}" -f $os)
    Write-Host ("Software rows      : {0}" -f $softwareOut.Count)
    Write-Host ("Role / feature rows: {0}" -f $rolesOut.Count)
    Write-Host ("JSON               : {0}" -f $jsonPath)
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
} finally {
    try { Stop-Transcript | Out-Null } catch { }
}

exit $exitCode
