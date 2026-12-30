#Requires -Version 5.1
<#
.SYNOPSIS
    Inventory scheduled tasks on Windows Server 2008 and later (and Windows Vista+).

.DESCRIPTION
    Collects Task Scheduler 2.0 tasks from the local machine and/or remote servers.
    Windows PowerShell 5.1 on the machine that runs this script; targets may be as
    old as Server 2008 (where Get-ScheduledTask does not exist).

    For each host the script tries methods in order until one returns tasks:

      1. WinRM  - Get-ScheduledTask + Get-ScheduledTaskInfo (Server 2012 / Windows 8+)
      2. COM    - Schedule.Service Task Scheduler 2.0 API (Server 2008 / Vista+)
      3. CIM    - MSFT_ScheduledTask in root/Microsoft/Windows/TaskScheduler (2012+)
      4. schtasks.exe /Query  (every supported OS; English column names preferred)
      5. Task XML - local %SystemRoot%\System32\Tasks or \\host\C$\Windows\System32\Tasks

    Each row records CollectionMethod so you can see which fallback succeeded.
    Output is always CSV (tasks + per-host status). An HTML dashboard is written
    by default. Excel is written when the ImportExcel module is installed.

.PARAMETER ComputerName
    One or more names, DNS names, or IPs. Aliases: CN, Name, PSComputerName, DNSHostName.
    Pipeline input is accepted. With no names and no CSV, an interactive
    source picker is shown (CSV file dialog, typed names, or local).

.PARAMETER ComputerCsv
    CSV of computer objects. Identity column is -CsvKeyField, or you are asked
    which column to use (file picker / interactive) / the first of DNSHostName,
    Name, ComputerName, CN that exists (non-interactive).

.PARAMETER PickCsv
    Open a Windows file-picker dialog and import the selected computer CSV.
    Implied when you run the script with no computer names and choose option 1.

.PARAMETER CsvKeyField
    Column to use from the computer CSV (for example Name or DNSHostName).
    If omitted in an interactive session, the script lists columns with sample
    values and asks which to key on.

.PARAMETER Credential
    Alternate credentials for WinRM, COM Connect, CIM, schtasks, and the admin share.

.PARAMETER OutputFolder
    Folder for CSV / HTML / Excel. Defaults to the script directory.

.PARAMETER ExcludeMicrosoftTasks
    Skip tasks under \Microsoft\ (OS maintenance tasks). Custom tasks are kept.

.PARAMETER TaskName
    Wildcard filter against the task name (for example 'Backup*').

.PARAMETER TaskPath
    Wildcard filter against the folder path (for example '\MyOrg\*').

.PARAMETER Method
    Force a single method: Auto (default), WinRM, Com, Cim, SchTasks, Xml.

.PARAMETER SkipPing
    Do not ICMP-ping targets before collecting.

.PARAMETER SkipUnreachable
    Skip collection for hosts that do not reply to ping. Default is to
    still attempt WinRM/COM even if ping fails (ICMP is not required).

.PARAMETER TryUnreachable
    Deprecated alias: collection is attempted after a ping miss unless
    you pass -SkipUnreachable.

.PARAMETER PingTimeoutMs
    ICMP timeout in milliseconds. Default 4000 (same as ping.exe).

.PARAMETER ThrottleLimit
    WinRM and COM fan-out. Default 32.

.PARAMETER WinRMUseSSL
    Use WinRM over HTTPS (5986) first. Certificate errors are ignored either way.

.PARAMETER SkipHtml
    Do not write the HTML report.

.PARAMETER SkipExcel
    Do not write an Excel workbook even if ImportExcel is present.

.PARAMETER NoLaunch
    Do not open the HTML report when the run finishes.

.PARAMETER PassThru
    Emit task objects to the pipeline in addition to writing files.

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1
    Interactive: pick CSV (file dialog), type names, or inventory this computer.

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1 -PickCsv -ExcludeMicrosoftTasks -Credential (Get-Credential)
    File picker for a computer CSV, then inventory every host in that file.

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1 -ComputerName srv01, srv02.contoso.com -ExcludeMicrosoftTasks
    Remote inventory of two servers, omitting \Microsoft\ tasks.

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1 -ComputerCsv .\Computers.csv -CsvKeyField DNSHostName -Credential (Get-Credential)
    Inventory every host in a CSV using explicit credentials (needed for 2008 COM / schtasks).

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1 -ComputerName old08.contoso.com -Method Com
    Force the Task Scheduler 2.0 COM API (the method that works on Server 2008).

.EXAMPLE
    Get-Content .\servers.txt | .\Get-ScheduledTaskInventory.ps1 -SkipPing
    Names from a text file; skip ICMP and collect over WinRM/COM.

.EXAMPLE
    .\Get-ScheduledTaskInventory.ps1 -PickCsv -SkipUnreachable
    Skip hosts that do not answer ping (ICMP miss is otherwise not a skip).

.NOTES
    PowerShell  : 5.1 on the caller (WMF 5.1 is supported on Server 2008 R2 SP1+)
    Targets     : Windows Server 2008 / Vista and later
    Rights      : local Administrators (or equivalent) on each target
    2008 notes  : Get-ScheduledTask is an OS cmdlet from Server 2012, not from WMF.
                  COM (Schedule.Service) and schtasks.exe are the 2008-capable paths.
                  schtasks /U /P puts the password on the process command line; COM
                  and WinRM are preferred when credentials are supplied.
#>

[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'Name', 'PSComputerName', 'DNSHostName')]
    [string[]]$ComputerName,

    [string]$ComputerCsv,

    [switch]$PickCsv,

    [string]$CsvKeyField,

    [System.Management.Automation.PSCredential]$Credential,

    [string]$OutputFolder,

    [switch]$ExcludeMicrosoftTasks,

    [string]$TaskName,

    [string]$TaskPath,

    [ValidateSet('Auto', 'WinRM', 'Com', 'Cim', 'SchTasks', 'Xml')]
    [string]$Method = 'Auto',

    [switch]$SkipPing,

    [switch]$SkipUnreachable,

    [switch]$TryUnreachable,

    [int]$PingTimeoutMs = 4000,

    [int]$ThrottleLimit = 32,

    [switch]$WinRMUseSSL,

    [switch]$SkipHtml,

    [switch]$SkipExcel,

    [switch]$NoLaunch,

    [switch]$PassThru
)

begin {
    Set-StrictMode -Version 2
    $ErrorActionPreference = 'Continue'
    $script:PipelineNames = New-Object System.Collections.Generic.List[string]
}

process {
    foreach ($n in @($ComputerName)) {
        if (-not [string]::IsNullOrWhiteSpace($n)) {
            [void]$script:PipelineNames.Add($n.Trim())
        }
    }
}

end {
    Set-StrictMode -Version 2
    $ErrorActionPreference = 'Continue'

    #region Helpers

    function Get-PropValue {
        param(
            $InputObject,
            [string[]]$Name,
            $Default = $null
        )
        if ($null -eq $InputObject) { return $Default }
        $props = $null
        try { $props = $InputObject.PSObject.Properties } catch { return $Default }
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

    function Convert-ToDate {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return $null }
        if ($Value -is [datetime]) {
            if ($Value.Year -lt 1980) { return $null }
            return $Value
        }
        $s = [string]$Value
        if ($s -match '^(N/A|Never|Disabled|N\/A)$') { return $null }
        $dto = New-Object datetime
        if ([datetime]::TryParse($s, [ref]$dto)) {
            if ($dto.Year -lt 1980) { return $null }
            return $dto
        }
        return $null
    }

    function Format-TaskDate {
        param($Value)
        $dt = Convert-ToDate $Value
        if ($null -eq $dt) { return '' }
        return $dt.ToString('yyyy-MM-dd HH:mm:ss')
    }

    function Convert-TaskResult {
        param($Value)
        $blank = [PSCustomObject]@{ Raw = $null; Hex = ''; Name = '' }
        if ($null -eq $Value -or $Value -eq '') { return $blank }
        $n = $null
        try { $n = [int64]$Value } catch {
            return [PSCustomObject]@{ Raw = $Value; Hex = [string]$Value; Name = [string]$Value }
        }
        $u = [uint32]($n -band [int64]0xFFFFFFFF)
        $hex = '0x{0:X8}' -f $u
        $map = @{
            '0x00000000' = 'SUCCESS'
            '0x00000001' = 'ERROR / Incorrect function'
            '0x0000000A' = 'ERROR_BAD_ENVIRONMENT'
            '0x0000000B' = 'ERROR_BAD_FORMAT'
            '0x00000002' = 'ERROR_FILE_NOT_FOUND'
            '0x00000003' = 'ERROR_PATH_NOT_FOUND'
            '0x00000005' = 'ERROR_ACCESS_DENIED'
            '0x00041300' = 'SCHED_S_TASK_READY'
            '0x00041301' = 'SCHED_S_TASK_RUNNING'
            '0x00041302' = 'SCHED_S_TASK_DISABLED'
            '0x00041303' = 'SCHED_S_TASK_HAS_NOT_RUN'
            '0x00041304' = 'SCHED_S_TASK_NO_MORE_RUNS'
            '0x00041305' = 'SCHED_S_TASK_NOT_SCHEDULED'
            '0x00041306' = 'SCHED_S_TASK_TERMINATED'
            '0x00041307' = 'SCHED_S_TASK_NO_VALID_TRIGGERS'
            '0x00041308' = 'SCHED_S_EVENT_TRIGGER'
            '0x8004130A' = 'SCHED_E_TASK_NOT_READY'
            '0x8004130B' = 'SCHED_E_TASK_NOT_RUNNING'
            '0x8004130C' = 'SCHED_E_SERVICE_NOT_INSTALLED'
            '0x8004130D' = 'SCHED_E_CANNOT_OPEN_TASK'
            '0x8004130E' = 'SCHED_E_INVALID_TASK'
            '0x8004130F' = 'SCHED_E_ACCOUNT_INFORMATION_NOT_SET'
            '0x80041310' = 'SCHED_E_ACCOUNT_NAME_NOT_FOUND'
            '0x80041311' = 'SCHED_E_ACCOUNT_DBASE_CORRUPT'
            '0x80041312' = 'SCHED_E_NO_SECURITY_SERVICES'
            '0x80041313' = 'SCHED_E_UNKNOWN_OBJECT_VERSION'
            '0x80041314' = 'SCHED_E_UNSUPPORTED_ACCOUNT_OPTION'
            '0x8004131F' = 'SCHED_E_ALREADY_RUNNING'
            '0x80041321' = 'SCHED_E_MALFORMEDXML'
            '0x80041323' = 'SCHED_E_INVALIDVALUE'
            '0x80041327' = 'SCHED_E_SERVICE_NOT_RUNNING'
            '0x80070002' = 'ERROR_FILE_NOT_FOUND'
            '0x80070005' = 'ERROR_ACCESS_DENIED'
            '0x8007052E' = 'ERROR_LOGON_FAILURE'
            '0x800710E0' = 'ERROR_NOT_READY (logon / operator refused)'
            '0xC000013A' = 'STATUS_CONTROL_C_EXIT'
        }
        $name = $hex
        if ($map.ContainsKey($hex)) { $name = $map[$hex] }
        return [PSCustomObject]@{ Raw = $n; Hex = $hex; Name = $name }
    }

    function Convert-TaskState {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        if ($Value -is [string] -and $Value -notmatch '^\d+$') { return $Value }
        try {
            $n = [int]$Value
            switch ($n) {
                0 { return 'Unknown' }
                1 { return 'Disabled' }
                2 { return 'Queued' }
                3 { return 'Ready' }
                4 { return 'Running' }
                default { return [string]$Value }
            }
        } catch { return [string]$Value }
    }

    function Convert-LogonType {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        if ($Value -is [string] -and $Value -notmatch '^\d+$') { return $Value }
        try {
            switch ([int]$Value) {
                0 { return 'None' }
                1 { return 'Password' }
                2 { return 'S4U' }
                3 { return 'InteractiveToken' }
                4 { return 'Group' }
                5 { return 'ServiceAccount' }
                6 { return 'InteractiveTokenOrPassword' }
                default { return [string]$Value }
            }
        } catch { return [string]$Value }
    }

    function Convert-RunLevel {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        $s = [string]$Value
        if ($s -match 'Highest|LUA|Limited|Least') { return $s }
        try {
            switch ([int]$Value) {
                0 { return 'LeastPrivilege' }
                1 { return 'HighestAvailable' }
                default { return $s }
            }
        } catch { return $s }
    }

    function Convert-TriggerTypeName {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        if ($Value -is [string] -and $Value -notmatch '^\d+$') {
            return ($Value -replace '^MSFT_Task', '' -replace 'Trigger$', '')
        }
        try {
            switch ([int]$Value) {
                0 { return 'Event' }
                1 { return 'Time' }
                2 { return 'Daily' }
                3 { return 'Weekly' }
                4 { return 'Monthly' }
                5 { return 'MonthlyDOW' }
                6 { return 'Idle' }
                7 { return 'Registration' }
                8 { return 'Boot' }
                9 { return 'Logon' }
                10 { return 'SessionStateChange' }
                11 { return 'Custom' }
                default { return [string]$Value }
            }
        } catch { return [string]$Value }
    }

    function Convert-CompatibilityName {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        if ($Value -is [string] -and $Value -notmatch '^\d+$') { return $Value }
        try {
            switch ([int]$Value) {
                0 { return 'AT' }
                1 { return 'XP' }
                2 { return 'Vista' }
                3 { return 'Win7' }
                4 { return 'Win8' }
                5 { return 'Win10' }
                6 { return 'Win10TH1' }
                default { return [string]$Value }
            }
        } catch { return [string]$Value }
    }

    function Convert-MultipleInstances {
        param($Value)
        if ($null -eq $Value -or $Value -eq '') { return '' }
        if ($Value -is [string] -and $Value -notmatch '^\d+$') { return $Value }
        try {
            switch ([int]$Value) {
                0 { return 'Parallel' }
                1 { return 'Queue' }
                2 { return 'IgnoreNew' }
                3 { return 'StopExisting' }
                default { return [string]$Value }
            }
        } catch { return [string]$Value }
    }

    $script:SidNameCache = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase)

    function Convert-AccountIdentity {
        param(
            [string]$Value,
            [string]$Kind
        )
        $blank = @{ Name = ''; Sid = ''; Kind = $Kind }
        if ([string]::IsNullOrWhiteSpace($Value)) { return $blank }
        $raw = $Value.Trim()
        $cacheKey = $Kind + '|' + $raw
        if ($script:SidNameCache.ContainsKey($cacheKey)) {
            return $script:SidNameCache[$cacheKey]
        }

        $wellKnownSid = @{
            'S-1-5-18'     = @{ Name = 'NT AUTHORITY\SYSTEM'; Kind = 'User' }
            'S-1-5-19'     = @{ Name = 'NT AUTHORITY\LOCAL SERVICE'; Kind = 'User' }
            'S-1-5-20'     = @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Kind = 'User' }
            'S-1-5-4'      = @{ Name = 'NT AUTHORITY\INTERACTIVE'; Kind = 'Group' }
            'S-1-5-11'     = @{ Name = 'NT AUTHORITY\Authenticated Users'; Kind = 'Group' }
            'S-1-5-13'     = @{ Name = 'NT AUTHORITY\TERMINAL SERVER USER'; Kind = 'Group' }
            'S-1-5-32-544' = @{ Name = 'BUILTIN\Administrators'; Kind = 'Group' }
            'S-1-5-32-545' = @{ Name = 'BUILTIN\Users'; Kind = 'Group' }
            'S-1-5-32-546' = @{ Name = 'BUILTIN\Guests'; Kind = 'Group' }
            'S-1-5-32-547' = @{ Name = 'BUILTIN\Power Users'; Kind = 'Group' }
            'S-1-5-32-551' = @{ Name = 'BUILTIN\Backup Operators'; Kind = 'Group' }
            'S-1-5-32-555' = @{ Name = 'BUILTIN\Remote Desktop Users'; Kind = 'Group' }
            'S-1-5-32-568' = @{ Name = 'BUILTIN\IIS_IUSRS'; Kind = 'Group' }
        }
        $wellKnownName = @{
            'SYSTEM'                            = @{ Name = 'NT AUTHORITY\SYSTEM'; Kind = 'User'; Sid = 'S-1-5-18' }
            'NT AUTHORITY\SYSTEM'               = @{ Name = 'NT AUTHORITY\SYSTEM'; Kind = 'User'; Sid = 'S-1-5-18' }
            'LOCAL SERVICE'                     = @{ Name = 'NT AUTHORITY\LOCAL SERVICE'; Kind = 'User'; Sid = 'S-1-5-19' }
            'NT AUTHORITY\LOCAL SERVICE'        = @{ Name = 'NT AUTHORITY\LOCAL SERVICE'; Kind = 'User'; Sid = 'S-1-5-19' }
            'LOCALSERVICE'                      = @{ Name = 'NT AUTHORITY\LOCAL SERVICE'; Kind = 'User'; Sid = 'S-1-5-19' }
            'NETWORK SERVICE'                   = @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Kind = 'User'; Sid = 'S-1-5-20' }
            'NT AUTHORITY\NETWORK SERVICE'      = @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Kind = 'User'; Sid = 'S-1-5-20' }
            'NETWORKSERVICE'                    = @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Kind = 'User'; Sid = 'S-1-5-20' }
            'INTERACTIVE'                       = @{ Name = 'NT AUTHORITY\INTERACTIVE'; Kind = 'Group'; Sid = 'S-1-5-4' }
            'NT AUTHORITY\INTERACTIVE'          = @{ Name = 'NT AUTHORITY\INTERACTIVE'; Kind = 'Group'; Sid = 'S-1-5-4' }
            'AUTHENTICATED USERS'               = @{ Name = 'NT AUTHORITY\Authenticated Users'; Kind = 'Group'; Sid = 'S-1-5-11' }
            'NT AUTHORITY\AUTHENTICATED USERS'  = @{ Name = 'NT AUTHORITY\Authenticated Users'; Kind = 'Group'; Sid = 'S-1-5-11' }
            'ADMINISTRATORS'                    = @{ Name = 'BUILTIN\Administrators'; Kind = 'Group'; Sid = 'S-1-5-32-544' }
            'BUILTIN\ADMINISTRATORS'            = @{ Name = 'BUILTIN\Administrators'; Kind = 'Group'; Sid = 'S-1-5-32-544' }
            'USERS'                             = @{ Name = 'BUILTIN\Users'; Kind = 'Group'; Sid = 'S-1-5-32-545' }
            'BUILTIN\USERS'                     = @{ Name = 'BUILTIN\Users'; Kind = 'Group'; Sid = 'S-1-5-32-545' }
            'GUESTS'                            = @{ Name = 'BUILTIN\Guests'; Kind = 'Group'; Sid = 'S-1-5-32-546' }
        }

        $result = @{ Name = $raw; Sid = ''; Kind = $Kind }

        $sidObj = $null
        try {
            if ($raw -match '^S-\d-\d+(-\d+)+$') {
                $sidObj = New-Object System.Security.Principal.SecurityIdentifier $raw
            }
        } catch { $sidObj = $null }

        if ($sidObj) {
            $result.Sid = $sidObj.Value
            foreach ($sk in $wellKnownSid.Keys) {
                if ([string]::Equals($sk, $sidObj.Value, [StringComparison]::OrdinalIgnoreCase)) {
                    $result.Name = $wellKnownSid[$sk].Name
                    $result.Kind = $wellKnownSid[$sk].Kind
                    $script:SidNameCache[$cacheKey] = $result
                    return $result
                }
            }
            try {
                $acct = $sidObj.Translate([System.Security.Principal.NTAccount])
                if ($acct) { $result.Name = [string]$acct.Value }
            } catch { }
        } else {
            $mapped = $null
            foreach ($nk in $wellKnownName.Keys) {
                if ([string]::Equals($nk, $raw, [StringComparison]::OrdinalIgnoreCase)) {
                    $mapped = $wellKnownName[$nk]
                    break
                }
            }
            if ($mapped) {
                $allow = $true
                if ([string]::Equals($raw, 'Users', [StringComparison]::OrdinalIgnoreCase) -and $Kind -eq 'User') {
                    $allow = $false
                }
                if ($allow) {
                    $result.Name = $mapped.Name
                    $result.Kind = $mapped.Kind
                    $result.Sid = $mapped.Sid
                    $script:SidNameCache[$cacheKey] = $result
                    return $result
                }
            }
            try {
                $acct = New-Object System.Security.Principal.NTAccount $raw
                $sidObj = $acct.Translate([System.Security.Principal.SecurityIdentifier])
                $result.Sid = $sidObj.Value
                try {
                    $canon = $sidObj.Translate([System.Security.Principal.NTAccount])
                    if ($canon) { $result.Name = [string]$canon.Value }
                } catch { }
            } catch { }
        }

        if ([string]::IsNullOrWhiteSpace($result.Kind)) { $result.Kind = $Kind }
        $script:SidNameCache[$cacheKey] = $result
        return $result
    }

    function Resolve-RunAsPrincipal {
        param(
            [string]$UserId,
            [string]$GroupId
        )
        $user = [string]$UserId
        $group = [string]$GroupId
        if ($user -and -not $group -and $user -match '^(?i:Users|Administrators|Guests|INTERACTIVE|Authenticated Users)$') {
            $group = $user
            $user = ''
        }
        if ($user -and $group) {
            $u = Convert-AccountIdentity -Value $user -Kind 'User'
            $g = Convert-AccountIdentity -Value $group -Kind 'Group'
            $display = $u.Name
            if ($g.Name -and $g.Name -ne $u.Name) { $display = $u.Name + '; group ' + $g.Name }
            return @{ Display = $display; Sid = $(if ($u.Sid) { $u.Sid } else { $g.Sid }); Kind = $(if ($u.Kind) { $u.Kind } else { 'User' }) }
        }
        if ($user) {
            $u = Convert-AccountIdentity -Value $user -Kind 'User'
            return @{ Display = $u.Name; Sid = $u.Sid; Kind = $(if ($u.Kind) { $u.Kind } else { 'User' }) }
        }
        if ($group) {
            $g = Convert-AccountIdentity -Value $group -Kind 'Group'
            $display = $g.Name
            if ($display -and $display -notmatch '\(group\)$') { $display = "$display (group)" }
            return @{ Display = $display; Sid = $g.Sid; Kind = 'Group' }
        }
        return @{ Display = ''; Sid = ''; Kind = '' }
    }

    function Split-TaskPathName {
        param([string]$FullPath, [string]$Name, [string]$Folder)
        $taskName = [string]$Name
        $taskPath = [string]$Folder
        if (-not [string]::IsNullOrWhiteSpace($FullPath)) {
            $full = $FullPath.Trim()
            if (-not $full.StartsWith('\')) { $full = '\' + $full }
            $idx = $full.LastIndexOf('\')
            if ($idx -lt 0) {
                $taskName = $full
                $taskPath = '\'
            } else {
                if ([string]::IsNullOrWhiteSpace($taskName)) {
                    $taskName = $full.Substring($idx + 1)
                }
                if ([string]::IsNullOrWhiteSpace($taskPath)) {
                    if ($idx -le 0) { $taskPath = '\' } else { $taskPath = $full.Substring(0, $idx + 1) }
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($taskPath)) { $taskPath = '\' }
        if (-not $taskPath.StartsWith('\')) { $taskPath = '\' + $taskPath }
        if (-not $taskPath.EndsWith('\')) { $taskPath = $taskPath + '\' }
        if ([string]::IsNullOrWhiteSpace($taskName) -and $taskPath.Length -gt 1) {
            $trim = $taskPath.TrimEnd('\')
            $idx2 = $trim.LastIndexOf('\')
            if ($idx2 -ge 0) {
                $taskName = $trim.Substring($idx2 + 1)
                $taskPath = $trim.Substring(0, $idx2 + 1)
            }
        }
        $fullOut = ($taskPath.TrimEnd('\') + '\' + $taskName) -replace '\\+', '\'
        if (-not $fullOut.StartsWith('\')) { $fullOut = '\' + $fullOut }
        return @{ Name = $taskName; Path = $taskPath; Full = $fullOut }
    }

    function Test-IsMicrosoftTask {
        param([string]$Path, [string]$FullPath)
        $p = $(if ($Path) { $Path } else { $FullPath })
        if ([string]::IsNullOrWhiteSpace($p)) { return $false }
        return [bool]($p -match '(?i)^\\Microsoft(\\|$)')
    }

    function New-TaskRecord {
        param(
            [string]$ComputerName,
            [string]$TaskName,
            [string]$TaskPath,
            [string]$FullPath,
            [string]$State,
            $Enabled,
            $Hidden,
            $LastRunTime,
            $NextRunTime,
            $LastTaskResult,
            $MissedRuns,
            [string]$Author,
            [string]$Description,
            $Registered,
            [string]$RunAsUser,
            [string]$RunAsGroup,
            [string]$LogonType,
            [string]$RunLevel,
            [string]$Actions,
            [string]$Triggers,
            $AllowDemandStart,
            $StartWhenAvailable,
            $WakeToRun,
            $RunOnlyIfIdle,
            $DisallowStartOnBatteries,
            $StopIfGoingOnBatteries,
            [string]$MultipleInstances,
            [string]$ExecutionTimeLimit,
            [string]$Compatibility,
            [string]$CollectionMethod
        )

        $split = Split-TaskPathName -FullPath $FullPath -Name $TaskName -Folder $TaskPath
        $result = Convert-TaskResult $LastTaskResult
        $runAs = Resolve-RunAsPrincipal -UserId $RunAsUser -GroupId $RunAsGroup
        $en = $Enabled
        if ($en -is [string]) {
            if ($en -match '^(1|true|yes|enabled)$') { $en = $true }
            elseif ($en -match '^(0|false|no|disabled)$') { $en = $false }
        }
        [PSCustomObject][ordered]@{
            ComputerName               = $ComputerName
            TaskName                   = $split.Name
            TaskPath                   = $split.Path
            FullPath                   = $split.Full
            State                      = Convert-TaskState $State
            Enabled                    = $en
            Hidden                     = $Hidden
            LastRunTime                = Convert-ToDate $LastRunTime
            NextRunTime                = Convert-ToDate $NextRunTime
            LastTaskResult             = $result.Raw
            LastTaskResultHex          = $result.Hex
            LastTaskResultName         = $result.Name
            MissedRuns                 = $MissedRuns
            Author                     = $Author
            Description                = $Description
            Registered                 = Convert-ToDate $Registered
            RunAsUser                  = $runAs.Display
            RunAsSid                   = $runAs.Sid
            RunAsKind                  = $runAs.Kind
            LogonType                  = Convert-LogonType $LogonType
            RunLevel                   = Convert-RunLevel $RunLevel
            Actions                    = $Actions
            Triggers                   = $Triggers
            AllowDemandStart           = $AllowDemandStart
            StartWhenAvailable         = $StartWhenAvailable
            WakeToRun                  = $WakeToRun
            RunOnlyIfIdle              = $RunOnlyIfIdle
            DisallowStartOnBatteries   = $DisallowStartOnBatteries
            StopIfGoingOnBatteries     = $StopIfGoingOnBatteries
            MultipleInstances          = Convert-MultipleInstances $MultipleInstances
            ExecutionTimeLimit         = $ExecutionTimeLimit
            Compatibility              = Convert-CompatibilityName $Compatibility
            CollectionMethod           = $CollectionMethod
        }
    }

    function ConvertTo-InventoryHostName {
        param([string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
        $n = $Name.Trim()
        $n = $n.Trim([char]0x00A0)
        $n = $n.Trim('"').Trim("'")
        $n = $n.Trim()
        $n = $n -replace '^\\\\+', ''
        if ($n.Contains('\')) { $n = ($n -split '\\')[0] }
        $n = $n.TrimEnd('.')
        if ($n -match '^[A-Za-z0-9][A-Za-z0-9_-]{0,14}\$$') {
            $n = $n.Substring(0, $n.Length - 1)
        }
        return $n
    }

    $script:PingHostScript = {
        param([string]$Name, [int]$TimeoutMs)
        $ErrorActionPreference = 'Continue'
        $result = New-Object PSObject
        $result | Add-Member NoteProperty Ok $false
        $result | Add-Member NoteProperty IP ''
        $result | Add-Member NoteProperty Detail ''

        function Invoke-DotNetPing {
            param([string]$Dest, [int]$Wait)
            $ping = New-Object System.Net.NetworkInformation.Ping
            try {
                $r = $ping.Send($Dest, $Wait)
                if ($r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $ip = $Dest
                    try { $ip = $r.Address.ToString() } catch { }
                    return @{ Ok = $true; IP = $ip }
                }
                return @{ Ok = $false; Detail = [string]$r.Status }
            } catch {
                return @{ Ok = $false; Detail = $_.Exception.Message }
            } finally {
                try { $ping.Dispose() } catch { }
            }
        }

        $v4 = New-Object System.Collections.ArrayList
        $parsed = [System.Net.IPAddress]::Loopback
        if ([System.Net.IPAddress]::TryParse($Name, [ref]$parsed)) {
            if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                [void]$v4.Add($parsed.ToString())
            }
        } else {
            try {
                $entry = [System.Net.Dns]::GetHostEntry($Name)
                foreach ($a in @($entry.AddressList)) {
                    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        [void]$v4.Add($a.ToString())
                    }
                }
            } catch { }
            if ($v4.Count -eq 0) {
                try {
                    foreach ($a in @([System.Net.Dns]::GetHostAddresses($Name))) {
                        if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                            [void]$v4.Add($a.ToString())
                        }
                    }
                } catch { }
            }
        }

        foreach ($ip in $v4) {
            $r = Invoke-DotNetPing -Dest $ip -Wait $TimeoutMs
            if ($r.Ok) {
                $result.Ok = $true
                $result.IP = $r.IP
                $result.Detail = 'ICMP IPv4'
                return $result
            }
        }

        # Same path as Command Prompt: ping.exe uses DNS suffix, LLMNR, NetBIOS.
        $w = [Math]::Max(1000, [int]$TimeoutMs)
        $argSets = New-Object System.Collections.ArrayList
        [void]$argSets.Add(@('-n', '1', '-w', [string]$w, '-4', $Name))
        [void]$argSets.Add(@('-n', '1', '-w', [string]$w, $Name))
        foreach ($pingArgs in $argSets) {
            try {
                $pout = & ping.exe @pingArgs 2>&1 | Out-String
                if ($LASTEXITCODE -eq 0 -and $pout -match 'TTL=') {
                    $result.Ok = $true
                    $m = [regex]::Match($pout, 'Reply from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')
                    if (-not $m.Success) {
                        $m = [regex]::Match($pout, 'from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')
                    }
                    if ($m.Success) { $result.IP = $m.Groups[1].Value }
                    elseif ($v4.Count -gt 0) { $result.IP = [string]$v4[0] }
                    $result.Detail = 'ping.exe'
                    return $result
                }
            } catch { }
        }

        $result.Detail = 'No ICMP reply (IPv4 .NET ping, then ping.exe)'
        return $result
    }

    function Test-IsLocalComputer {
        param([string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) { return $true }
        $n = $Name.Trim().TrimEnd('.')
        $local = New-Object System.Collections.Generic.List[string]
        foreach ($x in @('localhost', '.', '127.0.0.1', '::1', $env:COMPUTERNAME)) {
            if ($x) { [void]$local.Add($x) }
        }
        try { [void]$local.Add([System.Net.Dns]::GetHostName()) } catch { }
        try {
            $entry = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)
            if ($entry.HostName) { [void]$local.Add($entry.HostName) }
        } catch { }
        foreach ($l in $local) {
            if ([string]::Equals($n, $l, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            $short = ($l -split '\.')[0]
            if ($short -and [string]::Equals($n, $short, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            $nShort = ($n -split '\.')[0]
            if ($nShort -and [string]::Equals($nShort, $short, [StringComparison]::OrdinalIgnoreCase) -and ($n -like '*.*') -eq $false) {
                return $true
            }
        }
        return $false
    }

    function Get-CredentialParts {
        param([System.Management.Automation.PSCredential]$Cred)
        if ($null -eq $Cred) { return $null }
        $net = $Cred.GetNetworkCredential()
        $user = $net.UserName
        $domain = $net.Domain
        $userName = [string]$Cred.UserName
        if ([string]::IsNullOrWhiteSpace($domain)) {
            if ($userName -match '\\') {
                $parts = $userName.Split('\', 2)
                $domain = $parts[0]
                $user = $parts[1]
            } elseif ($userName -match '@') {
                $parts = $userName.Split('@', 2)
                $user = $parts[0]
                $domain = $parts[1]
            }
        }
        return @{
            User     = $user
            Domain   = $domain
            Password = $net.Password
            UserName = $userName
        }
    }

    function Release-ComObject {
        param($Object)
        if ($null -eq $Object) { return }
        try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($Object) } catch { }
    }

    function Get-XmlLocalText {
        param($Node, [string]$LocalName)
        if ($null -eq $Node) { return '' }
        try {
            $n = $Node.SelectSingleNode("*[local-name()='$LocalName']")
            if ($n) { return [string]$n.InnerText }
        } catch { }
        return ''
    }

    function Convert-TaskXmlDetails {
        param([string]$XmlText)
        $out = @{
            Author                   = ''
            Description              = ''
            Date                     = ''
            RunAsUser                = ''
            UserId                   = ''
            GroupId                  = ''
            LogonType                = ''
            RunLevel                 = ''
            Actions                  = ''
            Triggers                 = ''
            Enabled                  = $null
            Hidden                   = $null
            AllowDemandStart         = $null
            StartWhenAvailable       = $null
            WakeToRun                = $null
            RunOnlyIfIdle            = $null
            DisallowStartOnBatteries = $null
            StopIfGoingOnBatteries   = $null
            MultipleInstances        = ''
            ExecutionTimeLimit       = ''
            Compatibility            = ''
        }
        if ([string]::IsNullOrWhiteSpace($XmlText)) { return $out }
        $xml = $null
        try {
            $xml = New-Object System.Xml.XmlDocument
            $xml.PreserveWhitespace = $false
            $xml.LoadXml($XmlText)
        } catch { return $out }

        $reg = $xml.SelectSingleNode("//*[local-name()='RegistrationInfo']")
        $out.Author = Get-XmlLocalText $reg 'Author'
        $out.Description = Get-XmlLocalText $reg 'Description'
        $out.Date = Get-XmlLocalText $reg 'Date'

        $prin = $xml.SelectSingleNode("//*[local-name()='Principal']")
        $out.UserId = Get-XmlLocalText $prin 'UserId'
        $out.GroupId = Get-XmlLocalText $prin 'GroupId'
        $out.RunAsUser = $out.UserId
        $out.LogonType = Get-XmlLocalText $prin 'LogonType'
        $out.RunLevel = Get-XmlLocalText $prin 'RunLevel'

        $set = $xml.SelectSingleNode("//*[local-name()='Settings']")
        $en = Get-XmlLocalText $set 'Enabled'
        $hid = Get-XmlLocalText $set 'Hidden'
        if ($en) { $out.Enabled = [bool]($en -match '^(true|1)$') }
        if ($hid) { $out.Hidden = [bool]($hid -match '^(true|1)$') }
        $ads = Get-XmlLocalText $set 'AllowDemandStart'
        if ($ads) { $out.AllowDemandStart = [bool]($ads -match '^(true|1)$') }
        $swa = Get-XmlLocalText $set 'StartWhenAvailable'
        if ($swa) { $out.StartWhenAvailable = [bool]($swa -match '^(true|1)$') }
        $wtr = Get-XmlLocalText $set 'WakeToRun'
        if ($wtr) { $out.WakeToRun = [bool]($wtr -match '^(true|1)$') }
        $roi = Get-XmlLocalText $set 'RunOnlyIfIdle'
        if ($roi) { $out.RunOnlyIfIdle = [bool]($roi -match '^(true|1)$') }
        $dsb = Get-XmlLocalText $set 'DisallowStartIfOnBatteries'
        if ($dsb) { $out.DisallowStartOnBatteries = [bool]($dsb -match '^(true|1)$') }
        $sgb = Get-XmlLocalText $set 'StopIfGoingOnBatteries'
        if ($sgb) { $out.StopIfGoingOnBatteries = [bool]($sgb -match '^(true|1)$') }
        $out.MultipleInstances = Get-XmlLocalText $set 'MultipleInstancesPolicy'
        $out.ExecutionTimeLimit = Get-XmlLocalText $set 'ExecutionTimeLimit'
        $out.Compatibility = Get-XmlLocalText $set 'Compatibility'

        $actionParts = New-Object System.Collections.ArrayList
        foreach ($exec in @($xml.SelectNodes("//*[local-name()='Exec']"))) {
            $cmd = Get-XmlLocalText $exec 'Command'
            $arg = Get-XmlLocalText $exec 'Arguments'
            $line = ($cmd + ' ' + $arg).Trim()
            if ($line) { [void]$actionParts.Add($line) }
        }
        foreach ($com in @($xml.SelectNodes("//*[local-name()='ComHandler']"))) {
            $cls = Get-XmlLocalText $com 'ClassId'
            if ($cls) { [void]$actionParts.Add("COM $cls") }
        }
        foreach ($mail in @($xml.SelectNodes("//*[local-name()='SendEmail']"))) {
            $to = Get-XmlLocalText $mail 'To'
            if ($to) { [void]$actionParts.Add("Email $to") }
        }
        $out.Actions = (@($actionParts) -join '; ')

        $trigParts = New-Object System.Collections.ArrayList
        $trigRoot = $xml.SelectSingleNode("//*[local-name()='Triggers']")
        if ($trigRoot) {
            foreach ($child in @($trigRoot.ChildNodes)) {
                if ($null -eq $child) { continue }
                if ($child.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                $tname = [string]$child.LocalName
                $start = Get-XmlLocalText $child 'StartBoundary'
                $enabledText = Get-XmlLocalText $child 'Enabled'
                $label = $tname
                if ($start) { $label = "$tname ($start)" }
                if ($enabledText -match '^(false|0)$') { $label += ' [disabled]' }
                [void]$trigParts.Add($label)
            }
        }
        $out.Triggers = (@($trigParts) -join '; ')
        return $out
    }

    function Convert-HashtableToTaskRecord {
        param($Item, [string]$ComputerName, [string]$Method)
        if ($null -eq $Item) { return $null }
        $cn = [string](Get-PropValue $Item @('ComputerName', 'PSComputerName', 'HostName') $ComputerName)
        if ([string]::IsNullOrWhiteSpace($cn)) { $cn = $ComputerName }
        New-TaskRecord `
            -ComputerName $cn `
            -TaskName ([string](Get-PropValue $Item 'TaskName')) `
            -TaskPath ([string](Get-PropValue $Item 'TaskPath')) `
            -FullPath ([string](Get-PropValue $Item @('FullPath', 'Path', 'URI'))) `
            -State (Get-PropValue $Item 'State') `
            -Enabled (Get-PropValue $Item 'Enabled') `
            -Hidden (Get-PropValue $Item 'Hidden') `
            -LastRunTime (Get-PropValue $Item 'LastRunTime') `
            -NextRunTime (Get-PropValue $Item 'NextRunTime') `
            -LastTaskResult (Get-PropValue $Item @('LastTaskResult', 'LastRunResult')) `
            -MissedRuns (Get-PropValue $Item 'MissedRuns') `
            -Author ([string](Get-PropValue $Item 'Author')) `
            -Description ([string](Get-PropValue $Item 'Description')) `
            -Registered (Get-PropValue $Item @('Registered', 'Date')) `
            -RunAsUser ([string](Get-PropValue $Item @('RunAsUser', 'UserId'))) `
            -RunAsGroup ([string](Get-PropValue $Item 'GroupId')) `
            -LogonType ([string](Get-PropValue $Item 'LogonType')) `
            -RunLevel ([string](Get-PropValue $Item 'RunLevel')) `
            -Actions ([string](Get-PropValue $Item 'Actions')) `
            -Triggers ([string](Get-PropValue $Item 'Triggers')) `
            -AllowDemandStart (Get-PropValue $Item 'AllowDemandStart') `
            -StartWhenAvailable (Get-PropValue $Item 'StartWhenAvailable') `
            -WakeToRun (Get-PropValue $Item 'WakeToRun') `
            -RunOnlyIfIdle (Get-PropValue $Item 'RunOnlyIfIdle') `
            -DisallowStartOnBatteries (Get-PropValue $Item 'DisallowStartOnBatteries') `
            -StopIfGoingOnBatteries (Get-PropValue $Item 'StopIfGoingOnBatteries') `
            -MultipleInstances ([string](Get-PropValue $Item 'MultipleInstances')) `
            -ExecutionTimeLimit ([string](Get-PropValue $Item 'ExecutionTimeLimit')) `
            -Compatibility ([string](Get-PropValue $Item 'Compatibility')) `
            -CollectionMethod $(if (Get-PropValue $Item 'CollectionMethod') { [string](Get-PropValue $Item 'CollectionMethod') } else { $Method })
    }

    function Test-TaskFilters {
        param($Record, [bool]$ExcludeMicrosoft, [string]$NameFilter, [string]$PathFilter)
        if ($null -eq $Record) { return $false }
        if ($ExcludeMicrosoft -and (Test-IsMicrosoftTask -Path $Record.TaskPath -FullPath $Record.FullPath)) {
            return $false
        }
        if ($NameFilter -and $Record.TaskName -notlike $NameFilter) { return $false }
        if ($PathFilter -and $Record.TaskPath -notlike $PathFilter -and $Record.FullPath -notlike $PathFilter) {
            return $false
        }
        return $true
    }

    function Write-Header {
        param([string]$Text)
        $line = '-' * 70
        Write-Host ""
        Write-Host $line -ForegroundColor DarkCyan
        Write-Host "  $Text" -ForegroundColor Cyan
        Write-Host $line -ForegroundColor DarkCyan
    }

    function Write-Step {
        param([string]$Text)
        Write-Host "  [>] $Text" -ForegroundColor Yellow
    }

    function Write-Ok {
        param([string]$Text)
        Write-Host "  [OK] $Text" -ForegroundColor Green
    }

    function Write-WarnLine {
        param([string]$Text)
        Write-Host "  [!] $Text" -ForegroundColor DarkYellow
    }

    function Write-InfoLine {
        param([string]$Text)
        Write-Host "  [i] $Text" -ForegroundColor Cyan
    }

    function Test-IsInteractiveHost {
        try {
            return [bool]([Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost')
        } catch {
            return $false
        }
    }

    function Get-CsvPathInteractive {
        $path = $null
        $initial = $PSScriptRoot
        if ([string]::IsNullOrWhiteSpace($initial)) {
            try { $initial = [Environment]::GetFolderPath('Desktop') } catch { $initial = (Get-Location).Path }
        }

        $dialogScript = {
            param([string]$Title, [string]$Filter, [string]$InitialDirectory)
            Add-Type -AssemblyName System.Windows.Forms | Out-Null
            $dlg = New-Object System.Windows.Forms.OpenFileDialog
            $dlg.Title = $Title
            $dlg.Filter = $Filter
            $dlg.FilterIndex = 1
            $dlg.Multiselect = $false
            $dlg.CheckFileExists = $true
            $dlg.RestoreDirectory = $true
            if ($InitialDirectory -and (Test-Path -LiteralPath $InitialDirectory)) {
                $dlg.InitialDirectory = $InitialDirectory
            }
            $owner = New-Object System.Windows.Forms.Form
            $owner.TopMost = $true
            $owner.ShowInTaskbar = $false
            try {
                $result = $dlg.ShowDialog($owner)
                if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
                    return [string]$dlg.FileName
                }
            } finally {
                try { $owner.Dispose() } catch { }
                try { $dlg.Dispose() } catch { }
            }
            return ''
        }

        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop | Out-Null
            $isSta = $false
            try {
                $isSta = ([System.Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA')
            } catch { }
            if ($isSta) {
                $path = [string](& $dialogScript 'Select a computer CSV' 'CSV files (*.csv)|*.csv|Text files (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*' $initial)
            } else {
                $rs = [runspacefactory]::CreateRunspace()
                $rs.ApartmentState = 'STA'
                $rs.ThreadOptions = 'ReuseThread'
                $rs.Open()
                $ps = [powershell]::Create()
                $ps.Runspace = $rs
                try {
                    [void]$ps.AddScript($dialogScript.ToString())
                    [void]$ps.AddArgument('Select a computer CSV')
                    [void]$ps.AddArgument('CSV files (*.csv)|*.csv|Text files (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*')
                    [void]$ps.AddArgument($initial)
                    $out = $ps.Invoke()
                    if ($out -and @($out).Count -gt 0) { $path = [string](@($out)[0]) }
                } finally {
                    $ps.Dispose()
                    $rs.Dispose()
                }
            }
        } catch {
            $path = $null
        }

        if ([string]::IsNullOrWhiteSpace($path)) {
            Write-WarnLine 'File picker cancelled or Windows Forms unavailable. Paste a CSV path, or leave blank to abort.'
            $path = Read-Host 'Computer CSV path'
        }
        if (-not [string]::IsNullOrWhiteSpace($path)) {
            $path = $path.Trim().Trim('"')
        }
        return $path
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
        if ($headerList.Count -eq 1) { return [string]$headerList[0] }

        Write-Host ''
        Write-Host 'Select the CSV column that holds the computer name / DNS name:' -ForegroundColor Cyan
        for ($i = 0; $i -lt $headerList.Count; $i++) {
            $h = [string]$headerList[$i]
            $mark = ''
            if ($h -ieq $Default) { $mark = '  [recommended]' }
            $samples = New-Object System.Collections.ArrayList
            if ($null -ne $Records) {
                foreach ($rec in $Records) {
                    $v = Get-PropValue $rec $h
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

        $raw = Read-Host "Enter number or column name [$Default]"
        if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }

        $n = 0
        if ([int]::TryParse($raw, [ref]$n)) {
            if ($n -ge 1 -and $n -le $headerList.Count) { return [string]$headerList[$n - 1] }
        }
        foreach ($h in $headerList) {
            if ($h -ieq $raw) { return [string]$h }
        }
        throw "CSV column '$raw' was not found. Choose one of: $($headerList -join ', ')"
    }

    #endregion Helpers

    #region Collectors

    $script:RemoteTaskBlock = {
        param([bool]$ExcludeMicrosoft)
        $ErrorActionPreference = 'Continue'
        $marker = New-Object PSObject
        $marker | Add-Member NoteProperty __Marker $true
        $marker | Add-Member NoteProperty Method ''
        $marker | Add-Member NoteProperty Error ''
        $marker | Add-Member NoteProperty HostName $env:COMPUTERNAME

        $cmd = Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue
        if ($null -eq $cmd) {
            $marker.Error = 'Get-ScheduledTask not available on this OS'
            $marker
            return
        }

        function Get-RemoteProp {
            param($Object, [string]$Name)
            if ($null -eq $Object) { return $null }
            try {
                $p = $Object.PSObject.Properties[$Name]
                if ($p -and $null -ne $p.Value) { return $p.Value }
            } catch { }
            return $null
        }

        function Format-RemoteActions {
            param($Actions)
            $parts = New-Object System.Collections.ArrayList
            foreach ($a in @($Actions)) {
                if ($null -eq $a) { continue }
                $cls = ''
                try { $cls = [string]$a.CimClass.CimClassName } catch { }
                $exec = [string](Get-RemoteProp $a 'Execute')
                $args = [string](Get-RemoteProp $a 'Arguments')
                if ($exec) {
                    $line = ($exec + ' ' + $args).Trim()
                    [void]$parts.Add($line)
                } elseif ($cls -match 'ComHandler') {
                    [void]$parts.Add('COM ' + [string](Get-RemoteProp $a 'ClassId'))
                } elseif ($cls) {
                    [void]$parts.Add(($cls -replace '^MSFT_Task', ''))
                }
            }
            return (($parts.ToArray()) -join '; ')
        }

        function Format-RemoteTriggers {
            param($Triggers)
            $parts = New-Object System.Collections.ArrayList
            foreach ($tr in @($Triggers)) {
                if ($null -eq $tr) { continue }
                $typeName = ''
                try { $typeName = [string]$tr.CimClass.CimClassName } catch { }
                $typeName = $typeName -replace '^MSFT_Task', '' -replace 'Trigger$', ''
                if (-not $typeName) { $typeName = 'Trigger' }
                $en = $true
                try {
                    $ev = Get-RemoteProp $tr 'Enabled'
                    if ($null -ne $ev) { $en = [bool]$ev }
                } catch { }
                $start = [string](Get-RemoteProp $tr 'StartBoundary')
                $label = $typeName
                if ($start) { $label = "$typeName ($start)" }
                if (-not $en) { $label += ' [disabled]' }
                [void]$parts.Add($label)
            }
            return (($parts.ToArray()) -join '; ')
        }

        $count = 0
        try {
            $tasks = @(Get-ScheduledTask -ErrorAction Stop)
            foreach ($t in $tasks) {
                $tPath = [string](Get-RemoteProp $t 'TaskPath')
                $tName = [string](Get-RemoteProp $t 'TaskName')
                if ($ExcludeMicrosoft -and $tPath -match '(?i)^\\Microsoft(\\|$)') { continue }

                $info = $null
                try { $info = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue } catch { }

                $settings = Get-RemoteProp $t 'Settings'
                $principal = Get-RemoteProp $t 'Principal'

                $row = New-Object PSObject
                $row | Add-Member NoteProperty ComputerName $env:COMPUTERNAME
                $row | Add-Member NoteProperty TaskName $tName
                $row | Add-Member NoteProperty TaskPath $tPath
                $row | Add-Member NoteProperty FullPath ($tPath.TrimEnd('\') + '\' + $tName)
                $row | Add-Member NoteProperty State ([string](Get-RemoteProp $t 'State'))
                $row | Add-Member NoteProperty Enabled (Get-RemoteProp $settings 'Enabled')
                $row | Add-Member NoteProperty Hidden (Get-RemoteProp $settings 'Hidden')
                $row | Add-Member NoteProperty LastRunTime (Get-RemoteProp $info 'LastRunTime')
                $row | Add-Member NoteProperty NextRunTime (Get-RemoteProp $info 'NextRunTime')
                $row | Add-Member NoteProperty LastTaskResult (Get-RemoteProp $info 'LastTaskResult')
                $row | Add-Member NoteProperty MissedRuns (Get-RemoteProp $info 'NumberOfMissedRuns')
                $row | Add-Member NoteProperty Author ([string](Get-RemoteProp $t 'Author'))
                $row | Add-Member NoteProperty Description ([string](Get-RemoteProp $t 'Description'))
                $row | Add-Member NoteProperty Registered (Get-RemoteProp $t 'Date')
                $row | Add-Member NoteProperty RunAsUser ([string](Get-RemoteProp $principal 'UserId'))
                $row | Add-Member NoteProperty UserId ([string](Get-RemoteProp $principal 'UserId'))
                $row | Add-Member NoteProperty GroupId ([string](Get-RemoteProp $principal 'GroupId'))
                $row | Add-Member NoteProperty LogonType ([string](Get-RemoteProp $principal 'LogonType'))
                $row | Add-Member NoteProperty RunLevel ([string](Get-RemoteProp $principal 'RunLevel'))
                $row | Add-Member NoteProperty Actions (Format-RemoteActions (Get-RemoteProp $t 'Actions'))
                $row | Add-Member NoteProperty Triggers (Format-RemoteTriggers (Get-RemoteProp $t 'Triggers'))
                $row | Add-Member NoteProperty AllowDemandStart (Get-RemoteProp $settings 'AllowDemandStart')
                $row | Add-Member NoteProperty StartWhenAvailable (Get-RemoteProp $settings 'StartWhenAvailable')
                $row | Add-Member NoteProperty WakeToRun (Get-RemoteProp $settings 'WakeToRun')
                $row | Add-Member NoteProperty RunOnlyIfIdle (Get-RemoteProp $settings 'RunOnlyIfIdle')
                $row | Add-Member NoteProperty DisallowStartOnBatteries (Get-RemoteProp $settings 'DisallowStartIfOnBatteries')
                $row | Add-Member NoteProperty StopIfGoingOnBatteries (Get-RemoteProp $settings 'StopIfGoingOnBatteries')
                $row | Add-Member NoteProperty MultipleInstances ([string](Get-RemoteProp $settings 'MultipleInstances'))
                $row | Add-Member NoteProperty ExecutionTimeLimit ([string](Get-RemoteProp $settings 'ExecutionTimeLimit'))
                $row | Add-Member NoteProperty Compatibility ([string](Get-RemoteProp $settings 'Compatibility'))
                $row | Add-Member NoteProperty CollectionMethod 'WinRM-ScheduledTasks'
                $row
                $count++
            }
            $marker.Method = 'WinRM-ScheduledTasks'
        } catch {
            $marker.Error = $_.Exception.Message
        }
        $marker
    }

    $script:ComWalkScript = {
        param($Computer, $IsLocal, $User, $Domain, $Password, $ExcludeMicrosoft)
        $ErrorActionPreference = 'Stop'
        function Rel-Com {
            param($Object)
            if ($null -eq $Object) { return }
            try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($Object) } catch { }
        }
        $list = New-Object System.Collections.ArrayList
        $svc = $null
        try {
            $svc = New-Object -ComObject 'Schedule.Service'
            if ($IsLocal) {
                $svc.Connect()
            } elseif ($User) {
                $svc.Connect($Computer, $User, $Domain, $Password)
            } else {
                $svc.Connect($Computer)
            }
            $stack = New-Object System.Collections.Stack
            $stack.Push($svc.GetFolder('\'))
            while ($stack.Count -gt 0) {
                $folder = $stack.Pop()
                try {
                    $fp = ''
                    try { $fp = [string]$folder.Path } catch { }
                    if ($ExcludeMicrosoft -and $fp -match '(?i)^\\Microsoft(\\|$)') { continue }
                    $tasks = $null
                    try { $tasks = $folder.GetTasks(1) } catch { $tasks = $null }
                    if ($tasks) {
                        try {
                            $count = [int]$tasks.Count
                            for ($i = 1; $i -le $count; $i++) {
                                $t = $null
                                try {
                                    $t = $tasks.Item($i)
                                    $ht = New-Object PSObject
                                    $ht | Add-Member NoteProperty ComputerName $Computer
                                    $ht | Add-Member NoteProperty TaskName ([string]$t.Name)
                                    $ht | Add-Member NoteProperty FullPath ([string]$t.Path)
                                    $ht | Add-Member NoteProperty State $t.State
                                    $ht | Add-Member NoteProperty Enabled $t.Enabled
                                    $ht | Add-Member NoteProperty LastRunTime $t.LastRunTime
                                    $ht | Add-Member NoteProperty NextRunTime $t.NextRunTime
                                    $ht | Add-Member NoteProperty LastTaskResult $t.LastTaskResult
                                    $ht | Add-Member NoteProperty MissedRuns $t.NumberOfMissedRuns
                                    $ht | Add-Member NoteProperty Xml ([string]$t.Xml)
                                    [void]$list.Add($ht)
                                } catch { }
                                finally { Rel-Com $t }
                            }
                        } finally { Rel-Com $tasks }
                    }
                    $subs = $null
                    try { $subs = $folder.GetFolders(0) } catch { $subs = $null }
                    if ($subs) {
                        try {
                            $fcount = [int]$subs.Count
                            for ($i = 1; $i -le $fcount; $i++) {
                                try { $stack.Push($subs.Item($i)) } catch { }
                            }
                        } finally { Rel-Com $subs }
                    }
                } finally { Rel-Com $folder }
            }
        } finally {
            Rel-Com $svc
        }
        return $list
    }

    function Convert-ComWalkItemToRecord {
        param($Item, [string]$Computer)
        if ($null -eq $Item) { return $null }
        $xmlText = [string](Get-PropValue $Item 'Xml')
        $x = Convert-TaskXmlDetails $xmlText
        $full = [string](Get-PropValue $Item 'FullPath')
        $folder = ''
        if ($full) {
            $idx = $full.LastIndexOf('\')
            if ($idx -le 0) { $folder = '\' } else { $folder = $full.Substring(0, $idx + 1) }
        }
        New-TaskRecord `
            -ComputerName $Computer `
            -TaskName ([string](Get-PropValue $Item 'TaskName')) `
            -TaskPath $folder `
            -FullPath $full `
            -State (Get-PropValue $Item 'State') `
            -Enabled (Get-PropValue $Item 'Enabled') `
            -Hidden $x.Hidden `
            -LastRunTime (Get-PropValue $Item 'LastRunTime') `
            -NextRunTime (Get-PropValue $Item 'NextRunTime') `
            -LastTaskResult (Get-PropValue $Item 'LastTaskResult') `
            -MissedRuns (Get-PropValue $Item 'MissedRuns') `
            -Author $x.Author `
            -Description $x.Description `
            -Registered $x.Date `
            -RunAsUser $x.UserId `
            -RunAsGroup $x.GroupId `
            -LogonType $x.LogonType `
            -RunLevel $x.RunLevel `
            -Actions $x.Actions `
            -Triggers $x.Triggers `
            -AllowDemandStart $x.AllowDemandStart `
            -StartWhenAvailable $x.StartWhenAvailable `
            -WakeToRun $x.WakeToRun `
            -RunOnlyIfIdle $x.RunOnlyIfIdle `
            -DisallowStartOnBatteries $x.DisallowStartOnBatteries `
            -StopIfGoingOnBatteries $x.StopIfGoingOnBatteries `
            -MultipleInstances $x.MultipleInstances `
            -ExecutionTimeLimit $x.ExecutionTimeLimit `
            -Compatibility $x.Compatibility `
            -CollectionMethod 'COM-Schedule.Service'
    }

    function Get-TasksViaCom {
        param(
            [string]$Computer,
            [string]$DisplayName,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        if ([string]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName = $Computer }
        $list = New-Object System.Collections.ArrayList
        $user = $null
        $domain = $null
        $pass = $null
        if ($Credential) {
            $parts = Get-CredentialParts $Credential
            $user = $parts.User
            $domain = $parts.Domain
            $pass = $parts.Password
        }
        $raw = & $script:ComWalkScript $Computer ([bool](Test-IsLocalComputer $Computer)) $user $domain $pass $ExcludeMicrosoft
        foreach ($item in @($raw)) {
            $rec = Convert-ComWalkItemToRecord -Item $item -Computer $DisplayName
            if ($null -ne $rec) { [void]$list.Add($rec) }
        }
        return ,$list
    }

    function Get-CimActionSummary {
        param($Actions)
        $parts = New-Object System.Collections.ArrayList
        foreach ($a in @($Actions)) {
            if ($null -eq $a) { continue }
            $exec = [string](Get-PropValue $a 'Execute')
            $args = [string](Get-PropValue $a 'Arguments')
            $clsName = ''
            try { $clsName = [string]$a.CimClass.CimClassName } catch { }
            if (-not $clsName) { $clsName = [string](Get-PropValue $a 'CimClassName') }
            if ($exec) {
                [void]$parts.Add((($exec + ' ' + $args).Trim()))
            } elseif ($clsName -match 'ComHandler') {
                [void]$parts.Add('COM ' + [string](Get-PropValue $a 'ClassId'))
            } elseif ($clsName) {
                [void]$parts.Add(($clsName -replace '^MSFT_Task', ''))
            }
        }
        return (@($parts) -join '; ')
    }

    function Get-CimTriggerSummary {
        param($Triggers)
        $parts = New-Object System.Collections.ArrayList
        foreach ($tr in @($Triggers)) {
            if ($null -eq $tr) { continue }
            $typeName = ''
            try { $typeName = [string]$tr.CimClass.CimClassName } catch { }
            $typeName = $typeName -replace '^MSFT_Task', '' -replace 'Trigger$', ''
            if (-not $typeName) { $typeName = [string](Get-PropValue $tr @('PSComputerName', 'CimClassName')) }
            if (-not $typeName) { $typeName = 'Trigger' }
            $start = [string](Get-PropValue $tr 'StartBoundary')
            $label = $typeName
            if ($start) { $label = "$typeName ($start)" }
            $en = Get-PropValue $tr 'Enabled'
            if ($null -ne $en -and -not [bool]$en) { $label += ' [disabled]' }
            [void]$parts.Add($label)
        }
        return (@($parts) -join '; ')
    }

    function Get-TasksViaCim {
        param(
            [string]$Computer,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        $list = New-Object System.Collections.ArrayList
        $session = $null
        $isLocal = Test-IsLocalComputer $Computer
        try {
            $cimParams = @{
                Namespace   = 'root/Microsoft/Windows/TaskScheduler'
                ClassName   = 'MSFT_ScheduledTask'
                ErrorAction = 'Stop'
            }
            if (-not $isLocal) {
                if ($Credential) {
                    $session = New-CimSession -ComputerName $Computer -Credential $Credential -ErrorAction Stop
                    $cimParams['CimSession'] = $session
                } else {
                    $cimParams['ComputerName'] = $Computer
                }
            }
            $tasks = @(Get-CimInstance @cimParams)
            foreach ($t in $tasks) {
                $tPath = [string](Get-PropValue $t 'TaskPath')
                $tName = [string](Get-PropValue $t 'TaskName')
                if ($ExcludeMicrosoft -and (Test-IsMicrosoftTask -Path $tPath -FullPath $tPath)) { continue }
                $settings = Get-PropValue $t 'Settings'
                $principal = Get-PropValue $t 'Principal'
                $rec = New-TaskRecord `
                    -ComputerName $Computer `
                    -TaskName $tName `
                    -TaskPath $tPath `
                    -FullPath ($tPath.TrimEnd('\') + '\' + $tName) `
                    -State (Get-PropValue $t 'State') `
                    -Enabled (Get-PropValue $settings 'Enabled') `
                    -Hidden (Get-PropValue $settings 'Hidden') `
                    -LastRunTime $null `
                    -NextRunTime $null `
                    -LastTaskResult $null `
                    -MissedRuns $null `
                    -Author ([string](Get-PropValue $t 'Author')) `
                    -Description ([string](Get-PropValue $t 'Description')) `
                    -Registered (Get-PropValue $t 'Date') `
                    -RunAsUser ([string](Get-PropValue $principal 'UserId')) `
                    -RunAsGroup ([string](Get-PropValue $principal 'GroupId')) `
                    -LogonType ([string](Get-PropValue $principal 'LogonType')) `
                    -RunLevel ([string](Get-PropValue $principal 'RunLevel')) `
                    -Actions (Get-CimActionSummary (Get-PropValue $t 'Actions')) `
                    -Triggers (Get-CimTriggerSummary (Get-PropValue $t 'Triggers')) `
                    -AllowDemandStart (Get-PropValue $settings 'AllowDemandStart') `
                    -StartWhenAvailable (Get-PropValue $settings 'StartWhenAvailable') `
                    -WakeToRun (Get-PropValue $settings 'WakeToRun') `
                    -RunOnlyIfIdle (Get-PropValue $settings 'RunOnlyIfIdle') `
                    -DisallowStartOnBatteries (Get-PropValue $settings 'DisallowStartIfOnBatteries') `
                    -StopIfGoingOnBatteries (Get-PropValue $settings 'StopIfGoingOnBatteries') `
                    -MultipleInstances ([string](Get-PropValue $settings 'MultipleInstances')) `
                    -ExecutionTimeLimit ([string](Get-PropValue $settings 'ExecutionTimeLimit')) `
                    -Compatibility ([string](Get-PropValue $settings 'Compatibility')) `
                    -CollectionMethod 'CIM-MSFT_ScheduledTask'
                [void]$list.Add($rec)
            }
        } finally {
            if ($session) {
                try { Remove-CimSession $session } catch { }
            }
        }
        return ,$list
    }

    function Get-SchTasksProperty {
        param($Row, [string[]]$Names)
        foreach ($n in $Names) {
            $v = Get-PropValue $Row $n
            if ($null -ne $v -and [string]$v -ne '') { return $v }
        }
        # Localized / odd headers: match by substring
        foreach ($n in $Names) {
            $p = $Row.PSObject.Properties | Where-Object { $_.Name -like "*$n*" } | Select-Object -First 1
            if ($p -and $null -ne $p.Value -and [string]$p.Value -ne '') { return $p.Value }
        }
        return $null
    }

    function Get-TasksViaSchTasks {
        param(
            [string]$Computer,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        $list = New-Object System.Collections.ArrayList
        $args = New-Object System.Collections.ArrayList
        [void]$args.Add('/Query')
        $isLocal = Test-IsLocalComputer $Computer
        if (-not $isLocal) {
            [void]$args.Add('/S')
            [void]$args.Add($Computer)
            if ($Credential) {
                $parts = Get-CredentialParts $Credential
                $user = $parts.UserName
                if (-not $user) { $user = $parts.User }
                [void]$args.Add('/U')
                [void]$args.Add($user)
                [void]$args.Add('/P')
                [void]$args.Add($parts.Password)
            }
        }
        [void]$args.Add('/FO')
        [void]$args.Add('CSV')
        [void]$args.Add('/V')

        $raw = & schtasks.exe @($args.ToArray()) 2>&1
        $exit = $LASTEXITCODE
        $textLines = New-Object System.Collections.ArrayList
        foreach ($line in @($raw)) {
            $s = [string]$line
            if ($s -match '^(INFO:|ERROR:|WARNING:)') { continue }
            if ([string]::IsNullOrWhiteSpace($s)) { continue }
            [void]$textLines.Add($s)
        }
        if ($textLines.Count -eq 0) {
            if ($exit -and $exit -ne 0) {
                throw "schtasks.exe exited $exit"
            }
            throw 'schtasks.exe returned no CSV data'
        }

        $csv = $textLines | ConvertFrom-Csv
        $byKey = @{}
        foreach ($row in @($csv)) {
            $fullName = [string](Get-SchTasksProperty $row @('TaskName', 'Task Name'))
            if ([string]::IsNullOrWhiteSpace($fullName)) { continue }
            if ($ExcludeMicrosoft -and (Test-IsMicrosoftTask -Path $fullName -FullPath $fullName)) { continue }

            $hostName = [string](Get-SchTasksProperty $row @('HostName', 'Host Name'))
            if (-not $hostName) { $hostName = $Computer }
            $status = [string](Get-SchTasksProperty $row @('Status', 'Scheduled Task State'))
            $stateFlag = [string](Get-SchTasksProperty $row @('Scheduled Task State'))
            $enabled = $null
            if ($stateFlag -match '(?i)enable') { $enabled = $true }
            elseif ($stateFlag -match '(?i)disable') { $enabled = $false }
            $state = $status
            if ($enabled -eq $false -and $status -notmatch '(?i)disable') { $state = 'Disabled' }

            $schedule = [string](Get-SchTasksProperty $row @('Schedule Type', 'ScheduleType', 'Schedule'))
            $runAs = [string](Get-SchTasksProperty $row @('Run As User', 'RunAsUser', 'Run As'))
            $author = [string](Get-SchTasksProperty $row @('Author'))
            $comment = [string](Get-SchTasksProperty $row @('Comment', 'Description'))
            $toRun = [string](Get-SchTasksProperty $row @('Task To Run', 'TaskToRun', 'Task to Run'))
            $startIn = [string](Get-SchTasksProperty $row @('Start In', 'StartIn'))
            $actions = $toRun
            if ($startIn -and $toRun -notlike "*$startIn*") { $actions = $toRun }
            $lastRun = Get-SchTasksProperty $row @('Last Run Time', 'LastRunTime')
            $nextRun = Get-SchTasksProperty $row @('Next Run Time', 'NextRunTime')
            $lastRes = Get-SchTasksProperty $row @('Last Result', 'LastResult')
            $logon = [string](Get-SchTasksProperty $row @('Logon Mode', 'LogonMode'))

            $key = $hostName + '|' + $fullName
            if ($byKey.ContainsKey($key)) {
                $existing = $byKey[$key]
                if ($schedule -and $existing.Triggers -notlike "*$schedule*") {
                    $existing.Triggers = @($existing.Triggers, $schedule) -join '; '
                }
                continue
            }

            $rec = New-TaskRecord `
                -ComputerName $hostName `
                -TaskName '' `
                -TaskPath '' `
                -FullPath $fullName `
                -State $state `
                -Enabled $enabled `
                -Hidden $null `
                -LastRunTime $lastRun `
                -NextRunTime $nextRun `
                -LastTaskResult $lastRes `
                -MissedRuns $null `
                -Author $author `
                -Description $comment `
                -Registered $null `
                -RunAsUser $runAs `
                -RunAsGroup '' `
                -LogonType $logon `
                -RunLevel '' `
                -Actions $actions `
                -Triggers $schedule `
                -AllowDemandStart $null `
                -StartWhenAvailable $null `
                -WakeToRun $null `
                -RunOnlyIfIdle $null `
                -DisallowStartOnBatteries $null `
                -StopIfGoingOnBatteries $null `
                -MultipleInstances '' `
                -ExecutionTimeLimit ([string](Get-SchTasksProperty $row @('Stop Task If Runs X Hours and X Mins', 'Stop Task If Runs'))) `
                -Compatibility '' `
                -CollectionMethod 'schtasks.exe'
            $byKey[$key] = $rec
            [void]$list.Add($rec)
        }
        return ,$list
    }

    function Get-TasksViaXml {
        param(
            [string]$Computer,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        $list = New-Object System.Collections.ArrayList
        $isLocal = Test-IsLocalComputer $Computer
        $root = $null
        $drive = $null
        $driveName = 'StiXml' + [guid]::NewGuid().ToString('N').Substring(0, 8)

        try {
            if ($isLocal) {
                $root = Join-Path $env:SystemRoot 'System32\Tasks'
            } else {
                $unc = '\\' + $Computer + '\C$\Windows\System32\Tasks'
                if ($Credential) {
                    $drive = New-PSDrive -Name $driveName -PSProvider FileSystem -Root $unc -Credential $Credential -ErrorAction Stop
                    $root = $drive.Root
                } else {
                    $root = $unc
                }
            }
            if (-not (Test-Path -LiteralPath $root)) {
                throw "Task XML folder not found: $root"
            }

            $files = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue)
            foreach ($f in $files) {
                $rel = $f.FullName.Substring($root.Length).TrimStart('\')
                $full = '\' + ($rel -replace '/', '\')
                if ($ExcludeMicrosoft -and (Test-IsMicrosoftTask -Path $full -FullPath $full)) { continue }
                $xmlText = $null
                try {
                    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
                    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
                        $xmlText = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
                    } elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
                        $xmlText = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
                    } else {
                        $xmlText = [System.IO.File]::ReadAllText($f.FullName)
                    }
                } catch { continue }
                if ([string]::IsNullOrWhiteSpace($xmlText)) { continue }
                if ($xmlText -notmatch '<Task') { continue }

                $x = Convert-TaskXmlDetails $xmlText
                $rec = New-TaskRecord `
                    -ComputerName $Computer `
                    -TaskName '' `
                    -TaskPath '' `
                    -FullPath $full `
                    -State $(if ($x.Enabled -eq $false) { 'Disabled' } else { 'Unknown' }) `
                    -Enabled $x.Enabled `
                    -Hidden $x.Hidden `
                    -LastRunTime $null `
                    -NextRunTime $null `
                    -LastTaskResult $null `
                    -MissedRuns $null `
                    -Author $x.Author `
                    -Description $x.Description `
                    -Registered $x.Date `
                    -RunAsUser $x.UserId `
                    -RunAsGroup $x.GroupId `
                    -LogonType $x.LogonType `
                    -RunLevel $x.RunLevel `
                    -Actions $x.Actions `
                    -Triggers $x.Triggers `
                    -AllowDemandStart $x.AllowDemandStart `
                    -StartWhenAvailable $x.StartWhenAvailable `
                    -WakeToRun $x.WakeToRun `
                    -RunOnlyIfIdle $x.RunOnlyIfIdle `
                    -DisallowStartOnBatteries $x.DisallowStartOnBatteries `
                    -StopIfGoingOnBatteries $x.StopIfGoingOnBatteries `
                    -MultipleInstances $x.MultipleInstances `
                    -ExecutionTimeLimit $x.ExecutionTimeLimit `
                    -Compatibility $x.Compatibility `
                    -CollectionMethod 'TaskXML'
                [void]$list.Add($rec)
            }
        } finally {
            if ($drive) {
                try { Remove-PSDrive -Name $driveName -Force -ErrorAction SilentlyContinue } catch { }
            }
        }
        return ,$list
    }

    function Enable-WinRMSkipCertificateErrors {
        if ($null -eq $script:WinRMSessionOption) {
            try {
                $script:WinRMSessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
            } catch {
                $script:WinRMSessionOption = $null
            }
        }
        try {
            if (-not ([System.Management.Automation.PSTypeName]'StiTrustAllCerts').Type) {
                Add-Type -TypeDefinition @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class StiTrustAllCerts : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int problem) {
        return true;
    }
}
"@
            }
            [System.Net.ServicePointManager]::CertificatePolicy = New-Object StiTrustAllCerts
        } catch { }
        try {
            $tls12 = [System.Net.SecurityProtocolType]::Tls12
            $current = [System.Net.ServicePointManager]::SecurityProtocol
            if (($current -band $tls12) -ne $tls12) {
                [System.Net.ServicePointManager]::SecurityProtocol = $current -bor $tls12
            }
        } catch { }
    }

    function Invoke-WinRMTaskInventory {
        param(
            [string[]]$Computers,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft,
            [bool]$UseSSL,
            [int]$Throttle
        )
        $map = @{}
        if ($null -eq $Computers -or $Computers.Count -eq 0) { return $map }

        Enable-WinRMSkipCertificateErrors
        $ic = @{
            ComputerName  = $Computers
            ScriptBlock   = $script:RemoteTaskBlock
            ArgumentList  = @([bool]$ExcludeMicrosoft)
            ThrottleLimit = $Throttle
            ErrorAction   = 'SilentlyContinue'
            ErrorVariable = 'wsmanErrors'
        }
        if ($Credential) { $ic['Credential'] = $Credential }
        if ($script:WinRMSessionOption) { $ic['SessionOption'] = $script:WinRMSessionOption }
        if ($UseSSL) { $ic['UseSSL'] = $true }

        $wsmanErrors = $null
        $raw = @()
        try { $raw = @(Invoke-Command @ic) } catch { $raw = @() }

        $errorsByHost = @{}
        foreach ($e in @($wsmanErrors)) {
            $target = ''
            try { $target = [string]$e.TargetObject } catch { }
            if (-not $target) {
                try { $target = [string]$e.OriginInfo.PSComputerName } catch { }
            }
            $msg = ''
            try { $msg = [string]$e.Exception.Message } catch { $msg = [string]$e }
            if ($target) { $errorsByHost[$target] = $msg }
        }

        foreach ($item in $raw) {
            if ($null -eq $item) { continue }
            $pscn = [string](Get-PropValue $item 'PSComputerName')
            $isMarker = $false
            try { $isMarker = [bool](Get-PropValue $item '__Marker') } catch { }
            if ($isMarker) {
                $hostName = $pscn
                if (-not $hostName) { $hostName = [string](Get-PropValue $item 'HostName') }
                if (-not $map.ContainsKey($hostName)) {
                    $map[$hostName] = @{ Tasks = New-Object System.Collections.ArrayList; Error = ''; Method = '' }
                }
                $err = [string](Get-PropValue $item 'Error')
                $meth = [string](Get-PropValue $item 'Method')
                if ($err) { $map[$hostName].Error = $err }
                if ($meth) { $map[$hostName].Method = $meth }
                continue
            }
            $rec = Convert-HashtableToTaskRecord -Item $item -ComputerName $pscn -Method 'WinRM-ScheduledTasks'
            if ($null -eq $rec) { continue }
            $key = $pscn
            if (-not $key) { $key = $rec.ComputerName }
            if (-not $map.ContainsKey($key)) {
                $map[$key] = @{ Tasks = New-Object System.Collections.ArrayList; Error = ''; Method = 'WinRM-ScheduledTasks' }
            }
            [void]$map[$key].Tasks.Add($rec)
            $map[$key].Method = 'WinRM-ScheduledTasks'
        }

        foreach ($cn in $Computers) {
            $hit = $false
            foreach ($k in @($map.Keys)) {
                if ([string]::Equals($k, $cn, [StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break }
            }
            if (-not $hit) {
                $err = 'WinRM returned no data'
                if ($errorsByHost.ContainsKey($cn)) { $err = $errorsByHost[$cn] }
                $map[$cn] = @{ Tasks = New-Object System.Collections.ArrayList; Error = $err; Method = '' }
            }
        }
        return $map
    }

    function Get-HostMapEntry {
        param($Map, [string]$Name)
        if ($null -eq $Map -or [string]::IsNullOrWhiteSpace($Name)) { return $null }
        if ($Map.ContainsKey($Name)) { return $Map[$Name] }
        foreach ($k in @($Map.Keys)) {
            if ([string]::Equals([string]$k, $Name, [StringComparison]::OrdinalIgnoreCase)) { return $Map[$k] }
        }
        $short = ($Name -split '\.')[0]
        foreach ($k in @($Map.Keys)) {
            $ks = ([string]$k -split '\.')[0]
            if ($short -and $ks -and [string]::Equals($ks, $short, [StringComparison]::OrdinalIgnoreCase)) {
                return $Map[$k]
            }
        }
        return $null
    }

    function Invoke-FallbackCollector {
        param(
            [string]$Computer,
            [string]$ForcedMethod,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        $attempts = @()
        switch ($ForcedMethod) {
            'Com' { $attempts = @('Com') }
            'Cim' { $attempts = @('Cim') }
            'SchTasks' { $attempts = @('SchTasks') }
            'Xml' { $attempts = @('Xml') }
            'PostCom' { $attempts = @('Cim', 'SchTasks', 'Xml') }
            default { $attempts = @('Com', 'Cim', 'SchTasks', 'Xml') }
        }

        $errors = New-Object System.Collections.ArrayList
        foreach ($m in $attempts) {
            try {
                $got = $null
                switch ($m) {
                    'Com' { $got = Get-TasksViaCom -Computer $Computer -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft }
                    'Cim' { $got = Get-TasksViaCim -Computer $Computer -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft }
                    'SchTasks' { $got = Get-TasksViaSchTasks -Computer $Computer -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft }
                    'Xml' { $got = Get-TasksViaXml -Computer $Computer -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft }
                }
                $arr = @($got)
                $methodName = $m
                if ($arr.Count -gt 0) {
                    $methodName = [string](Get-PropValue $arr[0] 'CollectionMethod')
                    if (-not $methodName) { $methodName = $m }
                } else {
                    switch ($m) {
                        'Com' { $methodName = 'COM-Schedule.Service' }
                        'Cim' { $methodName = 'CIM-MSFT_ScheduledTask' }
                        'SchTasks' { $methodName = 'schtasks.exe' }
                        'Xml' { $methodName = 'TaskXML' }
                    }
                }
                return @{ Tasks = $arr; Method = $methodName; Error = '' }
            } catch {
                $msg = $_.Exception.Message -replace '\s+', ' '
                [void]$errors.Add("${m}: $msg")
            }
        }
        return @{ Tasks = @(); Method = 'Failed'; Error = ($errors -join ' | ') }
    }

    function Invoke-ParallelComHosts {
        param(
            $HostRecords,
            $TaskList,
            [int]$Throttle,
            [System.Management.Automation.PSCredential]$Credential,
            [bool]$ExcludeMicrosoft
        )
        $pending = New-Object System.Collections.Generic.List[object]
        foreach ($hr in $HostRecords) {
            if ($hr.Method -and $hr.Method -ne '' -and $hr.Method -ne 'Failed' -and $hr.Method -ne 'Skipped') { continue }
            $pending.Add($hr)
        }
        if ($pending.Count -eq 0) { return }

        $user = $null
        $domain = $null
        $pass = $null
        if ($Credential) {
            $parts = Get-CredentialParts $Credential
            $user = $parts.User
            $domain = $parts.Domain
            $pass = $parts.Password
        }

        Write-Step ("COM Schedule.Service on {0} host(s), throttle {1}" -f $pending.Count, $Throttle)

        if ($pending.Count -eq 1) {
            $hr = $pending[0]
            try {
                $got = Get-TasksViaCom -Computer $hr.Target -DisplayName $hr.ComputerName -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft
                $arr = @($got)
                foreach ($r in $arr) { [void]$TaskList.Add($r) }
                $hr.Method = 'COM-Schedule.Service'
                $hr.TaskCount = $arr.Count
                $hr.Error = ''
                Write-Ok "$($hr.ComputerName): COM $($hr.TaskCount) task(s)"
            } catch {
                $hr.Error = $_.Exception.Message -replace '\s+', ' '
                if ($hr.PingIP -and -not [string]::Equals($hr.PingIP, $hr.Target, [StringComparison]::OrdinalIgnoreCase)) {
                    try {
                        Write-Step ("Retry COM via ping IP {0}: {1}" -f $hr.PingIP, $hr.ComputerName)
                        $got = Get-TasksViaCom -Computer $hr.PingIP -DisplayName $hr.ComputerName -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft
                        $arr = @($got)
                        foreach ($r in $arr) { [void]$TaskList.Add($r) }
                        $hr.Method = 'COM-Schedule.Service'
                        $hr.TaskCount = $arr.Count
                        $hr.Error = ''
                        $hr.Target = $hr.PingIP
                        Write-Ok "$($hr.ComputerName): COM $($hr.TaskCount) task(s) via $($hr.PingIP)"
                    } catch {
                        $hr.Error = $_.Exception.Message -replace '\s+', ' '
                    }
                }
            }
            return
        }

        $max = [Math]::Max(1, [Math]::Min($Throttle, $pending.Count))
        $pool = [runspacefactory]::CreateRunspacePool(1, $max)
        $pool.Open()
        $work = New-Object System.Collections.ArrayList
        try {
            foreach ($hr in $pending) {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $pool
                [void]$ps.AddScript($script:ComWalkScript.ToString())
                [void]$ps.AddArgument($hr.Target)
                [void]$ps.AddArgument([bool]$hr.Local)
                [void]$ps.AddArgument($user)
                [void]$ps.AddArgument($domain)
                [void]$ps.AddArgument($pass)
                [void]$ps.AddArgument([bool]$ExcludeMicrosoft)
                [void]$work.Add([PSCustomObject]@{
                    PS     = $ps
                    Handle = $ps.BeginInvoke()
                    Host   = $hr
                })
            }

            $done = 0
            $total = $work.Count
            foreach ($w in $work) {
                try {
                    $out = $w.PS.EndInvoke($w.Handle)
                    if ($w.PS.HadErrors) {
                        $err = ''
                        foreach ($e in @($w.PS.Streams.Error)) {
                            $err = [string]$e
                            break
                        }
                        if (-not $err) { $err = 'COM collection failed' }
                        throw $err
                    }
                    $items = @($out)
                    if ($items.Count -eq 1 -and $null -ne $items[0] -and $items[0] -is [System.Collections.IEnumerable] -and -not ($items[0] -is [string]) -and -not ($items[0].PSObject.Properties['TaskName'])) {
                        $items = @($items[0])
                    }
                    $count = 0
                    foreach ($item in $items) {
                        $rec = Convert-ComWalkItemToRecord -Item $item -Computer $w.Host.ComputerName
                        if ($null -eq $rec) { continue }
                        [void]$TaskList.Add($rec)
                        $count++
                    }
                    $w.Host.Method = 'COM-Schedule.Service'
                    $w.Host.TaskCount = $count
                    $w.Host.Error = ''
                    Write-Ok "$($w.Host.ComputerName): COM $count task(s)"
                } catch {
                    $w.Host.Error = $_.Exception.Message -replace '\s+', ' '
                    Write-WarnLine "$($w.Host.ComputerName) COM: $($w.Host.Error)"
                } finally {
                    $done++
                    if ($done % 5 -eq 0 -or $done -eq $total) {
                        Write-InfoLine ("COM progress {0}/{1}" -f $done, $total)
                    }
                    try { $w.PS.Dispose() } catch { }
                }
            }
        } finally {
            try { $pool.Close() } catch { }
            try { $pool.Dispose() } catch { }
        }

        foreach ($hr in $pending) {
            if ($hr.Method -eq 'COM-Schedule.Service') { continue }
            if (-not $hr.PingIP) { continue }
            if ([string]::Equals($hr.PingIP, $hr.Target, [StringComparison]::OrdinalIgnoreCase)) { continue }
            try {
                Write-Step ("Retry COM via ping IP {0}: {1}" -f $hr.PingIP, $hr.ComputerName)
                $got = Get-TasksViaCom -Computer $hr.PingIP -DisplayName $hr.ComputerName -Credential $Credential -ExcludeMicrosoft $ExcludeMicrosoft
                $arr = @($got)
                foreach ($r in $arr) { [void]$TaskList.Add($r) }
                $hr.Method = 'COM-Schedule.Service'
                $hr.TaskCount = $arr.Count
                $hr.Error = ''
                $hr.Target = $hr.PingIP
                Write-Ok "$($hr.ComputerName): COM $($hr.TaskCount) task(s) via $($hr.PingIP)"
            } catch {
                $hr.Error = $_.Exception.Message -replace '\s+', ' '
            }
        }
    }

    #endregion Collectors

    #region Output

    function ConvertTo-JsonArray {
        param($Objects)
        $arr = @($Objects)
        if ($arr.Count -eq 0) { return '[]' }
        $json = $arr | ConvertTo-Json -Compress -Depth 6
        if ($arr.Count -eq 1 -and $json -notmatch '^\s*\[') { $json = '[' + $json + ']' }
        return $json
    }

    function Export-TaskHtmlReport {
        param(
            [string]$Path,
            $Tasks,
            $Status,
            [datetime]$Started,
            [string]$Method
        )

        $taskDto = New-Object System.Collections.ArrayList
        foreach ($t in @($Tasks)) {
            [void]$taskDto.Add([ordered]@{
                computer     = [string]$t.ComputerName
                name         = [string]$t.TaskName
                path         = [string]$t.TaskPath
                full         = [string]$t.FullPath
                state        = [string]$t.State
                enabled      = [string]$t.Enabled
                lastRun      = Format-TaskDate $t.LastRunTime
                nextRun      = Format-TaskDate $t.NextRunTime
                result       = [string]$t.LastTaskResultName
                resultHex    = [string]$t.LastTaskResultHex
                author       = [string]$t.Author
                runAs        = [string]$t.RunAsUser
                runAsSid     = [string](Get-PropValue $t 'RunAsSid')
                runAsKind    = [string](Get-PropValue $t 'RunAsKind')
                logon        = [string]$t.LogonType
                runLevel     = [string]$t.RunLevel
                actions      = [string]$t.Actions
                triggers     = [string]$t.Triggers
                method       = [string]$t.CollectionMethod
                description  = [string]$t.Description
            })
        }
        $statusDto = New-Object System.Collections.ArrayList
        foreach ($s in @($Status)) {
            [void]$statusDto.Add([ordered]@{
                computer = [string]$s.ComputerName
                ping     = [string]$s.Ping
                pingIp   = [string](Get-PropValue $s 'PingIP')
                method   = [string]$s.Method
                tasks    = $s.TaskCount
                error    = [string]$s.Error
            })
        }

        $taskJson = ConvertTo-JsonArray $taskDto
        $statusJson = ConvertTo-JsonArray $statusDto
        $taskJson = $taskJson -replace '</script>', '<\\/script>'
        $statusJson = $statusJson -replace '</script>', '<\\/script>'

        $hostCount = @($Status).Count
        $okHosts = @($Status | Where-Object { $_.Method -and $_.Method -ne 'Failed' -and $_.Method -ne 'Skipped' }).Count
        $failHosts = @($Status | Where-Object { $_.Method -eq 'Failed' }).Count
        $taskCount = @($Tasks).Count
        $disabled = @($Tasks | Where-Object { $_.Enabled -eq $false -or $_.State -eq 'Disabled' }).Count
        $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $elapsed = (Get-Date) - $Started
        $elapsedText = '{0:00}:{1:00}:{2:00}' -f [int][math]::Floor($elapsed.TotalHours), $elapsed.Minutes, $elapsed.Seconds

        $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Scheduled Task Inventory</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --line:#334155; --text:#e2e8f0; --muted:#94a3b8; --ok:#34d399; --bad:#f87171; --warn:#fbbf24; --accent:#38bdf8; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: Segoe UI, system-ui, sans-serif; background:var(--bg); color:var(--text); }
  header { padding:24px 28px 12px; border-bottom:1px solid var(--line); }
  h1 { margin:0 0 6px; font-size:22px; }
  .sub { color:var(--muted); font-size:13px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; padding:20px 28px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
  .card .k { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.04em; }
  .card .v { font-size:26px; font-weight:700; margin-top:4px; }
  .ok { color:var(--ok); } .bad { color:var(--bad); }
  .toolbar { padding:0 28px 12px; display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  input, select { background:#0b1220; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:8px 10px; font-size:13px; }
  input { min-width:280px; flex:1; }
  table { width:calc(100% - 56px); margin:0 28px 28px; border-collapse:collapse; font-size:12px; }
  th, td { border-bottom:1px solid var(--line); padding:8px 8px; text-align:left; vertical-align:top; }
  th { position:sticky; top:0; background:#1e293b; cursor:pointer; white-space:nowrap; }
  tr:hover td { background:#243044; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; }
  .st-Ready { background:#064e3b; color:#6ee7b7; }
  .st-Running { background:#1e3a8a; color:#93c5fd; }
  .st-Disabled { background:#3f3f46; color:#d4d4d8; }
  .st-Queued { background:#713f12; color:#fde68a; }
  .st-Unknown, .st-Failed { background:#7f1d1d; color:#fecaca; }
  .muted { color:var(--muted); }
  .err { color:var(--bad); }
  h2 { margin:8px 28px 8px; font-size:16px; }
</style>
</head>
<body>
<header>
  <h1>Scheduled Task Inventory</h1>
  <div class="sub">Generated $stamp &middot; elapsed $elapsedText &middot; method $Method &middot; PowerShell 5.1 / Server 2008+</div>
</header>
<section class="cards">
  <div class="card"><div class="k">Hosts</div><div class="v">$hostCount</div></div>
  <div class="card"><div class="k">Collected</div><div class="v ok">$okHosts</div></div>
  <div class="card"><div class="k">Failed</div><div class="v bad">$failHosts</div></div>
  <div class="card"><div class="k">Tasks</div><div class="v">$taskCount</div></div>
  <div class="card"><div class="k">Disabled / off</div><div class="v">$disabled</div></div>
</section>
<div class="toolbar">
  <input id="q" placeholder="Filter tasks (name, path, user, action, host)..." oninput="render()"/>
  <select id="st" onchange="render()">
    <option value="">All states</option>
    <option>Ready</option>
    <option>Running</option>
    <option>Disabled</option>
    <option>Queued</option>
    <option>Unknown</option>
  </select>
  <select id="en" onchange="render()">
    <option value="">Enabled: any</option>
    <option value="true">Enabled</option>
    <option value="false">Disabled</option>
  </select>
  <select id="host" onchange="render()"><option value="">All hosts</option></select>
  <span class="muted" id="count"></span>
</div>
<table>
  <thead>
    <tr>
      <th data-k="computer">Computer</th>
      <th data-k="name">Task</th>
      <th data-k="path">Path</th>
      <th data-k="state">State</th>
      <th data-k="lastRun">Last run</th>
      <th data-k="nextRun">Next run</th>
      <th data-k="result">Last result</th>
      <th data-k="runAs">Run as</th>
      <th data-k="actions">Actions</th>
      <th data-k="method">Method</th>
    </tr>
  </thead>
  <tbody id="tb"></tbody>
</table>
<h2>Host status</h2>
<table>
  <thead><tr><th>Computer</th><th>Ping</th><th>IP</th><th>Method</th><th>Tasks</th><th>Error</th></tr></thead>
  <tbody id="hb"></tbody>
</table>
<script>
const TASKS = $taskJson;
const STATUS = $statusJson;
const hostSel = document.getElementById('host');
[...new Set(STATUS.map(s => s.computer).filter(Boolean))].sort().forEach(h => {
  const o = document.createElement('option'); o.value = h; o.textContent = h; hostSel.appendChild(o);
});
function esc(s){ return String(s==null?'':s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function render(){
  const q = document.getElementById('q').value.toLowerCase();
  const st = document.getElementById('st').value;
  const en = document.getElementById('en').value;
  const h = document.getElementById('host').value;
  const rows = TASKS.filter(t => {
    if (st && t.state !== st) return false;
    if (en && String(t.enabled).toLowerCase() !== en) return false;
    if (h && t.computer !== h) return false;
    if (!q) return true;
    return [t.computer,t.name,t.path,t.full,t.runAs,t.runAsSid,t.runAsKind,t.logon,t.actions,t.author,t.triggers,t.description,t.method].join(' ').toLowerCase().indexOf(q) >= 0;
  });
  document.getElementById('count').textContent = rows.length + ' shown / ' + TASKS.length;
  document.getElementById('tb').innerHTML = rows.map(t => {
    const pill = '<span class="pill st-' + esc(t.state) + '">' + esc(t.state||'') + '</span>';
    const runTip = [t.runAsKind, t.runAsSid, t.logon, t.runLevel].filter(Boolean).join(' · ');
    return '<tr title="' + esc(t.description) + '"><td>' + esc(t.computer) + '</td><td>' + esc(t.name) + '</td><td class="muted">' + esc(t.path) + '</td><td>' + pill + '</td><td>' + esc(t.lastRun) + '</td><td>' + esc(t.nextRun) + '</td><td>' + esc(t.result) + '</td><td title="' + esc(runTip) + '">' + esc(t.runAs) + '</td><td>' + esc(t.actions) + '</td><td class="muted">' + esc(t.method) + '</td></tr>';
  }).join('');
}
document.getElementById('hb').innerHTML = STATUS.map(s => {
  const cls = s.method === 'Failed' ? 'err' : '';
  return '<tr><td>' + esc(s.computer) + '</td><td>' + esc(s.ping) + '</td><td>' + esc(s.pingIp) + '</td><td>' + esc(s.method) + '</td><td>' + esc(s.tasks) + '</td><td class="' + cls + '">' + esc(s.error) + '</td></tr>';
}).join('');
render();
</script>
</body>
</html>
"@
        $utf8 = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($Path, $html, $utf8)
    }

    #endregion Output

    #region Main

    $started = Get-Date
    $script:WinRMSessionOption = $null
    Write-Header 'Scheduled Task Inventory (Server 2008+ / Windows PowerShell 5.1)'

    $targets = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase)

    function Add-TargetName {
        param([string]$Value)
        if ([string]::IsNullOrWhiteSpace($Value)) { return }
        $v = ConvertTo-InventoryHostName $Value
        if ([string]::IsNullOrWhiteSpace($v)) { return }
        if ($seen.ContainsKey($v)) { return }
        $seen[$v] = $true
        [void]$targets.Add($v)
    }

    function Invoke-InventoryPing {
        param($HostRecords, [int]$TimeoutMs, [int]$Throttle)
        $pending = New-Object System.Collections.Generic.List[object]
        foreach ($hr in $HostRecords) {
            if ($hr.Local) {
                $hr.Ping = 'Local'
                continue
            }
            $pending.Add($hr)
        }
        if ($pending.Count -eq 0) { return }

        $max = [Math]::Max(1, [Math]::Min($Throttle, $pending.Count))
        $pool = [runspacefactory]::CreateRunspacePool(1, $max)
        $pool.Open()
        $work = New-Object System.Collections.ArrayList
        try {
            foreach ($hr in $pending) {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $pool
                [void]$ps.AddScript($script:PingHostScript.ToString())
                [void]$ps.AddArgument($hr.Target)
                [void]$ps.AddArgument($TimeoutMs)
                [void]$work.Add([PSCustomObject]@{
                    PS     = $ps
                    Handle = $ps.BeginInvoke()
                    Host   = $hr
                })
            }
            foreach ($w in $work) {
                try {
                    $out = $w.PS.EndInvoke($w.Handle)
                    $r = $null
                    foreach ($o in @($out)) { $r = $o }
                    $ok = $false
                    $ip = ''
                    if ($null -ne $r) {
                        try { $ok = [bool]$r.Ok } catch { }
                        try { $ip = [string]$r.IP } catch { }
                    }
                    if ($ok) {
                        $w.Host.Ping = 'Success'
                        if ($ip) { $w.Host.PingIP = $ip }
                    } else {
                        $w.Host.Ping = 'Failed'
                    }
                } catch {
                    $w.Host.Ping = 'Failed'
                } finally {
                    try { $w.PS.Dispose() } catch { }
                }
            }
        } finally {
            try { $pool.Close() } catch { }
            try { $pool.Dispose() } catch { }
        }
    }

    $interactive = Test-IsInteractiveHost

    if ($PickCsv -and [string]::IsNullOrWhiteSpace($ComputerCsv)) {
        Write-Step 'Opening file picker for a computer CSV'
        $ComputerCsv = Get-CsvPathInteractive
        if ([string]::IsNullOrWhiteSpace($ComputerCsv)) {
            throw 'No CSV path provided.'
        }
    }

    foreach ($n in $script:PipelineNames) { Add-TargetName $n }

    if ($targets.Count -eq 0 -and [string]::IsNullOrWhiteSpace($ComputerCsv)) {
        if ($interactive) {
            Write-Host ''
            Write-Host 'Select computer source:' -ForegroundColor Cyan
            Write-Host '  1. Import CSV file (file picker)'
            Write-Host '  2. Enter computer names'
            Write-Host '  3. This computer only'
            $sel = Read-Host 'Enter 1, 2, or 3 [1]'
            if ([string]::IsNullOrWhiteSpace($sel)) { $sel = '1' }
            switch ($sel) {
                '1' {
                    Write-Step 'Opening file picker for a computer CSV'
                    $ComputerCsv = Get-CsvPathInteractive
                    if ([string]::IsNullOrWhiteSpace($ComputerCsv)) {
                        throw 'No CSV path provided.'
                    }
                }
                '2' {
                    $raw = Read-Host 'Enter computer names (comma or space separated)'
                    foreach ($n in @($raw -split '[,;\s]+')) { Add-TargetName $n }
                    if ($targets.Count -eq 0) { throw 'No computer names provided.' }
                }
                '3' {
                    Add-TargetName $env:COMPUTERNAME
                    Write-InfoLine "Inventorying local host $($env:COMPUTERNAME)"
                }
                default { throw 'Invalid selection. Enter 1, 2, or 3.' }
            }
        }
    }

    if ($ComputerCsv) {
        if (-not (Test-Path -LiteralPath $ComputerCsv)) {
            throw "Computer CSV not found: $ComputerCsv"
        }
        Write-Step "Loading computer CSV $ComputerCsv"
        $csvRows = @(Import-Csv -LiteralPath $ComputerCsv)
        if ($csvRows.Count -eq 0) {
            throw "CSV is empty: $ComputerCsv"
        }
        $headers = @($csvRows[0].PSObject.Properties.Name)
        $key = $CsvKeyField
        if ([string]::IsNullOrWhiteSpace($key)) {
            if ($interactive) {
                $key = Select-CsvKeyFieldInteractive -Headers $headers -Records $csvRows -Default (Get-RecommendedCsvKeyField -Headers $headers)
            } else {
                $key = Get-RecommendedCsvKeyField -Headers $headers
            }
        } else {
            $resolved = @($headers | Where-Object { $_ -ieq $key } | Select-Object -First 1)
            if ($resolved.Count -eq 0) {
                throw "CSV column '$key' was not found. Available: $($headers -join ', ')"
            }
            $key = [string]$resolved[0]
        }
        if ([string]::IsNullOrWhiteSpace($key)) {
            throw 'CSV has no usable identity column. Pass -CsvKeyField or pick a column.'
        }
        Write-InfoLine "CSV key field: $key"
        $blankKey = 0
        foreach ($row in $csvRows) {
            $v = [string](Get-PropValue $row $key)
            if ([string]::IsNullOrWhiteSpace($v)) { $blankKey++; continue }
            Add-TargetName $v
        }
        if ($blankKey -gt 0) {
            Write-WarnLine ("{0} CSV row(s) had a blank '{1}' value and were skipped." -f $blankKey, $key)
        }
        Write-InfoLine ("Loaded {0} computer(s) from CSV." -f $targets.Count)
    }

    if ($targets.Count -eq 0) {
        Add-TargetName $env:COMPUTERNAME
        Write-InfoLine "No ComputerName supplied; inventorying local host $($env:COMPUTERNAME)"
    }

    if (-not $OutputFolder) {
        if ($PSScriptRoot) { $OutputFolder = $PSScriptRoot } else { $OutputFolder = (Get-Location).Path }
    }
    if (-not (Test-Path -LiteralPath $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder | Out-Null
    }

    Write-InfoLine ("Targets: {0}  Method: {1}  ExcludeMicrosoft: {2}" -f $targets.Count, $Method, [bool]$ExcludeMicrosoftTasks)

    $hostRecords = New-Object System.Collections.Generic.List[object]
    foreach ($t in $targets) {
        $hostRecords.Add([PSCustomObject]@{
            ComputerName = $t
            Target       = $t
            Ping         = $(if ($SkipPing) { 'Skipped' } else { '' })
            PingIP       = ''
            Method       = ''
            TaskCount    = 0
            Error        = ''
            Local        = [bool](Test-IsLocalComputer $t)
        }) | Out-Null
    }

    if (-not $SkipPing) {
        Write-Step "Pinging $($hostRecords.Count) host(s) (IPv4 then ping.exe, timeout ${PingTimeoutMs}ms)"
        Invoke-InventoryPing -HostRecords $hostRecords -TimeoutMs $PingTimeoutMs -Throttle $ThrottleLimit
        $up = @($hostRecords | Where-Object { $_.Ping -eq 'Success' -or $_.Ping -eq 'Local' }).Count
        Write-Ok "$up / $($hostRecords.Count) answered ICMP (or local)"
    }

    $allTasks = New-Object System.Collections.ArrayList
    $needWinRM = New-Object System.Collections.Generic.List[object]
    $needFallback = New-Object System.Collections.Generic.List[object]

    foreach ($hr in $hostRecords) {
        $reachable = ($hr.Ping -eq 'Success' -or $hr.Ping -eq 'Local' -or $hr.Ping -eq 'Skipped')
        if (-not $reachable) {
            if ($SkipUnreachable -and -not $TryUnreachable) {
                $hr.Method = 'Skipped'
                $hr.Error = 'Ping failed; omit -SkipUnreachable to attempt collection anyway'
                continue
            }
            Write-WarnLine "$($hr.ComputerName): ping failed; still attempting collection (ICMP is not required)"
        }
        if ($Method -eq 'WinRM' -or ($Method -eq 'Auto' -and -not $hr.Local)) {
            $needWinRM.Add($hr)
        } else {
            $needFallback.Add($hr)
        }
    }

    # Local Auto: skip WinRM hop and use COM/module locally via fallback chain, but try module first through COM path... 
    # For local Auto, try Get-ScheduledTask in-process then COM etc.
    $localAuto = New-Object System.Collections.Generic.List[object]
    if ($Method -eq 'Auto') {
        $still = New-Object System.Collections.Generic.List[object]
        foreach ($hr in $needFallback) {
            if ($hr.Local) { $localAuto.Add($hr) } else { $still.Add($hr) }
        }
        $needFallback = $still
    }

    function Import-LocalModuleTasks {
        param([string]$Computer, [bool]$ExcludeMicrosoft)
        $list = New-Object System.Collections.ArrayList
        if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            throw 'Get-ScheduledTask not available'
        }
        $raw = @( & $script:RemoteTaskBlock $ExcludeMicrosoft )
        foreach ($item in $raw) {
            $isMarker = $false
            try { $isMarker = [bool](Get-PropValue $item '__Marker') } catch { }
            if ($isMarker) {
                $err = [string](Get-PropValue $item 'Error')
                if ($err -and -not (Get-PropValue $item 'Method')) { throw $err }
                continue
            }
            $rec = Convert-HashtableToTaskRecord -Item $item -ComputerName $Computer -Method 'ScheduledTasks'
            if ($rec) {
                $rec.CollectionMethod = 'ScheduledTasks'
                [void]$list.Add($rec)
            }
        }
        return ,$list
    }

    foreach ($hr in $localAuto) {
        Write-Step "Local collection: $($hr.ComputerName)"
        $done = $false
        try {
            $mod = Import-LocalModuleTasks -Computer $hr.ComputerName -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks)
            foreach ($r in @($mod)) { [void]$allTasks.Add($r) }
            $hr.Method = 'ScheduledTasks'
            $hr.TaskCount = @($mod).Count
            $done = $true
            Write-Ok "Local Get-ScheduledTask: $($hr.TaskCount) task(s)"
        } catch {
            Write-WarnLine "Local Get-ScheduledTask: $($_.Exception.Message)"
        }
        if (-not $done) {
            $fb = Invoke-FallbackCollector -Computer $hr.ComputerName -ForcedMethod 'Auto' -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks)
            foreach ($r in @($fb.Tasks)) { [void]$allTasks.Add($r) }
            $hr.Method = $fb.Method
            $hr.TaskCount = @($fb.Tasks).Count
            $hr.Error = $fb.Error
            if ($fb.Method -eq 'Failed') {
                Write-WarnLine "Local fallback failed: $($fb.Error)"
            } else {
                Write-Ok "Local $($fb.Method): $($hr.TaskCount) task(s)"
            }
        }
    }

    if ($needWinRM.Count -gt 0 -and $Method -ne 'Com' -and $Method -ne 'Cim' -and $Method -ne 'SchTasks' -and $Method -ne 'Xml') {
        $winRmNames = @($needWinRM | ForEach-Object { $_.Target })
        Write-Step ("WinRM Get-ScheduledTask on {0} host(s), throttle {1}" -f $winRmNames.Count, $ThrottleLimit)
        $winMap = Invoke-WinRMTaskInventory -Computers $winRmNames -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks) -UseSSL ([bool]$WinRMUseSSL) -Throttle $ThrottleLimit

        if (-not $WinRMUseSSL) {
            $sslRetry = New-Object System.Collections.Generic.List[string]
            foreach ($hr in $needWinRM) {
                $entry = Get-HostMapEntry -Map $winMap -Name $hr.Target
                $okSsl = $false
                if ($entry -and $entry.Method) { $okSsl = $true }
                if ($entry -and @($entry.Tasks).Count -gt 0) { $okSsl = $true }
                # WinRM already reached the host (cmdlet missing, access denied, etc.) — HTTPS will not help.
                if ($entry -and $entry.Error) { $okSsl = $true }
                if (-not $okSsl) { $sslRetry.Add($hr.Target) }
            }
            if ($sslRetry.Count -gt 0) {
                Write-WarnLine ("Retrying {0} host(s) over WinRM HTTPS" -f $sslRetry.Count)
                $winMap2 = Invoke-WinRMTaskInventory -Computers @($sslRetry) -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks) -UseSSL $true -Throttle $ThrottleLimit
                foreach ($k in @($winMap2.Keys)) {
                    $n = @($winMap2[$k].Tasks).Count
                    if ($n -gt 0 -or ($winMap2[$k].Method -and $winMap2[$k].Method -ne '')) {
                        $winMap[$k] = $winMap2[$k]
                    }
                }
            }
        }

        foreach ($hr in $needWinRM) {
            $entry = Get-HostMapEntry -Map $winMap -Name $hr.Target
            $n = 0
            if ($entry) { $n = @($entry.Tasks).Count }
            $winOk = $false
            if ($entry -and $entry.Method) { $winOk = $true }
            if ($n -gt 0) { $winOk = $true }
            if ($winOk) {
                foreach ($r in @($entry.Tasks)) { [void]$allTasks.Add($r) }
                $hr.Method = $entry.Method
                if (-not $hr.Method) { $hr.Method = 'WinRM-ScheduledTasks' }
                $hr.TaskCount = $n
                Write-Ok "$($hr.ComputerName): WinRM $($hr.TaskCount) task(s)"
            } else {
                $hr.Error = $(if ($entry) { $entry.Error } else { 'WinRM returned no data' })
                $needFallback.Add($hr)
            }
        }
    }

    $fbWork = New-Object System.Collections.Generic.List[object]
    foreach ($hr in $needFallback) {
        if ($hr.Method -and $hr.Method -ne '' -and $hr.Method -ne 'Failed' -and $hr.Method -ne 'Skipped') { continue }
        if ($Method -eq 'WinRM') {
            if (-not $hr.Method -or $hr.Method -eq '') { $hr.Method = 'Failed' }
            if (-not $hr.Error) { $hr.Error = 'WinRM Get-ScheduledTask failed' }
            Write-WarnLine "$($hr.ComputerName) WinRM failed: $($hr.Error)"
            continue
        }
        $fbWork.Add($hr)
    }
    if ($fbWork.Count -gt 0) {
        $force = $Method
        if ($force -eq 'Auto' -or $force -eq 'Com') {
            Invoke-ParallelComHosts -HostRecords $fbWork -TaskList $allTasks -Throttle $ThrottleLimit -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks)
        }
        foreach ($hr in $fbWork) {
            if ($hr.Method -eq 'COM-Schedule.Service') { continue }
            if ($force -eq 'Com') {
                if (-not $hr.Method -or $hr.Method -eq '') { $hr.Method = 'Failed' }
                if (-not $hr.Error) { $hr.Error = 'COM Schedule.Service failed' }
                if ($hr.Method -ne 'COM-Schedule.Service') {
                    Write-WarnLine "$($hr.ComputerName) failed: $($hr.Error)"
                }
                continue
            }
            $post = $force
            if ($post -eq 'Auto') { $post = 'PostCom' }
            Write-Step ("Fallback {0}: {1}" -f $post, $hr.ComputerName)
            $fb = Invoke-FallbackCollector -Computer $hr.Target -ForcedMethod $post -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks)
            foreach ($r in @($fb.Tasks)) { [void]$allTasks.Add($r) }
            $hr.Method = $fb.Method
            $hr.TaskCount = @($fb.Tasks).Count
            $hr.Error = $fb.Error
            if ($fb.Method -eq 'Failed' -and $hr.PingIP -and -not [string]::Equals($hr.PingIP, $hr.Target, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Step ("Retry via ping IP {0}: {1}" -f $hr.PingIP, $hr.ComputerName)
                $fb2 = Invoke-FallbackCollector -Computer $hr.PingIP -ForcedMethod $force -Credential $Credential -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks)
                if ($fb2.Method -ne 'Failed') {
                    foreach ($r in @($fb2.Tasks)) {
                        $r.ComputerName = $hr.ComputerName
                        [void]$allTasks.Add($r)
                    }
                    $hr.Method = $fb2.Method
                    $hr.TaskCount = @($fb2.Tasks).Count
                    $hr.Error = ''
                    $hr.Target = $hr.PingIP
                }
            }
            if ($hr.Method -eq 'Failed') {
                Write-WarnLine "$($hr.ComputerName) failed: $($hr.Error)"
            } else {
                Write-Ok "$($hr.ComputerName): $($hr.Method) $($hr.TaskCount) task(s)"
            }
        }
    }

    $filtered = New-Object System.Collections.ArrayList
    foreach ($t in $allTasks) {
        if (Test-TaskFilters -Record $t -ExcludeMicrosoft ([bool]$ExcludeMicrosoftTasks) -NameFilter $TaskName -PathFilter $TaskPath) {
            [void]$filtered.Add($t)
        }
    }

    # Recount after name/path filters
    $countByHost = @{}
    foreach ($t in $filtered) {
        $k = [string]$t.ComputerName
        if (-not $countByHost.ContainsKey($k)) { $countByHost[$k] = 0 }
        $countByHost[$k]++
    }
    foreach ($hr in $hostRecords) {
        $matched = $null
        foreach ($k in @($countByHost.Keys)) {
            if ([string]::Equals($k, $hr.ComputerName, [StringComparison]::OrdinalIgnoreCase)) { $matched = $k; break }
        }
        if ($matched) { $hr.TaskCount = $countByHost[$matched] }
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $taskCsv = Join-Path $OutputFolder "ScheduledTasks_$stamp.csv"
    $statusCsv = Join-Path $OutputFolder "ScheduledTaskHosts_$stamp.csv"
    $htmlPath = Join-Path $OutputFolder "ScheduledTasks_$stamp.html"
    $xlsxPath = Join-Path $OutputFolder "ScheduledTasks_$stamp.xlsx"

    Write-Step 'Writing reports'
    @($filtered) | Export-Csv -Path $taskCsv -NoTypeInformation -Encoding UTF8
    $statusRows = @(
        $hostRecords | ForEach-Object {
            [PSCustomObject]@{
                ComputerName = $_.ComputerName
                Ping         = $_.Ping
                PingIP       = $_.PingIP
                Method       = $_.Method
                TaskCount    = $_.TaskCount
                Error        = $_.Error
            }
        }
    )
    $statusRows | Export-Csv -Path $statusCsv -NoTypeInformation -Encoding UTF8
    Write-Ok "CSV: $taskCsv"
    Write-Ok "CSV: $statusCsv"

    if (-not $SkipHtml) {
        Export-TaskHtmlReport -Path $htmlPath -Tasks $filtered -Status $statusRows -Started $started -Method $Method
        Write-Ok "HTML: $htmlPath"
        if (-not $NoLaunch) {
            try { Start-Process $htmlPath } catch { }
        }
    }

    if (-not $SkipExcel) {
        $excelOk = $false
        try {
            Import-Module ImportExcel -ErrorAction Stop
            @($filtered) | Export-Excel -Path $xlsxPath -WorksheetName 'ScheduledTasks' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableName 'ScheduledTasks'
            $statusRows | Export-Excel -Path $xlsxPath -WorksheetName 'HostStatus' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableName 'HostStatus'
            $excelOk = $true
        } catch {
            Write-WarnLine "Excel skipped (ImportExcel not available or export failed): $($_.Exception.Message)"
        }
        if ($excelOk) { Write-Ok "Excel: $xlsxPath" }
    }

    $okN = @($hostRecords | Where-Object { $_.Method -and $_.Method -ne 'Failed' -and $_.Method -ne 'Skipped' }).Count
    $failN = @($hostRecords | Where-Object { $_.Method -eq 'Failed' }).Count
    $skipN = @($hostRecords | Where-Object { $_.Method -eq 'Skipped' }).Count
    Write-Header 'Summary'
    Write-Host ("  Hosts     : {0}" -f $hostRecords.Count)
    Write-Host ("  Collected : {0}" -f $okN) -ForegroundColor Green
    Write-Host ("  Failed    : {0}" -f $failN) -ForegroundColor $(if ($failN -gt 0) { 'Red' } else { 'Green' })
    Write-Host ("  Skipped   : {0}" -f $skipN)
    Write-Host ("  Tasks     : {0}" -f $filtered.Count)
    Write-Host ("  Elapsed   : {0}" -f ((Get-Date) - $started).ToString())

    if ($PassThru) {
        $filtered
    }

    #endregion Main
}
