#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
# Do not use [CmdletBinding()]/param() in this file. On the IR host, Windows
# PowerShell 5.1 rejects those tokens here (ParseFile and -File) even though
# the GUI companion's param() is accepted. Bind -Account / JSON instead.
$script:CasaArgv = @($args)
$script:EngineLogPath = ''
$script:EngineLogWriter = $null

function New-List { return ,(New-Object 'System.Collections.Generic.List[object]') }
function Get-CasaJsonProperty {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $Default
}
function ConvertTo-CasaStringArray {
    param($Value)
    $out = New-List
    if ($null -eq $Value -or $Value -eq $true -or $Value -eq $false) { return [string[]]@() }
    foreach ($v in @($Value)) {
        if ($null -ne $v -and $v -ne $true -and $v -ne $false -and -not [string]::IsNullOrWhiteSpace([string]$v)) {
            $out.Add([string]$v)
        }
    }
    return [string[]]$out.ToArray()
}
function ConvertTo-CasaInt {
    param($Value, [int]$Default)
    if ($Value -is [System.Collections.IList] -and $Value -isnot [string] -and $Value.Count -gt 0) { $Value = $Value[0] }
    if ($null -eq $Value -or $Value -eq '') { return $Default }
    try { return [int]$Value } catch { return $Default }
}
function ConvertTo-CasaSwitch {
    param($Value)
    if ($Value -is [bool]) { return [bool]$Value }
    $s = [string]$Value
    return ($s -eq '1' -or $s -eq 'true' -or $s -eq 'True' -or $s -eq '$true')
}
function Get-CasaArgvMap {
    param($Argv)
    $map = @{}
    $list = @($Argv)
    $switches = @('SelfTest','Gui','IncludeEvents','IncludeCertificateTemplates','IncludeDomainWideScan','OpenReport')
    $i = 0
    while ($i -lt $list.Count) {
        $t = [string]$list[$i]
        if ($t -match '^-([A-Za-z][A-Za-z0-9]*)$') {
            $n = $Matches[1]
            $i++
            $nextIsName = ($i -ge $list.Count) -or ([string]$list[$i] -match '^-([A-Za-z][A-Za-z0-9]*)$')
            if (($switches -contains $n) -or $nextIsName) {
                if (-not $map.ContainsKey($n)) { $map[$n] = New-List }
                $map[$n].Add($true)
                continue
            }
            if (-not $map.ContainsKey($n)) { $map[$n] = New-List }
            $map[$n].Add($list[$i])
            $i++
            continue
        }
        $i++
    }
    return $map
}
function Get-CasaMapValue {
    param($Map, [string]$Name, $Default = $null)
    if ($null -eq $Map) { return $Default }
    foreach ($k in $Map.Keys) {
        if ($k -ieq $Name) {
            $vals = $Map[$k]
            if ($vals -and $vals.Count -gt 0) { return $vals }
            return $Default
        }
    }
    return $Default
}
function Get-CasaEngineBindResult {
    $jsonObj = $null
    $jsonPath = $env:CASA_ENGINE_JSON
    if (-not [string]::IsNullOrWhiteSpace($jsonPath) -and (Test-Path -LiteralPath $jsonPath)) {
        $jsonObj = (Get-Content -LiteralPath $jsonPath -Raw -Encoding UTF8) | ConvertFrom-Json
    }
    $argvMap = Get-CasaArgvMap $script:CasaArgv
    $h = @{}
    $h['Account'] = [string](Get-CasaJsonProperty $jsonObj 'Account' '')
    if (-not $h['Account']) {
        $av = Get-CasaMapValue $argvMap 'Account' $null
        if ($av) { $h['Account'] = [string]$av[0] }
    }
    $h['CsvPath'] = [string](Get-CasaJsonProperty $jsonObj 'CsvPath' '')
    if (-not $h['CsvPath']) {
        $cv = Get-CasaMapValue $argvMap 'CsvPath' $null
        if ($cv) { $h['CsvPath'] = [string]$cv[0] }
    }
    $h['Domain'] = [string](Get-CasaJsonProperty $jsonObj 'Domain' '')
    if (-not $h['Domain']) {
        $dv = Get-CasaMapValue $argvMap 'Domain' $null
        if ($dv) { $h['Domain'] = [string]$dv[0] }
    }
    $h['Server'] = [string](Get-CasaJsonProperty $jsonObj 'Server' '')
    if (-not $h['Server']) {
        $sv = Get-CasaMapValue $argvMap 'Server' $null
        if ($sv) { $h['Server'] = [string]$sv[0] }
    }
    $h['OutputDirectory'] = [string](Get-CasaJsonProperty $jsonObj 'OutputDirectory' '')
    if (-not $h['OutputDirectory']) {
        $ov = Get-CasaMapValue $argvMap 'OutputDirectory' $null
        if ($ov) { $h['OutputDirectory'] = [string]$ov[0] }
    }
    $h['EngineLogPath'] = [string](Get-CasaJsonProperty $jsonObj 'EngineLogPath' '')
    if (-not $h['EngineLogPath']) {
        $lv = Get-CasaMapValue $argvMap 'EngineLogPath' $null
        if ($lv) { $h['EngineLogPath'] = [string]$lv[0] }
    }
    $h['SelfTest'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'SelfTest' $false))
    if (-not $h['SelfTest'] -and (Get-CasaMapValue $argvMap 'SelfTest' $null)) { $h['SelfTest'] = $true }
    $h['Gui'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'Gui' $false))
    if (-not $h['Gui'] -and (Get-CasaMapValue $argvMap 'Gui' $null)) { $h['Gui'] = $true }
    $h['IncludeEvents'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'IncludeEvents' $false))
    if (-not $h['IncludeEvents'] -and (Get-CasaMapValue $argvMap 'IncludeEvents' $null)) { $h['IncludeEvents'] = $true }
    $h['IncludeCertificateTemplates'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'IncludeCertificateTemplates' $false))
    if (-not $h['IncludeCertificateTemplates'] -and (Get-CasaMapValue $argvMap 'IncludeCertificateTemplates' $null)) { $h['IncludeCertificateTemplates'] = $true }
    $h['IncludeDomainWideScan'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'IncludeDomainWideScan' $false))
    if (-not $h['IncludeDomainWideScan'] -and (Get-CasaMapValue $argvMap 'IncludeDomainWideScan' $null)) { $h['IncludeDomainWideScan'] = $true }
    $h['OpenReport'] = [bool](ConvertTo-CasaSwitch (Get-CasaJsonProperty $jsonObj 'OpenReport' $false))
    if (-not $h['OpenReport'] -and (Get-CasaMapValue $argvMap 'OpenReport' $null)) { $h['OpenReport'] = $true }
    $acl = Get-CasaJsonProperty $jsonObj 'AclSearchBase' $null
    if ($null -eq $acl) { $acl = Get-CasaMapValue $argvMap 'AclSearchBase' $null }
    $h['AclSearchBase'] = @(ConvertTo-CasaStringArray $acl)
    $loc = Get-CasaJsonProperty $jsonObj 'LocalAdminComputer' $null
    if ($null -eq $loc) { $loc = Get-CasaMapValue $argvMap 'LocalAdminComputer' $null }
    $h['LocalAdminComputer'] = @(ConvertTo-CasaStringArray $loc)
    $ev = Get-CasaJsonProperty $jsonObj 'EventComputer' $null
    if ($null -eq $ev) { $ev = Get-CasaMapValue $argvMap 'EventComputer' $null }
    $h['EventComputer'] = @(ConvertTo-CasaStringArray $ev)
    $ip = Get-CasaJsonProperty $jsonObj 'ExpectedSourceIP' $null
    if ($null -eq $ip) { $ip = Get-CasaMapValue $argvMap 'ExpectedSourceIP' $null }
    $h['ExpectedSourceIP'] = @(ConvertTo-CasaStringArray $ip)
    $h['MaxAclObjects'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'MaxAclObjects' (Get-CasaMapValue $argvMap 'MaxAclObjects' $null)) 3000
    $h['MaxRelationshipObjects'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'MaxRelationshipObjects' (Get-CasaMapValue $argvMap 'MaxRelationshipObjects' $null)) 2000
    $h['MaxCriticalObjects'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'MaxCriticalObjects' (Get-CasaMapValue $argvMap 'MaxCriticalObjects' $null)) 1000
    $h['PasswordAgeWarningDays'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'PasswordAgeWarningDays' (Get-CasaMapValue $argvMap 'PasswordAgeWarningDays' $null)) 60
    $h['EventHours'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'EventHours' (Get-CasaMapValue $argvMap 'EventHours' $null)) 24
    $h['MaxEventsPerHost'] = ConvertTo-CasaInt (Get-CasaJsonProperty $jsonObj 'MaxEventsPerHost' (Get-CasaMapValue $argvMap 'MaxEventsPerHost' $null)) 500
    if ($h['MaxAclObjects'] -lt 1) { $h['MaxAclObjects'] = 3000 }
    if ($h['PasswordAgeWarningDays'] -lt 1) { $h['PasswordAgeWarningDays'] = 60 }
    return $h
}
$script:CasaBind = Get-CasaEngineBindResult
$Account = [string]$script:CasaBind['Account']
$CsvPath = [string]$script:CasaBind['CsvPath']
$Domain = [string]$script:CasaBind['Domain']
$Server = [string]$script:CasaBind['Server']
$OutputDirectory = [string]$script:CasaBind['OutputDirectory']
$EngineLogPath = [string]$script:CasaBind['EngineLogPath']
$SelfTest = [bool]$script:CasaBind['SelfTest']
$Gui = [bool]$script:CasaBind['Gui']
$IncludeEvents = [bool]$script:CasaBind['IncludeEvents']
$IncludeCertificateTemplates = [bool]$script:CasaBind['IncludeCertificateTemplates']
$IncludeDomainWideScan = [bool]$script:CasaBind['IncludeDomainWideScan']
$OpenReport = [bool]$script:CasaBind['OpenReport']
$AclSearchBase = @($script:CasaBind['AclSearchBase'])
$LocalAdminComputer = @($script:CasaBind['LocalAdminComputer'])
$EventComputer = @($script:CasaBind['EventComputer'])
$ExpectedSourceIP = @($script:CasaBind['ExpectedSourceIP'])
$MaxAclObjects = [int]$script:CasaBind['MaxAclObjects']
$MaxRelationshipObjects = [int]$script:CasaBind['MaxRelationshipObjects']
$MaxCriticalObjects = [int]$script:CasaBind['MaxCriticalObjects']
$PasswordAgeWarningDays = [int]$script:CasaBind['PasswordAgeWarningDays']
$EventHours = [int]$script:CasaBind['EventHours']
$MaxEventsPerHost = [int]$script:CasaBind['MaxEventsPerHost']
$script:CasaLdap = $null
# This script targets Windows PowerShell; live assessment uses RSAT and Windows event-log APIs.
function Start-EngineLog {
    param([string]$Path)
    $script:EngineLogPath = $Path
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -Path $dir -ItemType Directory -Force) }
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    $script:EngineLogWriter = New-Object System.IO.StreamWriter($fs, [System.Text.Encoding]::UTF8)
    $script:EngineLogWriter.AutoFlush = $true
    $script:EngineLogWriter.WriteLine(('Engine started {0:o}' -f (Get-Date)))
}
function Stop-EngineLog {
    try {
        if ($script:EngineLogWriter) { $script:EngineLogWriter.Dispose(); $script:EngineLogWriter = $null }
    } catch { }
}
function Write-EngineLine {
    param([string]$Message, [string]$ForegroundColor = '')
    if ($script:EngineLogWriter) {
        try { $script:EngineLogWriter.WriteLine($Message) } catch { }
    }
    try {
        if ($ForegroundColor) { Write-Host $Message -ForegroundColor $ForegroundColor } else { Write-Host $Message }
    } catch { }
}
function Write-EngineStage {
    param([string]$Message)
    Write-EngineLine (('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Message))
}
function Write-SafeProgress {
    param([int]$Id = 1, [string]$Activity = '', [string]$Status = '', [int]$PercentComplete = -1, [switch]$Completed)
    try {
        if ([Console]::IsOutputRedirected) { return }
        $p = @{ Id = $Id; Activity = $Activity }
        if ($Completed) { Write-Progress @p -Completed; return }
        if ($Status) { $p['Status'] = $Status }
        if ($PercentComplete -ge 0) { $p['PercentComplete'] = $PercentComplete }
        Write-Progress @p
    } catch { }
}
function Import-AssessmentAdModule {
    Write-EngineLine ("Host PowerShell $($PSVersionTable.PSVersion); 64-bit process=$([Environment]::Is64BitProcess); user=$([Environment]::UserName)")
    Write-EngineLine ("USERDNSDOMAIN=$($env:USERDNSDOMAIN); LOGONSERVER=$($env:LOGONSERVER)")
    $listed = @(Get-Module -ListAvailable -Name ActiveDirectory -ErrorAction SilentlyContinue | Select-Object -First 3)
    if ($listed.Count) {
        foreach ($m in $listed) { Write-EngineLine ("AD module on disk: $($m.Path) [$($m.Version)]") }
    } else {
        Write-EngineLine 'Get-Module -ListAvailable ActiveDirectory returned nothing; still trying Import-Module.'
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
    } catch {
        throw ('Cannot import the ActiveDirectory PowerShell module in this Windows PowerShell 5.1 process. ' + $_.Exception.Message + ' AD Users and Computers (dsa.msc) can be installed without the module. In powershell.exe run: Get-Module -ListAvailable ActiveDirectory. Server: Install-WindowsFeature RSAT-AD-PowerShell')
    }
    $loaded = Get-Module ActiveDirectory -ErrorAction SilentlyContinue
    if ($loaded) { Write-EngineLine ("ActiveDirectory imported: $($loaded.Path)") }
    else { Write-EngineLine 'ActiveDirectory imported (path not reported).' }
}
function Add-Coverage {
    param([string]$Check,[string]$Status,[string]$Scope,[string]$Detail)
    $script:coverage.Add([pscustomobject][ordered]@{Check=$Check;Status=$Status;Scope=$Scope;Detail=$Detail})
}
function Add-Finding {
    param([string]$Severity,[string]$Category,[string]$Issue,[string]$Evidence,[string]$Action)
    $script:findings.Add([pscustomobject][ordered]@{
        Severity=$Severity;Category=$Category;Issue=$Issue;Evidence=$Evidence;RecommendedAction=$Action
    })
}
function Add-Problem {
    param([string]$Check,[string]$Scope,[string]$Detail)
    Add-Coverage $Check 'Error' $Scope $Detail
}
function Format-Value {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
    return ((@($Value) | ForEach-Object { [string]$_ }) -join '; ')
}
function Escape-Html { param($Value) return [System.Net.WebUtility]::HtmlEncode((Format-Value $Value)) }
function Get-FileSystemPath {
    param([string]$Preferred)
    if (-not [string]::IsNullOrWhiteSpace($Preferred)) { return $Preferred }
    $here = $null
    try { $here = (Get-Location -PSProvider FileSystem -ErrorAction Stop).ProviderPath } catch { $here = $null }
    if ([string]::IsNullOrWhiteSpace($here)) { $here = [System.IO.Directory]::GetCurrentDirectory() }
    return (Join-Path $here 'MachineAccountAssessment')
}
function Get-FirstTextValue {
    # Never index a string as a char array: 'DC01.contoso.com'[0] is 'D'.
    param($Value)
    foreach ($item in @($Value)) {
        if ($null -eq $item) { continue }
        if ($item -is [char]) { continue }
        $text = [string]$item
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        if ($text.Length -eq 1 -and $Value -is [string] -and $Value.Length -gt 1) { return $Value.Trim().TrimEnd('.') }
        return $text.Trim().TrimEnd('.')
    }
    if ($Value -is [string] -and -not [string]::IsNullOrWhiteSpace($Value)) { return $Value.Trim().TrimEnd('.') }
    return ''
}
function Resolve-DirectoryServerName {
    param($Controller)
    if ($null -eq $Controller) { throw 'Directory server discovery returned no controller.' }
    foreach ($name in @('HostName','Name')) {
        $prop = $Controller.PSObject.Properties[$name]
        if (-not $prop -or $null -eq $prop.Value) { continue }
        $text = Get-FirstTextValue $prop.Value
        if ($text.Length -gt 1) { return $text }
    }
    throw 'Directory server hostname was not returned.'
}
function Get-DirectoryHostKey {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $t = $Name.Trim().TrimStart('\')
    $dot = $t.IndexOf('.')
    if ($dot -gt 0) { $t = $t.Substring(0, $dot) }
    return $t.TrimEnd('$').ToLowerInvariant()
}
function Test-SameDirectoryHost {
    param([string]$Left, [string]$Right)
    $a = Get-DirectoryHostKey $Left
    $b = Get-DirectoryHostKey $Right
    if (-not $a -or -not $b) { return $false }
    return ($a -eq $b)
}
function Test-DirectoryRetryableError {
    param($ErrorRecord)
    $m = ''
    try { $m = [string]$ErrorRecord.Exception.Message } catch { $m = [string]$ErrorRecord }
    return (
        $m -match 'Unable to contact the server' -or
        $m -match 'Active Directory Web Services' -or
        $m -match 'server does not exist' -or
        $m -match 'currently down' -or
        $m -match 'rejected the client credentials' -or
        $m -match 'invalid credentials' -or
        $m -match 'logon failure' -or
        $m -match 'access is denied' -or
        $m -match '0x8007052E' -or
        $m -match '0x8009030C'
    )
}
function Test-AdwsContactError {
    param($ErrorRecord)
    return (Test-DirectoryRetryableError $ErrorRecord)
}
function Get-DirectoryServerFqdn {
    param([string]$Name, [string]$Domain)
    $n = ([string]$Name).Trim().TrimStart('\')
    if ([string]::IsNullOrWhiteSpace($n)) { return '' }
    if ($n.Contains('.')) { return $n }
    $d = $Domain
    if ([string]::IsNullOrWhiteSpace($d)) { $d = [string]$env:USERDNSDOMAIN }
    if ([string]::IsNullOrWhiteSpace($d)) { return '' }
    return ($n + '.' + $d.Trim())
}
function Get-DirectoryServerCandidates {
    param([string]$PreferredServer, [string]$Account, [string]$PreferredDomain)
    $out = New-List
    $seen = @{}
    $names = New-List
    if ($PreferredServer) { $names.Add($PreferredServer) }
    if ($env:LOGONSERVER) { $names.Add([string]$env:LOGONSERVER) }
    foreach ($raw in $names) {
        $n = ([string]$raw).Trim().TrimStart('\')
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        if ($Account -and (Test-SameDirectoryHost $n $Account)) { continue }
        foreach ($alias in @($n, (Get-DirectoryServerFqdn $n $PreferredDomain))) {
            if ([string]::IsNullOrWhiteSpace($alias)) { continue }
            $key = $alias.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $out.Add($alias)
        }
    }
    return [string[]]$out.ToArray()
}
function Get-AdDomainOnServer {
    param([string]$Server, [string]$PreferredDomain)
    $p = @{ ErrorAction = 'Stop' }
    if (-not [string]::IsNullOrWhiteSpace($Server)) { $p['Server'] = $Server }
    elseif (-not [string]::IsNullOrWhiteSpace($PreferredDomain)) { $p['Identity'] = $PreferredDomain }
    $domainObj = Get-ADDomain @p
    if ($PreferredDomain -and $PreferredDomain -ine $domainObj.DNSRoot -and $PreferredDomain -ine $domainObj.NetBIOSName) {
        throw "Selected server domain '$($domainObj.DNSRoot)' does not match requested domain '$PreferredDomain'."
    }
    return $domainObj
}
function Invoke-AssessmentDirectoryTarget {
    param([string]$Label, [string]$Server, [string]$PreferredDomain, $Attempts)
    $shown = $Server
    if ([string]::IsNullOrWhiteSpace($shown)) { $shown = '(default logon domain)' }
    Write-EngineStage "Trying directory $Label on $shown..."
    try {
        $domainObj = Get-AdDomainOnServer $Server $PreferredDomain
        $dcName = $Server
        if ([string]::IsNullOrWhiteSpace($dcName)) {
            try { if ($domainObj.PDCEmulator) { $dcName = [string]$domainObj.PDCEmulator } } catch { }
            if (-not $dcName) { $dcName = [string]$domainObj.DNSRoot }
        }
        return [pscustomobject]@{ DC = $dcName; Domain = $domainObj }
    } catch {
        $msg = $_.Exception.Message
        Write-EngineStage "Directory $Label on ${shown} failed: $msg"
        $Attempts.Add("${Label} ${shown}: $msg")
        return $null
    }
}
function Find-AssessmentDomainController {
    param([string]$PreferredDomain, [switch]$RequireAdws)
    $p = @{ Discover = $true; ErrorAction = 'SilentlyContinue' }
    if ($PreferredDomain) { $p['DomainName'] = $PreferredDomain }
    if ($RequireAdws) { $p['Service'] = 'ADWS' }
    $obj = $null
    try { $obj = Get-ADDomainController @p } catch { $obj = $null }
    if ($null -eq $obj) { return '' }
    try { return (Resolve-DirectoryServerName $obj) } catch { return '' }
}
function Connect-AssessmentDirectory {
    param([string]$PreferredServer, [string]$PreferredDomain, [string]$Account)
    $script:CasaLdap = $null
    $attempts = New-List
    $specified = ([string]$PreferredServer).Trim().TrimStart('\')
    if ($specified -and $Account -and (Test-SameDirectoryHost $specified $Account)) {
        Write-EngineStage "Directory server '$specified' is the assessed computer, not a DC. Discovering a domain controller; the target host can be offline."
        Add-Coverage 'Specified directory server' 'Not run' $specified 'Matches the assessed computer. Directory analysis uses a domain controller with ADWS. The computer does not need to be online.'
        $specified = ''
    }
    $targets = New-List
    foreach ($n in @(Get-DirectoryServerCandidates $specified $Account $PreferredDomain)) {
        if (-not [string]::IsNullOrWhiteSpace($n)) { $targets.Add($n) }
    }
    if ($PreferredDomain -and $PreferredDomain.Contains('.')) { $targets.Add($PreferredDomain) }
    $seenTarget = @{}
    for ($i = 0; $i -lt $targets.Count; $i++) {
        $name = [string]$targets[$i]
        $key = $name.ToLowerInvariant()
        if ($seenTarget.ContainsKey($key)) { continue }
        $seenTarget[$key] = $true
        $conn = Invoke-AssessmentDirectoryTarget 'ADWS' $name $PreferredDomain $attempts
        if ($conn) {
            if ($PreferredServer -and -not (Test-SameDirectoryHost $name $PreferredServer)) {
                Add-Coverage 'Specified directory server' 'Partial' $PreferredServer "Directory bind failed on the specified server. Continuing against $name. The assessed computer does not need to be online."
            }
            return $conn
        }
    }
    $conn = Invoke-AssessmentDirectoryTarget 'default' '' $PreferredDomain $attempts
    if ($conn) {
        if ($PreferredServer) {
            Add-Coverage 'Specified directory server' 'Partial' $PreferredServer "Directory bind failed on the specified server. Continuing using the current logon domain ($($conn.DC))."
        }
        return $conn
    }
    Write-EngineStage 'Discovering a domain controller...'
    $discovered = New-List
    $d1 = Find-AssessmentDomainController $PreferredDomain -RequireAdws
    if ($d1) { $discovered.Add($d1) } else { $attempts.Add('Discover ADWS: no controller returned') }
    $d2 = Find-AssessmentDomainController $PreferredDomain
    if ($d2) { $discovered.Add($d2) } else { $attempts.Add('Discover: no controller returned') }
    for ($i = 0; $i -lt $discovered.Count; $i++) {
        $name = [string]$discovered[$i]
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if ($Account -and (Test-SameDirectoryHost $name $Account)) { continue }
        $key = $name.ToLowerInvariant()
        if ($seenTarget.ContainsKey($key)) { continue }
        $seenTarget[$key] = $true
        $fqdn = Get-DirectoryServerFqdn $name $PreferredDomain
        foreach ($alias in @($name, $fqdn)) {
            if ([string]::IsNullOrWhiteSpace($alias)) { continue }
            $akey = $alias.ToLowerInvariant()
            if ($seenTarget.ContainsKey($akey) -and $alias -ine $name) { continue }
            $seenTarget[$akey] = $true
            $conn = Invoke-AssessmentDirectoryTarget 'discovered' $alias $PreferredDomain $attempts
            if ($conn) {
                if ($PreferredServer) {
                    Add-Coverage 'Specified directory server' 'Partial' $PreferredServer "Directory bind failed on the specified server. Continuing against discovered DC $alias."
                }
                return $conn
            }
        }
    }
    $detail = ($attempts -join ' | ')
    Write-EngineStage "ADWS bind failed on every candidate. $detail"
    $ldap = Connect-CasaLdap $PreferredServer $PreferredDomain $Account
    if ($ldap) { return $ldap }
    Write-EngineStage "Directory bind failed on every candidate. $detail"
    throw "Could not bind to Active Directory. ADWS rejected this logon and LDAP/ADSI also failed. Directory analysis needs a DC that accepts this Windows logon. The assessed computer does not need to be online. Attempts: $detail"
}
function ConvertFrom-CasaDnToDns {
    param([string]$DN)
    if ([string]::IsNullOrWhiteSpace($DN)) { return '' }
    $parts = New-List
    foreach ($p in @($DN.Split(','))) {
        $t = $p.Trim()
        if ($t.Length -ge 4 -and $t.Substring(0,3) -ieq 'DC=') { $parts.Add($t.Substring(3)) }
    }
    return ($parts -join '.')
}
function Get-CasaHashProp {
    param($Hash, [string]$Name)
    if ($null -eq $Hash) { return $null }
    if ($Hash.ContainsKey($Name)) { return $Hash[$Name] }
    $lower = $Name.ToLowerInvariant()
    foreach ($k in @($Hash.Keys)) {
        if (([string]$k) -eq $Name -or ([string]$k).ToLowerInvariant() -eq $lower) { return $Hash[$k] }
    }
    return $null
}
function ConvertFrom-CasaFileTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        if ($Value -is [datetime]) { return $Value }
        $n = [int64]0
        if ($Value.PSObject.Properties['HighPart'] -and $Value.PSObject.Properties['LowPart']) {
            $n = ([int64][int]$Value.HighPart -shl 32) -bor [uint32][int]$Value.LowPart
        } else { $n = [int64]$Value }
        if ($n -le 0) { return $null }
        return [DateTime]::FromFileTime($n)
    } catch { return $null }
}
function ConvertFrom-CasaSearchResult {
    param($Result)
    $h = @{}
    foreach ($name in $Result.Properties.PropertyNames) {
        $c = $Result.Properties[$name]
        if ($null -eq $c -or $c.Count -eq 0) { continue }
        if ($c.Count -eq 1) { $h[[string]$name] = $c[0] }
        else {
            $arr = New-Object object[] $c.Count
            $c.CopyTo($arr, 0)
            $h[[string]$name] = $arr
        }
    }
    return $h
}
function New-CasaDirectoryEntry {
    param([string]$Path)
    $e = New-Object System.DirectoryServices.DirectoryEntry($Path)
    [void]$e.NativeObject
    return $e
}
function Search-CasaLdap {
    param([string]$SearchBase, [string]$Filter, [string[]]$Properties, [int]$Limit = 0, [string]$Scope = 'Subtree')
    if (-not $script:CasaLdap) { throw 'LDAP session is not connected.' }
    $base = $SearchBase
    if ([string]::IsNullOrWhiteSpace($base)) { $base = $script:CasaLdap.RootDn }
    $root = New-Object System.DirectoryServices.DirectoryEntry($script:CasaLdap.Prefix + $base)
    $ds = New-Object System.DirectoryServices.DirectorySearcher($root, $Filter)
    $ds.PageSize = 200
    if ($Scope -ieq 'Base') { $ds.SearchScope = [System.DirectoryServices.SearchScope]::Base }
    elseif ($Scope -ieq 'OneLevel') { $ds.SearchScope = [System.DirectoryServices.SearchScope]::OneLevel }
    else { $ds.SearchScope = [System.DirectoryServices.SearchScope]::Subtree }
    if ($Limit -gt 0) { $ds.SizeLimit = $Limit }
    foreach ($p in @($Properties)) {
        if ($p) { [void]$ds.PropertiesToLoad.Add($p) }
    }
    $needSd = $false
    foreach ($p in @($Properties)) { if ($p -and ($p -ieq 'nTSecurityDescriptor')) { $needSd = $true } }
    if ($needSd) {
        $ds.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor [System.DirectoryServices.SecurityMasks]::Owner -bor [System.DirectoryServices.SecurityMasks]::Group
    }
    $col = $null
    $out = New-List
    try {
        $col = $ds.FindAll()
        foreach ($item in $col) { $out.Add((ConvertFrom-CasaSearchResult $item)) }
    } finally {
        try { if ($col) { $col.Dispose() } } catch { }
        try { $root.Dispose() } catch { }
        try { $ds.Dispose() } catch { }
    }
    return ,$out
}
function Connect-CasaLdap {
    param([string]$PreferredServer, [string]$PreferredDomain, [string]$Account)
    Write-EngineStage 'ADWS rejected this logon. Trying LDAP/ADSI with the current Windows logon...'
    $hosts = New-List
    foreach ($n in @(Get-DirectoryServerCandidates $PreferredServer $Account $PreferredDomain)) {
        if ($n) { $hosts.Add($n) }
    }
    if ($PreferredDomain) { $hosts.Add($PreferredDomain) }
    try {
        $cur = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        if ($cur -and $cur.PdcRoleOwner -and $cur.PdcRoleOwner.Name) { $hosts.Add([string]$cur.PdcRoleOwner.Name) }
        if ($cur -and $cur.Name) { $hosts.Add([string]$cur.Name) }
    } catch {
        Write-EngineStage ("Domain.GetCurrentDomain failed: " + $_.Exception.Message)
    }
    $hosts.Add('')
    $seen = @{}
    foreach ($h in $hosts) {
        $name = [string]$h
        $key = $name.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $rootDsePath = if ($name) { "LDAP://$name/RootDSE" } else { 'LDAP://RootDSE' }
        Write-EngineStage "Trying LDAP $rootDsePath..."
        try {
            $r = New-CasaDirectoryEntry $rootDsePath
            $dn = [string]$r.Properties['defaultNamingContext'][0]
            $dnsHost = ''
            $forestDn = ''
            try { $dnsHost = [string]$r.Properties['dnsHostName'][0] } catch { }
            try { $forestDn = [string]$r.Properties['rootDomainNamingContext'][0] } catch { }
            try { $r.Dispose() } catch { }
            if ([string]::IsNullOrWhiteSpace($dn)) { throw 'RootDSE defaultNamingContext was empty.' }
            $ldapHost = $name
            if ([string]::IsNullOrWhiteSpace($ldapHost)) { $ldapHost = $dnsHost }
            if ([string]::IsNullOrWhiteSpace($ldapHost)) { $ldapHost = ConvertFrom-CasaDnToDns $dn }
            $prefix = "LDAP://$ldapHost/"
            $domainEntry = New-CasaDirectoryEntry ($prefix + $dn)
            $sidBytes = $null
            try { $sidBytes = [byte[]]$domainEntry.Properties['objectSid'][0] } catch { }
            try { $domainEntry.Dispose() } catch { }
            $sid = Get-SidString $sidBytes
            if (-not $sid) { throw 'Domain objectSid was not returned over LDAP.' }
            $dnsRoot = ConvertFrom-CasaDnToDns $dn
            $forestDns = ConvertFrom-CasaDnToDns $forestDn
            if ([string]::IsNullOrWhiteSpace($forestDns)) { $forestDns = $dnsRoot }
            $netbios = [string]$env:USERDOMAIN
            if ([string]::IsNullOrWhiteSpace($netbios)) { $netbios = (Get-DirectoryHostKey $ldapHost) }
            $script:CasaLdap = @{
                Server = $ldapHost
                Prefix = $prefix
                RootDn = $dn
                DomainSid = $sid
            }
            $domainObj = [pscustomobject]@{
                DNSRoot = $dnsRoot
                NetBIOSName = $netbios
                DistinguishedName = $dn
                DomainSID = $sid
                DomainMode = 'Unknown (LDAP)'
                Forest = $forestDns
                PDCEmulator = $ldapHost
            }
            if ($PreferredDomain -and $PreferredDomain -ine $dnsRoot -and $PreferredDomain -ine $netbios) {
                throw "LDAP domain '$dnsRoot' does not match requested domain '$PreferredDomain'."
            }
            Add-Coverage 'Directory connection' 'Complete' $ldapHost "LDAP/ADSI bind after ADWS rejected credentials. Domain=$dnsRoot; naming context=$dn. The assessed computer does not need to be online."
            Write-EngineStage "LDAP bind succeeded on $ldapHost ($dnsRoot)."
            return [pscustomobject]@{ DC = $ldapHost; Domain = $domainObj }
        } catch {
            Write-EngineStage "LDAP $rootDsePath failed: $($_.Exception.Message)"
        }
    }
    return $null
}
function Get-CasaLdapComputer {
    param($Lookup, [string[]]$Properties)
    $filter = ''
    $base = $script:CasaLdap.RootDn
    if ($Lookup.LdapFilter) { $filter = $Lookup.LdapFilter }
    elseif ($Lookup.Identity) {
        $id = [string]$Lookup.Identity
        if (Test-IsDistinguishedName $id) {
            $filter = '(objectClass=computer)'
            $base = $id
        } elseif (Test-IsSid $id) {
            $esc = ConvertTo-LdapFilterEscape $id
            $filter = "(&(objectClass=computer)(objectSid=$id))"
        } elseif (Test-IsGuid $id) {
            $filter = "(&(objectClass=computer)(objectGUID=$id))"
        } else {
            $esc = ConvertTo-LdapFilterEscape $id
            $filter = "(&(objectClass=computer)(sAMAccountName=$esc))"
        }
    } else { throw 'Computer lookup has no identity or LDAP filter.' }
    $props = @('sAMAccountName','distinguishedName','objectSid','dNSHostName','operatingSystem','operatingSystemVersion','pwdLastSet','lastLogonTimestamp','whenCreated','whenChanged','userAccountControl','primaryGroupID','servicePrincipalName','msDS-AllowedToDelegateTo','msDS-AllowedToActOnBehalfOfOtherIdentity','msDS-SupportedEncryptionTypes','sIDHistory','description','msDS-KeyCredentialLink','cn','name','objectClass','nTSecurityDescriptor')
    foreach ($p in @($Properties)) { if ($p) { $props += $p } }
    $scope = if (Test-IsDistinguishedName ([string]$Lookup.Identity)) { 'Base' } else { 'Subtree' }
    $rows = @(Search-CasaLdap $base $filter $props 5 $scope)
    if ($rows.Count -eq 0) { throw "Computer not found using $filter." }
    if ($rows.Count -gt 1 -and -not (Test-IsDistinguishedName ([string]$Lookup.Identity))) { throw "Computer lookup matched $($rows.Count) objects; use SAM, SID, GUID or DN." }
    $h = $rows[0]
    $uac = 0
    try { $uac = [int](Get-CasaHashProp $h 'userAccountControl') } catch { $uac = 0 }
    $sid = Get-SidString (Get-CasaHashProp $h 'objectSid')
    $sam = [string](Get-CasaHashProp $h 'sAMAccountName')
    $rbcdRaw = Get-CasaHashProp $h 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    $rbcdSids = @()
    if ($rbcdRaw) {
        $sd = ConvertTo-AdSecurity $rbcdRaw
        if ($sd) {
            try {
                foreach ($ace in @($sd.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))) {
                    $s = Get-SidString $ace.IdentityReference
                    if ($s) { $rbcdSids += $s }
                }
            } catch { }
        }
    }
    $keyCred = Get-CasaHashProp $h 'msDS-KeyCredentialLink'
    $computer = [pscustomobject]@{
        Name = [string](Get-CasaHashProp $h 'name')
        SamAccountName = $sam
        SID = $sid
        DistinguishedName = [string](Get-CasaHashProp $h 'distinguishedName')
        DNSHostName = [string](Get-CasaHashProp $h 'dNSHostName')
        OperatingSystem = [string](Get-CasaHashProp $h 'operatingSystem')
        OperatingSystemVersion = [string](Get-CasaHashProp $h 'operatingSystemVersion')
        PasswordLastSet = (ConvertFrom-CasaFileTime (Get-CasaHashProp $h 'pwdLastSet'))
        LastLogonDate = (ConvertFrom-CasaFileTime (Get-CasaHashProp $h 'lastLogonTimestamp'))
        whenCreated = (Get-CasaHashProp $h 'whenCreated')
        whenChanged = (Get-CasaHashProp $h 'whenChanged')
        userAccountControl = $uac
        Enabled = (($uac -band 0x2) -eq 0)
        primaryGroupID = (Get-CasaHashProp $h 'primaryGroupID')
        ServicePrincipalName = (Get-CasaHashProp $h 'servicePrincipalName')
        TrustedForDelegation = (($uac -band 0x80000) -ne 0)
        TrustedToAuthForDelegation = (($uac -band 0x1000000) -ne 0)
        'msDS-AllowedToDelegateTo' = (Get-CasaHashProp $h 'msDS-AllowedToDelegateTo')
        PrincipalsAllowedToDelegateToAccount = $rbcdSids
        'msDS-SupportedEncryptionTypes' = (Get-CasaHashProp $h 'msDS-SupportedEncryptionTypes')
        SIDHistory = (Get-CasaHashProp $h 'sIDHistory')
        Description = [string](Get-CasaHashProp $h 'description')
        'msDS-KeyCredentialLink' = $keyCred
        nTSecurityDescriptor = (Get-CasaHashProp $h 'nTSecurityDescriptor')
        ObjectClass = (Get-CasaHashProp $h 'objectClass')
    }
    return [pscustomobject]@{ Computer = $computer; Dropped = @() }
}
function Get-CasaLdapObject {
    param([string]$DN, [string[]]$Properties)
    $props = @('distinguishedName','objectClass','nTSecurityDescriptor','name','objectSid','sAMAccountName')
    foreach ($p in @($Properties)) { if ($p) { $props += $p } }
    $rows = @(Search-CasaLdap $DN '(objectClass=*)' $props 1 'Base')
    if ($rows.Count -eq 0) { throw "LDAP object not found: $DN" }
    $h = $rows[0]
    $o = [pscustomobject]@{
        DistinguishedName = [string](Get-CasaHashProp $h 'distinguishedName')
        ObjectClass = (Get-CasaHashProp $h 'objectClass')
        nTSecurityDescriptor = (Get-CasaHashProp $h 'nTSecurityDescriptor')
        Name = [string](Get-CasaHashProp $h 'name')
        SID = (Get-SidString (Get-CasaHashProp $h 'objectSid'))
        SamAccountName = [string](Get-CasaHashProp $h 'sAMAccountName')
    }
    foreach ($p in @($Properties)) {
        if ($p -and -not $o.PSObject.Properties[$p]) {
            $o | Add-Member -NotePropertyName $p -NotePropertyValue (Get-CasaHashProp $h $p)
        }
    }
    return $o
}
function New-CasaLdapGroupFromDirectoryEntry {
    param($Entry)
    $sid = Get-SidString ([byte[]]$Entry.Properties['objectSid'][0])
    $gt = 0
    try { $gt = [int]$Entry.Properties['groupType'][0] } catch { }
    return [pscustomobject]@{
        Name = [string]$Entry.Properties['name'][0]
        SamAccountName = [string]$Entry.Properties['sAMAccountName'][0]
        SID = $sid
        DistinguishedName = [string]$Entry.Properties['distinguishedName'][0]
        GroupCategory = $(if ($gt -lt 0) { 'Security' } else { 'Distribution' })
        GroupScope = 'Unknown'
    }
}
function Get-CasaLdapGroup {
    param([string]$Identity)
    if (Test-IsSid $Identity) {
        $de = $null
        try {
            $de = New-CasaDirectoryEntry ($script:CasaLdap.Prefix + '<SID=' + $Identity + '>')
            return (New-CasaLdapGroupFromDirectoryEntry $de)
        } catch { }
        finally { try { if ($de) { $de.Dispose() } } catch { } }
    }
    $filter = ''
    $base = $script:CasaLdap.RootDn
    $scope = 'Subtree'
    if (Test-IsDistinguishedName $Identity) { $filter = '(objectClass=group)'; $base = $Identity; $scope = 'Base' }
    else {
        $esc = ConvertTo-LdapFilterEscape $Identity
        $filter = "(&(objectClass=group)(|(sAMAccountName=$esc)(cn=$esc)))"
    }
    $rows = @()
    try { $rows = @(Search-CasaLdap $base $filter @('name','sAMAccountName','objectSid','distinguishedName','groupType','objectClass') 3 $scope) } catch { $rows = @() }
    if ($rows.Count -eq 0) { throw "Group not found: $Identity" }
    $h = $rows[0]
    $gt = 0
    try { $gt = [int](Get-CasaHashProp $h 'groupType') } catch { }
    return [pscustomobject]@{
        Name = [string](Get-CasaHashProp $h 'name')
        SamAccountName = [string](Get-CasaHashProp $h 'sAMAccountName')
        SID = (Get-SidString (Get-CasaHashProp $h 'objectSid'))
        DistinguishedName = [string](Get-CasaHashProp $h 'distinguishedName')
        GroupCategory = $(if ($gt -lt 0) { 'Security' } else { 'Distribution' })
        GroupScope = 'Unknown'
    }
}
function Get-CasaLdapDirectGroups {
    param($Computer)
    $out = New-List
    $dn = [string]$Computer.DistinguishedName
    $hrows = @(Search-CasaLdap $dn '(objectClass=*)' @('memberOf','primaryGroupID','distinguishedName') 1 'Base')
    $memberOf = @()
    if ($hrows.Count) { $memberOf = @((Get-CasaHashProp $hrows[0] 'memberOf') | Where-Object { $_ }) }
    foreach ($gdn in $memberOf) {
        try { $out.Add((Get-CasaLdapGroup ([string]$gdn))) } catch { }
    }
    return ,$out
}
function Get-CasaLdapTokenGroups {
    param($Computer)
    $out = New-List
    $de = New-CasaDirectoryEntry ($script:CasaLdap.Prefix + $Computer.DistinguishedName)
    try {
        $de.RefreshCache(@('tokenGroups'))
        foreach ($raw in @($de.Properties['tokenGroups'])) {
            $sid = Get-SidString $raw
            if (-not $sid) { continue }
            try { $out.Add((Get-CasaLdapGroup $sid)) } catch {
                $out.Add([pscustomobject]@{ Name = $sid; SamAccountName = ''; SID = $sid; DistinguishedName = ''; GroupCategory = 'Security'; GroupScope = 'Unknown' })
            }
        }
    } finally { try { $de.Dispose() } catch { } }
    return ,$out
}
function Get-CasaDirectoryGroup {
    param([string]$Identity, [string]$DC)
    if ($script:CasaLdap) { return (Get-CasaLdapGroup $Identity) }
    return (Get-ADGroup -Identity $Identity -Server $DC -ErrorAction Stop)
}
function Get-CasaLdapTrusts {
    $out = New-List
    $rows = @(Search-CasaLdap ('CN=System,' + $script:CasaLdap.RootDn) '(objectClass=trustedDomain)' @('name','trustDirection','trustAttributes','trustType','flatName') 200)
    foreach ($h in $rows) {
        $name = [string](Get-CasaHashProp $h 'name')
        $dir = Get-CasaHashProp $h 'trustDirection'
        $out.Add([pscustomobject]@{
            Name = $name
            Direction = $dir
            IntraForest = $false
            ForestTransitive = $false
            SelectiveAuthentication = $false
            SIDFilteringQuarantined = $false
            SIDFilteringForestAware = $false
        })
    }
    return ,$out
}
function Test-IsSid {
    param([string]$Value)
    return ($Value -match '^S-\d(-\d+)+$')
}
function Test-IsGuid {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    try {
        $null = [guid]::Parse($Value.Trim().Trim('{}'))
        return $true
    } catch {
        return $false
    }
}
function Test-IsDistinguishedName {
    param([string]$Value)
    # Require at least one RDN comma so CN=COMPUTER is not treated as a DN.
    return ($Value -match '^[A-Za-z]{1,4}=.+,([A-Za-z]{1,4}=.+)+$')
}
function ConvertTo-LdapFilterEscape {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '\' -or $ch -eq '*' -or $ch -eq '(' -or $ch -eq ')' -or $code -eq 0) {
            [void]$sb.Append('\' + $code.ToString('X2'))
        } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}
function Get-UniqueHostNames {
    param([string[]]$Name)
    $seen = @{}
    $out = New-List
    foreach ($n in @($Name | Where-Object { $_ })) {
        $text = [string]$n
        if (-not $seen.ContainsKey($text)) {
            $seen[$text] = $true
            $out.Add($text)
        }
    }
    return ,$out
}
function ConvertTo-KerberosEtypeKey {
    param($Value)
    $t = ([string]$Value).Trim()
    if (-not $t) { return '' }
    try {
        $n = if ($t -match '^0x') { [Convert]::ToInt32($t, 16) } elseif ($t -match '^-?\d+$') { [int]$t } else { return $t.ToLowerInvariant() }
        return ('0x{0:x}' -f $n)
    } catch { return $t.ToLowerInvariant() }
}
function Test-IsBroadSid {
    param([string]$Sid,[string]$DomainSid)
    if (-not $Sid) { return $false }
    $wellKnown = @(
        'S-1-1-0','S-1-5-2','S-1-5-4','S-1-5-7','S-1-5-9','S-1-5-11',
        'S-1-5-32-545','S-1-5-32-546','S-1-5-32-554'
    )
    if ($Sid -in $wellKnown) { return $true }
    if ($DomainSid -and ($Sid -eq "$DomainSid-513" -or $Sid -eq "$DomainSid-515" -or $Sid -eq "$DomainSid-514")) { return $true }
    return $false
}
function ConvertTo-AdSecurity {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Security.AccessControl.ObjectSecurity]) { return $Value }
    try {
        if ($Value -is [byte[]] -and $Value.Length -gt 0) {
            $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $sd.SetSecurityDescriptorBinaryForm($Value)
            return $sd
        }
        $sddl = [string]$Value
        if ($sddl -match '^O:') {
            $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $sd.SetSecurityDescriptorSddlForm($sddl)
            return $sd
        }
    } catch { return $null }
    return $null
}
function Get-ExceptionParameterName {
    param($ErrorRecord)
    if ($null -eq $ErrorRecord) { return '' }
    try {
        if ($ErrorRecord.Exception -and $ErrorRecord.Exception.PSObject.Properties['ParamName'] -and $ErrorRecord.Exception.ParamName) {
            return [string]$ErrorRecord.Exception.ParamName
        }
    } catch { }
    if ($ErrorRecord.Exception -and $ErrorRecord.Exception.Message -match 'Parameter name:\s*(.+)$') {
        return $Matches[1].Trim()
    }
    return ''
}
function ConvertTo-ComputerLookup {
    param([string]$Requested, $DomainObj)
    $raw = $Requested.Trim()
    $netbios = if ($DomainObj) { [string]$DomainObj.NetBIOSName } else { '' }
    $dns = if ($DomainObj) { [string]$DomainObj.DNSRoot } else { '' }

    if ($raw -match '\\' -and -not (Test-IsDistinguishedName $raw)) {
        $qualified = $raw.Split('\')
        if ($qualified.Count -ne 2 -or [string]::IsNullOrWhiteSpace($qualified[1])) {
            throw 'Qualified account must be DOMAIN\sAMAccountName.'
        }
        if ($netbios -and $dns -and $qualified[0] -ine $netbios -and $qualified[0] -ine $dns) {
            throw "Qualified account domain '$($qualified[0])' does not match selected AD domain."
        }
        $raw = $qualified[1]
    }
    if ($raw -match '@' -and -not (Test-IsDistinguishedName $raw) -and -not (Test-IsSid $raw)) {
        $at = $raw.LastIndexOf('@')
        $upnLeft = $raw.Substring(0, $at)
        $upnRight = $raw.Substring($at + 1)
        if ($dns -and $netbios -and $upnRight -and $upnRight -ine $dns -and $upnRight -ine $netbios) {
            throw "Account UPN suffix '$upnRight' does not match selected AD domain."
        }
        $raw = $upnLeft
    }
    if (Test-IsGuid $raw) { return [pscustomobject]@{ Identity = $raw.Trim().Trim('{}'); LdapFilter = '' } }
    if (Test-IsSid $raw) { return [pscustomobject]@{ Identity = $raw; LdapFilter = '' } }
    if (Test-IsDistinguishedName $raw) { return [pscustomobject]@{ Identity = $raw; LdapFilter = '' } }
    # FQDN / DNS host name: do not append $. Identity does not accept DNS names.
    if ($raw -match '\.' -and $raw -notmatch '\$$' -and $raw -notmatch '\\') {
        $esc = ConvertTo-LdapFilterEscape $raw
        $short = ConvertTo-LdapFilterEscape (($raw -split '\.')[0])
        return [pscustomobject]@{ Identity = ''; LdapFilter = "(|(dNSHostName=$esc)(name=$esc)(sAMAccountName=$short`$))" }
    }
    $sam = $raw
    if ($sam -notmatch '\$$') { $sam += '$' }
    return [pscustomobject]@{ Identity = $sam; LdapFilter = '' }
}
function Get-AdComputerWithPropertyFallback {
    param($Lookup,[string]$DC,[string[]]$Properties)
    if ($script:CasaLdap) { return (Get-CasaLdapComputer $Lookup $Properties) }
    $attempt = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in @($Properties)) { if ($p) { [void]$attempt.Add($p) } }
    $dropped = New-List
    while ($true) {
        try {
            $props = @($attempt)
            if ($Lookup.Identity) {
                return [pscustomobject]@{ Computer = (Get-ADComputer -Identity $Lookup.Identity -Server $DC -Properties $props -ErrorAction Stop); Dropped = @($dropped) }
            }
            $found = @(Get-ADComputer -LDAPFilter $Lookup.LdapFilter -SearchScope Subtree -Server $DC -Properties $props -ErrorAction Stop)
            if ($found.Count -eq 0) { throw "Computer not found using $($Lookup.LdapFilter)." }
            if ($found.Count -gt 1) { throw "Computer lookup matched $($found.Count) objects; use SAM, SID, GUID or DN." }
            return [pscustomobject]@{ Computer = $found[0]; Dropped = @($dropped) }
        } catch {
            $pname = Get-ExceptionParameterName $_
            $known = @($attempt | Where-Object { $_ -ieq $pname } | Select-Object -First 1)
            if ($pname -and $known) {
                [void]$attempt.Remove($known[0])
                $dropped.Add($known[0])
                continue
            }
            # Name/DNS fallback when -Identity cannot resolve a SAM that was not dollar-suffixed originally.
            if ($Lookup.Identity -and $Lookup.Identity -match '\$$' -and $_.Exception.Message -match 'Cannot find|not found|Identity') {
                $samEsc = ConvertTo-LdapFilterEscape $Lookup.Identity
                $nameEsc = ConvertTo-LdapFilterEscape $Lookup.Identity.TrimEnd('$')
                $Lookup = [pscustomobject]@{ Identity = ''; LdapFilter = "(|(sAMAccountName=$samEsc)(name=$nameEsc)(dNSHostName=$nameEsc))" }
                continue
            }
            throw
        }
    }
}
function ConvertTo-AssessmentCsvRows {
    param($Items)
    $rows = New-List
    foreach ($item in @($Items)) {
        $account = ''
        foreach ($n in @('Account','SamAccountName','ComputerName','Name','DNSHostName','DistinguishedName')) {
            $p = $item.PSObject.Properties[$n]
            if (-not $p) { $p = @($item.PSObject.Properties | Where-Object { $_.Name -ieq $n })[0] }
            if ($p -and -not [string]::IsNullOrWhiteSpace([string]$p.Value)) { $account = [string]$p.Value; break }
        }
        $dom = ''
        $srv = ''
        foreach ($n in @('Domain','DNSDomain','DnsRoot')) {
            $p = $item.PSObject.Properties[$n]
            if ($p -and -not [string]::IsNullOrWhiteSpace([string]$p.Value)) { $dom = [string]$p.Value; break }
        }
        foreach ($n in @('Server','DC','DomainController')) {
            $p = $item.PSObject.Properties[$n]
            if ($p -and -not [string]::IsNullOrWhiteSpace([string]$p.Value)) { $srv = [string]$p.Value; break }
        }
        $rows.Add([pscustomobject]@{ Account = $account; Domain = $dom; Server = $srv })
    }
    return ,$rows
}
function Get-SidString {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [System.Security.Principal.SecurityIdentifier]) { return $Value.Value }
    if ($Value -is [byte[]]) { try { return ([System.Security.Principal.SecurityIdentifier]::new($Value,0)).Value } catch { return '' } }
    if ($Value -is [string] -and (Test-IsSid $Value)) { return $Value }
    if ($Value.PSObject.Properties['SID'] -and $null -ne $Value.SID) { return (Get-SidString $Value.SID) }
    if ($Value.PSObject.Properties['ObjectSID'] -and $null -ne $Value.ObjectSID) { return (Get-SidString $Value.ObjectSID) }
    return ''
}
function Add-Principal {
    param([string]$Sid,[string]$Name,[string]$Type,[string]$DN)
    if (-not $Sid) { return }
    if (-not $script:principals.ContainsKey($Sid)) {
        $script:principals[$Sid] = [pscustomobject]@{SID=$Sid;Name=$Name;Source=$Type;DN=$DN}
    }
    if ($DN) { $script:principalDNs[$DN] = $script:principals[$Sid] }
}
function Get-PolicyMatch {
    param($Principal)
    if ($null -eq $Principal) { return $null }
    $sid = Get-SidString $Principal
    if ($sid -and $script:principals.ContainsKey($sid)) { return $script:principals[$sid] }
    $dn = [string]$Principal
    if ($Principal.PSObject.Properties['DistinguishedName'] -and $Principal.DistinguishedName) {
        $dn = $Principal.DistinguishedName
    }
    if ($script:principalDNs.ContainsKey($dn)) { return $script:principalDNs[$dn] }
    # Name-only matching is ambiguous; never infer a match by display name.
    return $null
}
function Get-RightLabel {
    param([guid]$Id)
    switch ($Id.ToString()) {
        '00000000-0000-0000-0000-000000000000' { 'All / unspecified' }
        '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' { 'Replicating Directory Changes' }
        '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' { 'Replicating Directory Changes All' }
        '89e95b76-444d-4c62-991a-0facbeda640c' { 'Replicating Directory Changes In Filtered Set' }
        '00299570-246d-11d0-a768-00aa006e0529' { 'Reset Password' }
        'bf9679c0-0de6-11d0-a285-00aa003049e2' { 'Group member attribute' }
        '0e10c968-78fb-11d2-90d4-00c04f79dc55' { 'Certificate Enrollment' }
        'a05b8cc2-17bc-4802-a710-e7c15ab866a2' { 'Certificate Autoenrollment' }
        '5b47d60f-6090-40b2-9f37-2a4de88f3063' { 'msDS-KeyCredentialLink' }
        '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' { 'msDS-AllowedToActOnBehalfOfOtherIdentity' }
        'f3a64788-5306-11d1-a9c5-0000f80367c1' { 'servicePrincipalName' }
        default { $Id.ToString() }
    }
}
function Get-HtmlTable {
    param([string]$Title,$Rows,[string]$Description='')
    $arr = @($Rows | ForEach-Object { $_ })
    $s = New-Object System.Text.StringBuilder
    [void]$s.Append("<section><h2>$(Escape-Html $Title) <span class='count'>$($arr.Count)</span></h2><p class='sub'>$(Escape-Html $Description)</p>")
    if ($arr.Count -eq 0) {
        [void]$s.Append('<p class="empty">No rows collected. See Coverage and limitations before drawing conclusions.</p></section>')
        return $s.ToString()
    }
    $cols = @($arr[0].PSObject.Properties.Name)
    [void]$s.Append('<div class="tablewrap"><table><thead><tr>')
    foreach ($c in $cols) { [void]$s.Append("<th>$(Escape-Html $c)</th>") }
    [void]$s.Append('</tr></thead><tbody>')
    foreach ($r in $arr) {
        $sev = if ($r.PSObject.Properties['Severity']) {[string]$r.Severity} else {''}
        [void]$s.Append("<tr data-severity='$(Escape-Html $sev)'>")
        foreach ($c in $cols) {
            $v = Escape-Html $r.$c
            if ($c -eq 'Severity') { [void]$s.Append("<td><span class='pill $(Escape-Html $sev)'>$v</span></td>") }
            else { [void]$s.Append("<td>$v</td>") }
        }
        [void]$s.Append('</tr>')
    }
    [void]$s.Append('</tbody></table></div></section>')
    return $s.ToString()
}
function Export-SafeCsv {
    param($Rows,[string]$Path)
    $arr = @($Rows | ForEach-Object { $_ })
    if ($arr.Count -eq 0) {
        # An empty file reflects no collected rows, not a pass.
        Set-Content -LiteralPath $Path -Value '' -Encoding UTF8
        return
    }
    $arr | ForEach-Object {
        $out = [ordered]@{}
        foreach ($p in $_.PSObject.Properties) {
            $v = Format-Value $p.Value
            if ($v -match '^\s*[=+@-]' -or $v -match '^[\t\r\n]') { $v = "'" + $v }
            $out[$p.Name] = $v
        }
        [pscustomobject]$out
    } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}
function Save-Report {
    param([string]$Folder,[string]$Identity,[string]$DomainName,[string]$DC)
    $rank=@{Critical=0;High=1;Review=2;Info=3}
    $orderedFindings = @($script:findings | Sort-Object @{Expression={$rank[$_.Severity]}},Category)
    $critical = @($orderedFindings | Where-Object Severity -eq Critical).Count
    $high = @($orderedFindings | Where-Object Severity -eq High).Count
    $review = @($orderedFindings | Where-Object Severity -eq Review).Count
    $gaps = @($script:coverage | Where-Object {$_.Status -in 'Error','Partial','Not run'}).Count
    $generated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
    $head = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Machine identity security assessment</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#17283b;font:15px/1.5 Segoe UI,Arial,sans-serif}
header{background:#10263b;color:white;padding:32px 5%}h1{font-size:30px;line-height:1.1;margin:8px 0}header p{margin:8px 0;color:#cbdce8}main{max-width:1600px;margin:auto;padding:22px 4%}h2{font-size:20px;margin:0 0 8px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:18px}.metric{background:white;border:1px solid #d5e1ea;border-radius:8px;padding:16px}.metric strong{display:block;font-size:32px;line-height:1.2}.metric span{font-size:13px;color:#516375}.metric.critical strong{color:#a61b1b}.metric.high strong{color:#b45309}
.notice{background:#fff8e9;border-left:5px solid #b7791f;padding:14px;margin-bottom:18px}.toolbar{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:15px 0}input,select,button{font:inherit;border:1px solid #9eb1c0;background:white;padding:9px;border-radius:6px}input{flex:1;min-width:200px}button{cursor:pointer}
section{background:white;border:1px solid #d5e1ea;border-radius:8px;padding:20px;margin-bottom:16px}p.sub{margin:0 0 12px;color:#506377}span.count{font-size:13px;color:#526579;font-weight:normal}
.tablewrap{overflow:auto;max-height:550px}table{width:100%;border-collapse:collapse;font-size:13px}th{position:sticky;top:0;background:#e7eff5;text-align:left}td,th{border-bottom:1px solid #dbe5ed;padding:9px 12px;vertical-align:top;overflow-wrap:anywhere}td{min-width:95px}tr:nth-child(even){background:#f7fafc}.pill{white-space:nowrap;border-radius:15px;padding:3px 9px;font-weight:600;background:#e2e8f0}.Critical{color:#9b1c1c;background:#fee2e2}.High{color:#9a3412;background:#ffedd5}.Review{color:#755500;background:#fef3c7}.Info{color:#1e4e77;background:#dbeafe}.empty{color:#667686}.footer{color:#667686;font-size:13px;margin:24px 0}tr[hidden]{display:none}
@media print{body{background:white}.toolbar{display:none}.tablewrap{overflow:visible;max-height:none}header{background:white;color:#17283b;padding:10px}header p{color:#334155}section{break-inside:auto}th{position:static}main{padding:0}.metric{break-inside:avoid}}
</style></head><body><header><p>IDENTITY &amp; DIRECTORY SERVICES | INCIDENT RESPONSE</p><h1>Machine identity security assessment</h1><p><b>$(Escape-Html $Identity)</b> &middot; $(Escape-Html $DomainName)</p><p>Directory server: $(Escape-Html $DC) &nbsp; | &nbsp; Generated: $(Escape-Html $generated)</p></header>
<main><div class="metrics"><div class="metric critical"><strong>$critical</strong><span>Critical findings</span></div><div class="metric high"><strong>$high</strong><span>High findings</span></div><div class="metric"><strong>$review</strong><span>Review findings</span></div><div class="metric"><strong>$gaps</strong><span>Coverage gaps / skipped checks</span></div></div>
<div class="notice"><b>Interpretation:</b> Findings flag configurations and observed events for analyst review. A permission entry is not a full effective-access calculation. No findings is not proof that an account is safe or that compromise did not occur. Review the coverage table and correlate results with EDR evidence.</div>
<div class="toolbar"><input id="search" type="search" placeholder="Search all report tables" aria-label="Search report"><select id="severity" aria-label="Finding severity"><option value="">All severities</option><option>Critical</option><option>High</option><option>Review</option><option>Info</option></select><button onclick="window.print()">Print / save PDF</button></div>
"@
    $parts = @(
        (Get-HtmlTable 'Prioritized findings' $orderedFindings 'Severity is a review priority, not a confirmed incident classification.'),
        (Get-HtmlTable 'Coverage and query status' $script:coverage 'Partial, Error and Not run are assessment gaps. Complete means the stated query returned within its limit, not that all effective access is known.'),
        (Get-HtmlTable 'Computer account configuration' $script:configuration 'Snapshot from the selected domain controller. Approximate logon time is not an incident timeline.'),
        (Get-HtmlTable 'Security and direct group memberships' $script:groups 'Authorization groups include transitive security memberships; direct groups may include distribution groups.'),
        (Get-HtmlTable 'Matching directory ACL entries and ownership' $script:aclRows 'Candidate assignments to the computer, its groups or broadly applicable identities. Allow/deny, GUID and inheritance are retained. These are not effective permissions.'),
        (Get-HtmlTable 'Delegation, gMSA and local admin relationships' $script:relations 'Configuration, authorization policies and optional local Administrators group matches; no secret material is requested.'),
        (Get-HtmlTable 'Domain context and trusts' $script:context 'Trust configuration is not proof of reachability or cross-domain resource access.'),
        (Get-HtmlTable 'Security events' $script:events 'Targeted account-name or SID matches only. Success means the event operation succeeded; it does not establish malicious intent or remote code execution.')
    )
    $tail = @'
<section><h2>Limitations and follow-up</h2>
<ul><li>AD ACL evidence is a candidate assignment inventory, not a Windows access check. ACE order, deny entries, object type, inheritance, SID history, owner semantics, SELF, resource-domain groups, inaccessible objects and service-specific authorization may change actual access.</li>
<li>Only the selected AD domain is assessed per report, plus optional forest-wide certificate template directory ACLs. Cross-domain permissions, remote local groups (except explicit local Administrators checks), GPO application, NTFS/share/application permissions, AD CS template ACLs (unless requested), certificate issuance, firewall rules and real network reachability require separate review.</li>
<li>Logs depend on audit policy, host availability, permissions, retention, field layout and exact case-sensitive XPath matches. Event 4769 success alone does not prove a resource was accessed. The event list is not a forensic timeline or a compromise determination.</li>
<li>Validate findings with Security/EDR, resource owners, directory replication and a separate incident-response workflow before making any changes.</li></ul></section>
<p class="footer">Read-only directory and log assessment | No passwords, hashes, tickets or certificates requested | Treat this report as sensitive internal incident evidence.</p></main>
<script>
const input=document.getElementById('search'), severity=document.getElementById('severity');
function filter(){const q=input.value.toLowerCase().trim(),v=severity.value;
document.querySelectorAll('tbody tr').forEach(r=>{r.hidden=!(r.textContent.toLowerCase().includes(q)&&(!v||!r.dataset.severity||r.dataset.severity===v));});}
input.addEventListener('input',filter);severity.addEventListener('change',filter);
</script></body></html>
'@
    $html = Join-Path $Folder 'Assessment.html'
    Set-Content -LiteralPath $html -Value ($head + ($parts -join "`n") + $tail) -Encoding UTF8
    $tables = [ordered]@{
        'Findings'=$orderedFindings; 'Coverage'=$script:coverage; 'ErrorsAndPartialChecks'=@($script:coverage | Where-Object Status -in 'Error','Partial'); 'Configuration'=$script:configuration
        'Memberships'=$script:groups; 'ACL-Evidence'=$script:aclRows; 'Relationships'=$script:relations
        'DomainContext'=$script:context; 'AuthenticationEvents'=$script:events
    }
    foreach ($key in $tables.Keys) { Export-SafeCsv $tables[$key] (Join-Path $Folder ($key+'.csv')) }
    return [pscustomobject]@{Account=$Identity;Domain=$DomainName;DC=$DC;Critical=$critical;High=$high;Review=$review;CoverageGaps=$gaps;Report=$html}
}

function Test-InDomain {
    param([string]$DN,[string]$Root)
    if ([string]::IsNullOrWhiteSpace($DN) -or [string]::IsNullOrWhiteSpace($Root)) { return $false }
    return ($DN.Equals($Root,[StringComparison]::OrdinalIgnoreCase) -or $DN.EndsWith(','+$Root,[StringComparison]::OrdinalIgnoreCase))
}
function Add-AclObject {
    param($Object,[string]$Scope)
    if ($script:seenAcl.ContainsKey($Object.DistinguishedName)) { return }
    $script:seenAcl[$Object.DistinguishedName]=$true
    $sd=ConvertTo-AdSecurity $Object.nTSecurityDescriptor
    if ($null -eq $sd) {
        $script:aclUnavailable++
        Add-Problem 'Object ACL' $Object.DistinguishedName 'Security descriptor not returned or unexpected type.'
        return
    }
    try {
        $owner = $sd.GetOwner([System.Security.Principal.SecurityIdentifier])
        $ownerSid = Get-SidString $owner
        if ($script:principals.ContainsKey($ownerSid) -and $script:principals[$ownerSid].Source -ne 'Broad') {
            $p=$script:principals[$ownerSid]
            $script:aclRows.Add([pscustomobject][ordered]@{Object=$Object.DistinguishedName;Class=(Format-Value $Object.ObjectClass);Scope=$Scope;Trustee=$p.Name;SID=$ownerSid;Via=$p.Source;Type='Owner';Rights='Ownership';RightScope='Ownership';ObjectType='';Inherited='';Inheritance='';InheritanceFlags='';Propagation='';InheritedObjectType=''})
            Add-Finding 'High' 'Directory ownership' 'Matching principal owns a directory object' "$($p.Name) owns $($Object.DistinguishedName)" 'Validate owner and actual control; ownership alone does not prove unrestricted write access.'
        }
        $rules=$sd.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])
        $writeMask = 0xD016B # Create/Delete Child, Self, WriteProperty, DeleteTree, ExtendedRight, Delete, WriteDacl, WriteOwner
        foreach ($ace in $rules) {
            $sid=Get-SidString $ace.IdentityReference
            if (-not $script:principals.ContainsKey($sid)) { continue }
            $rights=[int]$ace.ActiveDirectoryRights
            if (($rights -band $writeMask) -eq 0) { continue }
            $p=$script:principals[$sid]
            $rightName=Get-RightLabel $ace.ObjectType
            $script:aclRows.Add([pscustomobject][ordered]@{
                Object=$Object.DistinguishedName;Class=(Format-Value $Object.ObjectClass);Scope=$Scope
                Trustee=$p.Name;SID=$sid;Via=$p.Source;Type=[string]$ace.AccessControlType
                Rights=[string]$ace.ActiveDirectoryRights;RightScope=$rightName
                ObjectType=[string]$ace.ObjectType;Inherited=[string]$ace.IsInherited
                Inheritance=[string]$ace.InheritanceType;InheritanceFlags=[string]$ace.InheritanceFlags
                Propagation=[string]$ace.PropagationFlags;InheritedObjectType=[string]$ace.InheritedObjectType
            })
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            # Inherit-only ACEs don't apply to this exact object. Retain them in evidence.
            $inheritOnly=($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0
            $isDaclOrOwner = ($rights -band 0xC0000) -ne 0
            $isGenericAll = ($rights -band 0xF01FF) -eq 0xF01FF
            $isGenericWrite = ($rights -band 0x20028) -eq 0x20028
            $isReplication = ($rightName -like 'Replicating Directory Changes*' -and ($rights -band 0x100))
            $severity='Review'
            if (($isDaclOrOwner -or $isGenericAll -or $isGenericWrite -or $isReplication) -and -not $inheritOnly) { $severity='High' }
            # Directly named rights on the identity's own object may be legitimate; no escalation assumed.
            if ($script:computerDN -and $Object.DistinguishedName -ieq $script:computerDN -and $severity -eq 'High') { $severity='Review' }
            if ($p.Source -eq 'Broad' -and $severity -eq 'Review') { continue } # Keep baseline grants in ACL evidence, not thousands of finding rows.
            # Do not label child-creation, SELF or attribute-specific writes as confirmed full control.
            $action='Review ACL in ADUC Advanced Security; evaluate deny entries, inheritance, object scope and business need using an authorized account.'
            $description="$($p.Name) [$($p.Source)] -> $($Object.DistinguishedName); $($ace.ActiveDirectoryRights); $rightName; Inherited=$($ace.IsInherited); InheritOnly=$inheritOnly"
            Add-Finding $severity 'Directory ACL' 'Candidate write/control assignment' $description $action
        }
    } catch {
        $script:aclUnavailable++
        Add-Problem 'Object ACL' $Object.DistinguishedName $_.Exception.Message
    }
}
function Read-BaseAcl {
    param([string]$DN,[string]$Scope,[string]$DC)
    if ($script:seenAcl.ContainsKey($DN)) { return }
    try {
        if ($script:CasaLdap) { $o = Get-CasaLdapObject $DN @('nTSecurityDescriptor','objectClass','distinguishedName') }
        else { $o=Get-ADObject -Identity $DN -Server $DC -Properties nTSecurityDescriptor -ErrorAction Stop }
        Add-AclObject $o $Scope
    } catch { $script:aclUnavailable++; Add-Problem 'Object ACL' $DN $_.Exception.Message }
}
function Read-AclScope {
    param([string]$Root,[string]$Filter,[int]$Limit,[string]$Label,[string]$DC)
    $count=0; $before=$script:aclUnavailable
    Write-EngineStage "ACL scan starting: $Label (cap $Limit)..."
    try {
        if ($script:CasaLdap) {
            $objects = @(Search-CasaLdap $Root $Filter @('distinguishedName','objectClass','nTSecurityDescriptor') ($Limit + 1))
            $mapped = New-List
            foreach ($h in $objects) {
                $mapped.Add([pscustomobject]@{
                    DistinguishedName = [string](Get-CasaHashProp $h 'distinguishedName')
                    ObjectClass = (Get-CasaHashProp $h 'objectClass')
                    nTSecurityDescriptor = (Get-CasaHashProp $h 'nTSecurityDescriptor')
                })
            }
            $objects = @($mapped)
        } else {
        # Select-Object -First stops the pipeline. ResultSetSize throws instead of truncating.
        $objects = @(Get-ADObject -LDAPFilter $Filter -SearchBase $Root -SearchScope Subtree -Server $DC -Properties nTSecurityDescriptor -ResultPageSize 200 -ErrorAction Stop | Select-Object -First ($Limit + 1))
        }
        $truncated = $objects.Count -gt $Limit
        $toProcess = if ($truncated) { @($objects | Select-Object -First $Limit) } else { $objects }
        Write-EngineStage "ACL scan: $Label returned $($objects.Count) directory objects; processing $([Math]::Min($objects.Count, $Limit))."
        foreach ($obj in $toProcess) {
            $count++
            if ($count % 50 -eq 0) {
                Write-EngineStage "ACL scan: $Label - $count / $Limit"
                Write-SafeProgress -Id 2 -Activity "ACL scan: $Label" -Status "$count objects processed (cap $Limit)" -PercentComplete ([Math]::Min(99,100*$count/$Limit))
            }
            Add-AclObject $obj $Label
        }
        $status=if ($truncated -or $script:aclUnavailable -gt $before) {'Partial'} else {'Complete'}
        Add-Coverage 'ACL scope' $status $Root "$Label; filter=$Filter; processed=$count; cap=$Limit; truncated=$truncated; new unreadable ACLs=$($script:aclUnavailable-$before)."
    } catch { Add-Problem 'ACL scope' $Root "$Label; enumeration stopped after $count returned objects: $($_.Exception.Message)" }
    finally { Write-SafeProgress -Id 2 -Activity "ACL scan: $Label" -Completed }
}

function Get-XPathLiteral {
    param([string]$Value)
    if (-not $Value.Contains("'")) { return "'" + $Value + "'" }
    if (-not $Value.Contains('"')) { return '"' + $Value + '"' }
    throw 'Account name contains both quote types; cannot construct a supported Windows Event XPath literal.'
}
function Normalize-IP {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    try {
        $parsed = [System.Net.IPAddress]::Parse($Value.Trim())
        try {
            if ($parsed.IsIPv4MappedToIPv6) { $parsed = $parsed.MapToIPv4() }
        } catch { }
        return $parsed.ToString()
    } catch {
        return ''
    }
}
function Read-AccountEvents {
    param($Computer,[string]$DomainName,[string]$DC)
    $hosts=Get-UniqueHostNames $EventComputer
    if ($hosts.Count -eq 0 -and $DC) { $hosts.Add($DC) }
    $windowMs=[long]$EventHours * [long]3600000
    $sam=[string]$Computer.SamAccountName
    $sid=Get-SidString $Computer.SID
    # Retain explicit case variants because Windows event XPath string comparisons are case sensitive.
    $allValues=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($v in @($sam,$sam.ToLowerInvariant(),$sam.ToUpperInvariant(),"${sam}@$DomainName","${sam}@$($DomainName.ToUpperInvariant())","$($sam.ToLowerInvariant())@$($DomainName.ToLowerInvariant())","$($sam.ToUpperInvariant())@$($DomainName.ToUpperInvariant())")) { [void]$allValues.Add($v) }
    $expected=@($ExpectedSourceIP | ForEach-Object { Normalize-IP $_ } | Where-Object { $_ })
    Add-Coverage 'Source IP baseline' $(if($expected.Count){'Complete'}else{'Not run'}) 'Analyst-supplied IPs' $(if($expected.Count){$expected -join '; '}else{'No expected source IP list supplied; IP anomalies are not classified.'})
    $seenUnexpected=@{}
    $seenActivity=@{}
    $eventGroups=@(
        @{Name='Authentication and share activity';IDs=@(4624,4625,4768,4769,4771,4776,5140,5145);Fields=@('TargetUserName','TargetUserSid','TargetSid','SubjectUserName','SubjectUserSid')},
        @{Name='Account and directory changes';IDs=@(4742,5136,4697,4672,4648);Fields=@('TargetUserName','TargetUserSid','TargetSid','SubjectUserName','SubjectUserSid')}
    )
    foreach ($hostName in $hosts) {
        foreach ($g in $eventGroups) {
            # Query per field and case variant using FilterXml Select clauses, avoiding Windows
            # Event Log's limited compound XPath expression size. Event Log deduplicates matching Selects.
            $idExpr=($g.IDs | ForEach-Object { "EventID=$_" }) -join ' or '
            $queryDoc = New-Object System.Xml.XmlDocument
            $queryList = $queryDoc.CreateElement('QueryList')
            [void]$queryDoc.AppendChild($queryList)
            $queryNode = $queryDoc.CreateElement('Query')
            $queryNode.SetAttribute('Id','0')
            $queryNode.SetAttribute('Path','Security')
            [void]$queryList.AppendChild($queryNode)
            foreach ($f in $g.Fields) {
                $vals=if ($f -match 'Sid$') {@($sid)} else {@($allValues)}
                foreach ($v in $vals) {
                    if (-not $v) { continue }
                    $literal=Get-XPathLiteral $v
                    $expr = '*[System[(' + $idExpr + ') and TimeCreated[timediff(@SystemTime) <= ' + $windowMs + ']]] and *[EventData[Data[@Name=''' + $f + ''']=' + $literal + ']]'
                    $sel = $queryDoc.CreateElement('Select')
                    $sel.SetAttribute('Path','Security')
                    $sel.InnerText = $expr
                    [void]$queryNode.AppendChild($sel)
                }
            }
            $query = $queryDoc
            $count=0
            $seenRecords=@{}
            try {
                Write-EngineStage "Security log query on $hostName - $($g.Name)..."
                # Retention/audit completeness cannot be inferred even with a successful query.
                $records=@(Get-WinEvent -ComputerName $hostName -FilterXml $query -MaxEvents ($MaxEventsPerHost+1) -ErrorAction Stop)
                Write-EngineStage "Security log query on $hostName - $($g.Name) returned $($records.Count) event(s)."
                foreach ($record in $records) {
                    $count++
                    if ($count -gt $MaxEventsPerHost) { break }
                    if ($seenRecords.ContainsKey([string]$record.RecordId)) { continue }
                    $seenRecords[[string]$record.RecordId]=$true
                    [xml]$xml=$record.ToXml()
                    $d=@{}
                    foreach ($node in @($xml.Event.EventData.Data)) { if ($node -is [System.Xml.XmlElement] -and $node.HasAttribute('Name')) { $d[$node.GetAttribute('Name')]=$node.InnerText } }
                    $target=[string]$d.TargetUserName; $subject=[string]$d.SubjectUserName
                    $status=[string]$d.Status
                    $result=switch ([int]$record.Id) {
                        4624 {'Logon success'} 4625 {'Logon failure'}
                        4768 {if ($status -match '^0x0+$|^0$') {'TGT request success'} elseif ($status) {'TGT request failure'} else {'Status not supplied'}}
                        4769 {if ($status -match '^0x0+$|^0$') {'Service ticket request success'} elseif ($status) {'Service ticket request failure'} else {'Status not supplied'}}
                        4771 {'Preauthentication failure'}
                        4776 {if ($status -match '^0x0+$|^0$') {'NTLM validation success'} elseif ($status) {'NTLM validation failure'} else {'Status not supplied'}}
                        5140 {'Share access audit'} 5145 {'Share authorization audit'}
                        4742 {'Computer account change audit'} 5136 {'Directory change audit'}
                        4697 {'Service installation audit'} 4672 {'Special privileges audit'}
                        4648 {'Explicit credential-use attempt'} default {'Review'}
                    }
                    $ip=[string]$d.IpAddress
                    $norm=Normalize-IP $ip
                    $actorMatch = ($subject -ieq $sam -or $d.SubjectUserSid -eq $sid)
                    $targetMatch = ($target.Split('@')[0] -ieq $sam -or $d.TargetSid -eq $sid -or $d.TargetUserSid -eq $sid)
                    $role=if ($actorMatch -and $targetMatch) {'Subject and target'} elseif ($actorMatch) {'Subject'} elseif ($targetMatch) {'Target/requester'} else {'Matched event field; validate'}
                    $unexpected=if ($expected.Count -gt 0 -and $norm -and $norm -notin @('0.0.0.0','::','::1','127.0.0.1')) { if ($norm -notin $expected) {'Outside supplied baseline'} else {'Within supplied baseline'} } else {'Not evaluated'}
                    $script:events.Add([pscustomobject][ordered]@{TimeUTC=$record.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Host=$hostName;EventID=$record.Id;RecordID=$record.RecordId;Role=$role;Result=$result;Target=$target;Subject=$subject;IP=$ip;SourceReview=$unexpected;Workstation=Format-Value @($d.WorkstationName,$d.Workstation);Service=Format-Value @($d.ServiceName,$d.ShareName);LogonType=$d.LogonType;AuthPackage=$d.AuthenticationPackageName;TicketEncryption=$d.TicketEncryptionType;SessionEncryption=$d.SessionKeyEncryptionType;Status=$status;SubStatus=$d.SubStatus;Process=$d.ProcessName;ObjectDN=$d.ObjectDN;Attribute=$d.AttributeLDAPDisplayName;LogonID=Format-Value @($d.TargetLogonId,$d.SubjectLogonId)})
                    if (($actorMatch -and $record.Id -in 4697,5136) -or ($targetMatch -and $record.Id -eq 4624 -and $d.LogonType -in '2','10','11')) {
                        $k="activity|$hostName|$($record.Id)"
                        if (-not $seenActivity.ContainsKey($k)) {
                            $seenActivity[$k]=$true
                            Add-Finding 'High' 'Authentication / activity' 'Account-associated directory change, service installation or interactive logon audit' "Host=$hostName; record=$($record.RecordId); event=$($record.Id); role=$role; logon type=$($d.LogonType); result=$result" 'Correlate event subject, target, process and EDR. Legitimate automated activity may also generate these events.'
                        }
                    }
                    $ticketEtype = ConvertTo-KerberosEtypeKey $d.TicketEncryptionType
                    $sessionEtype = ConvertTo-KerberosEtypeKey $d.SessionKeyEncryptionType
                    if ($targetMatch -and $record.Id -in 4768,4769 -and $result -like '*success*' -and ($ticketEtype -in @('0x17','0x18','0x1','0x3') -or $sessionEtype -in @('0x17','0x18','0x1','0x3'))) {
                        $k="legacycrypto|$hostName|$($record.Id)"
                        if (-not $seenActivity.ContainsKey($k)) {
                            $seenActivity[$k]=$true
                            Add-Finding 'Review' 'Kerberos telemetry' 'Legacy encryption observed in ticket event' "Host=$hostName; event=$($record.Id); record=$($record.RecordId); ticket=$ticketEtype; session=$sessionEtype" 'Validate service-side ticket versus session-key encryption and domain policy. Legacy encryption is not evidence of theft.'
                        }
                    }
                    if ($targetMatch -and $unexpected -eq 'Outside supplied baseline' -and $record.Id -in 4624,4768,4769 -and $result -like '*success*') {
                        $k="$norm|$hostName"
                        if (-not $seenUnexpected.ContainsKey($k)) {
                            $seenUnexpected[$k]=$true
                            Add-Finding 'High' 'Authentication' 'Successful authentication or ticket request outside supplied IP baseline' "IP=$norm; host=$hostName; event=$($record.Id); record=$($record.RecordId); UTC=$($record.TimeCreated.ToUniversalTime())" 'Correlate with EDR, NAT, proxies, IP changes and host logs; this is not proof of stolen credentials.'
                        }
                    }
                }
                $status=if ($records.Count -gt $MaxEventsPerHost) {'Partial'} else {'Complete'}
                Add-Coverage 'Security events' $status $hostName "$($g.Name); last $EventHours hours; collected $([Math]::Min($count,$MaxEventsPerHost)); cap $MaxEventsPerHost per host per event group. Case-sensitive name variants and SID fields; audit and retention unverified."
            } catch {
                if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                    Add-Coverage 'Security events' 'Complete' $hostName "$($g.Name); query returned no matching events in last $EventHours hours; not evidence of no activity."
                } else { Add-Problem 'Security events' $hostName "$($g.Name): $($_.Exception.Message)" }
            }
        }
    }
    if (-not $EventComputer) { Add-Coverage 'Additional event hosts' 'Not run' 'Other DCs and destination systems' 'Only selected directory server queried by default; supply -EventComputer with authorized DCs and destination hosts.' }
}

function Invoke-Assessment {
    param([string]$RequestedAccount,[string]$RequestedDomain,[string]$RequestedServer,[string]$Folder)
    $script:findings=New-List
    $script:coverage=New-List
    $script:configuration=New-List
    $script:groups=New-List
    $script:aclRows=New-List
    $script:relations=New-List
    $script:context=New-List
    $script:events=New-List
    $script:principals=@{}; $script:principalDNs=@{}; $script:seenAcl=@{}
    $script:aclUnavailable=0; $script:computerDN=''
    $dc=''; $domainName=$RequestedDomain; $identity=$RequestedAccount
    [void](New-Item -Path $Folder -ItemType Directory -Force)
    try {
        $conn = Connect-AssessmentDirectory $RequestedServer $RequestedDomain $RequestedAccount
        $dc = [string]$conn.DC
        $domainObj = $conn.Domain
        $domainName=$domainObj.DNSRoot
        $root=[string]$domainObj.DistinguishedName
        $domainSid=Get-SidString $domainObj.DomainSID
        Add-Coverage 'Directory connection' 'Complete' $dc "Domain=$domainName; naming context=$root"
        Write-EngineStage "Connected to $dc ($domainName). Reading account configuration..."
        Write-SafeProgress -Id 1 -Activity "Assessing $RequestedAccount" -Status 'Account configuration' -PercentComplete 10
        $lookup = ConvertTo-ComputerLookup $RequestedAccount $domainObj
        $props=@('DNSHostName','OperatingSystem','OperatingSystemVersion','PasswordLastSet','LastLogonDate','whenCreated','whenChanged','userAccountControl','primaryGroupID','servicePrincipalName','TrustedForDelegation','TrustedToAuthForDelegation','msDS-AllowedToDelegateTo','PrincipalsAllowedToDelegateToAccount','msDS-SupportedEncryptionTypes','SIDHistory','Description','msDS-KeyCredentialLink')
        # Request only named attributes, never -Properties * or confidential credential attributes.
        # Drop unknown names and retry: one bad property name fails the entire Get-ADComputer call.
        try {
            $resolved = Get-AdComputerWithPropertyFallback -Lookup $lookup -DC $dc -Properties $props
        } catch {
            if (-not (Test-AdwsContactError $_)) { throw }
            Write-EngineStage "Account lookup via $dc failed ($($_.Exception.Message)). Rediscovering a DC..."
            $conn = Connect-AssessmentDirectory '' $RequestedDomain $RequestedAccount
            $dc = [string]$conn.DC
            $domainObj = $conn.Domain
            $domainName = $domainObj.DNSRoot
            $root = [string]$domainObj.DistinguishedName
            $domainSid = Get-SidString $domainObj.DomainSID
            $lookup = ConvertTo-ComputerLookup $RequestedAccount $domainObj
            $resolved = Get-AdComputerWithPropertyFallback -Lookup $lookup -DC $dc -Properties $props
            Add-Coverage 'Directory connection' 'Partial' $dc "Retried account lookup after ADWS error; now using $dc."
        }
        $computer = $resolved.Computer
        if (@($resolved.Dropped).Count) {
            Add-Coverage 'Account attributes' 'Partial' $dc ("Dropped unknown/unsupported properties: " + ((@($resolved.Dropped) | ForEach-Object { $_ }) -join ', '))
        }
        $identity=[string]$computer.SamAccountName
        $sid=Get-SidString $computer.SID
        if (-not $sid) { throw 'Computer SID not returned; cannot safely match permissions.' }
        $script:computerDN=[string]$computer.DistinguishedName
        Add-Principal $sid $identity 'Direct account' $script:computerDN
        $uac=0
        try { $uac=[int]$computer.userAccountControl } catch { $uac=0 }
        $isDC=($uac -band 0x2000) -ne 0
        $isRodc=($uac -band 0x4000000) -ne 0
        $enabled = if ($null -ne $computer.PSObject.Properties['Enabled'] -and $null -ne $computer.Enabled) { [bool]$computer.Enabled } else { ($uac -band 0x2) -eq 0 }
        $unconstrained = [bool]$computer.TrustedForDelegation -or (($uac -band 0x80000) -ne 0)
        $protocolTransition = [bool]$computer.TrustedToAuthForDelegation -or (($uac -band 0x1000000) -ne 0)
        $age=if ($computer.PasswordLastSet) {[math]::Floor(((Get-Date)-$computer.PasswordLastSet).TotalDays)} else {$null}
        $enc=$computer.'msDS-SupportedEncryptionTypes'
        $encStr=if ($null -eq $enc) {'Not explicitly set'} else {'0x{0:X}' -f [int]$enc}
        $keyCredCount = @($computer.'msDS-KeyCredentialLink' | Where-Object { $_ }).Count
        $script:configuration.Add([pscustomobject][ordered]@{
            Name=$computer.Name;SamAccountName=$identity;SID=$sid;Enabled=$enabled;DomainControllerAccount=$isDC;ReadOnlyDC=$isRodc
            DNSHostName=$computer.DNSHostName;OS=$computer.OperatingSystem;OSVersion=$computer.OperatingSystemVersion
            DistinguishedName=$script:computerDN;Created=$computer.whenCreated;Changed=$computer.whenChanged
            PasswordLastSet=$computer.PasswordLastSet;PasswordAgeDays=$age;ApproxLastLogon=$computer.LastLogonDate
            PrimaryGroupRID=$computer.primaryGroupID;UserAccountControl=('0x{0:X}' -f $uac)
            PasswordNotRequired=(($uac -band 0x20) -ne 0);PasswordNeverExpires=(($uac -band 0x10000) -ne 0)
            PreauthenticationNotRequired=(($uac -band 0x400000) -ne 0);ReversiblePasswordAllowed=(($uac -band 0x80) -ne 0)
            UnconstrainedDelegation=$unconstrained;ProtocolTransitionFlag=$protocolTransition
            KerberosEncryptionTypes=$encStr;SPNs=Format-Value $computer.ServicePrincipalName;SIDHistory=Format-Value $computer.SIDHistory
            KeyCredentialLinkCount=$keyCredCount;Description=$computer.Description
        })
        Add-Coverage 'Account configuration' 'Complete' $script:computerDN 'Named attributes collected; an absent optional attribute may mean not set or not visible.'
        if ($isDC) { Add-Finding 'Critical' 'Account type' 'Account represents a domain controller' $identity 'Treat suspected compromise as high-impact; immediately coordinate with directory incident response.' }
        if ($isRodc) { Add-Finding 'High' 'Account type' 'Account represents a read-only domain controller' $identity 'Validate RODC placement and krbtgt_XXXXX password exposure if compromise is suspected.' }
        if (-not $enabled) { Add-Finding 'Info' 'Account status' 'Computer account is disabled' $identity 'Validate disable timing and do not infer that all existing sessions or tickets are invalidated.' }
        if ($keyCredCount -gt 0) { Add-Finding 'High' 'Shadow credentials' 'msDS-KeyCredentialLink is populated' "Count=$keyCredCount" 'Validate Windows Hello / WHFB or other legitimate key credentials; unexpected entries are a common persistence method.' }
        if ($null -eq $age -or $age -ge $PasswordAgeWarningDays) { Add-Finding 'Review' 'Password hygiene' 'Machine password age missing or above threshold' "PasswordLastSet=$($computer.PasswordLastSet); threshold=$PasswordAgeWarningDays days" 'Validate secure-channel health, platform role and rotation policy; age alone does not establish compromise.' }
        if ($uac -band 0x20) { Add-Finding 'High' 'Account configuration' 'Password-not-required flag is set' $identity 'Confirm whether the flag is justified; it does not prove a blank password.' }
        if ($uac -band 0x10000) { Add-Finding 'Review' 'Account configuration' 'Password-never-expires flag is set' $identity 'Review against computer password management policy and actual PasswordLastSet; flag does not by itself establish rotation behavior.' }
        if ($uac -band 0x400000) { Add-Finding 'High' 'Kerberos' 'Kerberos preauthentication not required' $identity 'Validate application dependency and remediate through approved change process.' }
        if ($uac -band 0x80) { Add-Finding 'High' 'Account configuration' 'Reversible password storage flag is set' $identity 'Review necessity and password management requirements.' }
        if ($null -eq $enc -or [int]$enc -eq 0) {
            Add-Finding 'Review' 'Kerberos' 'Encryption types not explicitly configured' "msDS-SupportedEncryptionTypes=$encStr" 'Assess domain defaults and ticket telemetry; this does not establish RC4 use.'
        } elseif (([int]$enc -band 7) -ne 0) {
            Add-Finding 'Review' 'Kerberos' 'Legacy Kerberos encryption types advertised' "msDS-SupportedEncryptionTypes=$encStr" 'Correlate with actual ticket encryption and domain policy; validate AES readiness before changes.'
        }
        foreach ($oldSid in @($computer.SIDHistory)) {
            $old=Get-SidString $oldSid
            if ($old) { Add-Principal $old "SID history of $identity" 'Account SID history' ''; Add-Finding 'Review' 'Identity' 'Computer SID history present' $old 'Validate migration history and SID filtering; inclusion in an actual token depends on trust and logon context.' }
        }
        Add-Principal 'S-1-1-0' 'Everyone' 'Broad' ''
        Add-Principal 'S-1-5-11' 'Authenticated Users' 'Broad' ''
        Add-Principal 'S-1-5-32-545' 'Users' 'Broad' ''
        Add-Principal 'S-1-5-32-554' 'Pre-Windows 2000 Compatible Access' 'Broad' ''
        Write-EngineStage "Account found ($identity). Reading group memberships..."
        Write-SafeProgress -Id 1 -Activity "Assessing $identity" -Status 'Security groups and privileges' -PercentComplete 22
        $directSids=@{}
        $directOk=$false
        try {
            $dirGroups= if ($script:CasaLdap) { @(Get-CasaLdapDirectGroups $computer) } else { @(Get-ADPrincipalGroupMembership -Identity $computer -Server $dc -ErrorAction Stop) }
            foreach ($g in $dirGroups) {
                $gsid=Get-SidString $g.SID
                if (-not $gsid) { continue }
                $directSids[$gsid]=$true
                $relation=if ($gsid -eq "$domainSid-$($computer.primaryGroupID)") {'Primary'} else {'Direct (as reported)'}
                $script:groups.Add([pscustomobject][ordered]@{Name=$g.Name;SID=$gsid;Membership=$relation;Category=$g.GroupCategory;Scope=$g.GroupScope;DistinguishedName=$g.DistinguishedName})
                if ($g.GroupCategory -eq 'Security') {
                    $source=if (Test-IsBroadSid $gsid $domainSid) {'Broad'} else {'Direct security group / primary'}
                    Add-Principal $gsid $g.Name $source $g.DistinguishedName
                }
            }
            $directOk=$true
            Add-Coverage 'Direct groups' 'Complete' $dc "$($dirGroups.Count) groups returned, including primary group when reported."
        } catch { Add-Problem 'Direct groups' $dc $_.Exception.Message }
        try {
            $authGroups= if ($script:CasaLdap) { @(Get-CasaLdapTokenGroups $computer) } else { @(Get-ADAccountAuthorizationGroup -Identity $computer -Server $dc -ErrorAction Stop) }
            foreach ($g in $authGroups) {
                $gsid=Get-SidString $g.SID
                if (-not $gsid) { continue }
                if ($directSids.ContainsKey($gsid)) {
                    foreach ($row in $script:groups) { if ($row.SID -eq $gsid) { $row.Category='Security' } }
                } else {
                    $relation=if ($directOk) {'Transitive / token'} else {'Token (directness unknown)'}
                    $script:groups.Add([pscustomobject][ordered]@{Name=$g.Name;SID=$gsid;Membership=$relation;Category='Security';Scope=$g.GroupScope;DistinguishedName=$g.DistinguishedName})
                }
                $source=if (Test-IsBroadSid $gsid $domainSid) {'Broad'} elseif ($directSids.ContainsKey($gsid)) {'Direct security group / primary'} else {'Token security group'}
                Add-Principal $gsid $g.Name $source $g.DistinguishedName
            }
            Add-Coverage 'Transitive groups' 'Complete' $dc "$($authGroups.Count) authorization groups returned. Resource-domain and local groups not evaluated."
        } catch { Add-Problem 'Transitive groups' $dc "Could not expand authorization groups (GC may be needed); only known group matches will be assessed. $($_.Exception.Message)" }
        $primarySid="$domainSid-$($computer.primaryGroupID)"
        if (-not $script:principals.ContainsKey($primarySid)) {
            try {
                $pg=Get-CasaDirectoryGroup $primarySid $dc
                Add-Principal $primarySid $pg.Name $(if(Test-IsBroadSid $primarySid $domainSid){'Broad'}else{'Primary security group'}) $pg.DistinguishedName
                if (-not @($script:groups | Where-Object SID -eq $primarySid).Count) {
                    $script:groups.Add([pscustomobject][ordered]@{Name=$pg.Name;SID=$primarySid;Membership='Primary (explicit lookup)';Category='Security';Scope=$pg.GroupScope;DistinguishedName=$pg.DistinguishedName})
                }
                Add-Coverage 'Primary group lookup' 'Complete' $dc $primarySid
            } catch { Add-Problem 'Primary group lookup' $dc $_.Exception.Message }
        }
        $privilegedRids=@('512','516','518','519','520','521','526','527')
        $builtinPriv=@('S-1-5-32-544','S-1-5-32-548','S-1-5-32-549','S-1-5-32-550','S-1-5-32-551')
        foreach ($g in $script:groups) {
            if ($g.Category -ne 'Security') {continue}
            $gsid=$g.SID
            $rid = if ($gsid -match '^S-1-5-21-\d+-\d+-\d+-(\d+)$') { $Matches[1] } else { '' }
            if ($gsid -in $builtinPriv -or $rid -in $privilegedRids) {
                if ($rid -eq '516' -and $isDC) {
                    Add-Finding 'Info' 'Privileged group' 'Domain Controllers membership on a DC account' "$($g.Name) ($gsid); $($g.Membership)" 'Expected for domain controllers; still confirm the account is a genuine DC.'
                    continue
                }
                $priority=if ($gsid -eq 'S-1-5-32-544' -or $rid -in @('512','516','518','519')) {'Critical'} else {'High'}
                Add-Finding $priority 'Privileged group' 'Privileged group membership requires urgent validation' "$($g.Name) ($gsid); $($g.Membership)" 'Confirm membership scope and actual privileges; coordinate containment if unexpected.'
            } elseif ($g.Name -ieq 'DNSAdmins') {
                Add-Finding 'High' 'Privileged group' 'DNSAdmins membership' "$($g.Name) ($gsid); $($g.Membership)" 'Validate legitimate DNS administrative role and scope.'
            }
        }

        Write-EngineStage 'Reading Kerberos delegation attributes on this computer...'
        Write-SafeProgress -Id 1 -Activity "Assessing $identity" -Status 'Kerberos and service account policies' -PercentComplete 37
        if ($unconstrained) {
            $script:relations.Add([pscustomobject][ordered]@{Type='Unconstrained delegation';Target=$identity;Trustee=$identity;Via='Account flag';Detail='TrustedForDelegation=True'})
            Add-Finding $(if($isDC){'Info'}else{'High'}) 'Delegation' 'Unconstrained delegation flag set' $identity 'Review delegated credentials and necessity. This flag is expected on domain controllers.'
        }
        if ($protocolTransition) {
            Add-Finding 'High' 'Delegation' 'Protocol transition flag set' $identity 'Review constrained delegation targets and business need; the flag alone is not proof of an impersonation path.'
        }
        foreach ($spn in @($computer.'msDS-AllowedToDelegateTo' | Where-Object {$_})) {
            $script:relations.Add([pscustomobject][ordered]@{Type='Constrained delegation';Target=$spn;Trustee=$identity;Via='Account attribute';Detail="ProtocolTransition=$protocolTransition"})
            Add-Finding 'High' 'Delegation' 'Constrained delegation target configured' "$identity -> $spn" 'Validate legitimate target and scope; correlate with actual service ticket activity.'
        }
        foreach ($p in @($computer.PrincipalsAllowedToDelegateToAccount | Where-Object {$_})) {
            $script:relations.Add([pscustomobject][ordered]@{Type='RBCD on assessed computer';Target=$identity;Trustee=Format-Value $p;Via='Target policy';Detail='Principal listed on this computer; not necessarily a privilege of this computer.'})
            Add-Finding 'Review' 'Delegation' 'Assessed computer accepts resource-based delegation' "Listed principal: $(Format-Value $p)" 'Confirm each listed trustee and administrative change history.'
        }
        if ($IncludeDomainWideScan) {
            Write-EngineStage "Domain-wide RBCD scan (up to $MaxRelationshipObjects computers). This can take minutes on a large domain..."
            try {
                if ($script:CasaLdap) {
                    $rbcdMaps = @(Search-CasaLdap $root '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' @('distinguishedName','msDS-AllowedToActOnBehalfOfOtherIdentity') ($MaxRelationshipObjects+1))
                    $rbcd = New-List
                    foreach ($h in $rbcdMaps) {
                        $raw = Get-CasaHashProp $h 'msDS-AllowedToActOnBehalfOfOtherIdentity'
                        $sids = @()
                        $sd = ConvertTo-AdSecurity $raw
                        if ($sd) {
                            try {
                                foreach ($ace in @($sd.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))) {
                                    $s = Get-SidString $ace.IdentityReference
                                    if ($s) { $sids += $s }
                                }
                            } catch { }
                        }
                        $rbcd.Add([pscustomobject]@{ DistinguishedName = [string](Get-CasaHashProp $h 'distinguishedName'); PrincipalsAllowedToDelegateToAccount = $sids })
                    }
                    $rbcd = @($rbcd)
                } else {
                $rbcd=@(Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -SearchBase $root -Server $dc -Properties PrincipalsAllowedToDelegateToAccount -ResultPageSize 200 -ErrorAction Stop | Select-Object -First ($MaxRelationshipObjects+1))
                }
                Write-EngineStage "RBCD query returned $($rbcd.Count) computer object(s)."
                $unresolved=0
                foreach ($t in @($rbcd | Select-Object -First $MaxRelationshipObjects)) {
                    if (-not $t.PrincipalsAllowedToDelegateToAccount) { $unresolved++; continue }
                    foreach ($p in @($t.PrincipalsAllowedToDelegateToAccount | Where-Object {$_})) {
                        $match=Get-PolicyMatch $p
                        if ($match) {
                            $script:relations.Add([pscustomobject][ordered]@{Type='RBCD candidate relationship';Target=$t.DistinguishedName;Trustee=$match.Name;Via=$match.Source;Detail='Listed principal or known security group'})
                            Add-Finding 'High' 'Delegation' 'Computer or group listed in another computer RBCD policy' "$($match.Name) -> $($t.DistinguishedName)" 'Validate membership, policy descriptor and actual service authorization; candidate relationship only.'
                        }
                    }
                }
                $status=if ($rbcd.Count -gt $MaxRelationshipObjects -or $unresolved) {'Partial'} else {'Complete'}
                Add-Coverage 'RBCD computer policies' $status $root "Computer objects with configured attribute; examined $([Math]::Min($rbcd.Count,$MaxRelationshipObjects)); cap=$MaxRelationshipObjects; empty or unavailable resolved policy=$unresolved; service/user objects excluded."
            } catch { Add-Problem 'RBCD computer policies' $root $_.Exception.Message }
            Write-EngineStage "Domain-wide gMSA retrieval-policy scan (up to $MaxRelationshipObjects accounts)..."
            try {
                if ($script:CasaLdap) {
                    $gmsaMaps = @(Search-CasaLdap $root '(objectClass=msDS-GroupManagedServiceAccount)' @('sAMAccountName','msDS-GroupMSAMembership') ($MaxRelationshipObjects+1))
                    $gmsas = New-List
                    foreach ($h in $gmsaMaps) {
                        $raw = Get-CasaHashProp $h 'msDS-GroupMSAMembership'
                        $sids = @()
                        $sd = ConvertTo-AdSecurity $raw
                        if ($sd) {
                            try {
                                foreach ($ace in @($sd.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))) {
                                    $s = Get-SidString $ace.IdentityReference
                                    if ($s) { $sids += $s }
                                }
                            } catch { }
                        }
                        $gmsas.Add([pscustomobject]@{ SamAccountName = [string](Get-CasaHashProp $h 'sAMAccountName'); Enabled = $true; PrincipalsAllowedToRetrieveManagedPassword = $sids })
                    }
                    $gmsas = @($gmsas)
                } else {
                $gmsas=@(Get-ADServiceAccount -LDAPFilter '(objectClass=msDS-GroupManagedServiceAccount)' -SearchBase $root -Server $dc -Properties PrincipalsAllowedToRetrieveManagedPassword -ResultPageSize 200 -ErrorAction Stop | Select-Object -First ($MaxRelationshipObjects+1))
                }
                Write-EngineStage "gMSA query returned $($gmsas.Count) account(s)."
                $unresolved=0
                foreach ($t in @($gmsas | Select-Object -First $MaxRelationshipObjects)) {
                    if (-not $t.PrincipalsAllowedToRetrieveManagedPassword) { $unresolved++; continue }
                    foreach ($p in @($t.PrincipalsAllowedToRetrieveManagedPassword | Where-Object {$_})) {
                        $match=Get-PolicyMatch $p
                        if ($match) {
                            $script:relations.Add([pscustomobject][ordered]@{Type='gMSA retrieval policy';Target=$t.SamAccountName;Trustee=$match.Name;Via=$match.Source;Detail="gMSA Enabled=$($t.Enabled); policy match only; no password queried"})
                            Add-Finding 'High' 'gMSA' 'Matching principal listed in gMSA retrieval policy' "$($match.Name) -> $($t.SamAccountName)" 'Validate intended authorized hosts and gMSA privileges; coordinate remediation if unexpected. No managed password was retrieved.'
                        }
                    }
                }
                $status=if ($gmsas.Count -gt $MaxRelationshipObjects -or $unresolved) {'Partial'} else {'Complete'}
                Add-Coverage 'gMSA policies' $status $root "Examined $([Math]::Min($gmsas.Count,$MaxRelationshipObjects)); cap=$MaxRelationshipObjects; empty or unavailable policy=$unresolved. Policy only; no password access attempted."
            } catch { Add-Problem 'gMSA policies' $root $_.Exception.Message }
        } else {
            Add-Coverage 'RBCD computer policies' 'Not run' $root 'Domain-wide RBCD enumeration skipped. This computer''s own PrincipalsAllowedToDelegateToAccount was still read. Enable -IncludeDomainWideScan (GUI: Scan domain RBCD / gMSA / OU-GPO ACLs).'
            Add-Coverage 'gMSA policies' 'Not run' $root 'Domain-wide gMSA retrieval-policy enumeration skipped. Enable -IncludeDomainWideScan. No managed password is retrieved.'
        }

        Write-EngineStage 'Reading domain context, computer ACL, AdminSDHolder, and privileged-group ACLs...'
        Write-SafeProgress -Id 1 -Activity "Assessing $identity" -Status 'Domain context and ACLs' -PercentComplete 55
        try {
            $quota=$null
            foreach ($qn in @('ms-DS-MachineAccountQuota','msDS-MachineAccountQuota')) {
                try {
                    if ($script:CasaLdap) { $quotaObj = Get-CasaLdapObject $root @($qn) }
                    else { $quotaObj=Get-ADObject -Identity $root -Server $dc -Properties $qn -ErrorAction Stop }
                    $qp=$quotaObj.PSObject.Properties[$qn]
                    if ($qp) { $quota=$qp.Value }
                    break
                } catch {
                    $pname=Get-ExceptionParameterName $_
                    if ($pname -eq $qn) { continue }
                    throw
                }
            }
            $script:context.Add([pscustomobject][ordered]@{Type='Domain';Name=$domainName;Detail="MachineAccountQuota=$(Format-Value $quota); DomainMode=$($domainObj.DomainMode); Forest=$($domainObj.Forest)"})
            if ($null -eq $quota) { Add-Coverage 'Machine account quota' 'Partial' $root 'Attribute not returned.' }
            else {
                Add-Coverage 'Machine account quota' 'Complete' $root "Value=$quota"
                if ([int]$quota -gt 0) { Add-Finding 'Review' 'Domain baseline' 'Nonzero machine account creation quota' "Quota=$quota" 'Review domain join policy and delegated creation rights. This is domain context, not proof that this account can create more objects.' }
            }
        } catch { Add-Problem 'Machine account quota' $root $_.Exception.Message }
        try {
            $trusts= if ($script:CasaLdap) { @(Get-CasaLdapTrusts) } else { @(Get-ADTrust -Filter * -Server $dc -ErrorAction Stop) }
            foreach ($t in $trusts) {
                $script:context.Add([pscustomobject][ordered]@{Type='Trust';Name=$t.Name;Detail="Direction=$($t.Direction); IntraForest=$($t.IntraForest); ForestTransitive=$($t.ForestTransitive); SelectiveAuthentication=$($t.SelectiveAuthentication); SIDFilteringQuarantined=$($t.SIDFilteringQuarantined); SIDFilteringForestAware=$($t.SIDFilteringForestAware)"})
            }
            Add-Coverage 'Domain trusts' 'Complete' $domainName "$($trusts.Count) trust records returned. Connectivity/access not tested."
        } catch { Add-Problem 'Domain trusts' $domainName $_.Exception.Message }
        Read-BaseAcl $root 'Domain root' $dc
        Read-BaseAcl "CN=AdminSDHolder,CN=System,$root" 'AdminSDHolder' $dc
        Read-BaseAcl $script:computerDN 'Assessed computer' $dc
        # Domain-wide OU/GPO ACL enumeration is optional: nTSecurityDescriptor on
        # hundreds of objects is the usual multi-minute hang for a single-account run.
        if ($IncludeDomainWideScan) {
            Read-AclScope $root '(|(objectClass=organizationalUnit)(objectClass=groupPolicyContainer))' $MaxCriticalObjects 'OUs and GPO directory objects' $dc
        } else {
            Add-Coverage 'ACL scope' 'Not run' $root 'OU and GPO directory ACL enumeration skipped. Domain root, AdminSDHolder, the computer object, and privileged-group ACLs were still read. Enable -IncludeDomainWideScan.'
        }
        $criticalRids=@(512,516,520,526)
        $isForestRoot = $false
        try {
            if ($script:CasaLdap) { $isForestRoot = ($domainName -ieq $domainObj.Forest) }
            else {
            $forestObj = Get-ADForest -Server $dc -ErrorAction Stop
            $isForestRoot = ($domainName -ieq $forestObj.RootDomain) -or ($domainName -ieq $forestObj.Name)
            }
        } catch {
            $isForestRoot = ($domainName -ieq $domainObj.Forest)
        }
        if ($isForestRoot) { $criticalRids+=@(518,519,527) }
        foreach ($rid in $criticalRids) {
            try {
                $g=Get-CasaDirectoryGroup "$domainSid-$rid" $dc
                Read-BaseAcl $g.DistinguishedName 'Privileged domain group' $dc
            } catch {
                # Some RIDs exist only in the forest root or newer schemas. Do not hide missing coverage.
                Add-Coverage 'Privileged group ACL' 'Partial' "$domainSid-$rid" "Group not found or not readable: $($_.Exception.Message)"
            }
        }
        foreach ($builtin in $builtinPriv) {
            try {
                $g=Get-CasaDirectoryGroup $builtin $dc
                Read-BaseAcl $g.DistinguishedName 'Builtin privileged group' $dc
            } catch { Add-Coverage 'Privileged group ACL' 'Partial' $builtin $_.Exception.Message }
        }
        Add-Coverage 'ACL base objects' $(if($script:aclUnavailable){'Partial'}else{'Complete'}) $root "Unique objects inspected/attempted so far=$($script:seenAcl.Count); unavailable ACLs=$script:aclUnavailable. See individual error rows and capped scopes."
        if ($AclSearchBase) {
            foreach ($base in $AclSearchBase) {
                if (-not (Test-InDomain $base $root)) {
                    Add-Coverage 'Optional ACL subtree' 'Not run' $base 'Search base outside selected domain; use a separate authorized domain assessment.'
                    continue
                }
                Read-AclScope $base '(objectClass=*)' $MaxAclObjects 'User-specified subtree' $dc
            }
        } else {
            Add-Coverage 'Optional ACL subtree' 'Not run' $root 'No -AclSearchBase specified; arbitrary AD user, computer and group ACLs outside default scope were not scanned.'
        }
        if ($LocalAdminComputer) {
            Write-SafeProgress -Id 1 -Activity "Assessing $identity" -Status 'Requested local Administrators group checks' -PercentComplete 78
            foreach ($hostName in (Get-UniqueHostNames $LocalAdminComputer)) {
                try {
                    Write-EngineStage "Local Administrators on $hostName (CIM timeout 8s)..."
                    $system = $null
                    $members = @()
                    try {
                        $system = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $hostName -OperationTimeoutSec 8 -ErrorAction Stop
                    } catch {
                        if ($_.Exception.Message -match 'timed out|timeout|expired') { throw }
                        $system = Get-WmiObject -Class Win32_ComputerSystem -ComputerName $hostName -ErrorAction Stop
                    }
                    if ($system.DomainRole -in 4,5) {
                        Add-Coverage 'Local Administrators' 'Not run' $hostName 'Host is a domain controller; it has no ordinary local SAM Administrators group. Review domain builtin group ACL/membership separately.'
                        continue
                    }
                    # Filter by well-known SID, not localized group name. Query only requested hosts.
                    $usedCim = $false
                    try {
                        $admin = @(Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=TRUE AND SID='S-1-5-32-544'" -ComputerName $hostName -OperationTimeoutSec 8 -ErrorAction Stop)
                        if ($admin.Count -ne 1) { throw 'Local Administrators group could not be uniquely resolved.' }
                        $members = @(Get-CimAssociatedInstance -InputObject $admin[0] -Association Win32_GroupUser -OperationTimeoutSec 8 -ErrorAction Stop)
                        $usedCim = $true
                    } catch {
                        if ($_.Exception.Message -match 'timed out|timeout|expired') { throw }
                        $admin=@(Get-WmiObject -Class Win32_Group -Filter "LocalAccount=TRUE AND SID='S-1-5-32-544'" -ComputerName $hostName -ErrorAction Stop)
                        if ($admin.Count -ne 1 -or -not $admin[0].__RELPATH) { throw 'Local Administrators group could not be uniquely resolved.' }
                        $wql='ASSOCIATORS OF {'+$admin[0].__RELPATH+'} WHERE AssocClass=Win32_GroupUser Role=GroupComponent'
                        $members=@(Get-WmiObject -Query $wql -ComputerName $hostName -ErrorAction Stop)
                    }
                    $unresolved=0
                    foreach ($member in $members) {
                        $msid=Get-SidString $member.SID
                        if (-not $msid) { $unresolved++; continue }
                        if ($script:principals.ContainsKey($msid)) {
                            $match=$script:principals[$msid]
                            $script:relations.Add([pscustomobject][ordered]@{Type='Local Administrators candidate';Target=$hostName;Trustee=$match.Name;Via=$match.Source;Detail="Matching direct member SID=$msid; group membership evidence only"})
                            Add-Finding 'High' 'Local Administrators' 'Computer or known group listed in target local Administrators' "$($match.Name) ($msid) -> $hostName" 'Confirm approved administration role, nested group context, logon rights and effective token. Do not assume remote execution occurred.'
                        }
                    }
                    $status=if ($unresolved){'Partial'}else{'Complete'}
                    $transport = if ($usedCim) { 'CIM' } else { 'WMI/DCOM' }
                    Add-Coverage 'Local Administrators' $status $hostName "Read direct membership of local Administrators using read-only $transport; members=$($members.Count); missing SID=$unresolved. No logon/access test."
                } catch { Add-Problem 'Local Administrators' $hostName $_.Exception.Message }
            }
        } else { Add-Coverage 'Local Administrators' 'Not run' 'Destination systems' 'Supply -LocalAdminComputer with explicitly authorized destination host names for direct local Administrators membership matching.' }
        Add-Coverage 'Other resource ACLs' 'Not run' 'Destination systems' 'Other local groups, NTFS, SMB, databases, applications and effective resource access require separate authorized review.'
        if ($IncludeCertificateTemplates) {
            try {
                if ($script:CasaLdap) {
                    $r = New-CasaDirectoryEntry ($script:CasaLdap.Prefix + 'RootDSE')
                    try { $config = [string]$r.Properties['configurationNamingContext'][0] } finally { try { $r.Dispose() } catch { } }
                } else {
                $config=(Get-ADRootDSE -Server $dc -ErrorAction Stop).configurationNamingContext
                }
                $templateBase="CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
                # ACL inventory only: enrollment/autoenrollment and template control entries.
                Read-AclScope $templateBase '(objectClass=pKICertificateTemplate)' $MaxCriticalObjects 'Certificate template directory ACLs' $dc
            } catch { Add-Problem 'Certificate template ACLs' $dc $_.Exception.Message }
            Add-Coverage 'AD CS issuance and CA settings' 'Not run' 'Certificate authorities' 'Template ACL evidence is not proof of available enrollment, certificate abuse, publication, usable authentication certificates, or CA configuration.'
        } else {
            Add-Coverage 'AD CS and certificates' 'Not run' 'Certificate authorities/templates' 'Enable -IncludeCertificateTemplates for candidate template ACL entries. Issuance and CA configuration require separate review.'
        }
        Add-Coverage 'Network segmentation' 'Not run' 'DEV/PROD boundary' 'No connectivity probes; firewall exposure and routing must be validated by infrastructure/security teams.'
        Write-SafeProgress -Id 1 -Activity "Assessing $identity" -Status 'Optional Security event logs' -PercentComplete 87
        if ($IncludeEvents) {
            Write-EngineStage "Querying Security events (last $EventHours hour(s)). This often takes several minutes on a DC..."
            try { Read-AccountEvents $computer $domainName $dc }
            catch { Add-Problem 'Security events' $dc $_.Exception.Message }
        } else { Add-Coverage 'Security events' 'Not run' 'DC and destination Security logs' 'Enable -IncludeEvents and specify -EventComputer for incident time window.' }
    } catch {
        Write-EngineStage ("Assessment interrupted: " + $_.Exception.Message)
        Add-Problem 'Assessment interrupted' $RequestedAccount $_.Exception.Message
        Add-Finding 'Review' 'Coverage' 'Assessment could not complete' $_.Exception.Message 'Review errors, permissions, RSAT, directory connectivity and account identity; rerun affected checks.'
    } finally { Write-SafeProgress -Id 1 -Activity "Assessing $RequestedAccount" -Completed }
    return (Save-Report $Folder $identity $domainName $dc)
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Get-FileSystemPath }

if ($Gui) {
    $guiHere = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($guiHere)) { $guiHere = Split-Path -Parent $MyInvocation.MyCommand.Path }
    $guiPath = Join-Path $guiHere 'Invoke-ComputerAccountSecurityAssessment.Gui.ps1'
    if (-not (Test-Path -LiteralPath $guiPath)) { throw "GUI companion not found: $guiPath" }
    $guiParams = @{}
    if ($Account) { $guiParams['Account'] = $Account }
    if ($Domain) { $guiParams['Domain'] = $Domain }
    if ($Server) { $guiParams['Server'] = $Server }
    if ($OutputDirectory) { $guiParams['OutputDirectory'] = $OutputDirectory }
    & $guiPath @guiParams
    return
}

if ($SelfTest) {
    # Local helper + report smoke tests; makes no directory, network or event log requests.
    $failures = New-List
    function Assert-Test {
        param([string]$Name,[bool]$Condition,[string]$Detail='')
        if (-not $Condition) { $failures.Add($(if ($Detail) { "$Name - $Detail" } else { $Name })) }
    }

    Assert-Test 'IP IPv4' ((Normalize-IP '192.0.2.10') -eq '192.0.2.10')
    Assert-Test 'IP invalid' ((Normalize-IP 'not-an-ip') -eq '')
    Assert-Test 'IP empty' ((Normalize-IP '') -eq '')
    $mapped = Normalize-IP '::ffff:192.0.2.10'
    Assert-Test 'IP IPv4-mapped' (($mapped -eq '192.0.2.10') -or ($mapped -eq '::ffff:192.0.2.10'))
    try { $null = Normalize-IP '127.0.0.1'; Assert-Test 'IP TryParse typed ref' $true } catch { Assert-Test 'IP TryParse typed ref' $false $_.Exception.Message }

    Assert-Test 'SID string' ((Get-SidString 'S-1-5-32-544') -eq 'S-1-5-32-544')
    Assert-Test 'SID nested' ((Get-SidString ([pscustomobject]@{SID='S-1-1-0'})) -eq 'S-1-1-0')
    Assert-Test 'SID null' ((Get-SidString $null) -eq '')
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-21-1-2-3-515'
        Assert-Test 'SID object' ((Get-SidString $sidObj) -eq 'S-1-5-21-1-2-3-515')
    } catch {
        Assert-Test 'SID object type skipped (non-Windows)' $true
    }

    Assert-Test 'XPath simple' ((Get-XPathLiteral 'COMPUTER$') -eq "'COMPUTER$'")
    $q1 = Get-XPathLiteral "O'Brien"
    Assert-Test 'XPath uses double quotes when needed' ($q1 -eq ('"' + "O'Brien" + '"'))
    $bothQuotesThrew = $false
    try { Get-XPathLiteral ('a' + [char]39 + 'b' + [char]34 + 'c') } catch { if ($_.Exception.Message -match 'both quote') { $bothQuotesThrew = $true } }
    Assert-Test 'XPath both quote types throw' $bothQuotesThrew

    Assert-Test 'DN in domain' (Test-InDomain 'OU=Servers,DC=dev,DC=example,DC=com' 'DC=dev,DC=example,DC=com')
    Assert-Test 'DN equal root' (Test-InDomain 'DC=dev,DC=example,DC=com' 'DC=dev,DC=example,DC=com')
    Assert-Test 'DN outside' (-not (Test-InDomain 'OU=X,DC=other,DC=com' 'DC=dev,DC=example,DC=com'))
    Assert-Test 'DN null-safe' (-not (Test-InDomain '' 'DC=x'))

    Assert-Test 'Is DN full' (Test-IsDistinguishedName 'CN=APP01,OU=Servers,DC=contoso,DC=com')
    Assert-Test 'Is DN rejects CN only' (-not (Test-IsDistinguishedName 'CN=APP01'))
    Assert-Test 'Is GUID braced' (Test-IsGuid '{3f2504e0-4f89-11d3-9a0c-0305e82c3301}')
    Assert-Test 'Is GUID bare' (Test-IsGuid '3f2504e0-4f89-11d3-9a0c-0305e82c3301')
    Assert-Test 'Is SID' (Test-IsSid 'S-1-5-21-1-2-3-1000')

    $fakeDomain = [pscustomobject]@{ NetBIOSName='DEV'; DNSRoot='dev.example.com' }
    $samLookup = ConvertTo-ComputerLookup 'GPDCCTM003VPM16' $fakeDomain
    Assert-Test 'Lookup appends $' ($samLookup.Identity -eq 'GPDCCTM003VPM16$')
    $sam2 = ConvertTo-ComputerLookup 'GPDCCTM003VPM16$' $fakeDomain
    Assert-Test 'Lookup keeps $' ($sam2.Identity -eq 'GPDCCTM003VPM16$')
    $dnsLookup = ConvertTo-ComputerLookup 'app01.dev.example.com' $fakeDomain
    Assert-Test 'Lookup DNS uses filter not $ suffix' ([string]::IsNullOrWhiteSpace($dnsLookup.Identity) -and $dnsLookup.LdapFilter -like '*dNSHostName=*')
    $guidLookup = ConvertTo-ComputerLookup '{3f2504e0-4f89-11d3-9a0c-0305e82c3301}' $fakeDomain
    Assert-Test 'Lookup GUID no $' ($guidLookup.Identity -eq '3f2504e0-4f89-11d3-9a0c-0305e82c3301')
    $sidLookup = ConvertTo-ComputerLookup 'S-1-5-21-1-2-3-1000' $fakeDomain
    Assert-Test 'Lookup SID' ($sidLookup.Identity -eq 'S-1-5-21-1-2-3-1000')
    $dnLookup = ConvertTo-ComputerLookup 'CN=APP01,OU=Servers,DC=dev,DC=example,DC=com' $fakeDomain
    Assert-Test 'Lookup DN' ($dnLookup.Identity -like 'CN=APP01,*')
    $netbiosLookup = ConvertTo-ComputerLookup 'DEV\APP01$' $fakeDomain
    Assert-Test 'Lookup DOMAIN\SAM' ($netbiosLookup.Identity -eq 'APP01$')
    $upnLookup = ConvertTo-ComputerLookup 'APP01$@dev.example.com' $fakeDomain
    Assert-Test 'Lookup UPN' ($upnLookup.Identity -eq 'APP01$')
    $ldapEsc = ConvertTo-LdapFilterEscape 'CN=A(B)*'
    Assert-Test 'LDAP escape parens' ($ldapEsc -match '\\28' -and $ldapEsc -match '\\2A')

    $dcFake = [pscustomobject]@{ HostName = 'DC01.dev.example.com'; Name = 'DC01' }
    Assert-Test 'DC HostName not first char' ((Resolve-DirectoryServerName $dcFake) -eq 'DC01.dev.example.com')
    Assert-Test 'First text not char index' ((Get-FirstTextValue 'DC01.dev.example.com') -eq 'DC01.dev.example.com')
    Assert-Test 'Host key strips $' ((Get-DirectoryHostKey 'MDDFHFM002VPM19$') -eq 'mddfhfm002vpm19')
    Assert-Test 'Host key uses first DNS label' ((Get-DirectoryHostKey 'APP01.contoso.com') -eq 'app01')
    Assert-Test 'Same host SAM vs FQDN' (Test-SameDirectoryHost 'APP01$' 'app01.contoso.com')
    Assert-Test 'Different hosts' (-not (Test-SameDirectoryHost 'AZOMIVP2202' 'MDDFHFM002VPM19'))
    $skipDc = @(Get-DirectoryServerCandidates 'APP01$' 'APP01$')
    Assert-Test 'Account is not a DC candidate' (@($skipDc | Where-Object { Test-SameDirectoryHost $_ 'APP01$' }).Count -eq 0)
    $keepDc = @(Get-DirectoryServerCandidates 'DC01' 'APP01$')
    Assert-Test 'Real DC stays a candidate' ($keepDc -contains 'DC01')
    Assert-Test 'FQDN from short name' ((Get-DirectoryServerFqdn 'DC01' 'contoso.com') -eq 'DC01.contoso.com')
    Assert-Test 'FQDN keeps dotted name' ((Get-DirectoryServerFqdn 'DC01.contoso.com' 'contoso.com') -eq 'DC01.contoso.com')
    $keepFqdn = @(Get-DirectoryServerCandidates 'DC01' 'APP01$' 'contoso.com')
    Assert-Test 'FQDN candidate added' ($keepFqdn -contains 'DC01.contoso.com')
    Assert-Test 'DN to DNS' ((ConvertFrom-CasaDnToDns 'OU=Servers,DC=OMI,DC=COM') -eq 'OMI.COM')
    $hashProp = @{ sAMAccountName = 'APP01$'; useraccountcontrol = 4096 }
    Assert-Test 'LDAP hash prop case' ([string](Get-CasaHashProp $hashProp 'sAMAccountName') -eq 'APP01$' -and [int](Get-CasaHashProp $hashProp 'userAccountControl') -eq 4096)
    $adwsErr = [pscustomobject]@{ Exception = [pscustomobject]@{ Message = 'Unable to contact the server. This is because this server does not exist, it is currently down, or it does not have the Active Directory Web Services running.' } }
    Assert-Test 'ADWS error detector' (Test-AdwsContactError $adwsErr)
    $credErr = [pscustomobject]@{ Exception = [pscustomobject]@{ Message = 'The server has rejected the client credentials.' } }
    Assert-Test 'Credential rejection is retryable' (Test-DirectoryRetryableError $credErr)
    $wrongIndex = [string]('DC01.dev.example.com'[0])
    Assert-Test 'Document HostName[0] pitfall' ($wrongIndex -eq 'D')

    Assert-Test 'Broad Everyone' (Test-IsBroadSid 'S-1-1-0' 'S-1-5-21-1-2-3')
    Assert-Test 'Broad Domain Computers' (Test-IsBroadSid 'S-1-5-21-1-2-3-515' 'S-1-5-21-1-2-3')
    Assert-Test 'Broad Pre-Win2k' (Test-IsBroadSid 'S-1-5-32-554' 'S-1-5-21-1-2-3')
    Assert-Test 'Not broad Domain Admins' (-not (Test-IsBroadSid 'S-1-5-21-1-2-3-512' 'S-1-5-21-1-2-3'))

    Assert-Test 'Etype hex' ((ConvertTo-KerberosEtypeKey '0x17') -eq '0x17')
    Assert-Test 'Etype padded hex' ((ConvertTo-KerberosEtypeKey '0x00000017') -eq '0x17')
    Assert-Test 'Etype decimal' ((ConvertTo-KerberosEtypeKey '23') -eq '0x17')
    Assert-Test 'Right label replication' ((Get-RightLabel ([guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')) -eq 'Replicating Directory Changes All')
    Assert-Test 'HTML encode' ((Escape-Html '<Test & value>') -eq '&lt;Test &amp; value&gt;')
    Assert-Test 'Event window 720h is long' (([long]720 * [long]3600000) -gt [int]::MaxValue)

    $hosts = Get-UniqueHostNames @('DC01.contoso.com','dc01.contoso.com','DC02.contoso.com')
    Assert-Test 'Unique hosts case-insensitive' ($hosts.Count -eq 2)

    $csvFirst = $null
    foreach ($r in (ConvertTo-AssessmentCsvRows @([pscustomobject]@{ Name = 'APP01'; Domain = 'contoso.com' }))) { $csvFirst = $r; break }
    Assert-Test 'CSV Name alias' ($csvFirst.Account -eq 'APP01')
    $csvSecond = $null
    foreach ($r in (ConvertTo-AssessmentCsvRows @([pscustomobject]@{ SamAccountName = 'APP01$'; Server = 'dc01' }))) { $csvSecond = $r; break }
    Assert-Test 'CSV SamAccountName alias' ($csvSecond.Account -eq 'APP01$' -and $csvSecond.Server -eq 'dc01')

    try {
        $sddl = 'O:S-1-5-32-544G:S-1-5-32-544D:(A;;GA;;;S-1-5-21-1-2-3-1000)'
        $sd = ConvertTo-AdSecurity $sddl
        if ($null -ne $sd) { Assert-Test 'SD from SDDL' $true } else { Assert-Test 'SD type unavailable (non-Windows)' $true }
    } catch {
        Assert-Test 'SD from SDDL skipped' $true
    }

    $queryDoc = New-Object System.Xml.XmlDocument
    $ql = $queryDoc.CreateElement('QueryList')
    [void]$queryDoc.AppendChild($ql)
    $qn = $queryDoc.CreateElement('Query')
    $qn.SetAttribute('Id','0')
    [void]$ql.AppendChild($qn)
    $sel = $queryDoc.CreateElement('Select')
    $sel.InnerText = '*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 86400000]]]'
    [void]$qn.AppendChild($sel)
    Assert-Test 'Event XPath XML round-trips <=' ($queryDoc.OuterXml -match '&lt;=' -and $sel.InnerText -match '<=')

    $script:findings=New-List; $script:coverage=New-List; $script:configuration=New-List
    $script:groups=New-List; $script:aclRows=New-List; $script:relations=New-List
    $script:context=New-List; $script:events=New-List
    $folder=Join-Path $OutputDirectory ('SelfTest_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+([guid]::NewGuid().ToString('N').Substring(0,8)))
    [void](New-Item -Path $folder -ItemType Directory -Force)
    Add-Finding 'Review' 'Synthetic' 'Synthetic finding only' '<Test & value>' 'No real account was assessed.'
    Add-Coverage 'Self-test' 'Not run' 'All directory checks' 'Synthetic HTML/CSV validation; no AD, RPC or log queries.'
    $script:configuration.Add([pscustomobject]@{Account='SYNTHETIC$';Note='=1+1'})
    $result=Save-Report $folder 'SYNTHETIC - NOT REAL FINDINGS' 'Example' 'No directory server'
    $html=Get-Content -LiteralPath $result.Report -Raw -Encoding UTF8
    $csv=@(Import-Csv -LiteralPath (Join-Path $folder 'Configuration.csv'))[0]
    Assert-Test 'HTML encoding in report' ($html -match '&lt;Test &amp; value&gt;')
    Assert-Test 'CSV formula escape' ($csv.Note -eq "'=1+1")
    Assert-Test 'Review count' ($result.Review -eq 1)
    Assert-Test 'Report file exists' (Test-Path -LiteralPath $result.Report)
    $logProbe = Join-Path $folder 'engine-log-selftest.txt'
    Start-EngineLog $logProbe
    Write-EngineLine 'hello-log'
    Stop-EngineLog
    Assert-Test 'Engine log file' ((Get-Content -LiteralPath $logProbe -Raw) -match 'hello-log')
    $guiCompanion = Join-Path $PSScriptRoot 'Invoke-ComputerAccountSecurityAssessment.Gui.ps1'
    if (-not $PSScriptRoot) { $guiCompanion = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Invoke-ComputerAccountSecurityAssessment.Gui.ps1' }
    Assert-Test 'GUI companion is beside this script' (Test-Path -LiteralPath $guiCompanion)
    $argvMap = Get-CasaArgvMap @('-Account','APP01$','-Domain','contoso.com','-OpenReport','-EventComputer','dc1','-EventComputer','dc2')
    Assert-Test 'Argv binder account' ([string]$argvMap['Account'][0] -eq 'APP01$')
    Assert-Test 'Argv binder switch' ($argvMap.ContainsKey('OpenReport'))
    Assert-Test 'Argv binder repeated' ($argvMap['EventComputer'].Count -eq 2)
    $argvWide = Get-CasaArgvMap @('-Account','APP01$','-IncludeDomainWideScan')
    Assert-Test 'Argv binder domain-wide scan' ($argvWide.ContainsKey('IncludeDomainWideScan'))
    $headLines = Get-Content -LiteralPath $PSCommandPath -TotalCount 3
    Assert-Test 'Engine header has no param()' ($headLines[1] -match 'ErrorActionPreference' -and $headLines[1] -notmatch 'CmdletBinding' -and $headLines[1] -notmatch '^param\(')
    $headBytes = [System.IO.File]::ReadAllBytes($PSCommandPath)
    Assert-Test 'Engine file has no UTF-8 BOM' ($headBytes.Length -gt 0 -and $headBytes[0] -eq 0x23)
    $nonAscii = @($headBytes | Where-Object { $_ -gt 127 }).Count
    Assert-Test 'Engine file is 7-bit ASCII' ($nonAscii -eq 0)

    if ($failures.Count -gt 0) {
        throw ("Self-test failed ($($failures.Count)):`n - " + ($failures -join "`n - "))
    }
    Write-Host "Self-test passed ($($result.Report))" -ForegroundColor Green
    if ($OpenReport) { Start-Process -FilePath $result.Report }
    return
}
try {
    if ([string]::IsNullOrWhiteSpace($EngineLogPath) -and -not [string]::IsNullOrWhiteSpace($env:CASA_ENGINE_LOG)) {
        $EngineLogPath = $env:CASA_ENGINE_LOG
    }
    Start-EngineLog $EngineLogPath
    Import-AssessmentAdModule
    if ($ExpectedSourceIP) {
        foreach ($address in $ExpectedSourceIP) { if (-not (Normalize-IP $address)) { throw "Invalid -ExpectedSourceIP value: $address" } }
    }
    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        $rawItems=@(Import-Csv -LiteralPath $CsvPath)
        if ($rawItems.Count -eq 0) { throw 'CSV must have at least one row. Optional Domain and Server headers override defaults per row.' }
        $items=ConvertTo-AssessmentCsvRows $rawItems
        if (@($items | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Account) }).Count -eq 0) {
            throw 'CSV must have an Account column (or Name / SamAccountName / ComputerName / DNSHostName / DistinguishedName) with at least one value.'
        }
    } else {
        if (-not $Account) {
            Write-EngineLine 'Active Directory Computer Account Security Assessment' 'Cyan'
            Write-EngineLine 'Read-only. Reports are written locally; optional log collection is disabled unless selected.' 'Gray'
            $Account=Read-Host 'Computer account (e.g. GPDCCTM003VPM16$)'
            if (-not $Domain -and -not $Server) { $Domain=Read-Host 'AD DNS domain (blank = current domain)' }
            if (-not $IncludeEvents) {
                $answer=Read-Host 'Query Security events on selected DC? This can take several minutes. [y/N]'
                if ($answer -match '^y(es)?$') { $IncludeEvents=$true }
            }
            if (-not $IncludeDomainWideScan) {
                $answer=Read-Host 'Scan domain-wide RBCD, gMSA, and OU/GPO ACLs? This can take several minutes. [y/N]'
                if ($answer -match '^y(es)?$') { $IncludeDomainWideScan=$true }
            }
        }
        $items=@([pscustomobject]@{Account=$Account;Domain=$Domain;Server=$Server})
    }
    if (@($items | Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Account)}).Count -gt 0) { throw 'At least one row has no Account value. Correct the input and rerun.' }
    $runName='Run_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+([guid]::NewGuid().ToString('N').Substring(0,8))
    $runFolder=Join-Path $OutputDirectory $runName
    [void](New-Item -Path $runFolder -ItemType Directory -Force)
    $results=New-List
    $i=0
    foreach ($item in $items) {
        $i++
        $dom=if ($item.Domain) {[string]$item.Domain} else {$Domain}
        $srv=if ($item.Server) {[string]$item.Server} else {$Server}
        $safe=([string]$item.Account -replace '[^a-zA-Z0-9._-]','_')
        if ($safe.Length -gt 65) {$safe=$safe.Substring(0,65)}
        $folder=Join-Path $runFolder ('{0:D3}_{1}' -f $i,$safe)
        Write-EngineLine "[$i/$($items.Count)] Assessing $($item.Account) in domain '$dom'..." 'Cyan'
        $result=Invoke-Assessment ([string]$item.Account) $dom $srv $folder
        $results.Add($result)
        Write-EngineLine "  Critical=$($result.Critical); High=$($result.High); Review=$($result.Review); Coverage gaps=$($result.CoverageGaps)"
        Write-EngineLine ("  Report: $($result.Report)") 'Green'
    }
    Export-SafeCsv $results (Join-Path $runFolder 'Assessment-Summary.csv')
    Write-EngineLine "Assessment output: $runFolder" 'Cyan'
    Write-EngineLine 'No findings does not mean no compromise. Review coverage and correlate with EDR.' 'Yellow'
    if ($OpenReport -and $results.Count -eq 1) { Start-Process -FilePath $results[0].Report }
    $results | Format-Table Account,Domain,Critical,High,Review,CoverageGaps -AutoSize
} catch {
    Write-EngineLine ("ERROR: " + $_.Exception.Message) 'Red'
    if ($_.ScriptStackTrace) { Write-EngineLine $_.ScriptStackTrace }
    throw
} finally {
    Stop-EngineLog
}

<#
.SYNOPSIS
Read-only Active Directory computer identity assessment for incident response.
.DESCRIPTION
Collects configuration, direct and transitive memberships, candidate writable
ACL entries, delegation and gMSA policy relationships, domain context, and
optional targeted Security events. Does NOT retrieve passwords or tickets,
change AD, perform remote execution, or test access as the machine account.
See Invoke-ComputerAccountSecurityAssessment.md for coverage, interpretation
and operational precautions.

Windows PowerShell 5.1 + RSAT ActiveDirectory. -SelfTest runs locally with no
directory, RPC or event-log queries and is safe on any host that can run the
parser (including PowerShell 7 for helper checks).
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -SelfTest -OpenReport
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'GPDCCTM003VPM16$' -Domain 'dev.example.com'
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'app01.dev.example.com' -Domain 'dev.example.com'
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'GPDCCTM003VPM16$' -Domain 'dev.example.com' -IncludeEvents -EventHours 48 -EventComputer 'dc01.dev.example.com','server01.dev.example.com'
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'GPDCCTM003VPM16$' -Domain 'dev.example.com' -IncludeDomainWideScan
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -CsvPath .\samples\ComputerAccountAssessment.sample.csv -OutputDirectory C:\Temp\MachineAssessment
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.NOTES
Version 1.7. Account accepts SAM (with or without $), DOMAIN\SAM, UPN, DNS
host name, SID, GUID (with or without braces) or distinguished name. Bulk CSV
Account column aliases: SamAccountName, ComputerName, Name, DNSHostName,
DistinguishedName. -Gui opens the WinForms queue for one or many accounts
(requires Invoke-ComputerAccountSecurityAssessment.Gui.ps1 beside this file).
Domain-wide RBCD, gMSA, and OU/GPO ACL scans are off unless
-IncludeDomainWideScan is set (GUI checkbox). If -Server is unreachable
or is the assessed computer, another DC with ADWS is used; the target
host does not need to be online. This file does not use
param()/CmdletBinding so Windows PowerShell 5.1 on the IR host can parse it.
The GUI passes JSON via CASA_ENGINE_JSON; CLI still accepts -Account /
-CsvPath on the command line via $args.
#>

