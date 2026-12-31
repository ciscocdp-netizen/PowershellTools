#Requires -Version 5.1
<#
.SYNOPSIS
WinForms queue for the read-only computer identity security assessment.
.DESCRIPTION
Assess one or many computer accounts from a typed list, paste, CSV, or AD
search. The GUI stays responsive by running
Invoke-ComputerAccountSecurityAssessment.ps1 in a child Windows PowerShell
process. No passwords, tickets or directory changes.

Keep this file beside Invoke-ComputerAccountSecurityAssessment.ps1.
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.EXAMPLE
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$Account,
    [string]$Domain,
    [string]$Server,
    [string]$OutputDirectory,
    [switch]$SkipStaRelaunch
)
$ErrorActionPreference = 'Stop'
$script:GuiVersion = '3.0'

function New-GuiList { return ,(New-Object 'System.Collections.Generic.List[object]') }
function Get-ObjectList {
    param($Value)
    $out = New-GuiList
    if ($null -eq $Value) { return ,$out }
    if ($Value -is [System.Collections.IList] -and $Value -isnot [string] -and $Value -isnot [System.Collections.IDictionary]) {
        foreach ($v in $Value) { $out.Add($v) }
        return ,$out
    }
    $out.Add($Value)
    return ,$out
}
function Get-GuiScriptDirectory {
    if ($PSScriptRoot) { return $PSScriptRoot }
    if ($PSCommandPath) { return (Split-Path -Parent $PSCommandPath) }
    if ($MyInvocation.MyCommand.Path) { return (Split-Path -Parent $MyInvocation.MyCommand.Path) }
    return [System.IO.Directory]::GetCurrentDirectory()
}
function Get-AssessmentEnginePath {
    $p = Join-Path (Get-GuiScriptDirectory) 'Invoke-ComputerAccountSecurityAssessment.ps1'
    return $p
}
function Get-WindowsPowerShellExe {
    $candidates = New-GuiList
    if ($env:SystemRoot) { $candidates.Add((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')) }
    $cmd = Get-Command powershell.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $candidates.Add([string]$cmd.Source) }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    return ''
}
function Test-IsStaApartment {
    return ([System.Threading.Thread]::CurrentThread.GetApartmentState() -eq [System.Threading.ApartmentState]::STA)
}
function ConvertTo-QuotedArgument {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    # Win32 command line: never quote powershell.exe switches. Quote paths, $, and spaces.
    # Do not JSON-escape backslashes; that made 5.1 ignore -File.
    if ($Value -match '^-[A-Za-z][A-Za-z0-9]*$') { return $Value }
    if ($Value -notmatch '[\s"\\$]') { return $Value }
    $out = New-Object System.Text.StringBuilder
    [void]$out.Append('"')
    $bs = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq [char]92) { $bs++; continue }
        if ($ch -eq [char]34) {
            [void]$out.Append(('\' * (2 * $bs + 1)))
            [void]$out.Append([char]34)
            $bs = 0
            continue
        }
        if ($bs -gt 0) { [void]$out.Append(('\' * $bs)); $bs = 0 }
        [void]$out.Append($ch)
    }
    if ($bs -gt 0) { [void]$out.Append(('\' * (2 * $bs))) }
    [void]$out.Append('"')
    return $out.ToString()
}
function ConvertTo-ProcessArgumentString {
    param($Part)
    $bits = New-GuiList
    foreach ($p in (Get-ObjectList $Part)) { $bits.Add((ConvertTo-QuotedArgument ([string]$p))) }
    return ($bits -join ' ')
}
function ConvertTo-SingleQuotedPowerShell {
    param([string]$Value)
    if ($null -eq $Value) { return "''" }
    return "'" + ($Value -replace "'", "''") + "'"
}
function ConvertTo-CallOperatorCommand {
    param([string]$EnginePath, $ScriptArgument)
    $parts = New-GuiList
    $parts.Add('&')
    $parts.Add((ConvertTo-SingleQuotedPowerShell $EnginePath))
    foreach ($raw in (Get-ObjectList $ScriptArgument)) {
        $tok = [string]$raw
        if ($tok -match '^-[A-Za-z][A-Za-z0-9]*$') { $parts.Add($tok) }
        else { $parts.Add((ConvertTo-SingleQuotedPowerShell $tok)) }
    }
    return ($parts -join ' ')
}
function ConvertFrom-CliXmlEncodedChar {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    return [regex]::Replace($Text, '_x([0-9A-Fa-f]{4})_', {
        [char][Convert]::ToInt32($args[0].Groups[1].Value, 16)
    })
}
function ConvertFrom-CliXmlErrorText {
    param([string]$Text)
    $out = New-GuiList
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$out }
    $raw = $Text.Trim()
    if ($raw -notmatch '<Objs\b' -and $raw -notmatch '#<\s*CLIXML') {
        foreach ($line in ($raw -split "`r`n|`n")) {
            $t = $line.Trim()
            if ($t) { $out.Add($t) }
        }
        return ,$out
    }
    $xml = [regex]::Replace($raw, '^#<\s*CLIXML\s*', '')
    $buf = New-Object System.Text.StringBuilder
    foreach ($h in [regex]::Matches($xml, '<S S="Error">([^<]*)</S>')) {
        [void]$buf.Append((ConvertFrom-CliXmlEncodedChar $h.Groups[1].Value))
    }
    $plain = $buf.ToString()
    foreach ($line in ($plain -split "`r`n|`n")) {
        $t = $line.Trim()
        if ($t -and $t -ne '+') { $out.Add($t) }
    }
    if ($out.Count -eq 0 -and $plain.Trim()) { $out.Add($plain.Trim()) }
    return ,$out
}
function Split-ComputerNameList {
    param([string]$Text)
    $out = New-GuiList
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$out }
    foreach ($line in ($Text -split "`r`n|`n|`r")) {
        $line = $line.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -match '^[A-Za-z]{1,4}=.+,([A-Za-z]{1,4}=.+)+$') {
            $out.Add($line)
            continue
        }
        foreach ($part in ($line -split '[;]+')) {
            $t = $part.Trim()
            if (-not $t) { continue }
            if ($t -match '^[A-Za-z]{1,4}=.+,([A-Za-z]{1,4}=.+)+$') { $out.Add($t); continue }
            foreach ($piece in ($t -split ',')) {
                $name = $piece.Trim()
                if ($name) { $out.Add($name) }
            }
        }
    }
    return ,$out
}
function Get-CsvPropertyValue {
    param($Row, [string[]]$Name)
    foreach ($n in $Name) {
        $p = $Row.PSObject.Properties[$n]
        if (-not $p) { $p = @($Row.PSObject.Properties | Where-Object { $_.Name -ieq $n })[0] }
        if ($p -and -not [string]::IsNullOrWhiteSpace([string]$p.Value)) { return [string]$p.Value }
    }
    return ''
}
function ConvertTo-QueueRowsFromCsv {
    param($Items)
    $rows = New-GuiList
    foreach ($item in (Get-ObjectList $Items)) {
        $account = Get-CsvPropertyValue $item @('Account','SamAccountName','ComputerName','Name','DNSHostName','DistinguishedName')
        if ([string]::IsNullOrWhiteSpace($account)) { continue }
        $rows.Add([pscustomobject]@{
            Account = $account.Trim()
            Domain  = (Get-CsvPropertyValue $item @('Domain','DNSDomain','DnsRoot'))
            Server  = (Get-CsvPropertyValue $item @('Server','DC','DomainController'))
        })
    }
    return ,$rows
}
function New-QueueItem {
    param([string]$Account,[string]$Domain='',[string]$Server='')
    return [pscustomobject]@{
        Account=$Account.Trim(); Domain=([string]$Domain).Trim(); Server=([string]$Server).Trim()
        Status='Queued'; Critical=''; High=''; Review=''; Gaps=''; Report=''; Message=''
    }
}
function Add-QueueItems {
    param($Queue, $Incoming)
    $added = 0
    $skipped = 0
    $seen = @{}
    foreach ($existing in (Get-ObjectList $Queue)) {
        $seen[("$($existing.Account)|$($existing.Domain)|$($existing.Server)").ToLowerInvariant()] = $true
    }
    foreach ($row in (Get-ObjectList $Incoming)) {
        $account = [string]$row.Account
        if ([string]::IsNullOrWhiteSpace($account)) { continue }
        $item = New-QueueItem -Account $account -Domain ([string]$row.Domain) -Server ([string]$row.Server)
        $key = ("$($item.Account)|$($item.Domain)|$($item.Server)").ToLowerInvariant()
        if ($seen.ContainsKey($key)) { $skipped++; continue }
        $seen[$key] = $true
        $Queue.Add($item)
        $added++
    }
    return [pscustomobject]@{ Added = $added; Skipped = $skipped }
}
function ConvertTo-LineArray {
    param([string]$Text)
    $out = New-GuiList
    foreach ($line in (Get-ObjectList (Split-ComputerNameList $Text))) {
        if ($line) { $out.Add([string]$line) }
    }
    return ,$out
}
function Add-RepeatedNamedArgument {
    param($ArgList, [string]$Name, $Values)
    foreach ($v in (Get-ObjectList $Values)) {
        $s = [string]$v
        if ([string]::IsNullOrWhiteSpace($s)) { continue }
        foreach ($piece in (Get-ObjectList (Split-ComputerNameList $s))) {
            if ($piece) { $ArgList.Add($Name); $ArgList.Add([string]$piece) }
        }
    }
}
function New-AssessmentRunPlan {
    param(
        $Queue,
        [string]$EnginePath,
        [string]$PowerShellExe,
        [string]$OutputDirectory,
        [string]$Domain,
        [string]$Server,
        [int]$PasswordAgeWarningDays = 60,
        [int]$MaxAclObjects = 3000,
        [int]$MaxRelationshipObjects = 2000,
        [int]$MaxCriticalObjects = 1000,
        [bool]$IncludeEvents = $false,
        [int]$EventHours = 24,
        [int]$MaxEventsPerHost = 500,
        $EventComputer,
        $ExpectedSourceIP,
        [bool]$IncludeCertificateTemplates = $false,
        [bool]$IncludeDomainWideScan = $false,
        $LocalAdminComputer,
        $AclSearchBase,
        [bool]$OpenReport = $false,
        [string]$TempDirectory,
        [string]$EngineLogPath
    )
    $accounts = New-GuiList
    foreach ($q in (Get-ObjectList $Queue)) {
        if ($q -and -not [string]::IsNullOrWhiteSpace([string]$q.Account)) { $accounts.Add($q) }
    }
    if ($accounts.Count -eq 0) { throw 'Queue is empty. Add at least one computer account.' }
    if (-not (Test-Path -LiteralPath $EnginePath)) { throw "Assessment engine not found: $EnginePath" }
    if ([string]::IsNullOrWhiteSpace($PowerShellExe)) { throw 'Windows PowerShell 5.1 (powershell.exe) was not found. The engine needs RSAT on Windows PowerShell.' }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { throw 'Output directory is required.' }
    if ([string]::IsNullOrWhiteSpace($TempDirectory)) { $TempDirectory = [System.IO.Path]::GetTempPath() }

    $arg = New-GuiList
    $csvPath = ''
    if ($accounts.Count -eq 1) {
        $arg.Add('-Account'); $arg.Add([string]$accounts[0].Account)
        if (-not $Domain -and [string]$accounts[0].Domain) { $Domain = [string]$accounts[0].Domain }
        if (-not $Server -and [string]$accounts[0].Server) { $Server = [string]$accounts[0].Server }
    } else {
        $csvName = 'casa-queue-' + [guid]::NewGuid().ToString('N') + '.csv'
        $slash = if ($TempDirectory -match '\\' -and $TempDirectory -notmatch '/') { '\' } else { [IO.Path]::DirectorySeparatorChar }
        if ($TempDirectory.EndsWith('\') -or $TempDirectory.EndsWith('/')) { $csvPath = $TempDirectory + $csvName }
        else { $csvPath = $TempDirectory + $slash + $csvName }
        $arg.Add('-CsvPath'); $arg.Add($csvPath)
    }
    if ($Domain) { $arg.Add('-Domain'); $arg.Add($Domain) }
    if ($Server) { $arg.Add('-Server'); $arg.Add($Server) }
    $arg.Add('-OutputDirectory'); $arg.Add($OutputDirectory)
    $arg.Add('-PasswordAgeWarningDays'); $arg.Add([string]$PasswordAgeWarningDays)
    $arg.Add('-MaxAclObjects'); $arg.Add([string]$MaxAclObjects)
    $arg.Add('-MaxRelationshipObjects'); $arg.Add([string]$MaxRelationshipObjects)
    $arg.Add('-MaxCriticalObjects'); $arg.Add([string]$MaxCriticalObjects)
    if ($IncludeEvents) {
        $arg.Add('-IncludeEvents')
        $arg.Add('-EventHours'); $arg.Add([string]$EventHours)
        $arg.Add('-MaxEventsPerHost'); $arg.Add([string]$MaxEventsPerHost)
        Add-RepeatedNamedArgument $arg '-EventComputer' $EventComputer
        Add-RepeatedNamedArgument $arg '-ExpectedSourceIP' $ExpectedSourceIP
    }
    if ($IncludeCertificateTemplates) { $arg.Add('-IncludeCertificateTemplates') }
    if ($IncludeDomainWideScan) { $arg.Add('-IncludeDomainWideScan') }
    Add-RepeatedNamedArgument $arg '-LocalAdminComputer' $LocalAdminComputer
    Add-RepeatedNamedArgument $arg '-AclSearchBase' $AclSearchBase
    if ($OpenReport -and $accounts.Count -eq 1) { $arg.Add('-OpenReport') }
    # Log path is passed in CASA_ENGINE_LOG so an older engine without
    # -EngineLogPath still starts; unknown named parameters abort before any log.
    $csvRows = New-GuiList
    foreach ($a in $accounts) {
        $dom = if ($a.Domain) { [string]$a.Domain } else { $Domain }
        $srv = if ($a.Server) { [string]$a.Server } else { $Server }
        $csvRows.Add([pscustomobject]@{ Account = [string]$a.Account; Domain = $dom; Server = $srv })
    }

    $call = ConvertTo-CallOperatorCommand -EnginePath $EnginePath -ScriptArgument $arg
    $hostArgs = New-GuiList
    $hostArgs.Add('-NoProfile')
    $hostArgs.Add('-NonInteractive')
    $hostArgs.Add('-ExecutionPolicy')
    $hostArgs.Add('Bypass')
    $hostArgs.Add('-File')
    $hostArgs.Add($EnginePath)

    return [pscustomobject]@{
        Exe = $PowerShellExe
        ArgumentList = $arg
        CallCommand = $call
        ArgumentString = (ConvertTo-ProcessArgumentString $hostArgs)
        CsvPath = $csvPath
        CsvRows = $csvRows
        OutputDirectory = $OutputDirectory
        AccountCount = $accounts.Count
    }
}
function ConvertTo-EngineArgumentJson {
    param($ScriptArgument)
    $o = [ordered]@{}
    $list = New-GuiList
    foreach ($item in $ScriptArgument) { $list.Add($item) }
    $switches = @('SelfTest','Gui','IncludeEvents','IncludeCertificateTemplates','IncludeDomainWideScan','OpenReport')
    $i = 0
    while ($i -lt $list.Count) {
        $t = [string]$list[$i]
        if ($t -match '^-([A-Za-z][A-Za-z0-9]*)$') {
            $n = $Matches[1]
            $i++
            if ($switches -contains $n) { $o[$n] = $true; continue }
            if ($i -lt $list.Count -and [string]$list[$i] -notmatch '^-([A-Za-z][A-Za-z0-9]*)$') {
                $val = [string]$list[$i]
                $i++
                if ($o.Contains($n)) { $o[$n] = @($o[$n]) + @($val) }
                else { $o[$n] = $val }
            } else { $o[$n] = $true }
            continue
        }
        $i++
    }
    $dto = New-Object PSObject
    foreach ($k in @($o.Keys)) {
        $dto | Add-Member -NotePropertyName ([string]$k) -NotePropertyValue $o[$k]
    }
    return $dto
}
function Repair-Utf8BomFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return 0 }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $i = 0
    while (($i + 2) -lt $bytes.Length -and $bytes[$i] -eq 0xEF -and $bytes[$i+1] -eq 0xBB -and $bytes[$i+2] -eq 0xBF) { $i += 3 }
    if ($i -eq 0) { return 0 }
    $new = New-Object byte[] ($bytes.Length - $i)
    [Array]::Copy($bytes, $i, $new, 0, $new.Length)
    [System.IO.File]::WriteAllBytes($Path, $new)
    return [int]($i / 3)
}
function Get-EngineParseErrors {
    param([string]$Path)
    $out = New-GuiList
    $tokens = $null
    $errs = $null
    try {
        [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
    } catch {
        $out.Add($_.Exception.Message)
        return ,$out
    }
    foreach ($e in $errs) { $out.Add([string]$e) }
    return ,$out
}
function Write-QueueCsv {
    param($Rows, [string]$Path)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -Path $dir -ItemType Directory -Force) }
    @(
        'Account,Domain,Server'
        foreach ($r in (Get-ObjectList $Rows)) {
            $acc = ([string]$r.Account) -replace '"','""'
            $dom = ([string]$r.Domain) -replace '"','""'
            $srv = ([string]$r.Server) -replace '"','""'
            '"{0}","{1}","{2}"' -f $acc, $dom, $srv
        }
    ) | Set-Content -LiteralPath $Path -Encoding UTF8
}
function ConvertTo-IntSafe {
    param($Value, [int]$Default = 0)
    try { return [int]([string]$Value) } catch { return $Default }
}
function Apply-SummaryToQueue {
    param($Queue, $SummaryRows)
    $byAccount = @{}
    foreach ($s in (Get-ObjectList $SummaryRows)) {
        $name = [string]$s.Account
        if (-not $name) { continue }
        $key = $name.ToLowerInvariant()
        if (-not $byAccount.ContainsKey($key)) { $byAccount[$key] = New-GuiList }
        $byAccount[$key].Add($s)
    }
    foreach ($q in (Get-ObjectList $Queue)) {
        $key = ([string]$q.Account).ToLowerInvariant()
        if (-not $byAccount.ContainsKey($key) -or $byAccount[$key].Count -eq 0) { continue }
        $s = $byAccount[$key][0]
        [void]$byAccount[$key].RemoveAt(0)
        $q.Status = 'Done'
        $q.Critical = $s.Critical
        $q.High = $s.High
        $q.Review = $s.Review
        $q.Gaps = $s.CoverageGaps
        $q.Report = [string]$s.Report
        $q.Message = ''
    }
}

if ($SelfTest) {
    $failures = New-GuiList
    function Assert-GuiTest {
        param([string]$Name, [bool]$Condition, [string]$Detail = '')
        if (-not $Condition) { $failures.Add($(if ($Detail) { "$Name - $Detail" } else { $Name })) }
    }
    $names = Split-ComputerNameList "APP01`n# comment`nFILE01$; DC01"
    Assert-GuiTest 'Split newline and semicolon' ($names.Count -eq 3 -and $names[0] -eq 'APP01' -and $names[2] -eq 'DC01')
    $dn = 'CN=APP01,OU=Servers,DC=contoso,DC=com'
    $dnList = Split-ComputerNameList $dn
    Assert-GuiTest 'DN not split on commas' ($dnList.Count -eq 1 -and $dnList[0] -eq $dn)
    $csvRows = ConvertTo-QueueRowsFromCsv @([pscustomobject]@{ Name = 'APP01'; Domain = 'contoso.com' })
    Assert-GuiTest 'CSV Name alias' ($csvRows.Count -eq 1 -and $csvRows[0].Account -eq 'APP01')
    $q = New-GuiList
    $r1 = Add-QueueItems $q @((New-QueueItem 'APP01$' 'contoso.com' ''), (New-QueueItem 'APP01$' 'contoso.com' ''))
    Assert-GuiTest 'Queue dedupe' ($r1.Added -eq 1 -and $r1.Skipped -eq 1 -and $q.Count -eq 1)
    Assert-GuiTest 'Quoted arg with space' ((ConvertTo-QuotedArgument 'C:\Temp\My Dir') -eq '"C:\Temp\My Dir"')
    Assert-GuiTest 'Switch is not quoted' ((ConvertTo-QuotedArgument '-File') -eq '-File')
    Assert-GuiTest 'SAM $ is quoted' ((ConvertTo-QuotedArgument 'APP01$') -eq '"APP01$"')
    Assert-GuiTest 'Apostrophe is doubled in PS quotes' ((ConvertTo-SingleQuotedPowerShell "O'Brien") -eq "'O''Brien'")
    $engine = Get-AssessmentEnginePath
    Assert-GuiTest 'Engine path is sibling ps1' ([System.IO.Path]::GetFileName($engine) -eq 'Invoke-ComputerAccountSecurityAssessment.ps1')
    $plan = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp'
    Assert-GuiTest 'Single account uses -Account' (($plan.ArgumentList -contains '-Account') -and ($plan.ArgumentList -contains 'APP01$') -and -not $plan.CsvPath)
    Assert-GuiTest 'Child -File switch is unquoted' ($plan.ArgumentString -match '(^|\s)-File\s' -and $plan.ArgumentString -notmatch '"-File"')
    Assert-GuiTest 'Child -File targets the engine' ($plan.ArgumentString.Contains($engine) -or $plan.ArgumentString.Contains((ConvertTo-QuotedArgument $engine)))
    Assert-GuiTest 'Child command line has no -Account' ($plan.ArgumentString -notmatch '-Account')
    $dto = ConvertTo-EngineArgumentJson $plan.ArgumentList
    Assert-GuiTest 'JSON args include Account' ([string]$dto.Account -eq 'APP01$')
    $parseErrs = Get-EngineParseErrors $engine
    Assert-GuiTest 'Engine file parses' ($parseErrs.Count -eq 0)
    $eb = [System.IO.File]::ReadAllBytes($engine)
    Assert-GuiTest 'Engine file has no UTF-8 BOM' ($eb.Length -gt 0 -and $eb[0] -eq 0x23)
    Assert-GuiTest 'Engine file is 7-bit ASCII' (@($eb | Where-Object { $_ -gt 127 }).Count -eq 0)
    $cli = @'
#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">Unexpected attribute 'CmdletBinding'._x000D__x000A_</S></Objs>
'@
    $cliLines = ConvertFrom-CliXmlErrorText $cli
    Assert-GuiTest 'CLIXML errors are decoded' ($cliLines.Count -ge 1 -and $cliLines[0] -match 'CmdletBinding' -and $cliLines[0] -notmatch '<Objs')
    $planPrefill = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$' 'contoso.com' 'dc01')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp' -Domain 'contoso.com' -Server 'dc01'
    Assert-GuiTest 'Prefill domain still uses -Account' (($planPrefill.ArgumentList -contains '-Account') -and ($planPrefill.ArgumentList -contains '-Domain') -and -not $planPrefill.CsvPath)
    $plan2 = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$'), (New-QueueItem 'FILE01$')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp' -IncludeEvents $true -EventComputer @('dc01.contoso.com')
    Assert-GuiTest 'Many accounts use -CsvPath' (($plan2.ArgumentList -contains '-CsvPath') -and $plan2.CsvPath -like '*.csv' -and $plan2.AccountCount -eq 2)
    Assert-GuiTest 'Events flag present' ($plan2.ArgumentList -contains '-IncludeEvents')
    Assert-GuiTest 'Domain-wide scan off by default' (-not ($plan.ArgumentList -contains '-IncludeDomainWideScan'))
    $planWide = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp' -IncludeDomainWideScan $true
    Assert-GuiTest 'Domain-wide scan flag present' ($planWide.ArgumentList -contains '-IncludeDomainWideScan')
    $dtoWide = ConvertTo-EngineArgumentJson $planWide.ArgumentList
    Assert-GuiTest 'JSON includes domain-wide scan' ([bool]$dtoWide.IncludeDomainWideScan -eq $true)
    $ecAt = -1
    for ($i = 0; $i -lt $plan2.ArgumentList.Count; $i++) {
        if ($plan2.ArgumentList[$i] -eq '-EventComputer') { $ecAt = $i; break }
    }
    Assert-GuiTest 'Event host is its own argument' ($ecAt -ge 0 -and $plan2.ArgumentList[$ecAt + 1] -eq 'dc01.contoso.com')
    $aclDn = 'OU=Servers,DC=contoso,DC=com'
    $plan3 = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp' -AclSearchBase $aclDn
    $aclAt = -1
    for ($i = 0; $i -lt $plan3.ArgumentList.Count; $i++) {
        if ($plan3.ArgumentList[$i] -eq '-AclSearchBase') { $aclAt = $i; break }
    }
    Assert-GuiTest 'ACL DN is its own argument' ($aclAt -ge 0 -and $plan3.ArgumentList[$aclAt + 1] -eq $aclDn)
    $csvTmp = Join-Path ([IO.Path]::GetTempPath()) ('casa-selftest-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        Write-QueueCsv $plan2.CsvRows $csvTmp
        $round = ConvertTo-QueueRowsFromCsv (Import-Csv -LiteralPath $csvTmp)
        Assert-GuiTest 'CSV write round-trip' ($round.Count -eq 2 -and $round[0].Account -eq 'APP01$' -and $round[1].Account -eq 'FILE01$')
    } finally {
        if (Test-Path -LiteralPath $csvTmp) { Remove-Item -LiteralPath $csvTmp -Force -ErrorAction SilentlyContinue }
    }
    $sumQ = New-GuiList
    $sumQ.Add((New-QueueItem 'APP01$'))
    Apply-SummaryToQueue $sumQ @([pscustomobject]@{ Account='APP01$'; Critical=1; High=2; Review=3; CoverageGaps=4; Report='C:\r.html' })
    Assert-GuiTest 'Summary applied' ($sumQ[0].Status -eq 'Done' -and $sumQ[0].Critical -eq 1 -and $sumQ[0].Report -eq 'C:\r.html')
    Assert-GuiTest 'STA helper returns boolean' ((Test-IsStaApartment) -is [bool])
    $src = Get-Content -LiteralPath $PSCommandPath -Raw -ErrorAction SilentlyContinue
    if (-not $src) { $src = Get-Content -LiteralPath $MyInvocation.MyCommand.Path -Raw }
    Assert-GuiTest 'STA relaunch does not exit the host' ($src -notmatch 'exit \$p\.ExitCode')
    Assert-GuiTest 'Splitter mins not set at construct' ($src -notmatch '\$splitTop\.Panel2MinSize = 220')
    Assert-GuiTest 'No PowerShell stream-copy thread' ($src -notmatch ('Start-Stream' + 'CopyToFile'))
    Assert-GuiTest 'Unhandled exceptions are logged' ($src -match 'casa-gui-crash.log')
    Assert-GuiTest 'UI errors do not Stop the host' ($src -match "ErrorActionPreference = 'Continue'")
    Assert-GuiTest 'Never kill own PID' ($src -match '\$script:Proc\.Id -ne \$PID')
    Assert-GuiTest 'Engine stdout is not redirected' ($src -match 'RedirectStandardOutput = \$false')
    Assert-GuiTest 'Engine stderr is not redirected' ($src -match 'RedirectStandardError = \$false')
    $planLog = New-AssessmentRunPlan -Queue @((New-QueueItem 'APP01$')) -EnginePath $engine -PowerShellExe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -OutputDirectory 'C:\Temp\out' -TempDirectory 'C:\Temp' -EngineLogPath 'C:\Temp\engine.log'
    Assert-GuiTest 'Engine log is not a bind-breaking switch' (-not ($planLog.ArgumentList -contains '-EngineLogPath'))
    if ($failures.Count) { throw ("GUI self-test failed ($($failures.Count)):`n - " + ($failures -join "`n - ")) }
    Write-Host 'GUI self-test passed' -ForegroundColor Green
    return
}

$isWindows = $true
try { $isWindows = [System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Unix } catch { }
if (-not $isWindows) {
    throw 'The assessment GUI requires Windows (WinForms). Use -SelfTest on this host, or run Invoke-ComputerAccountSecurityAssessment.ps1 on Windows PowerShell 5.1.'
}

# Relaunch in STA before loading WinForms. SetCompatibleTextRenderingDefault throws
# if any IWin32Window already exists in this AppDomain (ISE, a prior run, or
# EnableVisualStyles), and $ErrorActionPreference Stop made that fatal.
if (-not $SkipStaRelaunch -and -not (Test-IsStaApartment)) {
    $exe = Get-WindowsPowerShellExe
    if (-not $exe) { $exe = Join-Path $PSHOME 'pwsh.exe' }
    if (-not (Test-Path -LiteralPath $exe)) { throw 'Cannot relaunch in STA: powershell.exe was not found.' }
    $self = $PSCommandPath
    if (-not $self) { $self = $MyInvocation.MyCommand.Path }
    $parts = @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-File', $self, '-SkipStaRelaunch')
    if ($Account) { $parts += @('-Account', $Account) }
    if ($Domain) { $parts += @('-Domain', $Domain) }
    if ($Server) { $parts += @('-Server', $Server) }
    if ($OutputDirectory) { $parts += @('-OutputDirectory', $OutputDirectory) }
    # Do not `exit`: that closes the caller's PowerShell window. Give the
    # STA child its own console so a crash there does not take this session.
    $p = Start-Process -FilePath $exe -ArgumentList (ConvertTo-ProcessArgumentString $parts) -PassThru -Wait
    if ($null -ne $p -and $p.ExitCode -ne 0) {
        Write-Host ("GUI process exited with code {0}." -f $p.ExitCode) -ForegroundColor Red
    }
    return
}

# Stop is unsafe on WinForms / .NET threads: an unhandled error there
# terminates powershell.exe with no dialog.
$ErrorActionPreference = 'Continue'
$script:GuiCrashLog = Join-Path ([System.IO.Path]::GetTempPath()) 'casa-gui-crash.log'
function Write-GuiCrashLog {
    param($ExceptionObject)
    try {
        $msg = '{0:o} {1}' -f (Get-Date), $ExceptionObject
        [System.IO.File]::AppendAllText($script:GuiCrashLog, $msg + [Environment]::NewLine)
    } catch { }
}
try {
    [AppDomain]::CurrentDomain.add_UnhandledException({
        param($sender, $e)
        Write-GuiCrashLog $e.ExceptionObject
    })
} catch { }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch { }
try { [System.Windows.Forms.Application]::EnableVisualStyles() } catch { }
try {
    [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
    [System.Windows.Forms.Application]::add_ThreadException({
        param($sender, $e)
        Write-GuiCrashLog $e.Exception
        try { [void][System.Windows.Forms.MessageBox]::Show($e.Exception.Message, 'GUI error', 'OK', 'Error') } catch { }
    })
} catch { }

function Set-DoubleBuffered {
    param([System.Windows.Forms.Control]$Control)
    try {
        $prop = $Control.GetType().GetProperty('DoubleBuffered', [Reflection.BindingFlags]'Instance,NonPublic')
        if ($prop) { $prop.SetValue($Control, $true, $null) }
    } catch { }
}

function New-Label {
    param([string]$Text, [System.Drawing.Font]$Font, [System.Drawing.Color]$Fore, [switch]$Auto)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.Font = $Font
    $l.ForeColor = $Fore
    $l.BackColor = [System.Drawing.Color]::Transparent
    $l.AutoSize = [bool]$Auto
    return $l
}
function New-TextBox {
    param([switch]$Multiline)
    $t = New-Object System.Windows.Forms.TextBox
    $t.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $t.Font = $script:fontBody
    if ($Multiline) {
        $t.Multiline = $true
        $t.ScrollBars = 'Vertical'
        $t.AcceptsReturn = $true
    }
    return $t
}
function New-Button {
    param([string]$Text, [System.Drawing.Color]$Back, [System.Drawing.Color]$Fore)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.FlatStyle = 'Flat'
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = $Back
    $b.ForeColor = $Fore
    $b.Font = $script:fontBody
    $b.Height = 32
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    $b.UseVisualStyleBackColor = $false
    return $b
}
function Set-SplitContainerLayout {
    param($Split, [int]$Panel1Min = 280, [int]$Panel2Min = 220, [double]$Ratio = 0.62)
    if ($null -eq $Split -or $script:SplitLayoutBusy) { return }
    $script:SplitLayoutBusy = $true
    try {
        $w = $Split.ClientSize.Width
        if ($w -le 0) { $w = $Split.Width }
        $bar = [Math]::Max(1, $Split.SplitterWidth)
        if ($w -lt ($Panel1Min + $Panel2Min + $bar)) {
            $Panel1Min = [Math]::Max(25, [int](($w - $bar) / 2))
            $Panel2Min = [Math]::Max(25, $w - $bar - $Panel1Min)
        }
        $Split.Panel1MinSize = 25
        $Split.Panel2MinSize = 25
        $maxDist = $w - $bar - 25
        if ($maxDist -lt 25) { return }
        $dist = [int]($w * $Ratio)
        if ($dist -lt 25) { $dist = 25 }
        if ($dist -gt $maxDist) { $dist = $maxDist }
        $Split.SplitterDistance = $dist
        $left = [Math]::Min($Panel1Min, $Split.SplitterDistance)
        $rightRoom = $w - $bar - $Split.SplitterDistance
        $right = [Math]::Min($Panel2Min, [Math]::Max(25, $rightRoom))
        $Split.Panel1MinSize = [Math]::Max(25, $left)
        $Split.Panel2MinSize = [Math]::Max(25, $right)
    } catch { }
    finally { $script:SplitLayoutBusy = $false }
}

function Show-AssessmentGui {
    $script:colBg       = [System.Drawing.Color]::FromArgb(241,245,249)
    $script:colHeader   = [System.Drawing.Color]::FromArgb(16,38,59)
    $script:colCard     = [System.Drawing.Color]::White
    $script:colText     = [System.Drawing.Color]::FromArgb(23,40,59)
    $script:colMuted    = [System.Drawing.Color]::FromArgb(81,99,117)
    $script:colLine     = [System.Drawing.Color]::FromArgb(213,225,234)
    $script:colAccent   = [System.Drawing.Color]::FromArgb(14,116,144)
    $script:colDanger   = [System.Drawing.Color]::FromArgb(166,27,27)
    $script:colHigh     = [System.Drawing.Color]::FromArgb(180,83,9)
    $script:colGridHead = [System.Drawing.Color]::FromArgb(231,239,245)
    $script:fontTitle   = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)
    $script:fontBody    = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $script:fontSmall   = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $script:fontMono    = New-Object System.Drawing.Font('Consolas', 9)

    $script:Queue = New-GuiList
    $script:Proc = $null
    $script:StdOutPath = ''
    $script:StdErrPath = ''
    $script:CmdPath = ''
    $script:PlanCsvPath = ''
    $script:RunStarted = [datetime]::MinValue
    $script:LogOffset = 0
    $script:ErrOffset = 0
    $script:CompletingRun = $false
    $script:LastEngineError = ''
    $script:LastRunFolder = ''

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Machine identity security assessment'
    $form.StartPosition = 'CenterScreen'
    $form.MinimumSize = New-Object System.Drawing.Size(1120, 760)
    $form.Size = New-Object System.Drawing.Size(1280, 860)
    $form.BackColor = $script:colBg
    $form.Font = $script:fontBody
    $form.KeyPreview = $true

    $status = New-Object System.Windows.Forms.StatusStrip
    $statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLabel.Spring = $true
    $statusLabel.TextAlign = 'MiddleLeft'
    $statusLabel.Text = 'Read-only directory assessment. Add computer accounts, then Run queued.'
    [void]$status.Items.Add($statusLabel)
    $form.Controls.Add($status)

    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'
    $root.ColumnCount = 1
    $root.RowCount = 4
    $root.Padding = New-Object System.Windows.Forms.Padding(0,0,0,4)
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 78)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 58)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 58)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 42)))
    $form.Controls.Add($root)

    $header = New-Object System.Windows.Forms.Panel
    $header.Dock = 'Fill'
    $header.BackColor = $script:colHeader
    $hdrKicker = New-Label 'IDENTITY & DIRECTORY SERVICES  |  INCIDENT RESPONSE' $script:fontSmall ([System.Drawing.Color]::FromArgb(203,220,232)) -Auto
    $hdrKicker.Location = New-Object System.Drawing.Point(22, 8)
    $hdrTitle = New-Label 'Machine identity security assessment' $script:fontTitle ([System.Drawing.Color]::White) -Auto
    $hdrTitle.Location = New-Object System.Drawing.Point(20, 26)
    $hdrSub = New-Label ("v{0}  |  one or many computer accounts  |  no passwords or tickets" -f $script:GuiVersion) $script:fontSmall ([System.Drawing.Color]::FromArgb(203,220,232)) -Auto
    $hdrSub.Location = New-Object System.Drawing.Point(22, 54)
    $header.Controls.AddRange(@($hdrKicker, $hdrTitle, $hdrSub))
    $root.Controls.Add($header, 0, 0)

    $splitTop = New-Object System.Windows.Forms.SplitContainer
    $splitTop.Dock = 'Fill'
    $splitTop.SplitterWidth = 8
    $splitTop.BackColor = $script:colLine
    $splitTop.Panel1.BackColor = $script:colBg
    $splitTop.Panel2.BackColor = $script:colBg
    $splitTop.Panel1.Padding = New-Object System.Windows.Forms.Padding(16,12,8,8)
    $splitTop.Panel2.Padding = New-Object System.Windows.Forms.Padding(8,12,16,8)
    $root.Controls.Add($splitTop, 0, 1)

    $queueCard = New-Object System.Windows.Forms.Panel
    $queueCard.Dock = 'Fill'
    $queueCard.BackColor = $script:colCard
    $queueCard.Padding = New-Object System.Windows.Forms.Padding(12)
    $splitTop.Panel1.Controls.Add($queueCard)

    $queueLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $queueLayout.Dock = 'Fill'
    $queueLayout.ColumnCount = 1
    $queueLayout.RowCount = 3
    [void]$queueLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 22)))
    [void]$queueLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 40)))
    [void]$queueLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $queueCard.Controls.Add($queueLayout)

    $lblQueue = New-Label 'Assessment queue' (New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)) $script:colText -Auto
    $queueLayout.Controls.Add($lblQueue, 0, 0)

    $addRow = New-Object System.Windows.Forms.TableLayoutPanel
    $addRow.Dock = 'Fill'
    $addRow.ColumnCount = 6
    $addRow.RowCount = 1
    [void]$addRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    1..5 | ForEach-Object { [void]$addRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 92))) }
    $txtAdd = New-TextBox
    $txtAdd.Dock = 'Fill'
    $txtAdd.Height = 28
    $txtAdd.Text = 'Computer (SAM, DNS, SID, DN) - paste several lines'
    $txtAdd.ForeColor = $script:colMuted
    $txtAdd.Add_GotFocus({
        if ($txtAdd.ForeColor -eq $script:colMuted) { $txtAdd.Text = ''; $txtAdd.ForeColor = $script:colText }
    })
    $btnAdd = New-Button 'Add' $script:colAccent ([System.Drawing.Color]::White)
    $btnCsv = New-Button 'CSV' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnAd  = New-Button 'Find AD' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnDel = New-Button 'Remove' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnClr = New-Button 'Clear' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    foreach ($b in @($btnAdd,$btnCsv,$btnAd,$btnDel,$btnClr)) { $b.Dock = 'Fill'; $b.Margin = New-Object System.Windows.Forms.Padding(4,2,0,2) }
    $addRow.Controls.Add($txtAdd, 0, 0)
    $addRow.Controls.Add($btnAdd, 1, 0)
    $addRow.Controls.Add($btnCsv, 2, 0)
    $addRow.Controls.Add($btnAd,  3, 0)
    $addRow.Controls.Add($btnDel, 4, 0)
    $addRow.Controls.Add($btnClr, 5, 0)
    $queueLayout.Controls.Add($addRow, 0, 1)

    $dgv = New-Object System.Windows.Forms.DataGridView
    $dgv.Dock = 'Fill'
    $dgv.BackgroundColor = $script:colCard
    $dgv.BorderStyle = 'None'
    $dgv.AllowUserToAddRows = $false
    $dgv.AllowUserToDeleteRows = $false
    $dgv.AllowUserToResizeRows = $false
    $dgv.ReadOnly = $true
    $dgv.MultiSelect = $true
    $dgv.SelectionMode = 'FullRowSelect'
    $dgv.RowHeadersVisible = $false
    $dgv.AutoSizeColumnsMode = 'Fill'
    $dgv.EnableHeadersVisualStyles = $false
    $dgv.ColumnHeadersDefaultCellStyle.BackColor = $script:colGridHead
    $dgv.ColumnHeadersDefaultCellStyle.ForeColor = $script:colText
    $dgv.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $dgv.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(207,250,254)
    $dgv.DefaultCellStyle.SelectionForeColor = $script:colText
    $dgv.RowTemplate.Height = 28
    Set-DoubleBuffered $dgv
    foreach ($col in @(
        @{N='Account';W=140}, @{N='Domain';W=90}, @{N='Server';W=80}, @{N='Status';W=70},
        @{N='Critical';W=55}, @{N='High';W=45}, @{N='Review';W=55}, @{N='Gaps';W=45}
    )) {
        $c = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $c.Name = $col.N; $c.HeaderText = $col.N; $c.FillWeight = $col.W
        [void]$dgv.Columns.Add($c)
    }
    $queueLayout.Controls.Add($dgv, 0, 2)

    $optCard = New-Object System.Windows.Forms.Panel
    $optCard.Dock = 'Fill'
    $optCard.BackColor = $script:colCard
    $optCard.AutoScroll = $true
    $optCard.Padding = New-Object System.Windows.Forms.Padding(12)
    $splitTop.Panel2.Controls.Add($optCard)
    $opt = New-Object System.Windows.Forms.TableLayoutPanel
    $opt.Dock = 'Top'
    $opt.AutoSize = $true
    $opt.ColumnCount = 2
    $opt.Padding = New-Object System.Windows.Forms.Padding(0)
    [void]$opt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 130)))
    [void]$opt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $optCard.Controls.Add($opt)

    $lblOpt = New-Label 'Run options' (New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)) $script:colText -Auto
    $opt.SetColumnSpan($lblOpt, 2)
    [void]$opt.Controls.Add($lblOpt)

    function Add-OptLabel([string]$Text) {
        $l = New-Label $Text $script:fontSmall $script:colMuted -Auto
        $l.Anchor = 'Left'
        $l.Margin = New-Object System.Windows.Forms.Padding(0,8,8,0)
        return $l
    }
    $txtDomain = New-TextBox; $txtDomain.Dock = 'Fill'
    $txtServer = New-TextBox; $txtServer.Dock = 'Fill'
    $outRow = New-Object System.Windows.Forms.TableLayoutPanel
    $outRow.Dock = 'Fill'; $outRow.ColumnCount = 2; $outRow.Height = 28
    [void]$outRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$outRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 80)))
    $txtOut = New-TextBox; $txtOut.Dock = 'Fill'
    $btnBrowse = New-Button 'Browse' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnBrowse.Dock = 'Fill'; $btnBrowse.Margin = New-Object System.Windows.Forms.Padding(4,0,0,0)
    $outRow.Controls.Add($txtOut, 0, 0); $outRow.Controls.Add($btnBrowse, 1, 0)
    $numAge = New-Object System.Windows.Forms.NumericUpDown
    $numAge.Minimum = 1; $numAge.Maximum = 3650; $numAge.Value = 60; $numAge.Dock = 'Left'; $numAge.Width = 90
    $chkEvents = New-Object System.Windows.Forms.CheckBox
    $chkEvents.Text = 'Query Security events (slow)'; $chkEvents.AutoSize = $true; $chkEvents.ForeColor = $script:colText
    $numHours = New-Object System.Windows.Forms.NumericUpDown
    $numHours.Minimum = 1; $numHours.Maximum = 720; $numHours.Value = 24; $numHours.Width = 70
    $txtEventHosts = New-TextBox -Multiline; $txtEventHosts.Height = 52; $txtEventHosts.Dock = 'Fill'
    $txtEventHosts.Text = 'Authorized DC / destination hosts, one per line'
    $txtIps = New-TextBox; $txtIps.Dock = 'Fill'
    $chkCert = New-Object System.Windows.Forms.CheckBox
    $chkCert.Text = 'Certificate template ACLs'; $chkCert.AutoSize = $true; $chkCert.ForeColor = $script:colText
    $chkDomainWide = New-Object System.Windows.Forms.CheckBox
    $chkDomainWide.Text = 'Scan domain RBCD, gMSA, and OU/GPO ACLs (slow)'; $chkDomainWide.AutoSize = $true; $chkDomainWide.ForeColor = $script:colText
    $txtAdmins = New-TextBox; $txtAdmins.Dock = 'Fill'
    $txtAcl = New-TextBox; $txtAcl.Dock = 'Fill'
    $chkOpen = New-Object System.Windows.Forms.CheckBox
    $chkOpen.Text = 'Open HTML report when a single account finishes'; $chkOpen.AutoSize = $true; $chkOpen.ForeColor = $script:colText; $chkOpen.Checked = $true

    $opt.Controls.Add((Add-OptLabel 'Domain'), 0, 1); $opt.Controls.Add($txtDomain, 1, 1)
    $opt.Controls.Add((Add-OptLabel 'Directory DC'), 0, 2); $opt.Controls.Add($txtServer, 1, 2)
    $opt.Controls.Add((Add-OptLabel 'Output folder'), 0, 3); $opt.Controls.Add($outRow, 1, 3)
    $opt.Controls.Add((Add-OptLabel 'Password-age days'), 0, 4); $opt.Controls.Add($numAge, 1, 4)
    $opt.SetColumnSpan($chkEvents, 2); $opt.Controls.Add($chkEvents, 0, 5)
    $hoursWrap = New-Object System.Windows.Forms.FlowLayoutPanel
    $hoursWrap.AutoSize = $true; $hoursWrap.WrapContents = $false
    $hoursWrap.Controls.Add((Add-OptLabel 'Event hours')); $hoursWrap.Controls.Add($numHours)
    $opt.SetColumnSpan($hoursWrap, 2); $opt.Controls.Add($hoursWrap, 0, 6)
    $opt.Controls.Add((Add-OptLabel 'Event hosts'), 0, 7); $opt.Controls.Add($txtEventHosts, 1, 7)
    $opt.Controls.Add((Add-OptLabel 'Expected IPs'), 0, 8); $opt.Controls.Add($txtIps, 1, 8)
    $opt.SetColumnSpan($chkCert, 2); $opt.Controls.Add($chkCert, 0, 9)
    $opt.SetColumnSpan($chkDomainWide, 2); $opt.Controls.Add($chkDomainWide, 0, 10)
    $opt.Controls.Add((Add-OptLabel 'Local admins'), 0, 11); $opt.Controls.Add($txtAdmins, 1, 11)
    $opt.Controls.Add((Add-OptLabel 'ACL search DN'), 0, 12); $opt.Controls.Add($txtAcl, 1, 12)
    $opt.SetColumnSpan($chkOpen, 2); $opt.Controls.Add($chkOpen, 0, 13)

    $action = New-Object System.Windows.Forms.Panel
    $action.Dock = 'Fill'
    $action.BackColor = $script:colCard
    $action.Padding = New-Object System.Windows.Forms.Padding(16,10,16,10)
    $root.Controls.Add($action, 0, 2)
    $btnRun = New-Button 'Run queued assessment' $script:colAccent ([System.Drawing.Color]::White)
    $btnRun.Width = 210; $btnRun.Location = New-Object System.Drawing.Point(16, 12)
    $btnCancel = New-Button 'Cancel' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnCancel.Width = 100; $btnCancel.Location = New-Object System.Drawing.Point(234, 12); $btnCancel.Enabled = $false
    $btnFolder = New-Button 'Open folder' ([System.Drawing.Color]::FromArgb(226,232,240)) $script:colText
    $btnFolder.Width = 110; $btnFolder.Location = New-Object System.Drawing.Point(342, 12)
    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Location = New-Object System.Drawing.Point(470, 16)
    $progress.Anchor = 'Top,Left,Right'
    $progress.Height = 22
    $progress.Width = 760
    $action.Controls.AddRange(@($btnRun, $btnCancel, $btnFolder, $progress))
    $action.Add_Resize({ $progress.Width = [Math]::Max(120, $action.ClientSize.Width - 490) })

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabs.Font = $script:fontBody
    $tabLog = New-Object System.Windows.Forms.TabPage
    $tabLog.Text = 'Activity log'
    $txtLog = New-Object System.Windows.Forms.TextBox
    $txtLog.Dock = 'Fill'
    $txtLog.Multiline = $true
    $txtLog.ScrollBars = 'Both'
    $txtLog.ReadOnly = $true
    $txtLog.Font = $script:fontMono
    $txtLog.WordWrap = $false
    $txtLog.BorderStyle = 'None'
    $txtLog.BackColor = [System.Drawing.Color]::FromArgb(248,250,252)
    $tabLog.Controls.Add($txtLog)
    [void]$tabs.TabPages.Add($tabLog)
    $root.Controls.Add($tabs, 0, 3)

    $ctx = New-Object System.Windows.Forms.ContextMenuStrip
    $miOpen = $ctx.Items.Add('Open HTML report')
    $miFolder = $ctx.Items.Add('Open report folder')
    $miCopy = $ctx.Items.Add('Copy account')
    $dgv.ContextMenuStrip = $ctx

    $defaultOut = $OutputDirectory
    if ([string]::IsNullOrWhiteSpace($defaultOut)) {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if (-not $desktop) { $desktop = Get-GuiScriptDirectory }
        $defaultOut = Join-Path $desktop 'MachineAccountAssessment'
    }
    $txtOut.Text = $defaultOut
    if ($Domain) { $txtDomain.Text = $Domain }
    elseif ($env:USERDNSDOMAIN) { $txtDomain.Text = $env:USERDNSDOMAIN }
    if ($Server) { $txtServer.Text = $Server }
    elseif ($env:LOGONSERVER) { $txtServer.Text = $env:LOGONSERVER.TrimStart('\') }
    if ($Account) {
        [void](Add-QueueItems $script:Queue @((New-QueueItem $Account $Domain $Server)))
    }

    function Write-UiLog {
        param([string]$Message, [string]$Level = 'INFO')
        $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
        if ($txtLog.Text.Length -gt 0) { $txtLog.AppendText("`r`n") }
        $txtLog.AppendText($line)
        $txtLog.SelectionStart = $txtLog.Text.Length
        $txtLog.ScrollToCaret()
    }
    function Set-Status([string]$Text) { $statusLabel.Text = $Text }
    function Update-QueueGrid {
        $sel = @($dgv.SelectedRows | ForEach-Object { $_.Index })
        $dgv.Rows.Clear()
        foreach ($r in $script:Queue) {
            $idx = $dgv.Rows.Add($r.Account, $r.Domain, $r.Server, $r.Status, $r.Critical, $r.High, $r.Review, $r.Gaps)
            $row = $dgv.Rows[$idx]
            $row.Tag = $r
            switch -Regex ([string]$r.Status) {
                'Running' { $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(219,234,254) }
                'Done' {
                    if ((ConvertTo-IntSafe $r.Critical) -gt 0) { $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(254,226,226) }
                    elseif ((ConvertTo-IntSafe $r.High) -gt 0) { $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(255,237,213) }
                    else { $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(220,252,231) }
                }
                'Failed|Cancelled' { $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(254,226,226) }
            }
        }
        $lblQueue.Text = "Assessment queue ($($script:Queue.Count))"
        foreach ($i in $sel) { if ($i -ge 0 -and $i -lt $dgv.Rows.Count) { $dgv.Rows[$i].Selected = $true } }
    }
    function Get-SelectedQueueItems {
        $items = New-GuiList
        foreach ($row in $dgv.SelectedRows) {
            if ($row.Tag) { $items.Add($row.Tag) }
        }
        return ,$items
    }
    function Test-IsRunning {
        return ($null -ne $script:Proc -and -not $script:Proc.HasExited)
    }
    function Get-OptionEventHosts {
        $t = $txtEventHosts.Text
        if ($txtEventHosts.ForeColor -eq $script:colMuted) { return ,(New-GuiList) }
        return ConvertTo-LineArray $t
    }
    function Add-AccountsFromText([string]$Text) {
        $incoming = New-GuiList
        foreach ($n in (Get-ObjectList (Split-ComputerNameList $Text))) {
            $incoming.Add((New-QueueItem $n $txtDomain.Text $txtServer.Text))
        }
        $result = Add-QueueItems $script:Queue $incoming
        Update-QueueGrid
        Write-UiLog ("Added {0} account(s), skipped {1} duplicate(s)." -f $result.Added, $result.Skipped)
        Set-Status ("Queue: {0} account(s)." -f $script:Queue.Count)
    }
    function Import-QueueCsv {
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
        $dlg.Title = 'Import computer accounts'
        if ($dlg.ShowDialog($form) -ne 'OK') { return }
        try {
            $raw = @(Import-Csv -LiteralPath $dlg.FileName)
            $rows = ConvertTo-QueueRowsFromCsv $raw
            $result = Add-QueueItems $script:Queue $rows
            Update-QueueGrid
            Write-UiLog ("Imported {0} from CSV ({1} duplicate(s) skipped): {2}" -f $result.Added, $result.Skipped, $dlg.FileName)
        } catch {
            [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'CSV import failed', 'OK', 'Error') | Out-Null
        }
    }
    function Show-AdSearchDialog {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
            [System.Windows.Forms.MessageBox]::Show($form, 'The ActiveDirectory module (RSAT) is required to search AD.', 'RSAT missing', 'OK', 'Warning') | Out-Null
            return
        }
        try { Import-Module ActiveDirectory -ErrorAction Stop } catch {
            [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Cannot load ActiveDirectory', 'OK', 'Error') | Out-Null
            return
        }
        $dlg = New-Object System.Windows.Forms.Form
        $dlg.Text = 'Find computer accounts'
        $dlg.StartPosition = 'CenterParent'
        $dlg.Size = New-Object System.Drawing.Size(780, 520)
        $dlg.MinimizeBox = $false
        $searchBox = New-TextBox
        $searchBox.SetBounds(12, 12, 520, 28)
        $btnGo = New-Button 'Search' $script:colAccent ([System.Drawing.Color]::White)
        $btnGo.SetBounds(540, 12, 90, 28)
        $btnPick = New-Button 'Add selected' $script:colAccent ([System.Drawing.Color]::White)
        $btnPick.SetBounds(640, 12, 110, 28)
        $list = New-Object System.Windows.Forms.ListView
        $list.SetBounds(12, 50, 738, 410)
        $list.Anchor = 'Top,Bottom,Left,Right'
        $list.View = 'Details'
        $list.FullRowSelect = $true
        $list.MultiSelect = $true
        $list.Columns.Add('Name', 160) | Out-Null
        $list.Columns.Add('DNS', 240) | Out-Null
        $list.Columns.Add('OS', 180) | Out-Null
        $list.Columns.Add('OU', 140) | Out-Null
        $dlg.Controls.AddRange(@($searchBox, $btnGo, $btnPick, $list))
        $doSearch = {
            $term = $searchBox.Text.Trim()
            if ($term.Length -lt 2) {
                [System.Windows.Forms.MessageBox]::Show($dlg, 'Type at least two characters.', 'Search', 'OK', 'Information') | Out-Null
                return
            }
            $safe = $term.Replace('*','').Replace('?','').Replace("'", "''")
            $filter = "Name -like '*$safe*'"
            $params = @{ Filter = $filter; Properties = @('DNSHostName','OperatingSystem','DistinguishedName'); ErrorAction = 'Stop' }
            if ($txtServer.Text.Trim()) { $params['Server'] = $txtServer.Text.Trim() }
            $list.BeginUpdate(); $list.Items.Clear()
            try {
                foreach ($c in (Get-ADComputer @params | Select-Object -First 200)) {
                    $item = New-Object System.Windows.Forms.ListViewItem([string]$c.Name)
                    [void]$item.SubItems.Add([string]$c.DNSHostName)
                    [void]$item.SubItems.Add([string]$c.OperatingSystem)
                    $ou = [string]$c.DistinguishedName
                    if ($ou -match '^[^,]+,(.+)$') { $ou = $Matches[1] }
                    [void]$item.SubItems.Add($ou)
                    $item.Tag = $c
                    [void]$list.Items.Add($item)
                }
            } catch {
                [System.Windows.Forms.MessageBox]::Show($dlg, $_.Exception.Message, 'Search failed', 'OK', 'Error') | Out-Null
            }
            $list.EndUpdate()
        }
        $btnGo.Add_Click($doSearch)
        $searchBox.Add_KeyDown({ if ($_.KeyCode -eq 'Enter') { & $doSearch; $_.SuppressKeyPress = $true } })
        $btnPick.Add_Click({
            $incoming = New-GuiList
            foreach ($it in $list.SelectedItems) {
                $c = $it.Tag
                $name = if ($c.DNSHostName) { [string]$c.DNSHostName } else { [string]$c.SamAccountName }
                $incoming.Add((New-QueueItem $name $txtDomain.Text $txtServer.Text))
            }
            $result = Add-QueueItems $script:Queue $incoming
            Update-QueueGrid
            Write-UiLog ("Added {0} from AD search ({1} duplicate(s) skipped)." -f $result.Added, $result.Skipped)
            $dlg.Close()
        })
        [void]$dlg.ShowDialog($form)
    }
    function Get-LatestRunFolder([string]$Root, [datetime]$Since) {
        if (-not (Test-Path -LiteralPath $Root)) { return '' }
        $dir = Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'Run_*' -and $_.CreationTime -ge $Since.AddSeconds(-2) } |
            Sort-Object CreationTime -Descending |
            Select-Object -First 1
        if ($dir) { return $dir.FullName }
        return ''
    }
    function Complete-AssessmentRun {
        param([int]$ExitCode)
        if ($script:CompletingRun) { return }
        $script:CompletingRun = $true
        try {
            if ($script:Proc -and $script:Proc.StandardError) {
                $errTail = $script:Proc.StandardError.ReadToEnd()
                if (-not [string]::IsNullOrWhiteSpace($errTail) -and $script:StdErrPath) {
                    [System.IO.File]::AppendAllText($script:StdErrPath, $errTail)
                }
            }
        } catch { }
        $script:Proc = $null
        try { $timer.Stop() } catch { }
        try {
            Drain-OutputFile
            Drain-ErrorFile
            $btnRun.Enabled = $true
            $btnCancel.Enabled = $false
            $progress.Style = 'Continuous'
            if ($progress.Maximum -lt 1) { $progress.Maximum = 1 }
            $progress.Value = $progress.Maximum
            $folder = Get-LatestRunFolder $txtOut.Text.Trim() $script:RunStarted
            if (-not $folder -and $script:LastRunFolder) { $folder = $script:LastRunFolder }
            $script:LastRunFolder = $folder
            $summaryPath = if ($folder) { Join-Path $folder 'Assessment-Summary.csv' } else { '' }
            if ($summaryPath -and (Test-Path -LiteralPath $summaryPath)) {
                try {
                    $rows = @(Import-Csv -LiteralPath $summaryPath)
                    Apply-SummaryToQueue $script:Queue $rows
                    Write-UiLog ("Loaded summary ({0} row(s)): {1}" -f $rows.Count, $summaryPath) 'SUCCESS'
                } catch {
                    Write-UiLog ("Could not read summary: $($_.Exception.Message)") 'ERROR'
                }
            } elseif ($ExitCode -ne 0) {
                $failMsg = if ($script:LastEngineError) { $script:LastEngineError } else { "Engine exit code $ExitCode" }
                foreach ($q in $script:Queue) {
                    if ($q.Status -eq 'Running' -or $q.Status -eq 'Queued') {
                        $q.Status = 'Failed'
                        if (-not $q.Message) { $q.Message = $failMsg }
                    }
                }
            } else {
                foreach ($q in $script:Queue) { if ($q.Status -eq 'Running') { $q.Status = 'Done' } }
            }
            Update-QueueGrid
            if ($ExitCode -eq 0) {
                Set-Status $(if ($folder) { "Finished. Output: $folder" } else { 'Finished.' })
                Write-UiLog 'Assessment process completed.' 'SUCCESS'
            } else {
                Set-Status "Assessment finished with exit code $ExitCode."
                Write-UiLog "Assessment process exit code $ExitCode." 'ERROR'
                $detail = $script:LastEngineError
                if (-not $detail) {
                    $detail = "The engine exited with code $ExitCode and wrote no ERROR line. Confirm the window subtitle is GUI v$($script:GuiVersion). Copy both .ps1 files, then check the activity log. AD Users and Computers can be installed without the ActiveDirectory PowerShell module - in powershell.exe run: Get-Module -ListAvailable ActiveDirectory"
                }
                if ($detail -match '<Objs\b') {
                    $decoded = ConvertFrom-CliXmlErrorText $detail
                    if ($decoded.Count) { $detail = ($decoded -join [Environment]::NewLine) }
                }
                if ($detail.Length -gt 1200) { $detail = $detail.Substring(0, 1200) + '...' }
                $detail = ("GUI {0}`r`n`r`n{1}" -f $script:GuiVersion, $detail)
                [System.Windows.Forms.MessageBox]::Show($form, $detail, ("Assessment failed - GUI {0}" -f $script:GuiVersion), 'OK', 'Error') | Out-Null
            }
            if ($script:PlanCsvPath -and (Test-Path -LiteralPath $script:PlanCsvPath)) {
                Remove-Item -LiteralPath $script:PlanCsvPath -ErrorAction SilentlyContinue
            }
            if ($script:CmdPath -and (Test-Path -LiteralPath $script:CmdPath)) {
                Remove-Item -LiteralPath $script:CmdPath -ErrorAction SilentlyContinue
            }
            if ($script:PlanJsonPath -and (Test-Path -LiteralPath $script:PlanJsonPath)) {
                Remove-Item -LiteralPath $script:PlanJsonPath -ErrorAction SilentlyContinue
            }
        } finally {
            $script:CompletingRun = $false
            try { $timer.Start() } catch { }
        }
    }
    function Drain-ErrorFile {
        if (-not $script:StdErrPath -or -not (Test-Path -LiteralPath $script:StdErrPath)) { return }
        try {
            $fs = [System.IO.File]::Open($script:StdErrPath, 'Open', 'Read', 'ReadWrite')
            try {
                [void]$fs.Seek($script:ErrOffset, 'Begin')
                $sr = New-Object System.IO.StreamReader($fs)
                $chunk = $sr.ReadToEnd()
                $script:ErrOffset = $fs.Position
                $sr.Dispose()
            } finally { $fs.Dispose() }
            if ([string]::IsNullOrWhiteSpace($chunk)) { return }
            $lines = ConvertFrom-CliXmlErrorText $chunk
            if ($lines.Count -eq 0) { return }
            $script:LastEngineError = ($lines | Select-Object -First 12) -join [Environment]::NewLine
            foreach ($line in $lines) {
                Write-UiLog $line 'ERROR'
                foreach ($q in $script:Queue) {
                    if ($q.Status -eq 'Running' -or $q.Status -eq 'Queued') { $q.Message = $line }
                }
            }
        } catch { }
    }
    function Drain-OutputFile {
        if (-not $script:StdOutPath -or -not (Test-Path -LiteralPath $script:StdOutPath)) { return }
        try {
            $fs = [System.IO.File]::Open($script:StdOutPath, 'Open', 'Read', 'ReadWrite')
            try {
                [void]$fs.Seek($script:LogOffset, 'Begin')
                $sr = New-Object System.IO.StreamReader($fs)
                $chunk = $sr.ReadToEnd()
                $script:LogOffset = $fs.Position
                $sr.Dispose()
            } finally { $fs.Dispose() }
            if ([string]::IsNullOrWhiteSpace($chunk)) { return }
            foreach ($line in ($chunk -split "`r`n|`n")) {
                if (-not $line) { continue }
                if ($line -match '^ERROR:') {
                    $script:LastEngineError = $line
                    Write-UiLog $line 'ERROR'
                    foreach ($q in $script:Queue) {
                        if ($q.Status -eq 'Running' -or $q.Status -eq 'Queued') { $q.Message = $line }
                    }
                } else {
                    Write-UiLog $line
                }
                if ($line -match '^\[(\d+)/(\d+)\] Assessing (.+) in domain') {
                    $cur = [int]$Matches[1]; $tot = [int]$Matches[2]; $who = $Matches[3]
                    $progress.Style = 'Continuous'
                    $progress.Maximum = [Math]::Max(1, $tot)
                    $progress.Value = [Math]::Min($progress.Maximum, $cur)
                    foreach ($q in $script:Queue) {
                        if ($q.Status -eq 'Running') { $q.Status = 'Queued' }
                        if ([string]$q.Account -ieq $who.Trim() -or ([string]$q.Account).TrimEnd('$') -ieq $who.Trim().TrimEnd('$')) {
                            $q.Status = 'Running'
                        }
                    }
                    Update-QueueGrid
                    Set-Status ("Assessing {0} ({1}/{2})" -f $who, $cur, $tot)
                }
                if ($line -match '^Assessment output:\s*(.+)$') { $script:LastRunFolder = $Matches[1].Trim() }
            }
        } catch { }
    }
    function Start-QueuedAssessment {
        if (Test-IsRunning) { return }
        if ($script:Queue.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show($form, 'Add at least one computer account to the queue.', 'Nothing to assess', 'OK', 'Information') | Out-Null
            return
        }
        $outDir = $txtOut.Text.Trim()
        if (-not $outDir) {
            [System.Windows.Forms.MessageBox]::Show($form, 'Choose an output folder.', 'Output folder', 'OK', 'Warning') | Out-Null
            return
        }
        try {
            if (-not (Test-Path -LiteralPath $outDir)) { [void](New-Item -Path $outDir -ItemType Directory -Force) }
            $engine = Get-AssessmentEnginePath
            $exe = Get-WindowsPowerShellExe
            $eventHosts = Get-OptionEventHosts
            $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
            $script:StdOutPath = Join-Path ([System.IO.Path]::GetTempPath()) "casa-out-$stamp.txt"
            $script:StdErrPath = Join-Path ([System.IO.Path]::GetTempPath()) "casa-err-$stamp.txt"
            $script:CmdPath = Join-Path ([System.IO.Path]::GetTempPath()) "casa-launch-$stamp.ps1"
            $script:LogOffset = 0
            $script:ErrOffset = 0
            $script:LastEngineError = ''
            $script:CompletingRun = $false
            $script:RunStarted = Get-Date
            $script:LastRunFolder = ''
            foreach ($q in $script:Queue) { $q.Status = 'Queued'; $q.Message = '' }
            $script:Queue[0].Status = 'Running'
            Update-QueueGrid
            $plan = New-AssessmentRunPlan -Queue $script:Queue -EnginePath $engine -PowerShellExe $exe `
                -OutputDirectory $outDir -Domain $txtDomain.Text.Trim() -Server $txtServer.Text.Trim() `
                -PasswordAgeWarningDays ([int]$numAge.Value) `
                -IncludeEvents ([bool]$chkEvents.Checked) -EventHours ([int]$numHours.Value) `
                -EventComputer $eventHosts -ExpectedSourceIP (ConvertTo-LineArray $txtIps.Text) `
                -IncludeCertificateTemplates ([bool]$chkCert.Checked) `
                -IncludeDomainWideScan ([bool]$chkDomainWide.Checked) `
                -LocalAdminComputer (ConvertTo-LineArray $txtAdmins.Text) `
                -AclSearchBase (ConvertTo-LineArray $txtAcl.Text) `
                -OpenReport ([bool]$chkOpen.Checked) `
                -TempDirectory ([System.IO.Path]::GetTempPath())
            if ($plan.CsvPath) {
                Write-QueueCsv $plan.CsvRows $plan.CsvPath
                $script:PlanCsvPath = $plan.CsvPath
            } else { $script:PlanCsvPath = '' }
            $script:PlanJsonPath = Join-Path ([System.IO.Path]::GetTempPath()) "casa-args-$stamp.json"
            $dto = ConvertTo-EngineArgumentJson $plan.ArgumentList
            $json = $dto | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($script:PlanJsonPath, $json, (New-Object System.Text.UTF8Encoding $false))
            try {
                $bomCount = Repair-Utf8BomFile $engine
                if ($bomCount -gt 0) { Write-UiLog ("Removed {0} UTF-8 BOM prefix(es) from the engine file." -f $bomCount) 'WARN' }
                $bytes = [System.IO.File]::ReadAllBytes($engine)
                $n = [Math]::Min(16, $bytes.Length)
                Write-UiLog ('Engine header bytes: ' + [BitConverter]::ToString($bytes[0..($n-1)]))
            } catch { }
            $parseErrs = Get-EngineParseErrors $engine
            if ($parseErrs.Count -gt 0) {
                Write-UiLog (('ParseFile note: ' + (($parseErrs | Select-Object -First 3) -join '; '))) 'WARN'
            } else {
                Write-UiLog 'Engine file parsed OK.'
            }
            Write-UiLog ("Starting engine: {0}" -f $plan.Exe)
            Write-UiLog $plan.ArgumentString
            Write-UiLog ("Args JSON: {0}" -f $script:PlanJsonPath)
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $plan.Exe
            $psi.Arguments = $plan.ArgumentString
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $false
            $psi.RedirectStandardError = $false
            try { $psi.LoadUserProfile = $true } catch { }
            try { $psi.WorkingDirectory = [System.IO.Path]::GetDirectoryName($engine) } catch { }
            try { $psi.EnvironmentVariables['CASA_ENGINE_LOG'] = $script:StdOutPath } catch { }
            try { $psi.EnvironmentVariables['CASA_ENGINE_JSON'] = $script:PlanJsonPath } catch { }
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            [void]$proc.Start()
            $script:Proc = $proc
            $btnRun.Enabled = $false
            $btnCancel.Enabled = $true
            $progress.Style = 'Marquee'
            $progress.MarqueeAnimationSpeed = 30
            Set-Status 'Assessment running...'
            Write-UiLog ("Process Id {0}" -f $proc.Id)
        } catch {
            Write-UiLog $_.Exception.Message 'ERROR'
            [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Cannot start assessment', 'OK', 'Error') | Out-Null
            $btnRun.Enabled = $true
            $btnCancel.Enabled = $false
        }
    }
    function Stop-QueuedAssessment {
        if (-not (Test-IsRunning)) { return }
        try {
            Write-UiLog 'Cancelling assessment process...' 'WARN'
            if ($script:Proc.Id -ne $PID) { $script:Proc.Kill() }
            [void]$script:Proc.WaitForExit(8000)
        } catch {
            Write-UiLog $_.Exception.Message 'ERROR'
        }
        foreach ($q in $script:Queue) {
            if ($q.Status -in @('Queued','Running')) { $q.Status = 'Cancelled' }
        }
        Update-QueueGrid
        Set-Status 'Cancelled.'
        $btnRun.Enabled = $true
        $btnCancel.Enabled = $false
        $progress.Style = 'Continuous'
        $script:Proc = $null
        try { if ($script:StdOutWriter) { $script:StdOutWriter.Dispose(); $script:StdOutWriter = $null } } catch { }
        try { if ($script:StdErrWriter) { $script:StdErrWriter.Dispose(); $script:StdErrWriter = $null } } catch { }
    }
    function Open-SelectedReport {
        $items = Get-SelectedQueueItems
        $path = ''
        if ($items.Count -gt 0) { $path = [string]$items[0].Report }
        if (-not $path -and $script:LastRunFolder) {
            $html = Join-Path $script:LastRunFolder 'Assessment.html'
            if (Test-Path -LiteralPath $html) { $path = $html }
            else {
                $found = Get-ChildItem -LiteralPath $script:LastRunFolder -Filter 'Assessment.html' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($found) { $path = $found.FullName }
            }
        }
        if ($path -and (Test-Path -LiteralPath $path)) { Start-Process -FilePath $path }
        else { [System.Windows.Forms.MessageBox]::Show($form, 'No report is available for the selection yet.', 'Report', 'OK', 'Information') | Out-Null }
    }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 400
    $timer.Add_Tick({
        try {
            Drain-OutputFile
            Drain-ErrorFile
            if ($script:Proc -and $script:Proc.HasExited -and -not $script:CompletingRun) {
                $code = 1
                try { $code = $script:Proc.ExitCode } catch { }
                Complete-AssessmentRun -ExitCode $code
            }
        } catch { }
    })
    $timer.Start()

    $btnAdd.Add_Click({
        try {
            $text = $txtAdd.Text
            if ($txtAdd.ForeColor -eq $script:colMuted) { $text = '' }
            if ([string]::IsNullOrWhiteSpace($text)) {
                [System.Windows.Forms.MessageBox]::Show($form, 'Enter a computer account, or paste a list.', 'Add', 'OK', 'Information') | Out-Null
                return
            }
            Add-AccountsFromText $text
            $txtAdd.Text = 'Computer (SAM, DNS, SID, DN) - paste several lines'
            $txtAdd.ForeColor = $script:colMuted
        } catch { [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Add failed', 'OK', 'Error') | Out-Null }
    })
    $txtAdd.Add_KeyDown({
        if ($_.KeyCode -eq 'Enter' -and -not $_.Shift) {
            $btnAdd.PerformClick()
            $_.SuppressKeyPress = $true
        }
    })
    $btnCsv.Add_Click({ try { Import-QueueCsv } catch { [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'CSV', 'OK', 'Error') | Out-Null } })
    $btnAd.Add_Click({ try { Show-AdSearchDialog } catch { [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'AD search', 'OK', 'Error') | Out-Null } })
    $btnDel.Add_Click({
        $remove = Get-SelectedQueueItems
        foreach ($r in $remove) { [void]$script:Queue.Remove($r) }
        Update-QueueGrid
        Write-UiLog ("Removed {0} row(s)." -f $remove.Count)
    })
    $btnClr.Add_Click({
        if (Test-IsRunning) { return }
        $script:Queue.Clear()
        Update-QueueGrid
        Write-UiLog 'Queue cleared.'
    })
    $btnBrowse.Add_Click({
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog
        $fb.Description = 'Assessment output folder'
        if ($txtOut.Text -and (Test-Path -LiteralPath $txtOut.Text)) { $fb.SelectedPath = $txtOut.Text }
        if ($fb.ShowDialog($form) -eq 'OK') { $txtOut.Text = $fb.SelectedPath }
    })
    $btnRun.Add_Click({ try { Start-QueuedAssessment } catch { [System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Run', 'OK', 'Error') | Out-Null } })
    $btnCancel.Add_Click({ try { Stop-QueuedAssessment } catch { } })
    $btnFolder.Add_Click({
        $folder = $script:LastRunFolder
        if (-not $folder) { $folder = $txtOut.Text.Trim() }
        if ($folder -and (Test-Path -LiteralPath $folder)) { Start-Process -FilePath $folder }
    })
    $dgv.Add_CellDoubleClick({ Open-SelectedReport })
    $miOpen.Add_Click({ Open-SelectedReport })
    $miFolder.Add_Click({ $btnFolder.PerformClick() })
    $miCopy.Add_Click({
        $items = Get-SelectedQueueItems
        if ($items.Count) { [System.Windows.Forms.Clipboard]::SetText($items[0].Account) }
    })
    $form.Add_KeyDown({
        if ($_.Control -and $_.KeyCode -eq 'Enter') { $btnRun.PerformClick() }
        if ($_.KeyCode -eq 'Delete' -and $dgv.Focused) { $btnDel.PerformClick() }
    })
    $form.Add_Shown({ Set-SplitContainerLayout $splitTop })
    $splitTop.Add_SizeChanged({ Set-SplitContainerLayout $splitTop })
    $form.Add_FormClosing({
        $timer.Stop()
        if (Test-IsRunning -and $script:Proc.Id -ne $PID) {
            try { $script:Proc.Kill() } catch { }
        }
        try { if ($script:StdOutWriter) { $script:StdOutWriter.Dispose() } } catch { }
        try { if ($script:StdErrWriter) { $script:StdErrWriter.Dispose() } } catch { }
    })
    $txtAdd.Add_LostFocus({
        if ([string]::IsNullOrWhiteSpace($txtAdd.Text)) {
            $txtAdd.Text = 'Computer (SAM, DNS, SID, DN) - paste several lines'
            $txtAdd.ForeColor = $script:colMuted
        }
    })
    $txtEventHosts.ForeColor = $script:colMuted
    $txtEventHosts.Add_GotFocus({
        if ($txtEventHosts.ForeColor -eq $script:colMuted) { $txtEventHosts.Text = ''; $txtEventHosts.ForeColor = $script:colText }
    })
    $txtEventHosts.Add_LostFocus({
        if ([string]::IsNullOrWhiteSpace($txtEventHosts.Text)) {
            $txtEventHosts.Text = 'Authorized DC / destination hosts, one per line'
            $txtEventHosts.ForeColor = $script:colMuted
        }
    })

    Update-QueueGrid
    Write-UiLog 'GUI ready. Assessments are read-only. No findings is not proof of no compromise.'
    Write-UiLog ("If the window ever closes, the crash log is {0}" -f $script:GuiCrashLog)
    Set-Status 'Ready. Add computer accounts, then Run queued assessment.'
    [void]$form.ShowDialog()
}

try {
    Show-AssessmentGui
} catch {
    $msg = $_.Exception.Message
    Write-Host $msg -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed }
    try { Write-GuiCrashLog ("$msg`r`n$($_.ScriptStackTrace)`r`n$($_.Exception)") } catch { }
    try {
        $detail = $msg
        if ($_.ScriptStackTrace) { $detail = $msg + "`r`n`r`n" + $_.ScriptStackTrace }
        if ($script:GuiCrashLog) { $detail = $detail + "`r`n`r`nCrash log: " + $script:GuiCrashLog }
        [void][System.Windows.Forms.MessageBox]::Show($detail, 'Machine identity assessment', 'OK', 'Error')
    } catch { }
}
