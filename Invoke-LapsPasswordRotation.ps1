#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Rotates the LAPS-managed local administrator password on one or more servers.

.DESCRIPTION
    Works with both Windows LAPS (msLAPS-* attributes) and Legacy Microsoft LAPS
    (ms-Mcs-AdmPwd* attributes, including Windows LAPS in legacy emulation mode).

    Run with no parameters for a full interactive wizard (computer source, LAPS
    type, immediate vs scheduled rotation, credentials, domain controller, verify
    timeout, and optional CSV report). Bound parameters skip the matching prompts.
    Pipeline and -ComputerName still work for non-interactive / scheduled use.

    Step 1 - Expire: the password expiration attribute on the computer object in AD
             is set to a time in the past, so the LAPS client rotates the password
             at its next processing cycle.
    Step 2 - Trigger (optional, -Immediate): connects to the server and forces
             rotation right away. Connection order:
               * WinRM HTTP (5985) using FQDN, then short name, then IPv4
               * WinRM HTTPS (5986), ignoring certificate errors
               * WMI/DCOM (RPC) launching Reset-LapsPassword / gpupdate locally
             Remote commands:
               * Windows LAPS : Reset-LapsPassword, then Invoke-LapsPolicyProcessing
               * Legacy LAPS  : gpupdate /target:computer /force (runs the AdmPwd CSE)
             Immediate first probes TCP 5985/5986/135 (~2.5s) and skips remoting when
             those ports are closed. If every remote path fails, the AD expiration
             from Step 1 still stands and the client rotates at its next cycle.
    Step 3 - Verify (with -Immediate): polls AD until a new, future expiration time
             is written by the client.

    The password itself is never read or displayed.

    Required permissions:
      * Write access to the expiration attribute on the computer object
        (Windows LAPS: Set-LapsADResetPasswordPermission,
         Legacy LAPS : Set-AdmPwdResetPasswordPermission)
      * For -Immediate: local administrator on the target, plus WinRM (5985/5986)
        or WMI/DCOM (RPC). Use an FQDN; short NetBIOS names often fail across subnets.

.PARAMETER ComputerName
    One or more server names (short name, FQDN, or distinguished name).
    Accepts pipeline input. Prompted in the interactive wizard when omitted.

.PARAMETER LapsType
    Auto (default) detects the LAPS flavour from the populated AD attributes.
    Use WindowsLAPS or LegacyLAPS to force a specific one.

.PARAMETER Immediate
    Connect to the server and force rotation now instead of waiting for the
    next policy cycle (Windows LAPS: hourly, Legacy LAPS: next GP refresh).

.PARAMETER Credential
    Credential used for the AD operations and for the remote connection.

.PARAMETER DomainController
    Writable DC to use. Defaults to a discovered writable DC. Tip: choose a DC in
    the same AD site as the server to avoid replication delays.

.PARAMETER VerifyTimeoutSeconds
    How long to poll AD for the new expiration time after -Immediate. 0 disables
    verification. Default: 30.

.PARAMETER ReportPath
    Optional path to a CSV file for the results.

.PARAMETER Interactive
    Force the interactive wizard even when other parameters are supplied.
    Bound parameters are kept; only missing settings are prompted.

.EXAMPLE
    .\Invoke-LapsPasswordRotation.ps1
    Launch the full interactive wizard.

.EXAMPLE
    .\Invoke-LapsPasswordRotation.ps1 -ComputerName SRV-APP01 -Immediate

.EXAMPLE
    .\Invoke-LapsPasswordRotation.ps1 -ComputerName SRV-APP01,SRV-SQL02 -WhatIf

.EXAMPLE
    Get-Content .\servers.txt | .\Invoke-LapsPasswordRotation.ps1 -Immediate -Confirm:$false -ReportPath .\laps-rotation.csv

.EXAMPLE
    .\Invoke-LapsPasswordRotation.ps1 -ComputerName SRV-APP01 -Immediate -Credential (Get-Credential) -DomainController DC01.contoso.com
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true, Position = 0)]
    [Alias('Name', 'Server', 'CN', 'DNSHostName')]
    [string[]]$ComputerName,

    [ValidateSet('Auto', 'WindowsLAPS', 'LegacyLAPS')]
    [string]$LapsType = 'Auto',

    [switch]$Immediate,

    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty,

    [string]$DomainController,

    [ValidateRange(0, 900)]
    [int]$VerifyTimeoutSeconds = 30,

    [string]$ReportPath,

    [switch]$Interactive
)

begin {
    $ErrorActionPreference = 'Stop'

    $script:WindowsLapsAttribute = 'msLAPS-PasswordExpirationTime'
    $script:LegacyLapsAttribute  = 'ms-Mcs-AdmPwdExpirationTime'
    $script:PendingNames         = New-Object System.Collections.Generic.List[string]
    $script:Results              = New-Object System.Collections.Generic.List[object]
    $script:WizardConfirmed      = $false
    $script:HasWindowsSchema     = $false
    $script:HasLegacySchema      = $false
    $script:AdParams             = @{ }
    $script:UseCredential        = $false
    $script:DomainDnsRoot        = $null
    # Nested functions have their own $PSBoundParameters / $PSCmdlet; keep the script's.
    $script:BoundParameters      = @{ }
    foreach ($key in @($PSBoundParameters.Keys)) { $script:BoundParameters[$key] = $PSBoundParameters[$key] }
    $script:Cmdlet               = $PSCmdlet

    # Runs on the target server. Reset-LapsPassword is preferred when Windows LAPS
    # is the active policy; Invoke-LapsPolicyProcessing is the next Windows LAPS
    # option; otherwise a GP refresh runs the legacy AdmPwd CSE, which rotates
    # because the AD expiration is now in the past.
    $script:RemoteTrigger = {
        $method = $null
        $detail = ''
        if (Get-Command -Name Reset-LapsPassword -ErrorAction SilentlyContinue) {
            try {
                Reset-LapsPassword -ErrorAction Stop
                $method = 'Reset-LapsPassword'
            }
            catch {
                $detail = "Reset-LapsPassword failed: $($_.Exception.Message) "
            }
        }
        if (-not $method -and (Get-Command -Name Invoke-LapsPolicyProcessing -ErrorAction SilentlyContinue)) {
            try {
                Invoke-LapsPolicyProcessing -ErrorAction Stop
                $method = 'Invoke-LapsPolicyProcessing'
            }
            catch {
                $detail += "Invoke-LapsPolicyProcessing failed: $($_.Exception.Message) "
            }
        }
        if (-not $method) {
            $gpOutput = & gpupdate.exe /target:computer /force 2>&1 | Out-String
            $method   = 'gpupdate'
            $detail  += ($gpOutput -replace '\s+', ' ').Trim()
        }
        [pscustomobject]@{ Method = $method; Detail = $detail }
    }

    function Test-IsInteractiveHost {
        try {
            return [Environment]::UserInteractive -and
                $Host.Name -ne 'ServerRemoteHost' -and
                $Host.Name -ne 'Default Host'
        }
        catch {
            return $false
        }
    }

    function Test-HasUsableCredential {
        param($CredentialObject)
        if ($null -eq $CredentialObject) { return $false }
        if ($CredentialObject -eq [System.Management.Automation.PSCredential]::Empty) { return $false }
        return -not [string]::IsNullOrWhiteSpace($CredentialObject.UserName)
    }

    function Write-Header {
        param([string]$Text)
        $line = '-' * 70
        Write-Host ''
        Write-Host $line -ForegroundColor DarkCyan
        Write-Host "  $Text" -ForegroundColor Cyan
        Write-Host $line -ForegroundColor DarkCyan
    }

    function Write-Info {
        param([string]$Text)
        Write-Host "  [i] $Text" -ForegroundColor Cyan
    }

    function Write-Step {
        param([string]$Text)
        Write-Host "  [>] $Text" -ForegroundColor Yellow
    }

    function Write-Ok {
        param([string]$Text)
        Write-Host "  [OK] $Text" -ForegroundColor Green
    }

    function Write-WarnHost {
        param([string]$Text)
        Write-Host "  [!] $Text" -ForegroundColor DarkYellow
    }

    function Write-ErrHost {
        param([string]$Text)
        Write-Host "  [ERROR] $Text" -ForegroundColor Red
    }

    function Confirm-Yes {
        param(
            [string]$Prompt,
            [bool]$DefaultYes = $true
        )
        $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
        $answer = Read-Host "$Prompt [$hint]"
        if ([string]::IsNullOrWhiteSpace($answer)) { return $DefaultYes }
        return [bool]($answer -match '^(?i:y(es)?)$')
    }

    function Read-MenuChoice {
        param(
            [string]$Prompt,
            [string[]]$Valid,
            [string]$Default
        )
        while ($true) {
            $hint = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
            $raw = Read-Host $hint
            if ([string]::IsNullOrWhiteSpace($raw) -and $Default) { return $Default }
            $trimmed = ([string]$raw).Trim()
            foreach ($v in $Valid) {
                if ($trimmed -eq $v) { return $v }
            }
            Write-WarnHost "Please enter one of: $($Valid -join ', ')"
        }
    }

    function ConvertTo-NormalizedComputerName {
        param([string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
        $trimmed = $Name.Trim().Trim('"').Trim("'")
        if ($trimmed.StartsWith('CN=', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $trimmed
        }
        return $trimmed.TrimEnd('$')
    }

    function Add-PendingComputerName {
        param([string]$Name)
        $normalized = ConvertTo-NormalizedComputerName $Name
        if ([string]::IsNullOrWhiteSpace($normalized)) { return }
        foreach ($existing in $script:PendingNames) {
            if ($existing -eq $normalized) { return }
        }
        $script:PendingNames.Add($normalized)
    }

    function Get-AdAttributeValue {
        param($AdObject, [string]$Name)
        if ($null -eq $AdObject -or [string]::IsNullOrWhiteSpace($Name)) { return $null }

        $raw = $null
        $prop = $AdObject.PSObject.Properties[$Name]
        if ($prop) {
            $raw = $prop.Value
        }
        else {
            try { $raw = $AdObject[$Name] } catch { $raw = $null }
        }

        if ($null -eq $raw) { return $null }
        # Unary comma prevents PowerShell from unrolling byte[] / collections into the pipeline.
        if ($raw -is [byte[]]) { return ,$raw }

        # Some adapters (and [pscustomobject]) box byte[] as Object[]. Keep FILETIME blobs intact.
        if ($raw -is [System.Array] -and $raw.Length -gt 0 -and $raw[0] -is [byte]) {
            $allBytes = $true
            foreach ($item in $raw) {
                if ($item -isnot [byte]) { $allBytes = $false; break }
            }
            if ($allBytes) { return ,[byte[]]$raw }
        }

        # ADPropertyValueCollection (and similar) expose .Value; Int64/DateTime must not be unwrapped.
        if ($raw -isnot [string] -and $raw -isnot [ValueType]) {
            $valueProp = $raw.PSObject.Properties['Value']
            if ($valueProp -and $null -ne $valueProp.Value) {
                return ,$valueProp.Value
            }
            if ($raw -is [System.Collections.IEnumerable]) {
                foreach ($item in $raw) { return ,$item }
                return $null
            }
        }
        return ,$raw
    }

    function ConvertFrom-LapsFileTime {
        param($Value)
        if ($null -eq $Value -or $Value -eq [System.DBNull]::Value) { return $null }

        if ($Value -is [datetime]) {
            if ($Value -eq [datetime]::MinValue -or $Value.Year -lt 1602) { return $null }
            if ($Value.Kind -eq [DateTimeKind]::Utc) { return $Value.ToLocalTime() }
            return $Value
        }

        $highProp = $Value.PSObject.Properties['HighPart']
        $lowProp  = $Value.PSObject.Properties['LowPart']
        if ($highProp -and $lowProp) {
            # IADsLargeInteger stores each half as signed Int32. A negative LowPart is
            # the low 32 bits with the high bit set; PowerShell will not cast it to UInt32.
            [int64]$high = $highProp.Value
            [int64]$low  = $lowProp.Value
            if ($low -lt 0) { $low += [int64]4294967296 }
            $ticks = ($high -shl 32) + $low
            if ($ticks -le 0) { return $null }
            try { return [datetime]::FromFileTimeUtc($ticks).ToLocalTime() } catch { return $null }
        }

        $ticks = [int64]0
        if ($Value -is [byte[]] -and $Value.Length -ge 8) {
            $ticks = [BitConverter]::ToInt64($Value, 0)
        }
        elseif ($Value -is [System.Array] -and $Value.Length -ge 8 -and $Value[0] -is [byte]) {
            $ticks = [BitConverter]::ToInt64([byte[]]$Value, 0)
        }
        elseif ($Value -is [int64] -or $Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) {
            $ticks = [int64]$Value
        }
        elseif (-not [int64]::TryParse([string]$Value, [ref]$ticks)) {
            try { $ticks = [int64]$Value } catch { return $null }
        }
        if ($ticks -le 0) { return $null }
        try { return [datetime]::FromFileTimeUtc($ticks).ToLocalTime() } catch { return $null }
    }

    function Test-SchemaAttribute {
        param(
            [string]$Name,
            [string]$SchemaNC,
            [hashtable]$AdParams
        )
        $found = Get-ADObject @AdParams -SearchBase $SchemaNC -LDAPFilter "(lDAPDisplayName=$Name)" -ErrorAction SilentlyContinue
        return [bool]$found
    }

    function Get-CsvPathInteractive {
        $path = $null
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            $dlg = New-Object System.Windows.Forms.OpenFileDialog
            $dlg.Filter = 'CSV or text (*.csv;*.txt)|*.csv;*.txt|CSV files (*.csv)|*.csv|Text files (*.txt)|*.txt|All files (*.*)|*.*'
            $dlg.Title = 'Select a computer list (CSV or text)'
            $dlg.Multiselect = $false
            if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $path = $dlg.FileName
            }
        }
        catch { }
        if ([string]::IsNullOrWhiteSpace($path)) {
            $path = Read-Host 'Enter path to CSV or text file'
        }
        return $path
    }

    function Get-ReportPathInteractive {
        $path = $null
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $defaultName = "laps-rotation_$stamp.csv"
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            $dlg = New-Object System.Windows.Forms.SaveFileDialog
            $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
            $dlg.Title = 'Save LAPS rotation report'
            $dlg.DefaultExt = 'csv'
            $dlg.FileName = $defaultName
            $startDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { $PWD.Path }
            $dlg.InitialDirectory = $startDir
            if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $path = $dlg.FileName
            }
        }
        catch { }
        if ([string]::IsNullOrWhiteSpace($path)) {
            $typed = Read-Host "Enter report CSV path (blank = $defaultName in current directory)"
            if ([string]::IsNullOrWhiteSpace($typed)) {
                $path = Join-Path (Get-Location) $defaultName
            }
            else {
                $path = $typed
            }
        }
        return $path
    }

    function Get-RecordPropertyValue {
        param($Record, [string]$Name)
        if ($null -eq $Record -or [string]::IsNullOrWhiteSpace($Name)) { return $null }
        $prop = $Record.PSObject.Properties[$Name]
        if ($prop -and $null -ne $prop.Value -and -not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
            return [string]$prop.Value
        }
        foreach ($candidate in $Record.PSObject.Properties) {
            if ($candidate.Name -ieq $Name -and $null -ne $candidate.Value -and -not [string]::IsNullOrWhiteSpace([string]$candidate.Value)) {
                return [string]$candidate.Value
            }
        }
        return $null
    }

    function Import-ComputerNamesFromFile {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
            throw "File not found: $Path"
        }

        $added = 0
        $ext = [IO.Path]::GetExtension($Path)
        $firstLine = @(Get-Content -LiteralPath $Path -TotalCount 1)[0]
        $isCsv = ($ext -eq '.csv') -or (
            $firstLine -match '(?i)^\s*(Name|ComputerName|DNSHostName|CN|Server|HostName|SamAccountName|DistinguishedName)\s*,'
        )

        if ($isCsv) {
            $rows = @(Import-Csv -LiteralPath $Path)
            if ($rows.Count -eq 0) { throw "CSV is empty: $Path" }

            $headers = @($rows[0].PSObject.Properties.Name)
            $preferred = @(
                'DNSHostName', 'dNSHostName', 'FQDN', 'HostName',
                'Name', 'ComputerName', 'CN', 'Server',
                'SamAccountName', 'sAMAccountName',
                'DistinguishedName', 'DN'
            )
            $key = $null
            foreach ($p in $preferred) {
                foreach ($h in $headers) {
                    if ($h -ieq $p) { $key = $h; break }
                }
                if ($key) { break }
            }
            if (-not $key -and $headers.Count -eq 1) { $key = $headers[0] }

            if (-not $key -and (Test-IsInteractiveHost)) {
                Write-Host ''
                Write-Host 'Select the CSV column that holds the computer name:' -ForegroundColor Cyan
                for ($i = 0; $i -lt $headers.Count; $i++) {
                    Write-Host ('  {0,2}. {1}' -f ($i + 1), $headers[$i])
                }
                $raw = Read-Host 'Enter number or column name'
                $n = 0
                if ([int]::TryParse($raw, [ref]$n) -and $n -ge 1 -and $n -le $headers.Count) {
                    $key = $headers[$n - 1]
                }
                else {
                    foreach ($h in $headers) { if ($h -ieq $raw) { $key = $h; break } }
                }
            }

            if (-not $key) {
                throw "Could not determine a computer-name column in $Path. Expected one of: $($preferred -join ', ')"
            }

            Write-Info "Using CSV column '$key' (empty cells fall back to Name / other identity columns)"
            foreach ($row in $rows) {
                $value = Get-RecordPropertyValue -Record $row -Name $key
                if ([string]::IsNullOrWhiteSpace($value)) {
                    foreach ($p in $preferred) {
                        if ($p -ieq $key) { continue }
                        $value = Get-RecordPropertyValue -Record $row -Name $p
                        if (-not [string]::IsNullOrWhiteSpace($value)) { break }
                    }
                }
                if ($value) {
                    Add-PendingComputerName $value
                    $added++
                }
            }
        }
        else {
            foreach ($line in Get-Content -LiteralPath $Path) {
                $text = $line.Trim()
                if ([string]::IsNullOrWhiteSpace($text) -or $text.StartsWith('#')) { continue }
                # Distinguished names contain commas; do not split those lines.
                if ($text -match '(?i)^CN=|,DC=') {
                    Add-PendingComputerName $text
                    $added++
                    continue
                }
                foreach ($piece in ($text -split '[,;\s]+')) {
                    if ($piece) {
                        Add-PendingComputerName $piece
                        $added++
                    }
                }
            }
        }

        if ($script:PendingNames.Count -eq 0) {
            throw "No computer names were found in $Path"
        }
        Write-Ok "Loaded $($script:PendingNames.Count) computer name(s) from file ($added row(s) read)."
    }

    function Import-ComputerNamesFromAdSearch {
        param([hashtable]$AdParams)

        Write-Host ''
        $searchBase = Read-Host 'OU distinguished name (blank = entire domain)'
        $pattern = Read-Host 'Name filter (e.g. SRV*  — blank = *)'
        if ([string]::IsNullOrWhiteSpace($pattern)) { $pattern = '*' }
        if ($pattern -notmatch '\*') { $pattern = "*$pattern*" }
        $pattern = $pattern.Replace("'", "''")

        $query = @{
            Filter      = "Name -like '$pattern'"
            Properties  = @('DNSHostName', 'OperatingSystem', 'Enabled')
            ErrorAction = 'Stop'
        }
        foreach ($k in $AdParams.Keys) { $query[$k] = $AdParams[$k] }
        if (-not [string]::IsNullOrWhiteSpace($searchBase)) { $query['SearchBase'] = $searchBase.Trim() }

        Write-Step "Searching Active Directory for Name -like '$pattern' ..."
        $computers = @(Get-ADComputer @query | Sort-Object Name)
        if ($computers.Count -eq 0) {
            throw "No computer objects matched '$pattern'."
        }

        $max = [Math]::Min($computers.Count, 200)
        Write-Host ''
        Write-Host "  Matching computers ($($computers.Count) found; showing $max):" -ForegroundColor Cyan
        for ($i = 0; $i -lt $max; $i++) {
            $c = $computers[$i]
            $dns = Get-AdAttributeValue $c 'DNSHostName'
            $os  = Get-AdAttributeValue $c 'OperatingSystem'
            $en  = Get-AdAttributeValue $c 'Enabled'
            $flag = if ($en -eq $false) { ' [disabled]' } else { '' }
            $extra = @()
            if ($dns) { $extra += [string]$dns }
            if ($os)  { $extra += [string]$os }
            $suffix = if ($extra.Count -gt 0) { '  ' + ($extra -join '  |  ') } else { '' }
            Write-Host ('  {0,3}. {1}{2}{3}' -f ($i + 1), $c.Name, $flag, $suffix)
        }
        if ($computers.Count -gt $max) {
            Write-WarnHost "Results truncated to $max. Narrow the filter to see the rest."
        }

        Write-Host ''
        Write-Host '  Enter numbers (1,2,5), ranges (1-10), or A for all.' -ForegroundColor DarkGray
        $selection = Read-Host 'Selection [A]'
        if ([string]::IsNullOrWhiteSpace($selection) -or $selection -match '^(?i:a(ll)?)$') {
            foreach ($c in $computers) { Add-PendingComputerName $c.Name }
            Write-Ok "Queued $($computers.Count) computer(s)."
            return
        }

        $picked = New-Object System.Collections.Generic.List[int]
        foreach ($token in ($selection -split '[,\s]+')) {
            if ([string]::IsNullOrWhiteSpace($token)) { continue }
            if ($token -match '^(\d+)\s*-\s*(\d+)$') {
                $from = [int]$Matches[1]
                $to   = [int]$Matches[2]
                if ($from -gt $to) { $tmp = $from; $from = $to; $to = $tmp }
                for ($n = $from; $n -le $to; $n++) { $picked.Add($n) }
            }
            else {
                $n = 0
                if (-not [int]::TryParse($token, [ref]$n)) {
                    throw "Invalid selection '$token'."
                }
                $picked.Add($n)
            }
        }

        $queued = 0
        foreach ($n in $picked) {
            if ($n -lt 1 -or $n -gt $max) {
                Write-WarnHost "Skipping out-of-range selection $n"
                continue
            }
            Add-PendingComputerName $computers[$n - 1].Name
            $queued++
        }
        if ($queued -eq 0) { throw 'No computers were selected.' }
        Write-Ok "Queued $queued computer(s)."
    }

    function Resolve-WritableDomainController {
        param(
            [string]$Preferred,
            [hashtable]$AdParams
        )
        if (-not [string]::IsNullOrWhiteSpace($Preferred)) { return $Preferred.Trim() }

        try {
            $dc = Get-ADDomainController -Discover -Writable -ErrorAction Stop
            $hostName = $null
            if ($dc.PSObject.Properties['HostName']) { $hostName = [string]($dc.HostName | Select-Object -First 1) }
            if ([string]::IsNullOrWhiteSpace($hostName) -and $dc.PSObject.Properties['Name']) {
                $hostName = [string]$dc.Name
            }
            if (-not [string]::IsNullOrWhiteSpace($hostName)) { return $hostName }
        }
        catch { }

        try {
            $domain = Get-ADDomain @AdParams -ErrorAction Stop
            if ($domain.PDCEmulator) { return [string]$domain.PDCEmulator }
        }
        catch { }

        throw 'Could not discover a writable domain controller. Pass -DomainController or choose one in the wizard.'
    }

    function Set-DomainContext {
        $script:DomainDnsRoot = $null
        try {
            $domain = Get-ADDomain @script:AdParams -ErrorAction Stop
            $script:DomainDnsRoot = [string]$domain.DNSRoot
        }
        catch { }
        if ([string]::IsNullOrWhiteSpace($script:DomainDnsRoot) -and $script:DomainController -match '\.') {
            $parts = $script:DomainController.Split('.', 2)
            if ($parts.Count -eq 2 -and -not [string]::IsNullOrWhiteSpace($parts[1])) {
                $script:DomainDnsRoot = $parts[1]
            }
        }
        if ($script:DomainDnsRoot) {
            Write-Verbose "Domain DNS root: $($script:DomainDnsRoot)"
        }
    }

    function Add-UniqueTargetName {
        param(
            [System.Collections.Generic.List[string]]$List,
            [System.Collections.Generic.Dictionary[string, bool]]$Seen,
            [string]$Value
        )
        if ([string]::IsNullOrWhiteSpace($Value)) { return }
        $normalized = $Value.Trim().TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($normalized)) { return }
        if ($Seen.ContainsKey($normalized)) { return }
        $Seen[$normalized] = $true
        $List.Add($normalized)
    }

    function Get-RemoteTriggerTargets {
        param($Computer)

        $targets = New-Object System.Collections.Generic.List[string]
        $seen = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase)

        $dns  = [string](Get-AdAttributeValue $Computer 'DNSHostName')
        $name = [string]$Computer.Name
        $ip   = [string](Get-AdAttributeValue $Computer 'IPv4Address')

        Add-UniqueTargetName $targets $seen $dns
        if ($name -and $name -notmatch '\.' -and -not [string]::IsNullOrWhiteSpace($script:DomainDnsRoot)) {
            Add-UniqueTargetName $targets $seen "$name.$($script:DomainDnsRoot)"
        }
        Add-UniqueTargetName $targets $seen $name
        Add-UniqueTargetName $targets $seen $ip
        return $targets
    }

    function Get-ADComputerForLaps {
        param(
            [string]$Identity,
            [string[]]$Properties,
            [hashtable]$AdParams
        )

        $attempts = New-Object System.Collections.Generic.List[string]
        $attempts.Add($Identity)
        if ($Identity -notmatch '^CN=' -and $Identity -match '\.') {
            $short = ($Identity -split '\.')[0]
            if ($short -and $short -cne $Identity) { $attempts.Add($short) }
        }

        $lastError = $null
        foreach ($tryId in $attempts) {
            try {
                return Get-ADComputer @AdParams -Identity $tryId -Properties $Properties -ErrorAction Stop
            }
            catch {
                $lastError = $_
            }
        }

        # -Identity does not accept a DNS FQDN. Fall back to an attribute filter.
        if ($Identity -match '\.' -and $Identity -notmatch '^CN=') {
            try {
                $escaped = $Identity.Replace("'", "''")
                $byDns = @(Get-ADComputer @AdParams -Filter "DNSHostName -eq '$escaped'" -Properties $Properties -ErrorAction Stop)
                if ($byDns.Count -eq 1) { return $byDns[0] }
                if ($byDns.Count -gt 1) {
                    throw "Multiple computer objects have DNSHostName '$Identity'."
                }
            }
            catch {
                if ($_.Exception.Message -match 'Multiple computer objects') { throw }
                $lastError = $_
            }
        }

        if ($null -ne $lastError) { throw $lastError }
        throw "Computer '$Identity' was not found in Active Directory."
    }

    function Test-IsIpv4Address {
        param([string]$Value)
        return [bool]($Value -match '^\d{1,3}(\.\d{1,3}){3}$')
    }

    function Test-TcpPorts {
        param(
            [string]$HostName,
            [int[]]$Ports,
            [int]$TimeoutMs = 2500
        )
        $open = @{}
        foreach ($port in $Ports) { $open[$port] = $false }
        if ([string]::IsNullOrWhiteSpace($HostName) -or $null -eq $Ports -or $Ports.Count -eq 0) {
            return $open
        }

        $clients = New-Object System.Collections.Generic.List[System.Net.Sockets.TcpClient]
        $asyncs  = New-Object System.Collections.Generic.List[object]
        foreach ($port in $Ports) {
            $client = New-Object System.Net.Sockets.TcpClient
            $clients.Add($client)
            try {
                $asyncs.Add([object]$client.BeginConnect($HostName, $port, $null, $null))
            }
            catch {
                $asyncs.Add($null)
            }
        }

        $deadline = [datetime]::UtcNow.AddMilliseconds($TimeoutMs)
        foreach ($ar in $asyncs) {
            if ($null -eq $ar) { continue }
            $remain = [int]($deadline - [datetime]::UtcNow).TotalMilliseconds
            if ($remain -lt 0) { $remain = 0 }
            try { [void]$ar.AsyncWaitHandle.WaitOne($remain, $false) } catch { }
        }

        for ($i = 0; $i -lt $Ports.Count; $i++) {
            $client = $clients[$i]
            $ar = $asyncs[$i]
            try {
                if ($null -ne $ar -and $ar.IsCompleted) {
                    $client.EndConnect($ar)
                    $open[$Ports[$i]] = [bool]$client.Connected
                }
            }
            catch { }
            finally {
                try { $client.Close() } catch { }
            }
        }
        return $open
    }

    function Invoke-WmiDcomLapsTrigger {
        param(
            [string]$Target,
            $CredentialObject
        )
        $command = 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command "if (Get-Command Reset-LapsPassword -ErrorAction SilentlyContinue) { Reset-LapsPassword } elseif (Get-Command Invoke-LapsPolicyProcessing -ErrorAction SilentlyContinue) { Invoke-LapsPolicyProcessing } else { & gpupdate.exe /target:computer /force }"'
        $sessionOption = New-CimSessionOption -Protocol Dcom
        $sessionParams = @{
            ComputerName          = $Target
            SessionOption         = $sessionOption
            OperationTimeoutSec   = 8
            ErrorAction           = 'Stop'
        }
        if (Test-HasUsableCredential $CredentialObject) {
            $sessionParams.Credential = $CredentialObject
        }
        $session = New-CimSession @sessionParams
        try {
            $created = Invoke-CimMethod -CimSession $session -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $command } -ErrorAction Stop
            if ($created.ReturnValue -ne 0) {
                throw "Win32_Process.Create returned $($created.ReturnValue) (0=success, 2=access denied, 3=privilege, 8=unknown, 9=path not found)."
            }
            return [pscustomobject]@{
                Method = 'WMI-DCOM'
                Detail = "Started PID $($created.ProcessId) on $Target"
            }
        }
        finally {
            Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
        }
    }

    function Invoke-RemoteLapsTrigger {
        param(
            $Computer,
            $CredentialObject
        )
        $targets = @(Get-RemoteTriggerTargets -Computer $Computer)
        if ($targets.Count -eq 0) { throw 'Computer object has no DNSHostName, Name, or IPv4Address for a remote trigger.' }

        $probeHosts = New-Object System.Collections.Generic.List[string]
        $probeSeen  = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($t in $targets) {
            if (Test-IsIpv4Address $t) { Add-UniqueTargetName $probeHosts $probeSeen $t }
        }
        if ($probeHosts.Count -eq 0) { Add-UniqueTargetName $probeHosts $probeSeen $targets[0] }

        $kerberosName = $null
        foreach ($t in $targets) {
            if (-not (Test-IsIpv4Address $t)) { $kerberosName = $t; break }
        }
        if (-not $kerberosName) { $kerberosName = $targets[0] }

        Write-Info ("Remote names: {0}" -f ($targets -join ', '))
        Write-Host ("  [>] Probing TCP 5985/5986/135 on {0} (2.5s) ..." -f ($probeHosts -join ', ')) -ForegroundColor DarkGray

        $httpOpen = $false
        $httpsOpen = $false
        $rpcOpen = $false
        $portSummary = New-Object System.Collections.Generic.List[string]
        foreach ($hostName in $probeHosts) {
            $ports = Test-TcpPorts -HostName $hostName -Ports @(5985, 5986, 135) -TimeoutMs 2500
            $httpOpen  = $httpOpen  -or [bool]($ports[5985])
            $httpsOpen = $httpsOpen -or [bool]($ports[5986])
            $rpcOpen   = $rpcOpen   -or [bool]($ports[135])
            $portSummary.Add(('{0}:5985={1} 5986={2} 135={3}' -f $hostName, $ports[5985], $ports[5986], $ports[135]))
            if ($httpOpen -or $httpsOpen -or $rpcOpen) { break }
        }
        Write-Host ('        ' + ($portSummary -join ' | ')) -ForegroundColor DarkGray

        if (-not $httpOpen -and -not $httpsOpen -and -not $rpcOpen) {
            throw ("Host not reachable for remoting. TCP 5985 (WinRM), 5986 (WinRM HTTPS), and 135 (WMI/RPC) closed or filtered on {0} (2.5s probe). AD expiration is already set; LAPS will rotate on the computer itself. Enable WinRM or run Reset-LapsPassword locally." -f ($probeHosts -join ', '))
        }

        $httpOption = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 120000 -CancelTimeout 8000
        $httpsOption = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 120000 -CancelTimeout 8000 -SkipCACheck -SkipCNCheck -SkipRevocationCheck
        $tried = New-Object System.Collections.Generic.List[string]
        $lastError = $null
        $hasCred = Test-HasUsableCredential $CredentialObject
        $winrmTargets = @($kerberosName)

        if ($httpOpen) {
            foreach ($target in $winrmTargets) {
                $label = "WinRM HTTP $target"
                $tried.Add($label)
                Write-Host "  [>] $label ..." -ForegroundColor DarkGray
                $invokeParams = @{
                    ComputerName  = $target
                    ScriptBlock   = $script:RemoteTrigger
                    ErrorAction   = 'Stop'
                    SessionOption = $httpOption
                }
                if ($hasCred) { $invokeParams.Credential = $CredentialObject }
                if (Test-IsIpv4Address $target) { $invokeParams.Authentication = 'Negotiate' }
                try {
                    $result = Invoke-Command @invokeParams
                    return [pscustomobject]@{ Method = [string]$result.Method; Detail = $result.Detail }
                }
                catch {
                    $lastError = $_
                    Write-Verbose "$label failed: $(($_.Exception.Message -replace '\s+', ' ').Trim())"
                }
            }
        }

        if ($httpsOpen) {
            foreach ($target in $winrmTargets) {
                $label = "WinRM HTTPS $target"
                $tried.Add($label)
                Write-Host "  [>] $label ..." -ForegroundColor DarkGray
                $invokeParams = @{
                    ComputerName  = $target
                    ScriptBlock   = $script:RemoteTrigger
                    ErrorAction   = 'Stop'
                    SessionOption = $httpsOption
                    UseSSL        = $true
                }
                if ($hasCred) { $invokeParams.Credential = $CredentialObject }
                if (Test-IsIpv4Address $target) { $invokeParams.Authentication = 'Negotiate' }
                try {
                    $result = Invoke-Command @invokeParams
                    return [pscustomobject]@{ Method = "$($result.Method)/HTTPS"; Detail = $result.Detail }
                }
                catch {
                    $lastError = $_
                    Write-Verbose "$label failed: $(($_.Exception.Message -replace '\s+', ' ').Trim())"
                }
            }
        }

        if ($rpcOpen) {
            $label = "WMI/DCOM $kerberosName"
            $tried.Add($label)
            Write-Host "  [>] $label ..." -ForegroundColor DarkGray
            try {
                return Invoke-WmiDcomLapsTrigger -Target $kerberosName -CredentialObject $CredentialObject
            }
            catch {
                $lastError = $_
                Write-Verbose "$label failed: $(($_.Exception.Message -replace '\s+', ' ').Trim())"
            }
        }

        $last = if ($lastError) { ($lastError.Exception.Message -replace '\s+', ' ').Trim() } else { 'unknown error' }
        throw ("Remoting ports were open but the trigger failed. Tried: {0}. Last error: {1}" -f ($tried -join '; '), $last)
    }

    function Test-ShouldRotateComputer {
        param(
            [string]$Target,
            [string]$Action
        )
        if ($WhatIfPreference) {
            return $script:Cmdlet.ShouldProcess($Target, $Action)
        }
        if ($script:WizardConfirmed) {
            return $true
        }
        return $script:Cmdlet.ShouldProcess($Target, $Action)
    }

    function Write-StatusLine {
        param($Record)
        $color = switch ($Record.Status) {
            'Rotated'       { 'Green' }
            'Triggered'     { 'Green' }
            'Scheduled'     { 'Cyan' }
            'Skipped'       { 'DarkGray' }
            'TriggerFailed' { 'Yellow' }
            'VerifyTimeout' { 'Yellow' }
            'Failed'        { 'Red' }
            default         { 'White' }
        }
        $exp = if ($Record.CurrentExpiration) { $Record.CurrentExpiration } else { $Record.PreviousExpiration }
        $expText = if ($exp) { Get-Date $exp -Format 'yyyy-MM-dd HH:mm' } else { '-' }
        Write-Host ('  {0,-18} {1,-12} {2,-14} {3,-16} {4}' -f $Record.ComputerName, $Record.LapsType, $Record.Status, $expText, $Record.Message) -ForegroundColor $color
    }

    function Invoke-InteractiveWizard {
        Write-Header 'LAPS Password Rotation'
        Write-Host '  This wizard expires the LAPS password in Active Directory and can' -ForegroundColor Gray
        Write-Host '  optionally trigger an immediate rotation over WinRM.' -ForegroundColor Gray
        Write-Host '  The password itself is never read or displayed.' -ForegroundColor Gray

        if (-not $script:BoundParameters.ContainsKey('Credential')) {
            Write-Host ''
            if (Confirm-Yes 'Use alternate credentials for AD and WinRM?' $false) {
                $script:Credential = Get-Credential -Message 'Credentials for AD and WinRM'
            }
        }

        $script:UseCredential = Test-HasUsableCredential $script:Credential
        $adParams = @{ }
        if ($script:UseCredential) { $adParams.Credential = $script:Credential }

        if (-not $script:BoundParameters.ContainsKey('DomainController') -or [string]::IsNullOrWhiteSpace($script:DomainController)) {
            $discovered = $null
            try { $discovered = Resolve-WritableDomainController -Preferred $null -AdParams $adParams } catch { }
            Write-Host ''
            if ($discovered) {
                if (Confirm-Yes "Use discovered writable DC ${discovered}?" $true) {
                    $script:DomainController = $discovered
                }
                else {
                    $typed = Read-Host 'Enter domain controller (FQDN or host name)'
                    if ([string]::IsNullOrWhiteSpace($typed)) { $typed = $discovered }
                    $script:DomainController = $typed.Trim()
                }
            }
            else {
                $typed = Read-Host 'Enter a writable domain controller (FQDN or host name)'
                if ([string]::IsNullOrWhiteSpace($typed)) {
                    throw 'A domain controller is required.'
                }
                $script:DomainController = $typed.Trim()
            }
        }

        $script:AdParams = @{ Server = $script:DomainController }
        if ($script:UseCredential) { $script:AdParams.Credential = $script:Credential }
        Set-DomainContext
        Write-Ok "Domain controller: $($script:DomainController)$(if ($script:DomainDnsRoot) { "  (DNS: $($script:DomainDnsRoot))" })"

        $schemaNC = (Get-ADRootDSE @script:AdParams).schemaNamingContext
        $script:HasWindowsSchema = Test-SchemaAttribute -Name $script:WindowsLapsAttribute -SchemaNC $schemaNC -AdParams $script:AdParams
        $script:HasLegacySchema  = Test-SchemaAttribute -Name $script:LegacyLapsAttribute  -SchemaNC $schemaNC -AdParams $script:AdParams
        if (-not $script:HasWindowsSchema -and -not $script:HasLegacySchema) {
            throw 'Neither Windows LAPS nor Legacy LAPS schema attributes exist in this forest.'
        }
        $schemaBits = @()
        if ($script:HasWindowsSchema) { $schemaBits += 'Windows LAPS' }
        if ($script:HasLegacySchema)  { $schemaBits += 'Legacy LAPS' }
        Write-Ok ("Schema: {0}" -f ($schemaBits -join ', '))

        if ($script:PendingNames.Count -eq 0) {
            Write-Host ''
            Write-Host 'Select computer source:' -ForegroundColor Cyan
            Write-Host '  1. Type computer names'
            Write-Host '  2. Import CSV or text file'
            Write-Host '  3. Search Active Directory'
            $source = Read-MenuChoice -Prompt 'Enter 1, 2, or 3' -Valid @('1', '2', '3') -Default '1'
            switch ($source) {
                '1' {
                    $raw = Read-Host 'Enter computer names (comma or space separated)'
                    foreach ($piece in @($raw -split '[,;\s]+')) { Add-PendingComputerName $piece }
                    if ($script:PendingNames.Count -eq 0) { throw 'No computer names provided.' }
                }
                '2' {
                    $file = Get-CsvPathInteractive
                    if ([string]::IsNullOrWhiteSpace($file)) { throw 'No file path provided.' }
                    Import-ComputerNamesFromFile -Path $file
                }
                '3' {
                    Import-ComputerNamesFromAdSearch -AdParams $script:AdParams
                }
            }
            Write-Ok "$($script:PendingNames.Count) computer(s) queued."
        }

        if (-not $script:BoundParameters.ContainsKey('LapsType')) {
            Write-Host ''
            Write-Host 'LAPS type:' -ForegroundColor Cyan
            Write-Host '  1. Auto-detect from AD attributes (recommended)'
            if ($script:HasWindowsSchema) { Write-Host '  2. Windows LAPS (msLAPS-PasswordExpirationTime)' }
            if ($script:HasLegacySchema)  { Write-Host '  3. Legacy Microsoft LAPS (ms-Mcs-AdmPwdExpirationTime)' }
            $valid = @('1')
            if ($script:HasWindowsSchema) { $valid += '2' }
            if ($script:HasLegacySchema)  { $valid += '3' }
            $choice = Read-MenuChoice -Prompt 'Enter choice' -Valid $valid -Default '1'
            $script:LapsType = switch ($choice) {
                '2' { 'WindowsLAPS' }
                '3' { 'LegacyLAPS' }
                default { 'Auto' }
            }
        }

        if (-not $script:BoundParameters.ContainsKey('Immediate')) {
            Write-Host ''
            Write-Host 'Rotation mode:' -ForegroundColor Cyan
            Write-Host '  1. Schedule only (expire in AD; wait for the next LAPS cycle)'
            Write-Host '  2. Immediate (expire in AD, trigger over WinRM, verify)'
            $mode = Read-MenuChoice -Prompt 'Enter 1 or 2' -Valid @('1', '2') -Default '1'
            $script:Immediate = ($mode -eq '2')
        }

        if ($script:Immediate -and -not $script:BoundParameters.ContainsKey('VerifyTimeoutSeconds')) {
            Write-Host ''
            $rawTimeout = Read-Host "Seconds to wait for AD to show the new expiration [30] (0 = skip verify)"
            if ([string]::IsNullOrWhiteSpace($rawTimeout)) {
                $script:VerifyTimeoutSeconds = 30
            }
            else {
                $parsed = 0
                if (-not [int]::TryParse($rawTimeout, [ref]$parsed) -or $parsed -lt 0 -or $parsed -gt 900) {
                    throw 'Verify timeout must be an integer from 0 to 900.'
                }
                $script:VerifyTimeoutSeconds = $parsed
            }
        }

        if (-not $script:BoundParameters.ContainsKey('ReportPath')) {
            Write-Host ''
            if (Confirm-Yes 'Save a CSV report of the results?' $true) {
                $script:ReportPath = Get-ReportPathInteractive
            }
        }

        Write-Header 'Confirm rotation'
        Write-Host "  Computers          : $($script:PendingNames.Count)" -ForegroundColor White
        $preview = $script:PendingNames | Select-Object -First 8
        Write-Host "  Names              : $($preview -join ', ')$(if ($script:PendingNames.Count -gt 8) { ' ...' })" -ForegroundColor White
        Write-Host "  LAPS type          : $($script:LapsType)" -ForegroundColor White
        Write-Host "  Immediate          : $($script:Immediate)" -ForegroundColor White
        Write-Host "  Domain controller  : $($script:DomainController)" -ForegroundColor White
        if ($script:Immediate) {
            Write-Host "  Verify timeout     : $($script:VerifyTimeoutSeconds) s" -ForegroundColor White
        }
        if ($script:UseCredential) {
            Write-Host "  Credential         : $($script:Credential.UserName)" -ForegroundColor White
        }
        else {
            Write-Host '  Credential         : (current logon)' -ForegroundColor White
        }
        if ($script:ReportPath) {
            Write-Host "  Report             : $($script:ReportPath)" -ForegroundColor White
        }
        Write-Host ''
        Write-Host '  This writes a past expiration time on each computer object in AD.' -ForegroundColor Yellow
        if ($script:Immediate) {
            Write-Host '  Immediate mode will also connect over WinRM and force a rotation.' -ForegroundColor Yellow
        }

        if ($WhatIfPreference) {
            Write-WarnHost 'WhatIf is set. No AD or WinRM changes will be made.'
            $script:WizardConfirmed = $true
            return
        }

        $confirm = Read-Host 'Type YES to proceed (anything else cancels)'
        if ($confirm -cne 'YES') {
            throw 'Cancelled by user.'
        }
        $script:WizardConfirmed = $true
        Write-Ok 'Confirmed. Starting rotation...'
    }

    function Invoke-LapsRotationForComputer {
        param(
            [string]$InputName,
            [string[]]$AdProperties
        )

        $displayName = ConvertTo-NormalizedComputerName $InputName
        if ([string]::IsNullOrWhiteSpace($displayName)) { $displayName = $InputName }

        $result = [ordered]@{
            ComputerName       = $displayName
            LapsType           = $null
            Status             = $null
            PreviousExpiration = $null
            CurrentExpiration  = $null
            TriggerMethod      = $null
            DomainController   = $script:DomainController
            Message            = $null
        }

        try {
            $computer = Get-ADComputerForLaps -Identity $InputName -Properties $AdProperties -AdParams $script:AdParams
            $result.ComputerName = [string]$computer.Name

            $windowsValue = if ($script:HasWindowsSchema) { Get-AdAttributeValue $computer $script:WindowsLapsAttribute } else { $null }
            $legacyValue  = if ($script:HasLegacySchema)  { Get-AdAttributeValue $computer $script:LegacyLapsAttribute }  else { $null }
            $windowsExp   = ConvertFrom-LapsFileTime $windowsValue
            $legacyExp    = ConvertFrom-LapsFileTime $legacyValue

            $resolvedType = $script:LapsType
            if ($resolvedType -eq 'Auto') {
                if ($windowsExp) { $resolvedType = 'WindowsLAPS' }
                elseif ($legacyExp) { $resolvedType = 'LegacyLAPS' }
                else {
                    throw ('No LAPS expiration time found on the AD object. LAPS may not manage this server, ' +
                           'the password may be backed up to Microsoft Entra ID instead of AD, or you lack read permission.')
                }
            }
            if ($resolvedType -eq 'WindowsLAPS' -and -not $script:HasWindowsSchema) {
                throw 'Windows LAPS schema is not present in this forest.'
            }
            if ($resolvedType -eq 'LegacyLAPS' -and -not $script:HasLegacySchema) {
                throw 'Legacy LAPS schema is not present in this forest.'
            }

            $attribute = if ($resolvedType -eq 'WindowsLAPS') { $script:WindowsLapsAttribute } else { $script:LegacyLapsAttribute }
            $result.LapsType           = $resolvedType
            $result.PreviousExpiration = if ($resolvedType -eq 'WindowsLAPS') { $windowsExp } else { $legacyExp }

            $action = "Rotate $resolvedType password (expire on $($script:DomainController))"
            if (-not (Test-ShouldRotateComputer -Target $computer.Name -Action $action)) {
                $result.Status  = 'Skipped'
                $result.Message = 'Not confirmed / WhatIf.'
                return [pscustomobject]$result
            }

            # A few minutes in the past absorbs small clock skew between the DC and the server.
            $expiredFileTime = [int64](Get-Date).AddMinutes(-5).ToFileTimeUtc()
            Set-ADComputer @script:AdParams -Identity $computer.DistinguishedName -Replace @{ $attribute = $expiredFileTime }

            $result.CurrentExpiration = [datetime]::FromFileTimeUtc($expiredFileTime).ToLocalTime()
            $result.Status  = 'Scheduled'
            $result.Message = 'Password marked as expired in AD. It rotates at the next LAPS processing cycle.'

            if (-not $script:Immediate) {
                return [pscustomobject]$result
            }

            $triggerStart = Get-Date
            try {
                $trigger = Invoke-RemoteLapsTrigger -Computer $computer -CredentialObject $script:Credential
            }
            catch {
                $result.Status  = 'TriggerFailed'
                $detail = ($_.Exception.Message -replace '\s+', ' ').Trim()
                $result.Message = "Password expired in AD; Windows LAPS will still rotate at the next cycle (typically within an hour). Immediate trigger failed: $detail"
                Write-WarnHost "Could not reach $($computer.Name) over WinRM/WMI. AD expiration is already set."
                Write-WarnHost 'If this host is on another subnet, allow WinRM 5985/5986 (Domain profile) or run Reset-LapsPassword locally on the server.'
                return [pscustomobject]$result
            }

            $result.TriggerMethod = $trigger.Method
            if ($trigger.Detail) { Write-Verbose "[$($computer.Name)] $($trigger.Detail)" }

            $result.Status  = 'Triggered'
            $result.Message = 'Rotation triggered on the server.'

            if ($script:VerifyTimeoutSeconds -gt 0) {
                $deadline = $triggerStart.AddSeconds($script:VerifyTimeoutSeconds)
                while ((Get-Date) -lt $deadline) {
                    Start-Sleep -Seconds 3
                    $current = Get-ADComputer @script:AdParams -Identity $computer.DistinguishedName -Properties $attribute
                    $currentExpiration = ConvertFrom-LapsFileTime (Get-AdAttributeValue $current $attribute)
                    if ($currentExpiration -and $currentExpiration -gt $triggerStart) {
                        $result.CurrentExpiration = $currentExpiration
                        $result.Status  = 'Rotated'
                        $result.Message = 'New password confirmed in AD.'
                        break
                    }
                }
                if ($result.Status -ne 'Rotated') {
                    $result.Status  = 'VerifyTimeout'
                    $result.Message = "Triggered, but $($script:DomainController) did not show the new expiration within $($script:VerifyTimeoutSeconds) s " +
                                      '(the server may have written to another DC; check again after replication).'
                }
            }
        }
        catch {
            $result.Status  = 'Failed'
            $result.Message = $_.Exception.Message
        }

        return [pscustomobject]$result
    }
}

process {
    foreach ($inputName in @($ComputerName)) {
        Add-PendingComputerName $inputName
    }
}

end {
    $script:Credential           = $Credential
    $script:LapsType             = $LapsType
    $script:Immediate            = [bool]$Immediate
    $script:DomainController     = $DomainController
    $script:VerifyTimeoutSeconds = $VerifyTimeoutSeconds
    $script:ReportPath           = $ReportPath
    $script:UseCredential        = Test-HasUsableCredential $script:Credential

    $runWizard = [bool]$Interactive -or ($script:PendingNames.Count -eq 0 -and (Test-IsInteractiveHost))
    if ($script:PendingNames.Count -eq 0 -and -not $runWizard) {
        throw 'ComputerName is required when running non-interactively. Pass -ComputerName, pipe names, or run from an interactive host.'
    }

    try {
        Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false
    }
    catch {
        Write-ErrHost 'The ActiveDirectory module is not installed or could not be loaded.'
        Write-ErrHost 'Install RSAT (Remote Server Administration Tools) or run this on a domain controller.'
        Write-Host '  Windows 10/11 : Settings > Optional Features > RSAT: Active Directory Domain Services' -ForegroundColor DarkYellow
        Write-Host '  Server        : Add-WindowsFeature RSAT-AD-PowerShell' -ForegroundColor DarkYellow
        throw
    }

    if ($runWizard) {
        Invoke-InteractiveWizard
    }
    else {
        $script:AdParams = @{ }
        if ($script:UseCredential) { $script:AdParams.Credential = $script:Credential }
        $script:DomainController = Resolve-WritableDomainController -Preferred $script:DomainController -AdParams $script:AdParams
        $script:AdParams = @{ Server = $script:DomainController }
        if ($script:UseCredential) { $script:AdParams.Credential = $script:Credential }
        Set-DomainContext
        Write-Verbose "Using domain controller: $($script:DomainController)"

        $schemaNC = (Get-ADRootDSE @script:AdParams).schemaNamingContext
        $script:HasWindowsSchema = Test-SchemaAttribute -Name $script:WindowsLapsAttribute -SchemaNC $schemaNC -AdParams $script:AdParams
        $script:HasLegacySchema  = Test-SchemaAttribute -Name $script:LegacyLapsAttribute  -SchemaNC $schemaNC -AdParams $script:AdParams
        if (-not $script:HasWindowsSchema -and -not $script:HasLegacySchema) {
            throw 'Neither Windows LAPS nor Legacy LAPS schema attributes exist in this forest.'
        }
    }

    if ($script:PendingNames.Count -eq 0) {
        throw 'No computer names to process.'
    }

    if ($script:LapsType -eq 'WindowsLAPS' -and -not $script:HasWindowsSchema) {
        throw 'Windows LAPS schema is not present in this forest.'
    }
    if ($script:LapsType -eq 'LegacyLAPS' -and -not $script:HasLegacySchema) {
        throw 'Legacy LAPS schema is not present in this forest.'
    }

    $adProperties = @('DNSHostName', 'DistinguishedName', 'IPv4Address')
    if ($script:HasWindowsSchema) { $adProperties += $script:WindowsLapsAttribute }
    if ($script:HasLegacySchema)  { $adProperties += $script:LegacyLapsAttribute }

    $total = $script:PendingNames.Count
    $index = 0
    Write-Host ''
    Write-Host ('  {0,-18} {1,-12} {2,-14} {3,-16} {4}' -f 'Computer', 'LAPS', 'Status', 'Expiration', 'Message') -ForegroundColor DarkCyan
    Write-Host ('  {0,-18} {1,-12} {2,-14} {3,-16} {4}' -f '--------', '----', '------', '----------', '-------') -ForegroundColor DarkCyan

    foreach ($name in $script:PendingNames) {
        $index++
        Write-Progress -Activity 'LAPS password rotation' -Status $name -PercentComplete ([int](($index - 1) / $total * 100))
        $record = Invoke-LapsRotationForComputer -InputName $name -AdProperties $adProperties
        $script:Results.Add($record)
        Write-StatusLine $record
        $record
    }
    Write-Progress -Activity 'LAPS password rotation' -Completed

    if ($script:ReportPath -and $script:Results.Count -gt 0) {
        $reportDir = Split-Path -Parent $script:ReportPath
        if (-not [string]::IsNullOrWhiteSpace($reportDir) -and -not (Test-Path -LiteralPath $reportDir)) {
            New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
        }
        $script:Results | Export-Csv -Path $script:ReportPath -NoTypeInformation -Encoding UTF8
        Write-Ok "Report written to $($script:ReportPath)"
    }

    $counts = $script:Results | Group-Object Status | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }
    Write-Host ''
    Write-Info ("Done. {0} computer(s): {1}" -f $script:Results.Count, ($counts -join ', '))
}
