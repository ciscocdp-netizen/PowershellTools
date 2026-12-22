#Requires -Version 5.1
<#
.SYNOPSIS
    Adds one or more email addresses to the SAML signing certificate
    "Notification Email Addresses" of SAML Enterprise Apps in Entra ID.

.DESCRIPTION
    Targets service principals (Enterprise Apps) that meet ALL of these conditions
    by default:
      - preferredSingleSignOnMode = 'saml'
      - accountEnabled = true ("Enabled for users to sign in?" = Yes)
      - At least one currently valid SAML signing certificate
        (keyCredential usage 'Sign', type 'AsymmetricX509Cert', start <= now < end)

    For each selected app, the supplied address(es) are appended to
    notificationEmailAddresses. Existing addresses are preserved and duplicates
    (case-insensitive) are skipped. A CSV report of every SAML app evaluated
    is written at the end.

    Interactive mode (default when -EmailAddress is omitted, or with -Interactive):
      - Prompts for emails, tenant, connection, app selection, and confirm/WhatIf
      - Numbered table, name filter, range selection, or Out-GridView
      - Preview of PATCH payloads before any write
      - Action menu after discovery (preview, select, apply, export, re-discover)

    Debug mode (-Debug, -TraceGraph, or -TranscriptPath):
      - Timestamped debug log file plus optional PowerShell transcript
      - Graph method/URI/status/duration and client-request-id on every call
      - Per-app evaluation (certs, skip reasons, payload)
      - Stage timings and a call summary at the end

    Supports -WhatIf and -Confirm. Compatible with Windows PowerShell 5.1.

.PARAMETER EmailAddress
    One or more email addresses to add. Prompted in interactive mode if omitted.

.PARAMETER TenantId
    Optional tenant ID or domain to connect to. Prompted in interactive mode.

.PARAMETER ReportPath
    Path to the CSV report. Defaults to the current folder with a timestamp.

.PARAMETER SkipConnect
    Use the existing Connect-MgGraph session instead of connecting.

.PARAMETER Interactive
    Force the wizard and post-discovery action menu even when parameters
    are already supplied.

.PARAMETER NonInteractive
    Never prompt. Requires -EmailAddress. Fails if a Graph session is missing
    and -SkipConnect is not used with an existing connection.

.PARAMETER TranscriptPath
    Start-Transcript path. When omitted under -Debug, a timestamped transcript
    is written next to the debug log.

.PARAMETER DebugLogPath
    Path for the structured debug log. Defaults to the current folder with a
    timestamp when debug is enabled.

.PARAMETER TraceGraph
    Log every Graph request (method, URI, body, status, duration, request id).
    Implied by -Debug.

.PARAMETER PauseOnError
    In interactive sessions, pause after each failed update so the error can
    be inspected.

.PARAMETER IncludeDisabled
    Evaluate and allow selection of apps where accountEnabled is false.

.PARAMETER IncludeNoValidCert
    Evaluate and allow selection of apps that have no currently valid SAML
    signing certificate.

.EXAMPLE
    .\Add-SamlNotificationEmail.ps1
    Interactive wizard: collect emails, connect, discover, preview, apply.

.EXAMPLE
    .\Add-SamlNotificationEmail.ps1 -EmailAddress 'iam-alerts@contoso.com' -WhatIf
    Non-wizard run that reports what would change without writing.

.EXAMPLE
    .\Add-SamlNotificationEmail.ps1 -EmailAddress 'iam-alerts@contoso.com','secops@contoso.com' -TenantId 'contoso.onmicrosoft.com'

.EXAMPLE
    .\Add-SamlNotificationEmail.ps1 -Interactive -Debug -TraceGraph
    Full wizard with Graph tracing, debug log, and transcript.

.EXAMPLE
    .\Add-SamlNotificationEmail.ps1 -EmailAddress 'iam-alerts@contoso.com' -SkipConnect -NonInteractive
    Automation: reuse the current Graph session, no prompts.

.NOTES
    Requires: Microsoft.Graph.Authentication module (v2.x recommended)
      Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Permissions: Application.ReadWrite.All (delegated) plus an Entra role of
      Cloud Application Administrator or Application Administrator.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$EmailAddress,

    [string]$TenantId,

    [string]$ReportPath,

    [switch]$SkipConnect,

    [switch]$Interactive,

    [switch]$NonInteractive,

    [string]$TranscriptPath,

    [string]$DebugLogPath,

    [switch]$TraceGraph,

    [switch]$PauseOnError,

    [switch]$IncludeDisabled,

    [switch]$IncludeNoValidCert
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($Interactive -and $NonInteractive) {
    throw 'Specify either -Interactive or -NonInteractive, not both.'
}

#region Script state

$script:RunStart         = [datetime]::UtcNow
$script:Stopwatch        = [System.Diagnostics.Stopwatch]::StartNew()
$script:DebugEnabled     = $false
$script:TraceGraph       = $false
$script:TranscriptActive = $false
$script:DebugLogPath     = $null
$script:DebugStream      = $null
$script:IsInteractive    = $false
$script:BulkConfirmed    = $false
$script:GraphCalls       = New-Object System.Collections.Generic.List[object]
$script:Stats            = [ordered]@{
    GraphCalls    = 0
    GraphRetries  = 0
    GraphFailures = 0
    AppsFound     = 0
    Eligible      = 0
    Updated       = 0
    Failed        = 0
    Skipped       = 0
    NoChange      = 0
    CertsHydrated = 0
}

#endregion

#region Console + debug

function Test-IsInteractiveHost {
    if ($NonInteractive) { return $false }
    try {
        return [Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost'
    }
    catch {
        return $false
    }
}

function Get-ElapsedStamp {
    $ts = $script:Stopwatch.Elapsed
    return ('{0:00}:{1:00}.{2:000}' -f [int]$ts.TotalMinutes, $ts.Seconds, $ts.Milliseconds)
}

function Write-LogLine {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::Gray,
        [switch]$NoNewline
    )
    if ($NoNewline) {
        Write-Host $Message -ForegroundColor $Color -NoNewline
    }
    else {
        Write-Host $Message -ForegroundColor $Color
    }
}

function Get-CountOf {
    param($Value)
    if ($null -eq $Value) { return 0 }
    # Do not use @($Value) here. PowerShell's array binder throws
    # "Argument types do not match" for List[object] (PSToObjectArrayBinder).
    if ($Value -is [string]) { return 1 }
    if ($Value -is [System.Collections.ICollection]) { return [int]$Value.Count }
    $n = 0
    foreach ($item in $Value) { $n++ }
    return $n
}

function Get-GraphProperty {
    param($Object, [string[]]$Name)
    if ($null -eq $Object) { return $null }
    foreach ($n in $Name) {
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($k in $Object.Keys) {
                if ([string]$k -ieq $n) { return $Object[$k] }
            }
        }
        foreach ($p in $Object.PSObject.Properties) {
            if ($p.Name -ieq $n) { return $p.Value }
        }
    }
    return $null
}

function Get-EnumerableItems {
    param($Value)
    $items = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Value) { return $items }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary]) {
        $items.Add($Value)
        return $items
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) { $items.Add($item) }
        return $items
    }
    $items.Add($Value)
    return $items
}

function Get-TruncatedText {
    param($Value, [int]$MaxLength)
    $text = [string]$Value
    if ($MaxLength -lt 1 -or $text.Length -le $MaxLength) { return $text }
    if ($MaxLength -le 3) { return $text.Substring(0, $MaxLength) }
    return $text.Substring(0, $MaxLength - 3) + '...'
}

function Write-ColoredLine {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [ConsoleColor]$Color = [ConsoleColor]::Gray
    )
    Write-Host $Text -ForegroundColor $Color
}

function Write-Banner {
    param([string]$Text = 'Add SAML Notification Email')
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ("  {0}" -f $Text) -ForegroundColor Cyan
    Write-Host ("  {0}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray
    Write-Host $line -ForegroundColor DarkCyan
}

function Write-Section {
    param([string]$Text)
    $line = '-' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ("  {0}" -f $Text) -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
}

function Write-Step {
    param([string]$Text)
    Write-Host ("  [>] {0}" -f $Text) -ForegroundColor Yellow
}

function Write-Ok {
    param([string]$Text)
    Write-Host ("  [OK] {0}" -f $Text) -ForegroundColor Green
}

function Write-Info {
    param([string]$Text)
    Write-Host ("  [i] {0}" -f $Text) -ForegroundColor Cyan
}

function Write-WarnLine {
    param([string]$Text)
    Write-Host ("  [!] {0}" -f $Text) -ForegroundColor DarkYellow
}

function Write-ErrLine {
    param([string]$Text)
    Write-Host ("  [X] {0}" -f $Text) -ForegroundColor Red
}

function Write-Dbg {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Category = 'DEBUG'
    )
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
    $line  = '[{0}] [{1}] [+{2}] {3}' -f $stamp, $Category, (Get-ElapsedStamp), $Message

    if ($script:DebugStream) {
        try {
            $script:DebugStream.WriteLine($line)
            $script:DebugStream.Flush()
        }
        catch { }
    }

    if ($script:DebugEnabled) {
        Write-Host ("  {0}" -f $line) -ForegroundColor DarkGray
    }
    else {
        Write-Debug $line
    }
}

function Initialize-DebugSession {
    $script:DebugEnabled = ($DebugPreference -eq 'Continue') -or $TraceGraph.IsPresent
    $script:TraceGraph   = $TraceGraph.IsPresent -or $script:DebugEnabled
    $script:IsInteractive = Test-IsInteractiveHost

    if ($Interactive) { $script:IsInteractive = $true }

    $wantLog = $script:DebugEnabled -or -not [string]::IsNullOrWhiteSpace($DebugLogPath) -or -not [string]::IsNullOrWhiteSpace($TranscriptPath)
    if (-not $wantLog) { return }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $here  = (Get-Location).Path

    if ([string]::IsNullOrWhiteSpace($script:DebugLogPath) -and [string]::IsNullOrWhiteSpace($DebugLogPath)) {
        $script:DebugLogPath = Join-Path -Path $here -ChildPath ('SamlNotificationEmail_debug_{0}.log' -f $stamp)
    }
    elseif (-not [string]::IsNullOrWhiteSpace($DebugLogPath)) {
        $script:DebugLogPath = $DebugLogPath
    }

    try {
        $dir = Split-Path -Parent $script:DebugLogPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        $script:DebugStream = New-Object System.IO.StreamWriter($script:DebugLogPath, $true, [Text.Encoding]::UTF8)
        $script:DebugStream.AutoFlush = $true
    }
    catch {
        Write-Warning ("Could not open debug log '{0}': {1}" -f $script:DebugLogPath, $_.Exception.Message)
        $script:DebugStream = $null
    }

    $txPath = $TranscriptPath
    if ([string]::IsNullOrWhiteSpace($txPath) -and $script:DebugEnabled) {
        $txPath = Join-Path -Path $here -ChildPath ('SamlNotificationEmail_transcript_{0}.log' -f $stamp)
    }
    if (-not [string]::IsNullOrWhiteSpace($txPath)) {
        try {
            Start-Transcript -Path $txPath -Append -ErrorAction Stop | Out-Null
            $script:TranscriptActive = $true
            Write-Info ("Transcript: {0}" -f $txPath)
        }
        catch {
            Write-Warning ("Could not start transcript: {0}" -f $_.Exception.Message)
        }
    }

    Write-Dbg "Debug session started. Host=$($Host.Name); PS=$($PSVersionTable.PSVersion); Interactive=$($script:IsInteractive)"
    Write-Dbg ("Bound parameters: {0}" -f (($PSBoundParameters.Keys | Sort-Object) -join ', '))
    Write-Dbg ("WhatIf={0}; Confirm={1}; IncludeDisabled={2}; IncludeNoValidCert={3}" -f $WhatIfPreference, $ConfirmPreference, $IncludeDisabled, $IncludeNoValidCert)
}

function Close-DebugSession {
    Write-Dbg 'Debug session closing.'
    if ($script:DebugStream) {
        try { $script:DebugStream.Flush(); $script:DebugStream.Dispose() } catch { }
        $script:DebugStream = $null
    }
    if ($script:TranscriptActive) {
        try { Stop-Transcript | Out-Null } catch { }
        $script:TranscriptActive = $false
    }
}

function Confirm-Yes {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [bool]$DefaultYes = $true
    )
    if (-not $script:IsInteractive) { return $DefaultYes }
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    $answer = Read-Host ("  {0} [{1}]" -f $Prompt, $hint)
    if ([string]::IsNullOrWhiteSpace($answer)) { return $DefaultYes }
    return [bool]($answer -match '^(?i:y(es)?)$')
}

function Wait-ForEnter {
    param([string]$Prompt = 'Press Enter to continue')
    if (-not $script:IsInteractive) { return }
    Write-Host ''
    [void](Read-Host ("  {0}" -f $Prompt))
}

function Read-Choice {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [Parameter(Mandatory = $true)][string[]]$Valid,
        [string]$Default
    )
    while ($true) {
        $hint = if ($Default) { " [$Default]" } else { '' }
        $raw  = Read-Host ("  {0}{1}" -f $Prompt, $hint)
        if ([string]::IsNullOrWhiteSpace($raw) -and $Default) { return $Default }
        foreach ($v in $Valid) {
            if ($raw -ieq $v) { return $v }
        }
        Write-WarnLine ("Please enter one of: {0}" -f ($Valid -join ', '))
    }
}

#endregion

#region Graph helpers

function Get-GraphErrorDetail {
    param($ErrorRecord)

    $parts = New-Object System.Collections.Generic.List[string]
    if ($ErrorRecord -and $ErrorRecord.Exception -and $ErrorRecord.Exception.Message) {
        [void]$parts.Add($ErrorRecord.Exception.Message)
    }

    $detailText = $null
    try { $detailText = $ErrorRecord.ErrorDetails.Message } catch { }

    $status = $null
    $retryAfter = $null
    $response = $null
    try { $response = $ErrorRecord.Exception.Response } catch { }

    if ($response) {
        try { $status = [int]$response.StatusCode } catch { }
        try {
            if ($response.Headers -and $response.Headers.RetryAfter -and $response.Headers.RetryAfter.Delta) {
                $retryAfter = [int]$response.Headers.RetryAfter.Delta.TotalSeconds
            }
        }
        catch { }
        try {
            if ($response.Headers -and $response.Headers['Retry-After']) {
                $retryAfter = [int]([string]$response.Headers['Retry-After'])
            }
        }
        catch { }
    }

    if ($detailText) {
        [void]$parts.Add($detailText)
        try {
            $json = $detailText | ConvertFrom-Json
            $err  = $json.error
            if ($err) {
                if ($err.code)    { [void]$parts.Add("code=$($err.code)") }
                if ($err.message) { [void]$parts.Add("message=$($err.message)") }
                $inner = $err.innerError
                if ($inner) {
                    $rid = $inner.'request-id'
                    if (-not $rid) { $rid = $inner.requestId }
                    if ($rid) { [void]$parts.Add("request-id=$rid") }
                    if ($inner.date) { [void]$parts.Add("date=$($inner.date)") }
                }
            }
        }
        catch { }
    }

    $unique = New-Object System.Collections.Generic.List[string]
    foreach ($p in $parts) {
        $t = ("$p" -replace '\s+', ' ').Trim()
        if (-not $t) { continue }
        $exists = $false
        foreach ($u in $unique) { if ($u -ieq $t) { $exists = $true; break } }
        if (-not $exists) { [void]$unique.Add($t) }
    }

    return [pscustomobject]@{
        Text       = ($unique -join ' | ')
        Status     = $status
        RetryAfter = $retryAfter
    }
}

function Invoke-GraphWithRetry {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory = $true)][string]$Uri,
        $Body,
        [hashtable]$Headers,
        [int]$MaxAttempts = 6
    )

    $attempt = 0
    $requestId = [guid]::NewGuid().ToString()
    $mergedHeaders = @{}
    if ($Headers) {
        foreach ($k in $Headers.Keys) { $mergedHeaders[$k] = $Headers[$k] }
    }
    $mergedHeaders['client-request-id'] = $requestId

    $bodyPreview = $null
    if ($null -ne $Body) {
        try { $bodyPreview = ($Body | ConvertTo-Json -Depth 10 -Compress) } catch { $bodyPreview = '<unserializable>' }
    }

    while ($true) {
        $attempt++
        $script:Stats.GraphCalls++
        $callWatch = [System.Diagnostics.Stopwatch]::StartNew()
        if ($script:TraceGraph) {
            Write-Dbg ("Graph {0} {1} (attempt {2}/{3}; client-request-id={4})" -f $Method, $Uri, $attempt, $MaxAttempts, $requestId) 'GRAPH'
            if ($bodyPreview) { Write-Dbg ("Graph body: {0}" -f $bodyPreview) 'GRAPH' }
        }

        try {
            $params = @{ Method = $Method; Uri = $Uri; ErrorAction = 'Stop' }
            if ($mergedHeaders.Count -gt 0) { $params.Headers = $mergedHeaders }
            if ($null -ne $Body) {
                $params.Body        = $bodyPreview
                $params.ContentType = 'application/json'
            }
            $result = Invoke-MgGraphRequest @params
            $callWatch.Stop()
            $entry = [pscustomobject]@{
                Utc            = [datetime]::UtcNow
                Method         = $Method
                Uri            = $Uri
                Attempt        = $attempt
                Status         = 200
                DurationMs     = [int]$callWatch.Elapsed.TotalMilliseconds
                ClientRequestId = $requestId
                Error          = ''
            }
            $script:GraphCalls.Add($entry)
            if ($script:TraceGraph) {
                $countHint = ''
                try {
                    if ($result.value) { $countHint = " valueCount=$(@($result.value).Count)" }
                }
                catch { }
                Write-Dbg ("Graph OK in {0} ms{1}" -f $entry.DurationMs, $countHint) 'GRAPH'
            }
            return $result
        }
        catch {
            $callWatch.Stop()
            $info = Get-GraphErrorDetail $_
            $status = $info.Status
            $retryAfter = $info.RetryAfter
            $script:Stats.GraphFailures++

            $entry = [pscustomobject]@{
                Utc             = [datetime]::UtcNow
                Method          = $Method
                Uri             = $Uri
                Attempt         = $attempt
                Status          = $status
                DurationMs      = [int]$callWatch.Elapsed.TotalMilliseconds
                ClientRequestId = $requestId
                Error           = $info.Text
            }
            $script:GraphCalls.Add($entry)
            Write-Dbg ("Graph FAIL status={0} in {1} ms: {2}" -f $status, $entry.DurationMs, $info.Text) 'GRAPH'

            $isTransient = ($null -eq $status) -or ($status -eq 429) -or ($status -ge 500)
            if (-not $isTransient -or $attempt -ge $MaxAttempts) { throw }

            $script:Stats.GraphRetries++
            if (-not $retryAfter -or $retryAfter -lt 1) {
                $retryAfter = [int][Math]::Min(60, [Math]::Pow(2, $attempt))
            }
            Write-WarnLine ("Transient Graph error (status {0}). Retry {1}/{2} in {3}s...  id={4}" -f $status, $attempt, $MaxAttempts, $retryAfter, $requestId)
            Write-Dbg ("Sleeping {0}s before retry" -f $retryAfter) 'GRAPH'
            Start-Sleep -Seconds $retryAfter
        }
    }
}

function Get-GraphAllPages {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers
    )

    $results = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    $pageNum = 0
    while ($next) {
        $pageNum++
        Write-Dbg ("Fetching page {0}: {1}" -f $pageNum, $next) 'PAGE'
        $page = Invoke-GraphWithRetry -Uri $next -Headers $Headers
        $pageCount = 0
        if ($page.value) {
            foreach ($item in $page.value) {
                $results.Add($item)
                $pageCount++
            }
        }
        Write-Dbg ("Page {0} returned {1} item(s); running total {2}" -f $pageNum, $pageCount, $results.Count) 'PAGE'
        $next = $page.'@odata.nextLink'
    }
    Write-Dbg ("Pagination complete: {0} page(s), {1} item(s)" -f $pageNum, $results.Count) 'PAGE'
    return $results
}

function ConvertTo-UtcDateTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        }
        return $Value.ToUniversalTime()
    }
    $styles = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    try {
        return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles)
    }
    catch {
        Write-Dbg ("Date parse failed for '$Value': $($_.Exception.Message)")
        return $null
    }
}

function Test-IsSamlSigningCertType {
    param($Type)
    $t = [string]$Type
    return ($t -ieq 'AsymmetricX509Cert' -or $t -ieq 'X509CertAndPassword')
}

function Get-SamlSigningCertInventory {
    param($KeyCredentials, [datetime]$NowUtc)

    $valid   = New-Object System.Collections.Generic.List[object]
    $expired = New-Object System.Collections.Generic.List[object]
    $future  = New-Object System.Collections.Generic.List[object]
    $other   = 0
    $index   = 0
    foreach ($kc in (Get-EnumerableItems $KeyCredentials)) {
        $index++
        if ($null -eq $kc) { continue }
        $usage = [string](Get-GraphProperty $kc @('usage', 'Usage'))
        $type  = [string](Get-GraphProperty $kc @('type', 'Type'))
        $start = ConvertTo-UtcDateTime (Get-GraphProperty $kc @('startDateTime', 'StartDateTime'))
        $end   = ConvertTo-UtcDateTime (Get-GraphProperty $kc @('endDateTime', 'EndDateTime'))
        $keyId = [string](Get-GraphProperty $kc @('keyId', 'KeyId'))

        $isSign = ($usage -ieq 'Sign') -and (Test-IsSamlSigningCertType $type)
        if (-not $isSign) {
            $other++
            Write-Dbg ("  cert[$index] keyId=$keyId SKIP: not a SAML signing cert (usage=$usage type=$type)")
            continue
        }

        $item = [pscustomobject]@{ KeyId = $keyId; Start = $start; End = $end }
        if ($null -eq $end -or $end -le $NowUtc) {
            Write-Dbg ("  cert[$index] keyId=$keyId EXPIRED end=$end")
            $expired.Add($item)
        }
        elseif ($null -ne $start -and $start -gt $NowUtc) {
            Write-Dbg ("  cert[$index] keyId=$keyId FUTURE start=$start")
            $future.Add($item)
        }
        else {
            Write-Dbg ("  cert[$index] keyId=$keyId VALID $start -> $end")
            $valid.Add($item)
        }
    }

    return [pscustomobject]@{
        Valid   = $valid
        Expired = $expired
        Future  = $future
        Other   = $other
        Total   = $index
    }
}

function Get-ValidSamlSigningCerts {
    param($KeyCredentials, [datetime]$NowUtc)
    $inv = Get-SamlSigningCertInventory -KeyCredentials $KeyCredentials -NowUtc $NowUtc
    return $inv.Valid
}

function Get-ServicePrincipalKeyCredentials {
    param($ServicePrincipal)

    $creds = Get-GraphProperty $ServicePrincipal @('keyCredentials', 'KeyCredentials')
    if ((Get-CountOf $creds) -gt 0) { return $creds }

    $id = [string](Get-GraphProperty $ServicePrincipal @('id', 'Id'))
    if ([string]::IsNullOrWhiteSpace($id)) { return $creds }

    Write-Dbg ("List payload had no keyCredentials; GET servicePrincipals/$id")
    try {
        $detail = Invoke-GraphWithRetry -Uri ("https://graph.microsoft.com/v1.0/servicePrincipals/{0}?`$select=id,keyCredentials" -f $id)
        $creds = Get-GraphProperty $detail @('keyCredentials', 'KeyCredentials')
        if ((Get-CountOf $creds) -gt 0) { $script:Stats.CertsHydrated++ }
    }
    catch {
        $info = Get-GraphErrorDetail $_
        Write-Dbg ("GET keyCredentials failed for $id : $($info.Text)")
    }
    return $creds
}

function Test-EmailAddressValue {
    param([string]$Candidate)
    $trimmed = "$Candidate".Trim()
    if (-not $trimmed) { return $null }
    try {
        $parsed = New-Object System.Net.Mail.MailAddress($trimmed)
        if ($parsed.Address -ne $trimmed) { throw 'mismatch' }
        return $trimmed
    }
    catch {
        throw "Invalid email address: '$trimmed'"
    }
}

function ConvertTo-NormalizedEmailList {
    param([string[]]$InputAddresses)

    $normalized = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($InputAddresses)) {
        foreach ($piece in ("$e" -split '[;,\s]+')) {
            if (-not "$piece".Trim()) { continue }
            $candidate = Test-EmailAddressValue $piece
            $exists = $false
            foreach ($n in $normalized) { if ($n -ieq $candidate) { $exists = $true; break } }
            if (-not $exists) { $normalized.Add($candidate) }
        }
    }
    if ($normalized.Count -eq 0) { throw 'No valid email addresses were supplied.' }
    return $normalized.ToArray()
}

#endregion

#region Interactive input

function Read-EmailAddressesInteractive {
    param([string[]]$Existing)

    if ($Existing -and $Existing.Count -gt 0) {
        Write-Info ("Current emails: {0}" -f ($Existing -join ', '))
        if (Confirm-Yes 'Keep these email address(es)?' $true) {
            return @(ConvertTo-NormalizedEmailList $Existing)
        }
    }

    Write-Host ''
    Write-Host '  Enter email address(es) to add to SAML certificate expiry notifications.' -ForegroundColor White
    Write-Host '  One per line, or comma/semicolon separated. Blank line when done.' -ForegroundColor DarkGray
    $collected = New-Object System.Collections.Generic.List[string]
    while ($true) {
        $line = Read-Host '  Email'
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($collected.Count -gt 0) { break }
            Write-WarnLine 'At least one email address is required.'
            continue
        }
        try {
            $parsed = @(ConvertTo-NormalizedEmailList @($line))
            foreach ($p in $parsed) {
                $exists = $false
                foreach ($c in $collected) { if ($c -ieq $p) { $exists = $true; break } }
                if (-not $exists) {
                    $collected.Add($p)
                    Write-Ok $p
                }
            }
        }
        catch {
            Write-ErrLine $_.Exception.Message
        }
    }
    return $collected.ToArray()
}

function Read-TenantInteractive {
    param([string]$Existing)
    Write-Host ''
    $hint = if ($Existing) { $Existing } else { 'Enter = default of current account' }
    $raw  = Read-Host ("  Tenant ID or domain [$hint]")
    if ([string]::IsNullOrWhiteSpace($raw)) { return $Existing }
    return $raw.Trim()
}

function Read-ReportPathInteractive {
    param([string]$DefaultPath)

    Write-Host ''
    Write-Info ("Default report path: {0}" -f $DefaultPath)
    if (Confirm-Yes 'Use this report path?' $true) { return $DefaultPath }

    $picked = $null
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.SaveFileDialog
        $dlg.Title            = 'Save SAML notification email report'
        $dlg.Filter           = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
        $dlg.DefaultExt       = 'csv'
        $dlg.FileName         = Split-Path -Leaf $DefaultPath
        $dlg.InitialDirectory = Split-Path -Parent $DefaultPath
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $picked = $dlg.FileName
        }
    }
    catch {
        Write-Dbg "SaveFileDialog unavailable: $($_.Exception.Message)"
    }

    if ([string]::IsNullOrWhiteSpace($picked)) {
        $typed = Read-Host '  Enter report file path'
        if (-not [string]::IsNullOrWhiteSpace($typed)) { $picked = $typed.Trim() }
    }
    if ([string]::IsNullOrWhiteSpace($picked)) { return $DefaultPath }
    return $picked
}

function Install-GraphAuthModuleInteractive {
    Write-Section 'Microsoft.Graph.Authentication'
    Write-ErrLine 'The Microsoft.Graph.Authentication module is not installed.'
    Write-Info 'Install with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    if (-not $script:IsInteractive) {
        throw 'Microsoft.Graph.Authentication module is required.'
    }
    if (-not (Confirm-Yes 'Install Microsoft.Graph.Authentication for CurrentUser now?' $true)) {
        throw 'Microsoft.Graph.Authentication module is required.'
    }
    Write-Step 'Installing Microsoft.Graph.Authentication...'
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Write-Ok 'Module installed.'
}

function Import-GraphAuthModule {
    $mod = Get-Module -ListAvailable -Name Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $mod) {
        Install-GraphAuthModuleInteractive
        $mod = Get-Module -ListAvailable -Name Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1
    }
    Write-Dbg ("Using Microsoft.Graph.Authentication {0} from {1}" -f $mod.Version, $mod.ModuleBase)
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Write-Ok ("Microsoft.Graph.Authentication {0}" -f $mod.Version)
}

function Show-GraphContext {
    param($Context)
    if (-not $Context) {
        Write-WarnLine 'No Graph context.'
        return
    }
    Write-Info ("Tenant     : {0}" -f $Context.TenantId)
    Write-Info ("Account    : {0}" -f $Context.Account)
    Write-Info ("App        : {0}" -f $Context.ClientId)
    Write-Info ("Auth       : {0}" -f $Context.AuthType)
    $scopes = @($Context.Scopes)
    if ($scopes.Count -gt 0) {
        Write-Info ("Scopes     : {0}" -f ($scopes -join ', '))
        Write-Dbg ("All scopes: {0}" -f ($scopes -join ' | '))
        $needed = 'Application.ReadWrite.All'
        $has = $false
        foreach ($s in $scopes) { if ($s -ieq $needed -or $s -ieq 'Application.Read.All') { $has = $true } }
        if (-not $has) {
            Write-WarnLine "Connected scopes do not include $needed. PATCH may fail with 403."
        }
    }
}

function Connect-SamlGraph {
    param(
        [string]$Tenant,
        [switch]$Skip
    )

    Write-Section 'Microsoft Graph connection'
    if ($Skip) {
        Write-Step 'Skipping Connect-MgGraph (-SkipConnect). Using existing session.'
    }
    else {
        if ($script:IsInteractive -and -not $Tenant) {
            $Tenant = Read-TenantInteractive $Tenant
        }
        $connectParams = @{ Scopes = @('Application.ReadWrite.All') }
        if ($Tenant) { $connectParams.TenantId = $Tenant }
        Write-Step ("Connecting to Microsoft Graph{0}..." -f $(if ($Tenant) { " (tenant $Tenant)" } else { '' }))
        Write-Dbg ("Connect-MgGraph scopes={0} tenant={1}" -f ($connectParams.Scopes -join ','), $Tenant)
        Connect-MgGraph @connectParams | Out-Null
    }

    $context = Get-MgContext
    if (-not $context) {
        throw 'Not connected to Microsoft Graph. Run Connect-MgGraph or omit -SkipConnect.'
    }
    Write-Ok ("Connected to tenant {0} as {1}" -f $context.TenantId, $context.Account)
    Show-GraphContext $context
    Write-Dbg ("Context: TenantId={0}; Account={1}; ClientId={2}; AuthType={3}; AppName={4}" -f `
        $context.TenantId, $context.Account, $context.ClientId, $context.AuthType, $context.AppName)
    return $context
}

#endregion

#region Discovery + evaluation

function Get-SamlEnterpriseApps {
    $select  = 'id,appId,displayName,accountEnabled,servicePrincipalType,preferredSingleSignOnMode,keyCredentials,notificationEmailAddresses'
    $baseUri = 'https://graph.microsoft.com/v1.0/servicePrincipals'

    Write-Section 'Discover SAML Enterprise Apps'
    Write-Step 'Retrieving service principals (preferredSingleSignOnMode eq saml)...'
    $servicePrincipals = $null
    try {
        $filterUri = "{0}?`$filter=preferredSingleSignOnMode eq 'saml'&`$select={1}&`$top=999&`$count=true" -f $baseUri, $select
        Write-Dbg "Filter URI: $filterUri"
        $servicePrincipals = Get-GraphAllPages -Uri $filterUri -Headers @{ ConsistencyLevel = 'eventual' }
    }
    catch {
        $info = Get-GraphErrorDetail $_
        Write-WarnLine ("Server-side filter failed: {0}" -f $info.Text)
        Write-Step 'Falling back to client-side filtering of all service principals...'
        $allUri = "{0}?`$select={1}&`$top=999" -f $baseUri, $select
        $servicePrincipals = Get-GraphAllPages -Uri $allUri
    }

    $samlApps = @($servicePrincipals | Where-Object { $_.preferredSingleSignOnMode -eq 'saml' } | Sort-Object { $_.displayName })
    $script:Stats.AppsFound = $samlApps.Count
    Write-Ok ("Found {0} SAML Enterprise App(s)." -f $samlApps.Count)
    Write-Dbg ("Raw SP count from Graph={0}; SAML after filter={1}" -f (Get-CountOf $servicePrincipals), $samlApps.Count)
    return $samlApps
}

function New-SamlAppEvaluation {
    param(
        $ServicePrincipal,
        [string[]]$EmailsToAdd,
        [datetime]$NowUtc,
        [int]$Index,
        [int]$Total
    )

    $sp = $ServicePrincipal
    Write-Dbg ("Evaluate [{0}/{1}] {2}  appId={3}  id={4}  enabled={5}" -f $Index, $Total, $sp.displayName, $sp.appId, $sp.id, $sp.accountEnabled)

    $existingRaw = Get-GraphProperty $sp @('notificationEmailAddresses', 'NotificationEmailAddresses')
    $existing = New-Object System.Collections.Generic.List[string]
    foreach ($addr in (Get-EnumerableItems $existingRaw)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$addr)) { $existing.Add([string]$addr) }
    }

    $keyCreds = Get-ServicePrincipalKeyCredentials -ServicePrincipal $sp
    $certInv  = Get-SamlSigningCertInventory -KeyCredentials $keyCreds -NowUtc $NowUtc
    $validCerts = $certInv.Valid
    $nextExpiry = $null
    if ((Get-CountOf $validCerts) -gt 0) {
        $nextExpiry = ($validCerts | Sort-Object End | Select-Object -First 1).End
    }
    elseif ((Get-CountOf $certInv.Expired) -gt 0) {
        $nextExpiry = ($certInv.Expired | Sort-Object End -Descending | Select-Object -First 1).End
    }

    $toAdd = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($EmailsToAdd)) {
        if ([string]::IsNullOrWhiteSpace([string]$e)) { continue }
        $hit = $false
        foreach ($ex in $existing) { if ($ex -ieq $e) { $hit = $true; break } }
        if (-not $hit) { $toAdd.Add([string]$e) }
    }

    $eligible = [bool]$sp.accountEnabled -and ((Get-CountOf $validCerts) -gt 0)
    $skipReason = ''
    if (-not $sp.accountEnabled) {
        $skipReason = 'Disabled'
    }
    elseif ((Get-CountOf $validCerts) -eq 0 -and (Get-CountOf $certInv.Expired) -gt 0) {
        $skipReason = 'No valid SAML signing cert (expired present)'
    }
    elseif ((Get-CountOf $validCerts) -eq 0) {
        $skipReason = 'No valid SAML signing cert'
    }

    $newList = New-Object System.Collections.Generic.List[string]
    foreach ($ex in $existing) { $newList.Add([string]$ex) }
    foreach ($a in $toAdd) { $newList.Add($a) }

    $action = 'Pending'
    if ($skipReason) {
        $action = "Skipped - $skipReason"
    }
    elseif ($toAdd.Count -eq 0) {
        $action = 'No change - Already present'
    }
    else {
        $action = 'Would update'
    }

    Write-Dbg ("  existing=[{0}] validCerts={1} expired={2} nextExpiry={3} toAdd=[{4}] eligible={5} action={6}" -f `
        ($existing -join '; '), (Get-CountOf $validCerts), (Get-CountOf $certInv.Expired), $nextExpiry, ($toAdd -join '; '), $eligible, $action)

    return [pscustomobject]@{
        Index                      = [int]$Index
        DisplayName                = [string]$sp.displayName
        AppId                      = [string]$sp.appId
        ObjectId                   = [string]$sp.id
        AccountEnabled             = [bool]$sp.accountEnabled
        ValidSigningCerts          = [int](Get-CountOf $validCerts)
        ExpiredSigningCerts        = [int](Get-CountOf $certInv.Expired)
        EarliestValidCertExpiryUtc = $(if ($nextExpiry) { $nextExpiry.ToString('yyyy-MM-dd HH:mm:ss') } else { '' })
        ExistingEmails             = $existing
        EmailsToAdd                = $toAdd
        NewEmailList               = $newList
        Eligible                   = [bool]$eligible
        SkipReason                 = $skipReason
        Action                     = $action
        EmailsBefore               = ($existing -join '; ')
        EmailsAfter                = ($existing -join '; ')
        Error                      = ''
        Selected                   = $false
        ServicePrincipal           = $sp
        ValidCerts                 = $validCerts
    }
}

function Show-SamlAppTable {
    param(
        [Parameter(Mandatory = $true)]$Evaluations,
        [int]$MaxRows = 40
    )

    $total = Get-CountOf $Evaluations
    if ($total -eq 0) {
        Write-WarnLine 'No SAML apps to display.'
        return
    }

    Write-Host ''
    $header = '    {0,4}  {1,-8} {2,-6} {3,7}  {4,-19} {5,-36} {6}' -f '#', 'Status', 'On', 'Certs', 'Next expiry UTC', 'Display name', 'Current emails'
    Write-ColoredLine -Text $header -Color DarkCyan
    Write-ColoredLine -Text ('    ' + ('-' * 110)) -Color DarkCyan

    $shown = 0
    foreach ($row in $Evaluations) {
        $shown++
        if ($shown -gt $MaxRows) { break }
        try {
            $addCount = Get-CountOf $row.EmailsToAdd
            $status = 'NONE'
            [ConsoleColor]$fg = [ConsoleColor]::DarkYellow
            if ($row.Eligible) {
                if ($addCount -gt 0) {
                    $status = 'READY'
                    $fg = [ConsoleColor]::Green
                }
                else {
                    $status = 'HAS'
                    $fg = [ConsoleColor]::DarkGreen
                }
            }
            elseif (-not $row.AccountEnabled) {
                $status = 'DIS'
                $fg = [ConsoleColor]::DarkGray
            }
            elseif ([int]$row.ExpiredSigningCerts -gt 0) {
                $status = 'EXP'
            }
            $on     = $(if ($row.AccountEnabled) { 'Yes' } else { 'No' })
            $mark   = $(if ($row.Selected) { '*' } else { ' ' })
            $name   = Get-TruncatedText $row.DisplayName 36
            $emails = Get-TruncatedText $row.EmailsBefore 40
            $expiry = Get-TruncatedText $row.EarliestValidCertExpiryUtc 19
            $certText = [string]$row.ValidSigningCerts
            if ([int]$row.ExpiredSigningCerts -gt 0) {
                $certText = '{0}/{1}e' -f $row.ValidSigningCerts, $row.ExpiredSigningCerts
            }
            $line = [string]::Format(
                '{0} {1,4}  {2,-8} {3,-6} {4,7}  {5,-19} {6,-36} {7}',
                [string]$mark,
                [string]$row.Index,
                [string]$status,
                [string]$on,
                [string]$certText,
                [string]$expiry,
                [string]$name,
                [string]$emails
            )
            Write-ColoredLine -Text $line -Color $fg
        }
        catch {
            Write-Dbg ("Show-SamlAppTable row $shown failed: $($_.Exception.Message)")
            Write-WarnLine ("Could not render row {0}: {1}" -f $shown, $_.Exception.Message)
        }
    }

    if ($total -gt $MaxRows) {
        Write-ColoredLine -Text ("    ... {0} more row(s). Use 'grid' or a larger selection to inspect them." -f ($total - $MaxRows)) -Color DarkGray
    }
    Write-Host '    Status: READY=will update  HAS=already present  DIS=disabled  EXP=expired cert  NONE=no signing cert' -ForegroundColor DarkGray
}

function Show-EvaluationSummary {
    param($Evaluations)
    $elig = @($Evaluations | Where-Object { $_.Eligible })
    $ready = @($elig | Where-Object { (Get-CountOf $_.EmailsToAdd) -gt 0 })
    $has   = @($elig | Where-Object { (Get-CountOf $_.EmailsToAdd) -eq 0 })
    $dis   = @($Evaluations | Where-Object { -not $_.AccountEnabled })
    $expired = @($Evaluations | Where-Object { $_.AccountEnabled -and $_.ValidSigningCerts -eq 0 -and $_.ExpiredSigningCerts -gt 0 })
    $nocert = @($Evaluations | Where-Object { $_.AccountEnabled -and $_.ValidSigningCerts -eq 0 -and $_.ExpiredSigningCerts -eq 0 })
    $sel   = @($Evaluations | Where-Object { $_.Selected })

    Write-Host ''
    Write-Info ("SAML apps discovered     : {0}" -f (Get-CountOf $Evaluations))
    Write-Info ("Eligible (enabled+cert)  : {0}" -f $elig.Count)
    Write-Ok   ("Would update             : {0}" -f $ready.Count)
    Write-Info ("Already has address(es)  : {0}" -f $has.Count)
    Write-WarnLine ("Disabled                 : {0}" -f $dis.Count)
    Write-WarnLine ("Enabled, cert expired    : {0}" -f $expired.Count)
    Write-WarnLine ("Enabled, no signing cert : {0}" -f $nocert.Count)
    Write-Info ("Currently selected       : {0}" -f $sel.Count)
    if ($script:Stats.CertsHydrated -gt 0) {
        Write-Info ("Per-app cert refresh     : {0}" -f $script:Stats.CertsHydrated)
    }
    Write-Host '  Status: READY=will update  HAS=already present  DIS=disabled  EXP=expired cert  NONE=no signing cert' -ForegroundColor DarkGray
}

function ConvertTo-IndexSelection {
    param(
        [string]$Text,
        [int]$Max
    )

    $indexes = New-Object System.Collections.Generic.List[int]
    foreach ($chunk in ($Text -split '[,\s]+')) {
        if (-not $chunk) { continue }
        if ($chunk -match '^(\d+)-(\d+)$') {
            $a = [int]$Matches[1]
            $b = [int]$Matches[2]
            if ($a -gt $b) { $tmp = $a; $a = $b; $b = $tmp }
            for ($n = $a; $n -le $b; $n++) {
                if ($n -ge 1 -and $n -le $Max) { [void]$indexes.Add($n) }
            }
        }
        elseif ($chunk -match '^\d+$') {
            $n = [int]$chunk
            if ($n -ge 1 -and $n -le $Max) { [void]$indexes.Add($n) }
        }
        else {
            throw "Cannot parse selection token '$chunk'. Use numbers, ranges (3-7), 'all', 'eligible', 'grid', or /name."
        }
    }
    return @($indexes | Select-Object -Unique)
}

function Set-SamlAppSelection {
    param(
        $Evaluations,
        [string]$Raw,
        [switch]$IncludeDisabledApps,
        [switch]$IncludeNoCertApps
    )

    foreach ($e in $Evaluations) { $e.Selected = $false }
    $raw = "$Raw".Trim()
    if ([string]::IsNullOrWhiteSpace($raw) -or $raw -ieq 'none' -or $raw -ieq 'clear') {
        Write-Info 'Selection cleared.'
        return
    }

    $picked = New-Object System.Collections.Generic.List[object]

    if ($raw -ieq 'all') {
        foreach ($e in $Evaluations) { [void]$picked.Add($e) }
    }
    elseif ($raw -ieq 'eligible' -or $raw -ieq 'e') {
        foreach ($e in $Evaluations) {
            $ok = $e.Eligible
            if ($IncludeDisabledApps -and -not $e.AccountEnabled) { $ok = $true }
            if ($IncludeNoCertApps -and $e.AccountEnabled -and $e.ValidSigningCerts -eq 0) { $ok = $true }
            if ($ok) { [void]$picked.Add($e) }
        }
    }
    elseif ($raw -ieq 'ready' -or $raw -ieq 'r') {
        foreach ($e in $Evaluations) {
            if ($e.Eligible -and $e.EmailsToAdd.Count -gt 0) { [void]$picked.Add($e) }
        }
    }
    elseif ($raw -ieq 'grid' -or $raw -ieq 'g') {
        $view = @($Evaluations | Select-Object Index, DisplayName, AppId, ObjectId, AccountEnabled, ValidSigningCerts, EarliestValidCertExpiryUtc, EmailsBefore, Action)
        $chosen = $null
        try {
            $chosen = $view | Out-GridView -Title 'Select SAML apps (Ctrl+click / Shift+click, then OK)' -PassThru
        }
        catch {
            Write-WarnLine ("Out-GridView is not available: {0}" -f $_.Exception.Message)
            return
        }
        foreach ($c in @($chosen)) {
            $match = $Evaluations | Where-Object { $_.Index -eq $c.Index } | Select-Object -First 1
            if ($match) { [void]$picked.Add($match) }
        }
    }
    elseif ($raw.StartsWith('/')) {
        $term = $raw.Substring(1)
        foreach ($e in $Evaluations) {
            if ($e.DisplayName -like "*$term*" -or $e.AppId -like "*$term*") {
                [void]$picked.Add($e)
            }
        }
    }
    else {
        $ids = @(ConvertTo-IndexSelection -Text $raw -Max $Evaluations.Count)
        foreach ($e in $Evaluations) {
            if ($ids -contains $e.Index) { [void]$picked.Add($e) }
        }
    }

    foreach ($p in $picked) { $p.Selected = $true }
    Write-Ok ("Selected {0} app(s)." -f @($Evaluations | Where-Object { $_.Selected }).Count)
}

function Get-SelectedUpdateCandidates {
    param($Evaluations)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($e in $Evaluations) {
        if (-not $e.Selected) { continue }
        if ((Get-CountOf $e.EmailsToAdd) -eq 0) { continue }
        $rows.Add($e)
    }
    return $rows
}

function Show-UpdatePreview {
    param(
        $Evaluations,
        [switch]$IncludeNonEligible
    )

    $targets = Get-SelectedUpdateCandidates $Evaluations
    if (-not $IncludeNonEligible) {
        $filtered = New-Object System.Collections.Generic.List[object]
        foreach ($t in $targets) {
            if ($t.Eligible) { $filtered.Add($t) }
        }
        $targets = $filtered
    }
    $blocked = @($Evaluations | Where-Object {
        $_.Selected -and -not (
            ($IncludeNonEligible -or $_.Eligible) -and ((Get-CountOf $_.EmailsToAdd) -gt 0)
        )
    })

    Write-Section 'Preview'
    if ($targets.Count -eq 0) {
        Write-WarnLine 'No selected apps would be updated (none eligible with missing addresses).'
    }
    else {
        Write-Info ("The following {0} app(s) would be PATCHed:" -f $targets.Count)
        Write-Host ''
        foreach ($t in $targets) {
            Write-Host ("    {0}. {1}" -f $t.Index, $t.DisplayName) -ForegroundColor White
            Write-Host ("         AppId    : {0}" -f $t.AppId) -ForegroundColor DarkGray
            Write-Host ("         ObjectId : {0}" -f $t.ObjectId) -ForegroundColor DarkGray
            Write-Host ("         Add      : {0}" -f ($t.EmailsToAdd -join ', ')) -ForegroundColor Green
            Write-Host ("         After    : {0}" -f ($t.NewEmailList -join '; ')) -ForegroundColor DarkGray
            if ($script:DebugEnabled -and $t.ValidCerts) {
                foreach ($c in $t.ValidCerts) {
                    Write-Dbg ("    cert keyId={0} {1} -> {2}" -f $c.KeyId, $c.Start, $c.End)
                }
            }
        }
    }

    if ($blocked.Count -gt 0) {
        Write-Host ''
        Write-WarnLine ("{0} selected app(s) will be skipped:" -f $blocked.Count)
        foreach ($b in $blocked) {
            Write-Host ("    {0}. {1}  ({2})" -f $b.Index, $b.DisplayName, $b.Action) -ForegroundColor DarkYellow
        }
    }
}

#endregion

#region Apply + report

function Invoke-SamlNotificationUpdate {
    param(
        $Evaluations,
        [string]$BaseUri = 'https://graph.microsoft.com/v1.0/servicePrincipals',
        [switch]$IgnoreEligibility
    )

    $targets = @($Evaluations | Where-Object { $_.Selected })
    $i = 0
    $total = [Math]::Max(1, $targets.Count)

    foreach ($row in $targets) {
        $i++
        Write-Progress -Activity 'Updating SAML notification emails' -Status $row.DisplayName -PercentComplete (($i / $total) * 100)

        if (-not $IgnoreEligibility -and -not $row.AccountEnabled -and -not $IncludeDisabled) {
            $row.Action = 'Skipped - Disabled'
            $script:Stats.Skipped++
            continue
        }
        if (-not $IgnoreEligibility -and $row.ValidSigningCerts -eq 0 -and -not $IncludeNoValidCert) {
            $row.Action = 'Skipped - No valid SAML signing cert'
            $script:Stats.Skipped++
            continue
        }
        if ((Get-CountOf $row.EmailsToAdd) -eq 0) {
            $row.Action = 'No change - Already present'
            $row.EmailsAfter = ($row.ExistingEmails -join '; ')
            $script:Stats.NoChange++
            continue
        }
        if (-not $IgnoreEligibility -and -not $row.Eligible -and -not $IncludeDisabled -and -not $IncludeNoValidCert) {
            $row.Action = "Skipped - $($row.SkipReason)"
            $script:Stats.Skipped++
            continue
        }

        $target = '{0} ({1})' -f $row.DisplayName, $row.AppId
        $patchBody = @{ notificationEmailAddresses = @($row.NewEmailList) }

        $confirmBackup = $ConfirmPreference
        if ($script:BulkConfirmed) { $ConfirmPreference = 'None' }
        try {
            $doWrite = $PSCmdlet.ShouldProcess($target, "Add notification email(s): $($row.EmailsToAdd -join ', ')")
        }
        finally {
            $ConfirmPreference = $confirmBackup
        }

        if ($doWrite) {
            try {
                Write-Dbg ("PATCH {0}/{1} body emails=[{2}]" -f $BaseUri, $row.ObjectId, ($row.NewEmailList -join '; '))
                Invoke-GraphWithRetry -Method PATCH -Uri "$BaseUri/$($row.ObjectId)" -Body $patchBody | Out-Null
                $row.Action      = 'Updated'
                $row.EmailsAfter = ($row.NewEmailList -join '; ')
                $script:Stats.Updated++
                Write-Ok ("Updated  {0}" -f $row.DisplayName)
            }
            catch {
                $info = Get-GraphErrorDetail $_
                $row.Action = 'Failed'
                $row.Error  = $info.Text
                $script:Stats.Failed++
                Write-ErrLine ("Failed   {0}: {1}" -f $row.DisplayName, $info.Text)
                Write-Dbg ("Failure client-request-id on last Graph call; status={0}" -f $info.Status)
                if ($PauseOnError -and $script:IsInteractive) {
                    Wait-ForEnter "Failed on '$($row.DisplayName)'. Press Enter to continue"
                }
            }
        }
        else {
            $row.Action      = 'WhatIf - Would update'
            $row.EmailsAfter = ($row.NewEmailList -join '; ')
            Write-Info ("WhatIf   {0} -> {1}" -f $row.DisplayName, $row.EmailsAfter)
        }
    }

    foreach ($row in $Evaluations) {
        if (-not $row.Selected -and -not $row.Action) {
            $row.Action = 'Not selected'
        }
        elseif (-not $row.Selected -and $row.Action -eq 'Would update') {
            $row.Action = 'Not selected'
        }
        elseif (-not $row.Selected -and $row.Action -eq 'Pending') {
            $row.Action = 'Not selected'
        }
    }

    Write-Progress -Activity 'Updating SAML notification emails' -Completed
}

function ConvertTo-ReportRow {
    param($Evaluation)
    return [pscustomobject][ordered]@{
        DisplayName                = $Evaluation.DisplayName
        AppId                      = $Evaluation.AppId
        ObjectId                   = $Evaluation.ObjectId
        AccountEnabled             = $Evaluation.AccountEnabled
        ValidSigningCerts          = $Evaluation.ValidSigningCerts
        ExpiredSigningCerts        = $Evaluation.ExpiredSigningCerts
        EarliestValidCertExpiryUtc = $Evaluation.EarliestValidCertExpiryUtc
        SkipReason                 = $Evaluation.SkipReason
        Selected                   = $Evaluation.Selected
        Action                     = $Evaluation.Action
        EmailsBefore               = $Evaluation.EmailsBefore
        EmailsAfter                = $Evaluation.EmailsAfter
        Error                      = $Evaluation.Error
    }
}

function Export-SamlReport {
    param(
        $Evaluations,
        [string]$Path
    )

    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $rows = @($Evaluations | ForEach-Object { ConvertTo-ReportRow $_ })
    $rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
    Write-Ok ("Report saved to: {0}" -f $Path)
    Write-Dbg ("Exported {0} row(s) to {1}" -f $rows.Count, $Path)

    if ($script:DebugEnabled -and $script:GraphCalls.Count -gt 0) {
        $graphPath = [IO.Path]::ChangeExtension($Path, $null).TrimEnd('.') + '_graph_calls.csv'
        $script:GraphCalls | Export-Csv -Path $graphPath -NoTypeInformation -Encoding UTF8
        Write-Info ("Graph call log: {0}" -f $graphPath)
    }

    return $Path
}

function Show-ActionSummary {
    param($Evaluations)

    Write-Section 'Summary'
    $groups = @($Evaluations | Group-Object Action | Sort-Object Name)
    foreach ($g in $groups) {
        $color = [ConsoleColor]::White
        if ($g.Name -like 'Updated*') { $color = [ConsoleColor]::Green }
        elseif ($g.Name -like 'Failed*') { $color = [ConsoleColor]::Red }
        elseif ($g.Name -like 'WhatIf*') { $color = [ConsoleColor]::Yellow }
        elseif ($g.Name -like 'Skipped*') { $color = [ConsoleColor]::DarkYellow }
        Write-ColoredLine -Text ("  {0,-42} {1}" -f $g.Name, $g.Count) -Color $color
    }

    Write-Host ''
    Write-Info ("Graph calls {0}  retries {1}  failures {2}  elapsed {3}" -f `
        $script:Stats.GraphCalls, $script:Stats.GraphRetries, $script:Stats.GraphFailures, (Get-ElapsedStamp))
    if ($script:DebugLogPath) {
        Write-Info ("Debug log : {0}" -f $script:DebugLogPath)
    }
}

function Open-ReportInteractive {
    param([string]$Path)
    if (-not $script:IsInteractive) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if (Confirm-Yes 'Open the CSV report now?' $true) {
        try { Invoke-Item -LiteralPath $Path } catch { Write-WarnLine $_.Exception.Message }
    }
}

#endregion

#region Wizard + main

function Select-DefaultTargets {
    param($Evaluations)
    $count = 0
    foreach ($e in $Evaluations) {
        $e.Selected = $false
        if ($e.Eligible -and $e.EmailsToAdd.Count -gt 0) {
            $e.Selected = $true
            $count++
        }
        elseif ($e.Eligible -and $e.EmailsToAdd.Count -eq 0) {
            # still report these; not selected for write
        }
    }
    Write-Dbg "Default selection: $count eligible app(s) that need an update"
}

function Complete-InteractiveApply {
    param(
        $Evaluations,
        [string]$ReportFile,
        [switch]$WhatIfOnly
    )

    $candidates = Get-SelectedUpdateCandidates $Evaluations
    $candidateCount = Get-CountOf $candidates
    if ($candidateCount -eq 0) {
        $selected = @($Evaluations | Where-Object { $_.Selected })
        if ((Get-CountOf $selected) -eq 0) {
            Write-WarnLine 'No apps are selected. Use option 2 (for example: eligible, 4, 1,3,5-9, /name, or grid).'
            return $false
        }
        Write-WarnLine 'Selected app(s) already have those notification address(es). Nothing to add.'
        foreach ($s in $selected) {
            Write-Host ("    {0}. {1}  ({2})" -f $s.Index, $s.DisplayName, $s.Action) -ForegroundColor DarkYellow
        }
        return $false
    }

    $nonEligible = New-Object System.Collections.Generic.List[object]
    foreach ($c in $candidates) {
        if (-not $c.Eligible) { $nonEligible.Add($c) }
    }
    $ignoreEligibility = $false
    if ((Get-CountOf $nonEligible) -gt 0) {
        Write-WarnLine ("{0} selected app(s) are outside the default filter (disabled and/or no currently valid cert):" -f (Get-CountOf $nonEligible))
        foreach ($n in $nonEligible) {
            Write-Host ("    {0}. {1}  ({2})" -f $n.Index, $n.DisplayName, $n.SkipReason) -ForegroundColor DarkYellow
        }
        if (-not (Confirm-Yes 'Apply notification emails to these selected apps anyway?' $true)) {
            $kept = 0
            foreach ($c in $candidates) { if ($c.Eligible) { $kept++ } }
            if ($kept -eq 0) {
                Write-Info 'Apply cancelled. Nothing eligible remained.'
                return $false
            }
        }
        else {
            $ignoreEligibility = $true
        }
    }

    Show-UpdatePreview -Evaluations $Evaluations -IncludeNonEligible:$ignoreEligibility
    $verb = 'Apply PATCH'
    if ($WhatIfOnly) { $verb = 'WhatIf PATCH' }
    $tenantHint = ''
    try {
        $tid = (Get-MgContext).TenantId
        if ($tid) { $tenantHint = " in tenant $tid" }
    } catch { }
    $applyPrompt = '{0} to {1} selected app(s){2}?' -f $verb, $candidateCount, $tenantHint
    if (-not (Confirm-Yes $applyPrompt ([bool]$WhatIfOnly))) {
        Write-Info 'Cancelled.'
        return $false
    }

    $prevWhatIf = $WhatIfPreference
    if ($WhatIfOnly) { $WhatIfPreference = $true }
    $script:BulkConfirmed = $true
    try {
        Invoke-SamlNotificationUpdate -Evaluations $Evaluations -IgnoreEligibility:$ignoreEligibility
    }
    finally {
        $WhatIfPreference = $prevWhatIf
        $script:BulkConfirmed = $false
    }
    Export-SamlReport -Evaluations $Evaluations -Path $ReportFile | Out-Null
    Show-ActionSummary $Evaluations
    if (-not $WhatIfOnly) { Open-ReportInteractive $ReportFile }
    return $(-not $WhatIfOnly)
}

function Invoke-InteractiveMenu {
    param(
        $Evaluations,
        [string[]]$Emails,
        [string]$ReportFile
    )

    Write-Host ''
    Write-Host '  Selection help:' -ForegroundColor DarkGray
    Write-Host '    eligible | ready | all | none | grid | /name | 1,3,5-9' -ForegroundColor DarkGray

    if (-not (@($Evaluations | Where-Object { $_.Selected }).Count -gt 0)) {
        Select-DefaultTargets $Evaluations
    }

    try {
        Show-SamlAppTable $Evaluations
    }
    catch {
        Write-ErrLine $_.Exception.Message
        Write-WarnLine 'Table display failed; the action menu is still available. Try option 6 or export the CSV.'
        Write-Dbg ("Show-SamlAppTable failed: $($_.Exception.Message)")
    }
    Show-EvaluationSummary $Evaluations

    while ($true) {
        Write-Section 'Actions'
        Write-Host '    1) Preview selected updates (WhatIf payload)' -ForegroundColor White
        Write-Host '    2) Change selection' -ForegroundColor White
        Write-Host '    3) Apply updates (writes to Entra ID)' -ForegroundColor White
        Write-Host '    4) WhatIf apply (no writes, still writes CSV)' -ForegroundColor White
        Write-Host '    5) Export report now' -ForegroundColor White
        Write-Host '    6) Show full table' -ForegroundColor White
        Write-Host '    7) Re-discover SAML apps' -ForegroundColor White
        Write-Host '    8) Change email address(es)' -ForegroundColor White
        Write-Host '    D) Dump selected apps to debug log' -ForegroundColor DarkGray
        Write-Host '    0) Exit without further writes' -ForegroundColor White
        Write-Host ''
        $choice = Read-Host '  Choice'

        switch -Regex ($choice) {
            '^1$' {
                Show-UpdatePreview $Evaluations
            }
            '^2$' {
                Show-SamlAppTable $Evaluations
                $sel = Read-Host "  Selection (eligible/ready/all/none/grid /name 1,3,5-9)"
                try {
                    Set-SamlAppSelection -Evaluations $Evaluations -Raw $sel -IncludeDisabledApps:$IncludeDisabled -IncludeNoCertApps:$IncludeNoValidCert
                }
                catch {
                    Write-ErrLine $_.Exception.Message
                }
                Show-EvaluationSummary $Evaluations
            }
            '^3$' {
                $applied = Complete-InteractiveApply -Evaluations $Evaluations -ReportFile $ReportFile
                if ($applied) { return }
            }
            '^4$' {
                [void](Complete-InteractiveApply -Evaluations $Evaluations -ReportFile $ReportFile -WhatIfOnly)
            }
            '^5$' {
                Export-SamlReport -Evaluations $Evaluations -Path $ReportFile | Out-Null
                Open-ReportInteractive $ReportFile
            }
            '^6$' {
                Show-SamlAppTable -Evaluations $Evaluations -MaxRows 10000
                Show-EvaluationSummary $Evaluations
            }
            '^7$' {
                $apps = @(Get-SamlEnterpriseApps)
                $now  = [datetime]::UtcNow
                $Evaluations.Clear()
                $n = 0
                foreach ($sp in $apps) {
                    $n++
                    $Evaluations.Add((New-SamlAppEvaluation -ServicePrincipal $sp -EmailsToAdd $Emails -NowUtc $now -Index $n -Total $apps.Count))
                }
                Select-DefaultTargets $Evaluations
                Show-SamlAppTable $Evaluations
                Show-EvaluationSummary $Evaluations
            }
            '^8$' {
                $Emails = @(Read-EmailAddressesInteractive $Emails)
                $now = [datetime]::UtcNow
                $n = 0
                $total = Get-CountOf $Evaluations
                foreach ($e in $Evaluations) {
                    $n++
                    $fresh = New-SamlAppEvaluation -ServicePrincipal $e.ServicePrincipal -EmailsToAdd $Emails -NowUtc $now -Index $n -Total $total
                    $fresh.Selected = $e.Selected
                    $e.EmailsToAdd  = $fresh.EmailsToAdd
                    $e.NewEmailList = $fresh.NewEmailList
                    $e.Action       = $fresh.Action
                    $e.Eligible     = $fresh.Eligible
                    $e.SkipReason   = $fresh.SkipReason
                    $e.ExistingEmails = $fresh.ExistingEmails
                    $e.EmailsBefore = $fresh.EmailsBefore
                    $e.EmailsAfter  = $fresh.EmailsAfter
                }
                Write-Ok ("Emails now: {0}" -f ($Emails -join ', '))
                Show-EvaluationSummary $Evaluations
            }
            '^(?i:d)$' {
                foreach ($e in $Evaluations) {
                    if (-not $e.Selected) { continue }
                    Write-Dbg ("DUMP {0} | appId={1} | id={2} | enabled={3} | certs={4} | emails={5} | add={6} | action={7}" -f `
                        $e.DisplayName, $e.AppId, $e.ObjectId, $e.AccountEnabled, $e.ValidSigningCerts, $e.EmailsBefore, ($e.EmailsToAdd -join ','), $e.Action)
                    try {
                        $raw = $e.ServicePrincipal | ConvertTo-Json -Depth 6 -Compress
                        if ($raw.Length -gt 4000) { $raw = $raw.Substring(0, 4000) + '...(truncated)' }
                        Write-Dbg "DUMP json=$raw"
                    }
                    catch {
                        Write-Dbg "DUMP json failed: $($_.Exception.Message)"
                    }
                }
                Write-Ok 'Selected apps dumped to the debug log.'
            }
            '^0$' {
                Write-Info 'Exiting without further writes.'
                Export-SamlReport -Evaluations $Evaluations -Path $ReportFile | Out-Null
                Show-ActionSummary $Evaluations
                return
            }
            '^\s*$' { }
            default {
                Write-WarnLine 'Unknown choice.'
            }
        }
    }
}

function Invoke-DirectRun {
    param(
        $Evaluations,
        [string]$ReportFile
    )

    foreach ($e in $Evaluations) {
        $e.Selected = $false
        if ($e.Eligible) { $e.Selected = $true }
        if ($IncludeDisabled -and -not $e.AccountEnabled) { $e.Selected = $true }
        if ($IncludeNoValidCert -and $e.ValidSigningCerts -eq 0) { $e.Selected = $true }
    }

    Show-EvaluationSummary $Evaluations
    if ($script:DebugEnabled) { Show-SamlAppTable $Evaluations }

    Invoke-SamlNotificationUpdate -Evaluations $Evaluations
    Export-SamlReport -Evaluations $Evaluations -Path $ReportFile | Out-Null
    Show-ActionSummary $Evaluations
    if ($script:IsInteractive) { Open-ReportInteractive $ReportFile }
}

try {
    Initialize-DebugSession
    Write-Banner

    if ($NonInteractive -and -not $EmailAddress) {
        throw '-EmailAddress is required when -NonInteractive is set.'
    }

    Import-GraphAuthModule

    $useWizard = $false
    if ($Interactive) {
        $useWizard = $true
    }
    elseif (-not $NonInteractive -and $script:IsInteractive -and -not $PSBoundParameters.ContainsKey('EmailAddress')) {
        $useWizard = $true
    }

    Write-Dbg "useWizard=$useWizard"

    if ($useWizard) {
        $EmailAddress = @(Read-EmailAddressesInteractive $EmailAddress)
        if (-not $PSBoundParameters.ContainsKey('SkipConnect')) {
            if (Get-MgContext) {
                Show-GraphContext (Get-MgContext)
                if (-not (Confirm-Yes 'Use this existing Graph session?' $true)) {
                    $SkipConnect = $false
                }
                else {
                    $SkipConnect = $true
                }
            }
        }
        if ($IncludeDisabled -eq $false -and $IncludeNoValidCert -eq $false) {
            Write-Host ''
            if (Confirm-Yes 'Restrict to enabled apps with a currently valid SAML signing cert?' $true) {
                $IncludeDisabled    = $false
                $IncludeNoValidCert = $false
            }
            else {
                $IncludeDisabled    = Confirm-Yes 'Include disabled apps?' $false
                $IncludeNoValidCert = Confirm-Yes 'Include apps with no valid signing cert?' $false
            }
        }
    }
    else {
        if (-not $EmailAddress) { throw '-EmailAddress is required in non-interactive mode.' }
        $EmailAddress = @(ConvertTo-NormalizedEmailList $EmailAddress)
    }

    Write-Info ("Addresses to add: {0}" -f ($EmailAddress -join ', '))
    Write-Dbg ("Normalized emails: {0}" -f ($EmailAddress -join ' | '))

    if (-not $ReportPath) {
        $ReportPath = Join-Path -Path (Get-Location).Path -ChildPath ('SamlNotificationEmail_{0:yyyyMMdd_HHmmss}.csv' -f (Get-Date))
    }
    if ($useWizard) {
        $ReportPath = Read-ReportPathInteractive $ReportPath
    }
    Write-Dbg "ReportPath=$ReportPath"

    Connect-SamlGraph -Tenant $TenantId -Skip:$SkipConnect | Out-Null

    $apps = @(Get-SamlEnterpriseApps)
    $nowUtc = [datetime]::UtcNow
    Write-Dbg "Evaluation clock (UTC)=$nowUtc"

    $evaluations = New-Object System.Collections.Generic.List[object]
    $n = 0
    Write-Step 'Evaluating apps and refreshing signing certs when the list payload omitted them...'
    foreach ($sp in $apps) {
        $n++
        Write-Progress -Activity 'Evaluating SAML apps' -Status $sp.displayName -PercentComplete (($n / [Math]::Max(1, $apps.Count)) * 100)
        $evaluations.Add((New-SamlAppEvaluation -ServicePrincipal $sp -EmailsToAdd $EmailAddress -NowUtc $nowUtc -Index $n -Total $apps.Count))
    }
    Write-Progress -Activity 'Evaluating SAML apps' -Completed
    $script:Stats.Eligible = @($evaluations | Where-Object { $_.Eligible }).Count

    if ($useWizard) {
        Invoke-InteractiveMenu -Evaluations $evaluations -Emails $EmailAddress -ReportFile $ReportPath
    }
    else {
        Invoke-DirectRun -Evaluations $evaluations -ReportFile $ReportPath
    }

    Write-Host ''
    Write-Ok ("Completed in {0}" -f (Get-ElapsedStamp))
    Write-Host ''
}
catch {
    $info = Get-GraphErrorDetail $_
    Write-ErrLine $info.Text
    Write-Dbg ("FATAL: {0}" -f $info.Text) 'ERROR'
    try { Write-Dbg ("FATAL stack: {0}" -f $_.ScriptStackTrace) 'ERROR' } catch { }
    throw
}
finally {
    Close-DebugSession
}
