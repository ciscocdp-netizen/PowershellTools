#Requires -Version 5.1
<#
.SYNOPSIS
    Interactive Entra ID MFA reset tool (GUI, console, or unattended).

.DESCRIPTION
    Removes a user's registered MFA / passwordless authentication methods (except
    password) and optionally revokes sign-in sessions so they must re-register on
    the next sign-in. Can issue a Temporary Access Pass (TAP) for recovery.

    Fixes and enhancements over the original console script:
      - Default MFA method is deleted last (Graph refuses to delete it first)
      - Method-delete errors are recorded instead of swallowed
      - TAP, platform credential, QR code PIN, external MFA, hardware OATH
      - User.RevokeSessions.All + Microsoft.Graph.Users.Actions (session revoke)
      - Graph 429/throttle retry with backoff
      - Single-row CSV counting (PowerShell 5.1 Import-Csv pitfall)
      - Ordered result CSV, logging, WhatIf/preview, TAP issuance
      - Modern WinForms GUI (default on Windows) plus original-style console menu
      - Unattended mode for helpdesk automation

    Required Entra role: Authentication Administrator (non-admins) or
    Privileged Authentication Administrator (including other admins).

.PARAMETER UserPrincipalName
    One or more UPNs to reset (unattended). Also accepts mail nicknames that
    resolve uniquely in the tenant.

.PARAMETER CsvPath
    CSV of users. Looks for UserPrincipalName, UPN, Email, Mail, User, SignInName,
    Account, or UserName. Falls back to the first column.

.PARAMETER Console
    Use the interactive console menu instead of the GUI.

.PARAMETER Preview
    Show what would be removed without deleting methods. Aliases: -WhatIf, -DryRun.

.PARAMETER IssueTap
    After a successful reset, create a Temporary Access Pass for the user.

.PARAMETER TapLifetimeMinutes
    TAP lifetime in minutes (10-43200). Default 60.

.PARAMETER TapOneTime
    TAP is valid for a single use (default: true). Pass -TapOneTime:$false for
    multi-use within the lifetime.

.PARAMETER SkipRevokeSessions
    Do not call revokeSignInSessions after removing methods.

.PARAMETER Force
    Skip the destructive-action confirmation prompt (unattended/console).

.PARAMETER OutputDirectory
    Folder for result CSV and log files. Default: Desktop, else My Documents.

.PARAMETER DelayMs
    Pause between users to reduce throttling. Default 250. Ignored in -SelfTest.

.PARAMETER DemoMode
    Use an in-memory fake tenant (no Graph). For UI rehearsal and -SelfTest.

.PARAMETER SelfTest
    Run built-in regression tests and exit 0/1. Implies -DemoMode.

.EXAMPLE
    .\Reset-EntraMfa.ps1
    Opens the GUI (Windows) or console menu.

.EXAMPLE
    .\Reset-EntraMfa.ps1 -Console

.EXAMPLE
    .\Reset-EntraMfa.ps1 -UserPrincipalName 'jane@contoso.com' -Preview

.EXAMPLE
    .\Reset-EntraMfa.ps1 -CsvPath .\samples\MfaReset.sample.csv -IssueTap -Force

.EXAMPLE
    .\Reset-EntraMfa.ps1 -SelfTest

.NOTES
    Version: 2.0
    PowerShell 5.1+ / ISE compatible
    Modules: Microsoft.Graph.Authentication, Microsoft.Graph.Users,
             Microsoft.Graph.Users.Actions, Microsoft.Graph.Identity.SignIns
    Graph:   UserAuthenticationMethod.ReadWrite.All, User.Read.All,
             User.RevokeSessions.All
#>

[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true)]
    [Alias('UPN', 'User')]
    [string[]]$UserPrincipalName,

    [Parameter()]
    [string]$CsvPath,

    [Parameter()]
    [switch]$Console,

    [Parameter()]
    [Alias('WhatIf', 'DryRun')]
    [switch]$Preview,

    [Parameter()]
    [switch]$IssueTap,

    [Parameter()]
    [ValidateRange(10, 43200)]
    [int]$TapLifetimeMinutes = 60,

    [Parameter()]
    [switch]$TapOneTime,

    [Parameter()]
    [switch]$SkipRevokeSessions,

    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [string]$OutputDirectory,

    [Parameter()]
    [ValidateRange(0, 10000)]
    [int]$DelayMs = 250,

    [Parameter()]
    [switch]$DemoMode,

    [Parameter()]
    [switch]$SelfTest
)

if (-not $PSBoundParameters.ContainsKey('TapOneTime')) {
    $TapOneTime = $true
}

$script:AppVersion = '2.0'
$script:DemoModeEnabled = [bool]$DemoMode -or [bool]$SelfTest
$script:ForcePreview = [bool]$Preview
$script:RetrySleepEnabled = -not [bool]$SelfTest
$script:DelayMs = $DelayMs
$script:IssueTap = [bool]$IssueTap
$script:TapLifetimeMinutes = $TapLifetimeMinutes
$script:TapOneTime = [bool]$TapOneTime
$script:SkipRevokeSessions = [bool]$SkipRevokeSessions
$script:ForceConfirm = [bool]$Force
$script:LogEntries = New-Object System.Collections.ArrayList
$script:MfaResults = New-Object System.Collections.ArrayList
$Global:MFAResultsList = $script:MfaResults
$script:IsWindowsDesktop = $false
$script:LogPath = $null
$script:TxtLog = $null
$script:ConnectedAccount = $null
$script:ConnectedTenant = $null
$script:GrantedScopes = @()
$script:DemoThrottleRemaining = 0
$script:UiRefs = @{}

$script:RequiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Users',
    'Microsoft.Graph.Users.Actions',
    'Microsoft.Graph.Identity.SignIns'
)

$script:RequiredScopes = @(
    'UserAuthenticationMethod.ReadWrite.All',
    'User.Read.All',
    'User.RevokeSessions.All'
)

$script:OptionalScopes = @(
    'Directory.Read.All'
)

$script:CsvUpnColumns = @(
    'UserPrincipalName',
    'UPN',
    'Email',
    'Mail',
    'User',
    'SignInName',
    'Account',
    'UserName'
)

# Password is never removed. Default MFA method can only be deleted when it is last.
$script:PasswordMethodType = '#microsoft.graph.passwordAuthenticationMethod'

$script:AuthMethodCatalog = @(
    @{ Type = '#microsoft.graph.phoneAuthenticationMethod';                    Display = 'Phone (SMS/Voice)';              Cmdlet = 'Remove-MgUserAuthenticationPhoneMethod';                    IdParam = 'PhoneAuthenticationMethodId';                    Path = 'phoneMethods';                      ApiVersion = 'v1.0'; DetailKeys = @('phoneNumber', 'phoneType') },
    @{ Type = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod';   Display = 'Microsoft Authenticator';         Cmdlet = 'Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod';   IdParam = 'MicrosoftAuthenticatorAuthenticationMethodId';   Path = 'microsoftAuthenticatorMethods';     ApiVersion = 'v1.0'; DetailKeys = @('displayName', 'deviceTag') },
    @{ Type = '#microsoft.graph.softwareOathAuthenticationMethod';             Display = 'Software OATH (TOTP)';            Cmdlet = 'Remove-MgUserAuthenticationSoftwareOathMethod';             IdParam = 'SoftwareOathAuthenticationMethodId';             Path = 'softwareOathMethods';               ApiVersion = 'v1.0'; DetailKeys = @() },
    @{ Type = '#microsoft.graph.fido2AuthenticationMethod';                    Display = 'FIDO2 security key';             Cmdlet = 'Remove-MgUserAuthenticationFido2Method';                    IdParam = 'Fido2AuthenticationMethodId';                    Path = 'fido2Methods';                      ApiVersion = 'v1.0'; DetailKeys = @('displayName', 'model', 'aaGuid') },
    @{ Type = '#microsoft.graph.emailAuthenticationMethod';                    Display = 'Email (SSPR)';                    Cmdlet = 'Remove-MgUserAuthenticationEmailMethod';                    IdParam = 'EmailAuthenticationMethodId';                    Path = 'emailMethods';                      ApiVersion = 'v1.0'; DetailKeys = @('emailAddress') },
    @{ Type = '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod';  Display = 'Windows Hello for Business';      Cmdlet = 'Remove-MgUserAuthenticationWindowsHelloForBusinessMethod';  IdParam = 'WindowsHelloForBusinessAuthenticationMethodId';  Path = 'windowsHelloForBusinessMethods';    ApiVersion = 'v1.0'; DetailKeys = @('displayName', 'keyStrength') },
    @{ Type = '#microsoft.graph.temporaryAccessPassAuthenticationMethod';      Display = 'Temporary Access Pass';           Cmdlet = 'Remove-MgUserAuthenticationTemporaryAccessPassMethod';      IdParam = 'TemporaryAccessPassAuthenticationMethodId';      Path = 'temporaryAccessPassMethods';        ApiVersion = 'v1.0'; DetailKeys = @('isUsable', 'lifetimeInMinutes') },
    @{ Type = '#microsoft.graph.platformCredentialAuthenticationMethod';       Display = 'Platform credential';             Cmdlet = 'Remove-MgUserAuthenticationPlatformCredentialMethod';       IdParam = 'PlatformCredentialAuthenticationMethodId';       Path = 'platformCredentialMethods';         ApiVersion = 'v1.0'; DetailKeys = @('displayName', 'platform') },
    @{ Type = '#microsoft.graph.qrCodePinAuthenticationMethod';                Display = 'QR code PIN';                     Cmdlet = 'Remove-MgUserAuthenticationQrCodePinMethod';                IdParam = 'QrCodePinAuthenticationMethodId';                Path = 'qrCodePinMethods';                  ApiVersion = 'v1.0'; DetailKeys = @() },
    @{ Type = '#microsoft.graph.externalAuthenticationMethod';                 Display = 'External MFA';                    Cmdlet = 'Remove-MgUserAuthenticationExternalMethod';                 IdParam = 'ExternalAuthenticationMethodId';                 Path = 'externalAuthenticationMethods';     ApiVersion = 'v1.0'; DetailKeys = @('displayName') },
    @{ Type = '#microsoft.graph.hardwareOathAuthenticationMethod';             Display = 'Hardware OATH token';             Cmdlet = 'Remove-MgUserAuthenticationHardwareOathMethod';             IdParam = 'HardwareOathAuthenticationMethodId';             Path = 'hardwareOathMethods';               ApiVersion = 'beta'; DetailKeys = @() }
)

# ============================================================================
# PATH / LOGGING
# ============================================================================

function Get-MfaOutputDirectory {
    if (-not [string]::IsNullOrWhiteSpace($script:OutputDirectoryResolved) -and (Test-Path -LiteralPath $script:OutputDirectoryResolved)) {
        return $script:OutputDirectoryResolved
    }

    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) { $candidates += $OutputDirectory }
    $candidates += [Environment]::GetFolderPath('Desktop')
    $candidates += [Environment]::GetFolderPath('MyDocuments')
    $candidates += $env:USERPROFILE
    $candidates += [System.IO.Path]::GetTempPath()

    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path -LiteralPath $c)) {
            $script:OutputDirectoryResolved = $c
            return $c
        }
    }

    $script:OutputDirectoryResolved = (Get-Location).Path
    return $script:OutputDirectoryResolved
}

function Initialize-MfaLogging {
    $dir = Get-MfaOutputDirectory
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $script:LogPath = Join-Path $dir "MFA_Reset_$stamp.log"
    try {
        $header = "Entra ID MFA Reset Tool v$($script:AppVersion) log started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        Set-Content -Path $script:LogPath -Value $header -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        $script:LogPath = $null
    }
}

function Write-MfaLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SUCCESS', 'DEBUG')]
        [string]$Level = 'INFO'
    )

    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
    $line = "[$stamp] [$Level] $Message"
    [void]$script:LogEntries.Add($line)

    if ($script:LogPath) {
        try { Add-Content -Path $script:LogPath -Value $line -Encoding UTF8 -ErrorAction Stop } catch { }
    }

    if ($script:TxtLog -and -not $script:TxtLog.IsDisposed) {
        try {
            $script:TxtLog.AppendText("$line`r`n")
            $script:TxtLog.SelectionStart = $script:TxtLog.Text.Length
            $script:TxtLog.ScrollToCaret()
        }
        catch { }
    }

    if ($script:SelfTestQuiet) { return }

    $color = 'Gray'
    switch ($Level) {
        'ERROR'   { $color = 'Red' }
        'WARN'    { $color = 'Yellow' }
        'SUCCESS' { $color = 'Green' }
        'INFO'    { $color = 'Cyan' }
        default   { $color = 'DarkGray' }
    }

    if ($Host.Name -ne 'Default Host' -or $SelfTest) {
        Write-Host $line -ForegroundColor $color
    }
}

function Get-MfaTimestamp {
    return (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
}

function Invoke-MfaUiPump {
    if ($script:IsWindowsDesktop) {
        try { [System.Windows.Forms.Application]::DoEvents() } catch { }
    }
}

# ============================================================================
# METHOD CATALOG / ERROR CLASSIFICATION
# ============================================================================

function Get-MfaMethodDefinition {
    param([string]$OdataType)
    if ([string]::IsNullOrWhiteSpace($OdataType)) { return $null }
    $normalized = $OdataType.Trim()
    foreach ($entry in $script:AuthMethodCatalog) {
        if ([string]::Equals($entry.Type, $normalized, [StringComparison]::OrdinalIgnoreCase)) {
            return $entry
        }
    }
    return $null
}

function Get-MfaDerivedGraphPath {
    param([string]$OdataType)
    if ([string]::IsNullOrWhiteSpace($OdataType)) { return $null }
    $name = $OdataType.Trim()
    $prefix = '#microsoft.graph.'
    if ($name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        $name = $name.Substring($prefix.Length)
    }
    $suffix = 'AuthenticationMethod'
    if ($name.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
        $name = $name.Substring(0, $name.Length - $suffix.Length)
    }
    if ([string]::IsNullOrWhiteSpace($name)) { return $null }
    return ($name + 'Methods')
}

function Get-MfaMethodDisplayName {
    param([string]$OdataType)
    $def = Get-MfaMethodDefinition -OdataType $OdataType
    if ($def) { return $def.Display }
    if ($OdataType -eq $script:PasswordMethodType) { return 'Password' }
    if ([string]::IsNullOrWhiteSpace($OdataType)) { return 'Unknown method' }
    return $OdataType.Replace('#microsoft.graph.', '')
}

function Test-MfaPasswordMethod {
    param([string]$OdataType)
    if ([string]::IsNullOrWhiteSpace($OdataType)) { return $false }
    return [string]::Equals($OdataType, $script:PasswordMethodType, [StringComparison]::OrdinalIgnoreCase)
}

function Get-MfaMethodOdataType {
    param($Method)
    if ($null -eq $Method) { return $null }

    $candidates = New-Object System.Collections.ArrayList

    if ($Method.PSObject.Properties['OdataType'] -and $Method.OdataType) {
        [void]$candidates.Add([string]$Method.OdataType)
    }
    if ($Method.PSObject.Properties['@odata.type'] -and $Method.'@odata.type') {
        [void]$candidates.Add([string]$Method.'@odata.type')
    }

    $ap = $null
    if ($Method.PSObject.Properties['AdditionalProperties']) {
        $ap = $Method.AdditionalProperties
    }
    if ($ap) {
        foreach ($key in @('@odata.type', 'odata.type')) {
            $val = $null
            try {
                if ($ap -is [System.Collections.IDictionary]) {
                    if ($ap.Contains($key)) { $val = $ap[$key] }
                }
                elseif ($ap.PSObject.Properties[$key]) {
                    $val = $ap.$key
                }
            }
            catch { }
            if (-not [string]::IsNullOrWhiteSpace([string]$val)) {
                [void]$candidates.Add([string]$val)
            }
        }
    }

    if ($Method.PSObject.Properties['Type'] -and $Method.Type) {
        [void]$candidates.Add([string]$Method.Type)
    }

    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c)) { return $c }
    }
    return $null
}

function Get-MfaMethodDetail {
    param($Method, [string]$OdataType)
    $parts = New-Object System.Collections.ArrayList
    $def = Get-MfaMethodDefinition -OdataType $OdataType
    $keys = @()
    if ($def -and $def.DetailKeys) { $keys = @($def.DetailKeys) }

    $ap = $null
    if ($Method -and $Method.PSObject.Properties['AdditionalProperties']) {
        $ap = $Method.AdditionalProperties
    }

    foreach ($key in $keys) {
        $val = $null
        if ($Method -and $Method.PSObject.Properties[$key] -and $Method.$key) {
            $val = $Method.$key
        }
        elseif ($ap) {
            try {
                if ($ap -is [System.Collections.IDictionary] -and $ap.Contains($key)) {
                    $val = $ap[$key]
                }
            }
            catch { }
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$val)) {
            [void]$parts.Add([string]$val)
        }
    }

    if ($Method -and $Method.PSObject.Properties['Details'] -and $Method.Details) {
        [void]$parts.Add([string]$Method.Details)
    }

    if ($parts.Count -eq 0) { return '' }
    return ($parts -join ' | ')
}

function Get-MfaErrorText {
    param($ErrorRecord)
    if ($null -eq $ErrorRecord) { return '' }
    $chunks = New-Object System.Collections.ArrayList
    if ($ErrorRecord.Exception -and $ErrorRecord.Exception.Message) {
        [void]$chunks.Add($ErrorRecord.Exception.Message)
    }
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        [void]$chunks.Add($ErrorRecord.ErrorDetails.Message)
    }
    $inner = $null
    if ($ErrorRecord.Exception) { $inner = $ErrorRecord.Exception.InnerException }
    while ($inner) {
        if ($inner.Message) { [void]$chunks.Add($inner.Message) }
        $inner = $inner.InnerException
    }
    $text = ($chunks -join ' | ')
    return $text
}

function Test-MfaDefaultMethodError {
    param($ErrorRecord)
    $text = Get-MfaErrorText -ErrorRecord $ErrorRecord
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    if ($text -match '(?i)default authentication method') { return $true }
    if ($text -match '(?i)cannot delete the default') { return $true }
    if ($text -match '(?i)registered as the default') { return $true }
    if ($text -match '(?i)default method') { return $true }
    return $false
}

function Test-MfaRetryableError {
    param($ErrorRecord)
    $text = Get-MfaErrorText -ErrorRecord $ErrorRecord
    if ($text -match '(?i)\b429\b') { return $true }
    if ($text -match '(?i)throttl') { return $true }
    if ($text -match '(?i)too many requests') { return $true }
    if ($text -match '(?i)temporarily unavailable') { return $true }
    if ($text -match '(?i)\b503\b') { return $true }
    if ($text -match '(?i)\b409\b') { return $true }
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp -and $resp.StatusCode) {
            $code = [int]$resp.StatusCode
            if ($code -eq 429 -or $code -eq 503 -or $code -eq 409) { return $true }
        }
    }
    catch { }
    return $false
}

function Get-MfaRetryDelaySeconds {
    param($ErrorRecord, [int]$Attempt)
    $delay = [Math]::Min(60, [Math]::Pow(2, $Attempt))
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp -and $resp.Headers) {
            $retryAfter = $resp.Headers['Retry-After']
            if ($retryAfter) {
                $parsed = 0
                if ([int]::TryParse([string]$retryAfter, [ref]$parsed) -and $parsed -gt 0) {
                    $delay = [Math]::Min(60, $parsed)
                }
            }
        }
    }
    catch { }
    if (-not $script:RetrySleepEnabled) { return 0 }
    return [int]$delay
}

function Invoke-MfaGraphRetry {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Operation,
        [int]$MaxAttempts = 5
    )

    $attempt = 0
    while ($true) {
        $attempt++
        try {
            return & $Operation
        }
        catch {
            $retryable = Test-MfaRetryableError -ErrorRecord $_
            if (-not $retryable -or $attempt -ge $MaxAttempts) { throw }
            $delay = Get-MfaRetryDelaySeconds -ErrorRecord $_ -Attempt $attempt
            Write-MfaLog "Retryable Graph error (attempt $attempt/$MaxAttempts), waiting ${delay}s: $(Get-MfaErrorText -ErrorRecord $_)" 'WARN'
            if ($delay -gt 0) { Start-Sleep -Seconds $delay }
        }
    }
}

# ============================================================================
# INPUT PARSING
# ============================================================================

function ConvertTo-UniqueUpnList {
    param([string[]]$Values)
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Values)) {
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $trimmed = $v.Trim()
        if ($trimmed.StartsWith('#')) { continue }
        $key = $trimmed.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [void]$out.Add($trimmed)
    }
    # -NoEnumerate keeps List[string] intact for 0- and 1-item results.
    Write-Output -NoEnumerate $out
}

function ConvertTo-UpnListFromText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $parts = $Text -split '[\r\n,;]+'
    return ConvertTo-UniqueUpnList -Values $parts
}

function Resolve-MfaUpnColumn {
    param([string[]]$Headers)
    $headerList = @($Headers)
    foreach ($preferred in $script:CsvUpnColumns) {
        foreach ($h in $headerList) {
            if ([string]::Equals($h, $preferred, [StringComparison]::OrdinalIgnoreCase)) {
                return $h
            }
        }
    }
    return $null
}

function Import-MfaUpnCsv {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "CSV file not found: $Path"
    }

    # Wrap in @() so a single data row is still a 1-element array (PS 5.1 pitfall).
    $rows = @(Import-Csv -Path $Path -Encoding UTF8 -ErrorAction Stop)
    if ($rows.Count -eq 0) {
        return @{ Column = $null; Upns = [string[]]@(); Headers = @(); Warning = 'CSV is empty.'; UserCount = 0 }
    }

    $headers = @($rows[0].PSObject.Properties.Name)
    $column = Resolve-MfaUpnColumn -Headers $headers
    $warning = $null
    if ([string]::IsNullOrWhiteSpace($column)) {
        $column = $headers[0]
        $warning = "No UPN column found; using first column '$column'."
    }

    $values = New-Object System.Collections.Generic.List[string]
    foreach ($row in $rows) {
        $val = $row.$column
        if (-not [string]::IsNullOrWhiteSpace([string]$val)) {
            $values.Add(([string]$val).Trim()) | Out-Null
        }
    }

    $upns = ConvertTo-UniqueUpnList -Values $values.ToArray()
    return @{
        Column    = $column
        Upns      = $upns
        Headers   = $headers
        Warning   = $warning
        UserCount = $upns.Count
    }
}

function Test-MfaPreviewMode {
    if ($script:ForcePreview) { return $true }
    return $false
}

function New-MfaResultObject {
    param(
        [string]$UPN,
        [string]$Status = 'Failed',
        [string]$DisplayName = '',
        [string]$UserId = '',
        [int]$MethodsFound = 0,
        [int]$MethodsRemoved = 0,
        [int]$MethodsRemaining = 0,
        [string]$RemovedTypes = '',
        [string]$RemainingTypes = '',
        [string]$SessionsRevoked = 'No',
        [string]$TapIssued = 'No',
        [string]$TapCode = '',
        [string]$TapExpires = '',
        [string]$Message = '',
        [string]$UserType = ''
    )

    return [PSCustomObject][ordered]@{
        Timestamp        = Get-MfaTimestamp
        UPN              = $UPN
        DisplayName      = $DisplayName
        UserId           = $UserId
        UserType         = $UserType
        Status           = $Status
        MethodsFound     = $MethodsFound
        MethodsRemoved   = $MethodsRemoved
        MethodsRemaining = $MethodsRemaining
        RemovedTypes     = $RemovedTypes
        RemainingTypes   = $RemainingTypes
        SessionsRevoked  = $SessionsRevoked
        TapIssued        = $TapIssued
        TapCode          = $TapCode
        TapExpires       = $TapExpires
        Message          = $Message
    }
}

function Add-MfaResult {
    param($Result)
    [void]$script:MfaResults.Add($Result)
}

function Clear-MfaResults {
    $script:MfaResults.Clear()
}

function Get-MfaScopeShortName {
    param([string]$Scope)
    if ([string]::IsNullOrWhiteSpace($Scope)) { return $Scope }
    $parts = $Scope -split '/'
    return $parts[-1]
}

function Test-MfaScopeGranted {
    param([string]$Required)
    foreach ($g in @($script:GrantedScopes)) {
        $short = Get-MfaScopeShortName -Scope $g
        if ([string]::Equals($short, $Required, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        if ([string]::Equals($g, $Required, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

# ============================================================================
# DEMO TENANT (in-memory Graph stand-in)
# ============================================================================

function New-MfaDemoMethod {
    param(
        [string]$Id,
        [string]$Type,
        [string]$Details = '',
        [switch]$IsDefault
    )
    $ap = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    $ap['@odata.type'] = $Type
    return [PSCustomObject]@{
        Id                    = $Id
        OdataType             = $Type
        Type                  = $Type
        Details               = $Details
        IsDefault             = [bool]$IsDefault
        AdditionalProperties  = $ap
    }
}

function Initialize-MfaDemoTenant {
    $script:DemoUsers = @{}

    $aliceMethods = New-Object System.Collections.ArrayList
    [void]$aliceMethods.Add((New-MfaDemoMethod -Id 'pwd-alice' -Type $script:PasswordMethodType -Details 'password'))
    [void]$aliceMethods.Add((New-MfaDemoMethod -Id 'phone-alice' -Type '#microsoft.graph.phoneAuthenticationMethod' -Details '+1 5550100 | mobile' -IsDefault))
    [void]$aliceMethods.Add((New-MfaDemoMethod -Id 'auth-alice' -Type '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' -Details 'iPhone 15'))
    [void]$aliceMethods.Add((New-MfaDemoMethod -Id 'fido-alice' -Type '#microsoft.graph.fido2AuthenticationMethod' -Details 'YubiKey 5'))

    $bobMethods = New-Object System.Collections.ArrayList
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'pwd-bob' -Type $script:PasswordMethodType -Details 'password'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'oath-bob' -Type '#microsoft.graph.softwareOathAuthenticationMethod' -Details 'TOTP'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'email-bob' -Type '#microsoft.graph.emailAuthenticationMethod' -Details 'bob.alt@contoso.com'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'tap-bob' -Type '#microsoft.graph.temporaryAccessPassAuthenticationMethod' -Details 'existing TAP'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'plat-bob' -Type '#microsoft.graph.platformCredentialAuthenticationMethod' -Details 'Windows Hello'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'whfb-bob' -Type '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod' -Details 'BOB-LAPTOP'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'qr-bob' -Type '#microsoft.graph.qrCodePinAuthenticationMethod' -Details 'badge'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'ext-bob' -Type '#microsoft.graph.externalAuthenticationMethod' -Details 'Okta'))
    [void]$bobMethods.Add((New-MfaDemoMethod -Id 'hw-bob' -Type '#microsoft.graph.hardwareOathAuthenticationMethod' -Details 'serial-99'))

    $caraMethods = New-Object System.Collections.ArrayList
    [void]$caraMethods.Add((New-MfaDemoMethod -Id 'pwd-cara' -Type $script:PasswordMethodType -Details 'password'))

    $guestMethods = New-Object System.Collections.ArrayList
    [void]$guestMethods.Add((New-MfaDemoMethod -Id 'pwd-guest' -Type $script:PasswordMethodType -Details 'password'))
    [void]$guestMethods.Add((New-MfaDemoMethod -Id 'phone-guest' -Type '#microsoft.graph.phoneAuthenticationMethod' -Details '+44 5550199' -IsDefault))

    $selfMethods = New-Object System.Collections.ArrayList
    [void]$selfMethods.Add((New-MfaDemoMethod -Id 'pwd-self' -Type $script:PasswordMethodType -Details 'password'))
    [void]$selfMethods.Add((New-MfaDemoMethod -Id 'auth-self' -Type '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' -Details 'Pixel'))

    $script:DemoUsers['alice@contoso.com'] = [PSCustomObject]@{
        Id                    = '11111111-1111-1111-1111-111111111111'
        DisplayName           = 'Alice Admin'
        UserPrincipalName     = 'alice@contoso.com'
        Mail                  = 'alice@contoso.com'
        AccountEnabled        = $true
        UserType              = 'Member'
        OnPremisesSyncEnabled = $false
        Methods               = $aliceMethods
        SessionsRevoked       = $false
        LastTap               = $null
    }
    $script:DemoUsers['bob@contoso.com'] = [PSCustomObject]@{
        Id                    = '22222222-2222-2222-2222-222222222222'
        DisplayName           = 'Bob Builder'
        UserPrincipalName     = 'bob@contoso.com'
        Mail                  = 'bob@contoso.com'
        AccountEnabled        = $true
        UserType              = 'Member'
        OnPremisesSyncEnabled = $true
        Methods               = $bobMethods
        SessionsRevoked       = $false
        LastTap               = $null
    }
    $script:DemoUsers['cara@contoso.com'] = [PSCustomObject]@{
        Id                    = '33333333-3333-3333-3333-333333333333'
        DisplayName           = 'Cara Clean'
        UserPrincipalName     = 'cara@contoso.com'
        Mail                  = 'cara@contoso.com'
        AccountEnabled        = $true
        UserType              = 'Member'
        OnPremisesSyncEnabled = $false
        Methods               = $caraMethods
        SessionsRevoked       = $false
        LastTap               = $null
    }
    $script:DemoUsers['guest@fabrikam.com'] = [PSCustomObject]@{
        Id                    = '44444444-4444-4444-4444-444444444444'
        DisplayName           = 'Guest User'
        UserPrincipalName     = 'guest_fabrikam.com#EXT#@contoso.com'
        Mail                  = 'guest@fabrikam.com'
        AccountEnabled        = $true
        UserType              = 'Guest'
        OnPremisesSyncEnabled = $false
        Methods               = $guestMethods
        SessionsRevoked       = $false
        LastTap               = $null
    }
    $script:DemoUsers['admin@contoso.com'] = [PSCustomObject]@{
        Id                    = '55555555-5555-5555-5555-555555555555'
        DisplayName           = 'Helpdesk Admin'
        UserPrincipalName     = 'admin@contoso.com'
        Mail                  = 'admin@contoso.com'
        AccountEnabled        = $true
        UserType              = 'Member'
        OnPremisesSyncEnabled = $false
        Methods               = $selfMethods
        SessionsRevoked       = $false
        LastTap               = $null
    }

    $script:ConnectedAccount = 'admin@contoso.com'
    $script:ConnectedTenant = 'contoso-demo-tenant'
    $script:GrantedScopes = @($script:RequiredScopes)
}

function Get-MfaDemoUser {
    param([string]$UserId)
    if ([string]::IsNullOrWhiteSpace($UserId)) { return $null }
    $key = $UserId.ToLowerInvariant()
    foreach ($k in @($script:DemoUsers.Keys)) {
        $u = $script:DemoUsers[$k]
        if ($k -eq $key) { return $u }
        if ($u.UserPrincipalName -and $u.UserPrincipalName.ToLowerInvariant() -eq $key) { return $u }
        if ($u.Mail -and $u.Mail.ToLowerInvariant() -eq $key) { return $u }
        if ($u.Id -and $u.Id.ToLowerInvariant() -eq $key) { return $u }
    }
    return $null
}

# ============================================================================
# GRAPH / DEMO DATA ACCESS
# ============================================================================

function Test-MfaGraphConnection {
    if ($script:DemoModeEnabled) {
        return -not [string]::IsNullOrWhiteSpace($script:ConnectedAccount)
    }
    $ctx = $null
    try { $ctx = Get-MgContext -ErrorAction Stop } catch { return $false }
    if ($null -eq $ctx) { return $false }
    if ($null -eq $ctx.Account -and $null -eq $ctx.AppName) { return $false }
    return $true
}

function Import-MfaGraphModules {
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($mod in $script:RequiredModules) {
        $installed = Get-Module -ListAvailable -Name $mod -ErrorAction SilentlyContinue
        if (-not $installed) { [void]$missing.Add($mod) }
    }
    return @($missing.ToArray())
}

function Install-MfaGraphModules {
    param([switch]$Quiet)

    if ($script:DemoModeEnabled) {
        Write-MfaLog 'Demo mode: skipping Graph module install.' 'INFO'
        return $true
    }

    $missing = @(Import-MfaGraphModules)
    if ($missing.Count -gt 0) {
        if (-not $Quiet) {
            Write-Host ""
            Write-Host "  Missing modules: $($missing -join ', ')" -ForegroundColor Yellow
        }
        $doInstall = $true
        if (-not $script:ForceConfirm -and -not $Quiet) {
            $doInstall = Read-MfaYesNo -Prompt 'Install missing Microsoft.Graph modules for CurrentUser?'
        }
        if (-not $doInstall) {
            Write-MfaLog 'Cannot continue without Microsoft.Graph modules.' 'ERROR'
            return $false
        }
        foreach ($mod in $missing) {
            Write-MfaLog "Installing $mod ..." 'INFO'
            try {
                Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
                Write-MfaLog "Installed $mod" 'SUCCESS'
            }
            catch {
                Write-MfaLog "Failed to install ${mod}: $($_.Exception.Message)" 'ERROR'
                return $false
            }
        }
    }

    foreach ($mod in $script:RequiredModules) {
        try {
            Import-Module $mod -ErrorAction Stop
        }
        catch {
            Write-MfaLog "Failed to import ${mod}: $($_.Exception.Message)" 'ERROR'
            return $false
        }
    }
    Write-MfaLog 'Microsoft.Graph modules imported.' 'SUCCESS'
    return $true
}

function Update-MfaConnectionState {
    if ($script:DemoModeEnabled) {
        if ([string]::IsNullOrWhiteSpace($script:ConnectedAccount)) {
            Initialize-MfaDemoTenant
        }
        return $true
    }

    $ctx = $null
    try { $ctx = Get-MgContext -ErrorAction Stop } catch { $ctx = $null }
    if ($null -eq $ctx) {
        $script:ConnectedAccount = $null
        $script:ConnectedTenant = $null
        $script:GrantedScopes = @()
        return $false
    }

    $script:ConnectedAccount = $ctx.Account
    $script:ConnectedTenant = $ctx.TenantId
    $script:GrantedScopes = @($ctx.Scopes)
    return $true
}

function Connect-MfaGraph {
    param([switch]$Quiet)

    if ($script:DemoModeEnabled) {
        Initialize-MfaDemoTenant
        Write-MfaLog "Demo mode connected as $($script:ConnectedAccount)" 'SUCCESS'
        return $true
    }

    if (-not (Install-MfaGraphModules -Quiet:$Quiet)) { return $false }

    if (Test-MfaGraphConnection) {
        [void](Update-MfaConnectionState)
        if (-not $Quiet -and -not $script:ForceConfirm) {
            Write-Host "  Already connected as $($script:ConnectedAccount)" -ForegroundColor Green
            $reuse = Read-MfaYesNo -Prompt 'Use this connection?'
            if ($reuse) { return $true }
            try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
        }
        elseif ($Quiet -or $script:ForceConfirm) {
            return $true
        }
    }

    $scopes = @($script:RequiredScopes + $script:OptionalScopes)
    Write-MfaLog ("Connecting to Microsoft Graph with scopes: " + ($scopes -join ', ')) 'INFO'
    try {
        Connect-MgGraph -Scopes $scopes -ErrorAction Stop | Out-Null
        Start-Sleep -Milliseconds 400
        if (-not (Update-MfaConnectionState)) {
            Write-MfaLog 'Connect-MgGraph returned but no context is available.' 'ERROR'
            return $false
        }
        Write-MfaLog "Connected as $($script:ConnectedAccount) (tenant $($script:ConnectedTenant))" 'SUCCESS'
        $missing = @($script:RequiredScopes | Where-Object { -not (Test-MfaScopeGranted -Required $_) })
        if ($missing.Count -gt 0) {
            Write-MfaLog ("Granted scopes are missing: " + ($missing -join ', ') + ". Admin consent may be required.") 'WARN'
        }
        return $true
    }
    catch {
        Write-MfaLog "Graph connection failed: $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Disconnect-MfaGraph {
    if ($script:DemoModeEnabled) {
        $script:ConnectedAccount = $null
        $script:ConnectedTenant = $null
        $script:GrantedScopes = @()
        Write-MfaLog 'Demo mode disconnected.' 'INFO'
        return
    }
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
    $script:ConnectedAccount = $null
    $script:ConnectedTenant = $null
    $script:GrantedScopes = @()
    Write-MfaLog 'Disconnected from Microsoft Graph.' 'INFO'
}

function Get-MfaDirectoryUser {
    param([string]$UserId)

    if ($script:DemoModeEnabled) {
        $u = Get-MfaDemoUser -UserId $UserId
        if ($null -eq $u) { throw "User not found: $UserId" }
        return $u
    }

    $props = @('Id', 'DisplayName', 'UserPrincipalName', 'Mail', 'AccountEnabled', 'UserType', 'OnPremisesSyncEnabled')
    try {
        return Invoke-MfaGraphRetry -Operation {
            Get-MgUser -UserId $UserId -Property $props -ErrorAction Stop
        }
    }
    catch {
        $escaped = $UserId.Replace("'", "''")
        $filter = "userPrincipalName eq '$escaped' or mail eq '$escaped'"
        $matches = @(Invoke-MfaGraphRetry -Operation {
            Get-MgUser -Filter $filter -Property $props -ErrorAction Stop
        })
        if ($matches.Count -eq 1) { return $matches[0] }
        if ($matches.Count -gt 1) { throw "Multiple users matched '$UserId'." }
        throw "User not found: $UserId"
    }
}

function Get-MfaDirectoryMethods {
    param($User)

    if ($script:DemoModeEnabled) {
        return @($User.Methods)
    }

    return @(Invoke-MfaGraphRetry -Operation {
        Get-MgUserAuthenticationMethod -UserId $User.Id -ErrorAction Stop
    })
}

function Remove-MfaDirectoryMethod {
    param(
        $User,
        $Method,
        [string]$OdataType
    )

    if ($script:DemoModeEnabled) {
        Invoke-MfaGraphRetry -Operation {
            if ($script:DemoThrottleRemaining -gt 0) {
                $script:DemoThrottleRemaining--
                throw "Too many requests (429 throttling simulated)"
            }
            $removable = @($User.Methods | Where-Object {
                -not (Test-MfaPasswordMethod -OdataType (Get-MfaMethodOdataType -Method $_))
            })
            $target = $null
            foreach ($m in $User.Methods) {
                if ($m.Id -eq $Method.Id) { $target = $m; break }
            }
            if ($null -eq $target) { throw "Method $($Method.Id) not found." }
            $others = @($removable | Where-Object { $_.Id -ne $target.Id })
            if ($target.IsDefault -and $others.Count -gt 0) {
                throw "Cannot delete the default authentication method until it is the last remaining method."
            }
            [void]$User.Methods.Remove($target)
        }
        return
    }

    $def = Get-MfaMethodDefinition -OdataType $OdataType
    $path = $null
    $apiVersion = 'v1.0'
    $cmdlet = $null
    $idParam = $null
    if ($def) {
        $path = $def.Path
        $apiVersion = $def.ApiVersion
        $cmdlet = $def.Cmdlet
        $idParam = $def.IdParam
    }
    else {
        $path = Get-MfaDerivedGraphPath -OdataType $OdataType
    }

    $removed = $false
    if ($cmdlet -and (Get-Command -Name $cmdlet -ErrorAction SilentlyContinue)) {
        $params = @{
            UserId      = $User.Id
            ErrorAction = 'Stop'
            Confirm     = $false
        }
        $params[$idParam] = $Method.Id
        Invoke-MfaGraphRetry -Operation { & $cmdlet @params | Out-Null }
        $removed = $true
    }

    if (-not $removed) {
        if ([string]::IsNullOrWhiteSpace($path)) {
            throw "No Graph path mapping for authentication method type '$OdataType'."
        }
        $encodedUser = [uri]::EscapeDataString([string]$User.Id)
        $encodedMethod = [uri]::EscapeDataString([string]$Method.Id)
        $uri = "https://graph.microsoft.com/$apiVersion/users/$encodedUser/authentication/$path/$encodedMethod"
        Invoke-MfaGraphRetry -Operation {
            Invoke-MgGraphRequest -Method DELETE -Uri $uri -ErrorAction Stop | Out-Null
        }
    }
}

function Revoke-MfaDirectorySessions {
    param($User)

    if ($script:DemoModeEnabled) {
        $User.SessionsRevoked = $true
        return
    }

    if (-not (Test-MfaScopeGranted -Required 'User.RevokeSessions.All') -and
        -not (Test-MfaScopeGranted -Required 'User.ReadWrite.All') -and
        -not (Test-MfaScopeGranted -Required 'Directory.ReadWrite.All')) {
        throw "Missing User.RevokeSessions.All (or User.ReadWrite.All) — cannot revoke sessions."
    }

    Invoke-MfaGraphRetry -Operation {
        Revoke-MgUserSignInSession -UserId $User.Id -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

function New-MfaDirectoryTap {
    param(
        $User,
        [int]$LifetimeMinutes,
        [bool]$OneTime
    )

    if ($script:DemoModeEnabled) {
        $existing = @($User.Methods | Where-Object {
            (Get-MfaMethodOdataType -Method $_) -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethod'
        })
        foreach ($e in $existing) { [void]$User.Methods.Remove($e) }
        $tapId = 'tap-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $code = 'DEMO-' + (Get-Random -Minimum 100000 -Maximum 999999)
        $expires = (Get-Date).AddMinutes($LifetimeMinutes)
        [void]$User.Methods.Add((New-MfaDemoMethod -Id $tapId -Type '#microsoft.graph.temporaryAccessPassAuthenticationMethod' -Details $code))
        $User.LastTap = @{ Code = $code; Expires = $expires }
        return [PSCustomObject]@{ TemporaryAccessPass = $code; LifetimeInMinutes = $LifetimeMinutes; Expires = $expires }
    }

    $methods = @(Get-MfaDirectoryMethods -User $User)
    foreach ($m in $methods) {
        $t = Get-MfaMethodOdataType -Method $m
        if ($t -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethod') {
            Remove-MfaDirectoryMethod -User $User -Method $m -OdataType $t
        }
    }

    $body = @{
        lifetimeInMinutes = $LifetimeMinutes
        isUsableOnce      = $OneTime
    }

    if (Get-Command -Name New-MgUserAuthenticationTemporaryAccessPassMethod -ErrorAction SilentlyContinue) {
        $tap = Invoke-MfaGraphRetry -Operation {
            New-MgUserAuthenticationTemporaryAccessPassMethod -UserId $User.Id -BodyParameter $body -ErrorAction Stop
        }
        $code = $tap.TemporaryAccessPass
        if (-not $code -and $tap.AdditionalProperties -is [System.Collections.IDictionary]) {
            $tapProps = $tap.AdditionalProperties
            if ($tapProps.Contains('temporaryAccessPass')) {
                $code = $tapProps['temporaryAccessPass']
            }
        }
        return [PSCustomObject]@{
            TemporaryAccessPass = $code
            LifetimeInMinutes   = $LifetimeMinutes
            Expires             = (Get-Date).AddMinutes($LifetimeMinutes)
        }
    }

    $encodedUser = [uri]::EscapeDataString([string]$User.Id)
    $uri = "https://graph.microsoft.com/v1.0/users/$encodedUser/authentication/temporaryAccessPassMethods"
    $json = $body | ConvertTo-Json -Compress
    $tap = Invoke-MfaGraphRetry -Operation {
        Invoke-MgGraphRequest -Method POST -Uri $uri -Body $json -ContentType 'application/json' -ErrorAction Stop
    }
    $code = $null
    if ($tap.temporaryAccessPass) { $code = $tap.temporaryAccessPass }
    elseif ($tap.TemporaryAccessPass) { $code = $tap.TemporaryAccessPass }
    return [PSCustomObject]@{
        TemporaryAccessPass = $code
        LifetimeInMinutes   = $LifetimeMinutes
        Expires             = (Get-Date).AddMinutes($LifetimeMinutes)
    }
}

# ============================================================================
# CORE RESET
# ============================================================================

function Get-MfaRemovableMethods {
    param($Methods)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($m in @($Methods)) {
        $t = Get-MfaMethodOdataType -Method $m
        if (Test-MfaPasswordMethod -OdataType $t) { continue }
        [void]$out.Add($m)
    }
    return @($out.ToArray())
}

function Reset-MfaUser {
    param(
        [Parameter(Mandatory = $true)]
        [string]$UPN,
        [switch]$Preview,
        [switch]$IssueTapForUser,
        [switch]$SkipSessions,
        [switch]$AllowSelfReset
    )

    $isPreview = [bool]$Preview -or (Test-MfaPreviewMode)
    $wantTap = [bool]$IssueTapForUser
    if (-not $PSBoundParameters.ContainsKey('IssueTapForUser')) { $wantTap = [bool]$script:IssueTap }
    $skipSess = [bool]$SkipSessions
    if (-not $PSBoundParameters.ContainsKey('SkipSessions')) { $skipSess = [bool]$script:SkipRevokeSessions }

    $result = New-MfaResultObject -UPN $UPN

    try {
        $user = Get-MfaDirectoryUser -UserId $UPN
        $result.DisplayName = $user.DisplayName
        $result.UserId = $user.Id
        $result.UserType = $user.UserType
        $result.UPN = $user.UserPrincipalName
        if ([string]::IsNullOrWhiteSpace($result.UPN)) { $result.UPN = $UPN }

        if ($user.PSObject.Properties['AccountEnabled'] -and $user.AccountEnabled -eq $false) {
            Write-MfaLog "User $($result.UPN) is disabled; MFA methods can still be cleared." 'WARN'
        }
        if ($user.UserType -eq 'Guest') {
            Write-MfaLog "User $($result.UPN) is a Guest; session revoke may not apply to the home tenant." 'WARN'
        }
        if ($user.OnPremisesSyncEnabled) {
            Write-MfaLog "User $($result.UPN) is synced from on-premises AD." 'INFO'
        }

        $selfUpn = $script:ConnectedAccount
        if (-not $AllowSelfReset -and $selfUpn -and $result.UPN -and
            [string]::Equals($result.UPN, $selfUpn, [StringComparison]::OrdinalIgnoreCase)) {
            $result.Status = 'Failed'
            $result.Message = 'Refusing to reset MFA for the signed-in operator. Re-run with confirmation if intentional.'
            Write-MfaLog $result.Message 'ERROR'
            return $result
        }

        $methods = @(Get-MfaDirectoryMethods -User $user)
        $removable = @(Get-MfaRemovableMethods -Methods $methods)
        $result.MethodsFound = $removable.Count
        $foundNames = @($removable | ForEach-Object { Get-MfaMethodDisplayName -OdataType (Get-MfaMethodOdataType -Method $_) })
        Write-MfaLog "$($result.UPN): found $($removable.Count) removable method(s): $($foundNames -join ', ')" 'INFO'

        if ($isPreview) {
            $result.Status = 'Preview'
            $result.MethodsRemaining = $removable.Count
            $result.RemainingTypes = ($foundNames -join '; ')
            $result.Message = 'Preview only — no methods removed.'
            if ($wantTap) { $result.Message += ' TAP would be issued after reset.' }
            if (-not $skipSess) { $result.Message += ' Sessions would be revoked.' }
            return $result
        }

        $removedNames = New-Object System.Collections.Generic.List[string]
        $hardFailures = New-Object System.Collections.Generic.List[string]
        $maxPasses = [Math]::Max(4, $removable.Count + 2)
        $pass = 0
        $removedCount = 0

        while ($pass -lt $maxPasses) {
            $pass++
            $current = @(Get-MfaRemovableMethods -Methods (Get-MfaDirectoryMethods -User $user))
            if ($current.Count -eq 0) { break }

            $removedThisPass = 0
            foreach ($m in $current) {
                $t = Get-MfaMethodOdataType -Method $m
                $display = Get-MfaMethodDisplayName -OdataType $t
                try {
                    Remove-MfaDirectoryMethod -User $user -Method $m -OdataType $t
                    $removedThisPass++
                    $removedCount++
                    $removedNames.Add($display) | Out-Null
                    Write-MfaLog "  Removed $display ($($m.Id))" 'SUCCESS'
                }
                catch {
                    if (Test-MfaDefaultMethodError -ErrorRecord $_) {
                        Write-MfaLog "  $display is default — will retry after other methods are gone." 'WARN'
                    }
                    else {
                        $err = Get-MfaErrorText -ErrorRecord $_
                        Write-MfaLog "  Failed to remove ${display}: $err" 'ERROR'
                        $hardFailures.Add("${display}: $err") | Out-Null
                    }
                }
            }

            if ($removedThisPass -eq 0) {
                $still = @(Get-MfaRemovableMethods -Methods (Get-MfaDirectoryMethods -User $user))
                if ($still.Count -gt 0 -and $hardFailures.Count -eq 0) {
                    foreach ($m in $still) {
                        $t = Get-MfaMethodOdataType -Method $m
                        $display = Get-MfaMethodDisplayName -OdataType $t
                        try {
                            Remove-MfaDirectoryMethod -User $user -Method $m -OdataType $t
                            $removedCount++
                            $removedNames.Add($display) | Out-Null
                            Write-MfaLog "  Removed default $display on final pass." 'SUCCESS'
                        }
                        catch {
                            $err = Get-MfaErrorText -ErrorRecord $_
                            $hardFailures.Add("${display}: $err") | Out-Null
                            Write-MfaLog "  Still could not remove ${display}: $err" 'ERROR'
                        }
                    }
                }
                break
            }
        }

        $remaining = @(Get-MfaRemovableMethods -Methods (Get-MfaDirectoryMethods -User $user))
        $remainNames = @($remaining | ForEach-Object { Get-MfaMethodDisplayName -OdataType (Get-MfaMethodOdataType -Method $_) })
        $result.MethodsRemoved = $removedCount
        $result.MethodsRemaining = $remaining.Count
        $result.RemovedTypes = ($removedNames -join '; ')
        $result.RemainingTypes = ($remainNames -join '; ')

        $sessionNote = ''
        if (-not $skipSess) {
            try {
                Revoke-MfaDirectorySessions -User $user
                $result.SessionsRevoked = 'Yes'
                Write-MfaLog "  Sign-in sessions revoked for $($result.UPN)." 'SUCCESS'
            }
            catch {
                $result.SessionsRevoked = 'Failed'
                $sessionNote = " Session revoke failed: $(Get-MfaErrorText -ErrorRecord $_)"
                Write-MfaLog $sessionNote.Trim() 'ERROR'
            }
        }
        else {
            $result.SessionsRevoked = 'Skipped'
        }

        $tapNote = ''
        if ($wantTap -and $remaining.Count -eq 0) {
            try {
                $tap = New-MfaDirectoryTap -User $user -LifetimeMinutes $script:TapLifetimeMinutes -OneTime $script:TapOneTime
                $result.TapIssued = 'Yes'
                $result.TapCode = [string]$tap.TemporaryAccessPass
                if ($tap.Expires) {
                    $result.TapExpires = (Get-Date $tap.Expires -Format 'yyyy-MM-dd HH:mm:ss')
                }
                $tapNote = " TAP issued (lifetime $($script:TapLifetimeMinutes) min)."
                Write-MfaLog "  TAP issued for $($result.UPN). Treat this code as a credential." 'SUCCESS'
            }
            catch {
                $result.TapIssued = 'Failed'
                $tapNote = " TAP issuance failed: $(Get-MfaErrorText -ErrorRecord $_)"
                Write-MfaLog $tapNote.Trim() 'ERROR'
            }
        }
        elseif ($wantTap -and $remaining.Count -gt 0) {
            $result.TapIssued = 'Skipped'
            $tapNote = ' TAP skipped because some methods remain.'
        }

        $failText = ''
        if ($hardFailures.Count -gt 0) {
            $failText = ' Errors: ' + ($hardFailures -join ' | ')
        }

        if ($remaining.Count -eq 0 -and $hardFailures.Count -eq 0) {
            $result.Status = 'Success'
            $result.Message = "MFA reset complete ($removedCount method(s) removed).$sessionNote$tapNote"
        }
        elseif ($removedCount -gt 0) {
            $result.Status = 'Partial'
            $result.Message = "Removed $removedCount method(s); $($remaining.Count) remain ($($remainNames -join ', ')).$failText$sessionNote$tapNote"
        }
        else {
            $result.Status = 'Failed'
            if ($result.MethodsFound -eq 0) {
                $result.Status = 'Success'
                $result.Message = "No removable MFA methods registered.$sessionNote$tapNote"
            }
            else {
                $result.Message = "No methods removed.$failText$sessionNote"
            }
        }
    }
    catch {
        $result.Status = 'Failed'
        $result.Message = Get-MfaErrorText -ErrorRecord $_
        Write-MfaLog "$UPN failed: $($result.Message)" 'ERROR'
    }

    return $result
}

function Invoke-MfaResetBatch {
    param(
        [string[]]$UpnList,
        [switch]$Preview
    )

    $list = ConvertTo-UniqueUpnList -Values $UpnList
    Clear-MfaResults
    $i = 0
    foreach ($upn in $list) {
        $i++
        Write-MfaLog "[$i/$($list.Count)] Processing $upn" 'INFO'
        $allowSelf = $false
        if ($script:ForceConfirm) { $allowSelf = $true }
        $result = Reset-MfaUser -UPN $upn -Preview:$Preview -AllowSelfReset:$allowSelf
        Add-MfaResult -Result $result
        Invoke-MfaUiPump
        if ($script:DelayMs -gt 0 -and $i -lt $list.Count -and -not $SelfTest) {
            Start-Sleep -Milliseconds $script:DelayMs
        }
    }
    return @($script:MfaResults)
}

function Export-MfaResults {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $dir = Get-MfaOutputDirectory
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $Path = Join-Path $dir "MFA_Reset_Results_$stamp.csv"
    }
    $rows = @($script:MfaResults)
    if ($rows.Count -eq 0) {
        Write-MfaLog 'No results to export.' 'WARN'
        return $null
    }
    $rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
    Write-MfaLog "Results exported: $Path" 'SUCCESS'
    $hasTap = @($rows | Where-Object { $_.TapCode })
    if ($hasTap.Count -gt 0) {
        Write-MfaLog 'WARNING: result CSV contains Temporary Access Pass codes. Treat it as a secret and delete it after use.' 'WARN'
    }
    return $Path
}

# ============================================================================
# CONSOLE HELPERS
# ============================================================================

function Read-MfaYesNo {
    param([string]$Prompt)
    Write-Host ""
    Write-Host "  $Prompt (Y/N): " -ForegroundColor Yellow -NoNewline
    $answer = Read-Host
    if ($answer -eq 'Y' -or $answer -eq 'y' -or $answer -eq 'Yes' -or $answer -eq 'yes') {
        return $true
    }
    return $false
}

function Wait-MfaContinue {
    Write-Host ""
    Write-Host "  Press ENTER to continue..." -ForegroundColor DarkGray
    try { Read-Host | Out-Null } catch { }
}

function Show-MfaBanner {
    try { Clear-Host } catch { }
    Write-Host ""
    Write-Host "  =======================================================" -ForegroundColor Cyan
    Write-Host "         ENTRA ID MFA RESET TOOL  v$($script:AppVersion)" -ForegroundColor Cyan
    Write-Host "         PowerShell 5.1+  |  ISE compatible" -ForegroundColor Cyan
    Write-Host "  =======================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Show-MfaConnectionStatus {
    $connected = Test-MfaGraphConnection
    Write-Host "  Status: " -NoNewline
    if ($connected) {
        [void](Update-MfaConnectionState)
        $label = 'CONNECTED'
        if ($script:DemoModeEnabled) { $label = 'DEMO' }
        Write-Host $label -ForegroundColor Green -NoNewline
        Write-Host " ($($script:ConnectedAccount))" -ForegroundColor Gray
    }
    else {
        Write-Host "NOT CONNECTED" -ForegroundColor Red
    }
}

function Select-MfaCsvPath {
    if ($script:IsWindowsDesktop) {
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Title = 'Select CSV file with user UPNs'
        $dialog.Filter = 'CSV Files (*.csv)|*.csv|All Files (*.*)|*.*'
        $dialog.InitialDirectory = Get-MfaOutputDirectory
        $result = $dialog.ShowDialog()
        if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dialog.FileName
        }
        return ''
    }
    Write-Host "  CSV path: " -ForegroundColor Cyan -NoNewline
    return (Read-Host)
}

function Confirm-MfaReset {
    param(
        [string[]]$UpnList,
        [switch]$Preview
    )
    if ($Preview) { return $true }
    if ($script:ForceConfirm) { return $true }

    Write-Host ""
    Write-Host "  WARNING: This removes MFA/passwordless methods (not the password)" -ForegroundColor Red
    Write-Host "  and can revoke all sign-in sessions. Users must re-register MFA." -ForegroundColor Red
    if ($script:IssueTap) {
        Write-Host "  A Temporary Access Pass will be issued after a clean reset." -ForegroundColor Yellow
    }
    $n = @($UpnList).Count
    return (Read-MfaYesNo -Prompt "Proceed with MFA reset for $n user(s)?")
}

function Show-MfaBatchSummary {
    param($Results)
    $rows = @($Results)
    $success = @($rows | Where-Object { $_.Status -eq 'Success' }).Count
    $partial = @($rows | Where-Object { $_.Status -eq 'Partial' }).Count
    $preview = @($rows | Where-Object { $_.Status -eq 'Preview' }).Count
    $failed  = @($rows | Where-Object { $_.Status -eq 'Failed' }).Count

    Write-Host ""
    Write-Host "  =======================================================" -ForegroundColor Cyan
    Write-Host "  COMPLETE" -ForegroundColor Cyan
    Write-Host "  =======================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "    Success: $success" -ForegroundColor Green
    if ($partial -gt 0) { Write-Host "    Partial: $partial" -ForegroundColor Yellow }
    if ($preview -gt 0) { Write-Host "    Preview: $preview" -ForegroundColor Cyan }
    Write-Host "    Failed:  $failed" -ForegroundColor Red
    $taps = @($rows | Where-Object { $_.TapCode })
    foreach ($t in $taps) {
        Write-Host "    TAP $($t.UPN): $($t.TapCode)  expires $($t.TapExpires)" -ForegroundColor Yellow
    }
}

function Invoke-MfaConsoleLookup {
    Show-MfaBanner
    Write-Host "  Lookup authentication methods" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Enter UPN: " -ForegroundColor Cyan -NoNewline
    $upn = Read-Host
    if ([string]::IsNullOrWhiteSpace($upn)) {
        Write-Host "  No UPN entered." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    try {
        $user = Get-MfaDirectoryUser -UserId $upn.Trim()
        $methods = @(Get-MfaDirectoryMethods -User $user)
        Write-Host ""
        Write-Host "  $($user.DisplayName)  <$($user.UserPrincipalName)>" -ForegroundColor White
        Write-Host "  Id: $($user.Id)   Type: $($user.UserType)   Enabled: $($user.AccountEnabled)" -ForegroundColor Gray
        Write-Host ""
        foreach ($m in $methods) {
            $t = Get-MfaMethodOdataType -Method $m
            $display = Get-MfaMethodDisplayName -OdataType $t
            $detail = Get-MfaMethodDetail -Method $m -OdataType $t
            $extra = ''
            if ($detail) { $extra = "  $detail" }
            $color = 'White'
            if (Test-MfaPasswordMethod -OdataType $t) { $color = 'DarkGray' }
            Write-Host "    - $display$extra" -ForegroundColor $color
            Write-Host "      id: $($m.Id)" -ForegroundColor DarkGray
        }
    }
    catch {
        Write-Host "  FAILED: $($_.Exception.Message)" -ForegroundColor Red
    }
    Wait-MfaContinue
}

function Invoke-MfaConsoleCsv {
    param([switch]$Preview)
    Show-MfaBanner
    Write-Host "  Process users from CSV" -ForegroundColor Yellow
    Write-Host "  Accepted columns: $($script:CsvUpnColumns -join ', ')" -ForegroundColor Gray
    Write-Host ""
    $filePath = Select-MfaCsvPath
    if ([string]::IsNullOrWhiteSpace($filePath)) {
        Write-Host "  No file selected." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    try {
        $imported = Import-MfaUpnCsv -Path $filePath
    }
    catch {
        Write-Host "  Failed to read CSV: $($_.Exception.Message)" -ForegroundColor Red
        Wait-MfaContinue
        return
    }
    if ($imported.Warning) { Write-Host "  $($imported.Warning)" -ForegroundColor Yellow }
    Write-Host "  Using column: $($imported.Column)  ($($imported.UserCount) users)" -ForegroundColor Green
    $show = [Math]::Min(5, $imported.UserCount)
    for ($i = 0; $i -lt $show; $i++) {
        Write-Host "    - $($imported.Upns[$i])" -ForegroundColor White
    }
    if ($imported.UserCount -gt 5) {
        Write-Host "    ... and $($imported.UserCount - 5) more" -ForegroundColor DarkGray
    }
    if ($imported.UserCount -eq 0) {
        Wait-MfaContinue
        return
    }
    if (-not (Confirm-MfaReset -UpnList $imported.Upns -Preview:$Preview)) {
        Write-Host "  Cancelled." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    $results = Invoke-MfaResetBatch -UpnList $imported.Upns -Preview:$Preview
    $path = Export-MfaResults
    Show-MfaBatchSummary -Results $results
    if ($path) { Write-Host "    $path" -ForegroundColor White }
    Wait-MfaContinue
}

function Invoke-MfaConsoleSingle {
    param([switch]$Preview)
    Show-MfaBanner
    Write-Host "  Process single user" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Enter UPN: " -ForegroundColor Cyan -NoNewline
    $upn = Read-Host
    if ([string]::IsNullOrWhiteSpace($upn)) {
        Write-Host "  No UPN entered." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    $upn = $upn.Trim()
    if (-not (Confirm-MfaReset -UpnList @($upn) -Preview:$Preview)) {
        Write-Host "  Cancelled." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    Clear-MfaResults
    $result = Reset-MfaUser -UPN $upn -Preview:$Preview
    Add-MfaResult -Result $result
    Write-Host ""
    if ($result.Status -eq 'Success' -or $result.Status -eq 'Preview') {
        Write-Host "  $($result.Status.ToUpper())" -ForegroundColor Green
    }
    elseif ($result.Status -eq 'Partial') {
        Write-Host "  PARTIAL" -ForegroundColor Yellow
    }
    else {
        Write-Host "  FAILED" -ForegroundColor Red
    }
    Write-Host "  $($result.Message)" -ForegroundColor White
    if ($result.TapCode) {
        Write-Host "  TAP: $($result.TapCode)  expires $($result.TapExpires)" -ForegroundColor Yellow
    }
    Wait-MfaContinue
}

function Invoke-MfaConsoleManual {
    param([switch]$Preview)
    Show-MfaBanner
    Write-Host "  Process multiple users (manual entry)" -ForegroundColor Yellow
    Write-Host "  Enter UPNs one per line. Blank line when done." -ForegroundColor Gray
    Write-Host ""
    $upnList = New-Object System.Collections.Generic.List[string]
    $num = 1
    while ($true) {
        Write-Host "  User $num : " -ForegroundColor Cyan -NoNewline
        $upn = Read-Host
        if ([string]::IsNullOrWhiteSpace($upn)) {
            if ($upnList.Count -eq 0) {
                Write-Host "  Enter at least one user." -ForegroundColor Red
                continue
            }
            break
        }
        $upnList.Add($upn.Trim()) | Out-Null
        $num++
    }
    $unique = ConvertTo-UniqueUpnList -Values $upnList.ToArray()
    if (-not (Confirm-MfaReset -UpnList $unique -Preview:$Preview)) {
        Write-Host "  Cancelled." -ForegroundColor Yellow
        Wait-MfaContinue
        return
    }
    $results = Invoke-MfaResetBatch -UpnList $unique -Preview:$Preview
    $path = Export-MfaResults
    Show-MfaBatchSummary -Results $results
    if ($path) { Write-Host "    $path" -ForegroundColor White }
    Wait-MfaContinue
}

function Show-MfaLastResults {
    Show-MfaBanner
    Write-Host "  Last results" -ForegroundColor Yellow
    Write-Host ""
    if ($script:MfaResults.Count -eq 0) {
        Write-Host "  No results yet." -ForegroundColor Gray
        Wait-MfaContinue
        return
    }
    Write-Host ("  {0,-44} {1,-10} {2}" -f 'UPN', 'Status', 'Detail') -ForegroundColor Gray
    foreach ($r in $script:MfaResults) {
        $upnDisplay = $r.UPN
        if ($upnDisplay.Length -gt 44) { $upnDisplay = $upnDisplay.Substring(0, 41) + '...' }
        $upnDisplay = $upnDisplay.PadRight(44)
        $color = 'White'
        switch ($r.Status) {
            'Success' { $color = 'Green' }
            'Partial' { $color = 'Yellow' }
            'Preview' { $color = 'Cyan' }
            default   { $color = 'Red' }
        }
        Write-Host "  $upnDisplay " -NoNewline
        Write-Host ("{0,-10}" -f $r.Status) -ForegroundColor $color -NoNewline
        Write-Host " $($r.Message)"
        if ($r.TapCode) {
            Write-Host "      TAP: $($r.TapCode)" -ForegroundColor Yellow
        }
    }
    Show-MfaBatchSummary -Results $script:MfaResults
    Wait-MfaContinue
}

function Start-MfaConsoleMenu {
    while ($true) {
        Show-MfaBanner
        if ($script:DemoModeEnabled) {
            Write-Host "  DEMO MODE — no live Graph calls" -ForegroundColor Yellow
            Write-Host ""
        }
        Show-MfaConnectionStatus
        Write-Host ""
        Write-Host "  Main Menu" -ForegroundColor Yellow
        Write-Host "  ---------" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "    [1] Connect to Microsoft Graph" -ForegroundColor White
        Write-Host "    [2] Process users from CSV file" -ForegroundColor White
        Write-Host "    [3] Process single user" -ForegroundColor White
        Write-Host "    [4] Process multiple users (manual)" -ForegroundColor White
        Write-Host "    [5] Lookup methods for a user" -ForegroundColor White
        Write-Host "    [6] Preview reset (WhatIf) from CSV" -ForegroundColor White
        Write-Host "    [7] View last results" -ForegroundColor White
        Write-Host "    [8] Toggle TAP issuance (currently $(if ($script:IssueTap) {'ON'} else {'OFF'}))" -ForegroundColor White
        Write-Host "    [9] Toggle session revoke (currently $(if ($script:SkipRevokeSessions) {'OFF'} else {'ON'}))" -ForegroundColor White
        Write-Host "    [0] Exit" -ForegroundColor White
        Write-Host ""
        Write-Host "  Enter choice: " -ForegroundColor Cyan -NoNewline
        $choice = Read-Host
        $connected = Test-MfaGraphConnection

        switch ($choice) {
            '1' { [void](Connect-MfaGraph) }
            '2' {
                if (-not $connected) { Write-Host "  Connect first (option 1)." -ForegroundColor Red; Wait-MfaContinue }
                else { Invoke-MfaConsoleCsv }
            }
            '3' {
                if (-not $connected) { Write-Host "  Connect first (option 1)." -ForegroundColor Red; Wait-MfaContinue }
                else { Invoke-MfaConsoleSingle }
            }
            '4' {
                if (-not $connected) { Write-Host "  Connect first (option 1)." -ForegroundColor Red; Wait-MfaContinue }
                else { Invoke-MfaConsoleManual }
            }
            '5' {
                if (-not $connected) { Write-Host "  Connect first (option 1)." -ForegroundColor Red; Wait-MfaContinue }
                else { Invoke-MfaConsoleLookup }
            }
            '6' {
                if (-not $connected) { Write-Host "  Connect first (option 1)." -ForegroundColor Red; Wait-MfaContinue }
                else { Invoke-MfaConsoleCsv -Preview }
            }
            '7' { Show-MfaLastResults }
            '8' {
                $script:IssueTap = -not $script:IssueTap
                Write-MfaLog "TAP issuance now $(if ($script:IssueTap) {'ON'} else {'OFF'})" 'INFO'
            }
            '9' {
                $script:SkipRevokeSessions = -not $script:SkipRevokeSessions
                Write-MfaLog "Session revoke now $(if ($script:SkipRevokeSessions) {'OFF'} else {'ON'})" 'INFO'
            }
            '0' {
                if ($connected -and -not $script:DemoModeEnabled) { Disconnect-MfaGraph }
                Write-Host "  Goodbye!" -ForegroundColor Green
                return
            }
            default {
                Write-Host "  Invalid choice." -ForegroundColor Red
                Start-Sleep -Milliseconds 600
            }
        }
    }
}

# ============================================================================
# SELF-TEST
# ============================================================================

function Invoke-MfaSelfTest {
    $script:SelfTestQuiet = $true
    $script:DemoModeEnabled = $true
    $script:RetrySleepEnabled = $false
    $script:DelayMs = 0
    $script:ForceConfirm = $true
    $failed = 0
    $passed = 0

    function Assert-Mfa {
        param([string]$Name, [bool]$Condition, [string]$Detail = '')
        if ($Condition) {
            $script:PassedCount++
            Write-Host "  PASS  $Name" -ForegroundColor Green
        }
        else {
            $script:FailedCount++
            Write-Host "  FAIL  $Name  $Detail" -ForegroundColor Red
        }
    }

    $script:PassedCount = 0
    $script:FailedCount = 0

    Write-Host ""
    Write-Host "  Entra ID MFA Reset Tool v$($script:AppVersion) — self-test" -ForegroundColor Cyan
    Write-Host ""

    Initialize-MfaDemoTenant
    Initialize-MfaLogging

    # CSV: single-row count (the original PS 5.1 bug)
    $tmp = [System.IO.Path]::GetTempFileName() + '.csv'
    @"
UserPrincipalName
alice@contoso.com
"@ | Set-Content -Path $tmp -Encoding UTF8
    $one = Import-MfaUpnCsv -Path $tmp
    Assert-Mfa 'CSV single-row yields one UPN' ($one.UserCount -eq 1) "count=$($one.UserCount)"
    Assert-Mfa 'CSV single-row UPN value' ($one.Upns[0] -eq 'alice@contoso.com') "$($one.Upns[0])"
    Assert-Mfa 'CSV prefers UserPrincipalName column' ($one.Column -eq 'UserPrincipalName') $one.Column
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue

    $tmp = [System.IO.Path]::GetTempFileName() + '.csv'
    @"
email,department
bob@contoso.com,IT
BOB@contoso.com,IT
cara@contoso.com,HR
"@ | Set-Content -Path $tmp -Encoding UTF8
    $multi = Import-MfaUpnCsv -Path $tmp
    Assert-Mfa 'CSV Email column (case-insensitive)' ([string]::Equals($multi.Column, 'email', [StringComparison]::OrdinalIgnoreCase)) $multi.Column
    Assert-Mfa 'CSV de-duplicates UPNs' ($multi.UserCount -eq 2) "count=$($multi.UserCount)"
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue

    $tmp = [System.IO.Path]::GetTempFileName() + '.csv'
    @"
SamAccountName,Office
jdoe,HQ
"@ | Set-Content -Path $tmp -Encoding UTF8
    $fb = Import-MfaUpnCsv -Path $tmp
    Assert-Mfa 'CSV unknown header falls back to first column' ($fb.Column -eq 'SamAccountName') $fb.Column
    Assert-Mfa 'CSV fallback warning set' (-not [string]::IsNullOrWhiteSpace($fb.Warning))
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue

    $emptyTmp = [System.IO.Path]::GetTempFileName() + '.csv'
    "UserPrincipalName" | Set-Content -Path $emptyTmp -Encoding UTF8
    $empty = Import-MfaUpnCsv -Path $emptyTmp
    Assert-Mfa 'CSV header-only is empty list' ($empty.UserCount -eq 0 -and @($empty.Upns).Count -eq 0) "count=$($empty.UserCount)"
    Remove-Item -LiteralPath $emptyTmp -ErrorAction SilentlyContinue

    $parsed = ConvertTo-UpnListFromText "alice@contoso.com, bob@contoso.com;`n#comment`n cara@contoso.com `n alice@contoso.com"
    Assert-Mfa 'Text parse splits comma/semicolon/newline' ($parsed.Count -eq 3) "count=$($parsed.Count)"
    Assert-Mfa 'Text parse skips comments' ($parsed -notcontains '#comment')

    $blank = ConvertTo-UniqueUpnList -Values @('', $null, '  ')
    Assert-Mfa 'Blank values yield empty list (not @($null) count 1)' ($blank.Count -eq 0) "count=$($blank.Count)"
    $single = ConvertTo-UniqueUpnList -Values @('jane@contoso.com')
    Assert-Mfa 'Single UPN list Count is 1' ($single.Count -eq 1) "count=$($single.Count)"
    Assert-Mfa 'Single UPN indexer is the address, not the first character' ($single[0] -eq 'jane@contoso.com') "$($single[0])"

    $nullCol = Resolve-MfaUpnColumn -Headers @('Department', 'Office')
    Assert-Mfa 'Resolve-MfaUpnColumn returns null when unmatched' ($null -eq $nullCol)

    $pref = Resolve-MfaUpnColumn -Headers @('Email', 'UserPrincipalName', 'UPN')
    Assert-Mfa 'UserPrincipalName preferred over Email' ($pref -eq 'UserPrincipalName') $pref

    $pwd = Test-MfaPasswordMethod -OdataType $script:PasswordMethodType
    Assert-Mfa 'Password method is skipped' $pwd

    $phoneDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.phoneAuthenticationMethod'
    Assert-Mfa 'Phone method is catalogued' ($null -ne $phoneDef -and $phoneDef.Path -eq 'phoneMethods')
    $tapDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.temporaryAccessPassAuthenticationMethod'
    Assert-Mfa 'TAP method is catalogued' ($null -ne $tapDef)
    $platDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.platformCredentialAuthenticationMethod'
    Assert-Mfa 'Platform credential is catalogued' ($null -ne $platDef)
    $qrDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.qrCodePinAuthenticationMethod'
    Assert-Mfa 'QR code PIN is catalogued' ($null -ne $qrDef)
    $extDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.externalAuthenticationMethod'
    Assert-Mfa 'External MFA is catalogued' ($null -ne $extDef)
    $hwDef = Get-MfaMethodDefinition -OdataType '#microsoft.graph.hardwareOathAuthenticationMethod'
    Assert-Mfa 'Hardware OATH is catalogued (beta)' ($null -ne $hwDef -and $hwDef.ApiVersion -eq 'beta')

    $derived = Get-MfaDerivedGraphPath -OdataType '#microsoft.graph.phoneAuthenticationMethod'
    Assert-Mfa 'Derived Graph path for phone' ($derived -eq 'phoneMethods') $derived
    $derived2 = Get-MfaDerivedGraphPath -OdataType '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod'
    Assert-Mfa 'Derived Graph path for WHFB' ($derived2 -eq 'windowsHelloForBusinessMethods') $derived2

    $fake = New-MfaDemoMethod -Id 'x' -Type '#microsoft.graph.fido2AuthenticationMethod' -Details 'key'
    $gotType = Get-MfaMethodOdataType -Method $fake
    Assert-Mfa 'OData type from OdataType + AdditionalProperties' ($gotType -eq '#microsoft.graph.fido2AuthenticationMethod') $gotType

    $apOnly = [PSCustomObject]@{
        Id = 'y'
        AdditionalProperties = @{ '@odata.type' = '#microsoft.graph.emailAuthenticationMethod' }
    }
    $gotType2 = Get-MfaMethodOdataType -Method $apOnly
    Assert-Mfa 'OData type from AdditionalProperties hashtable' ($gotType2 -eq '#microsoft.graph.emailAuthenticationMethod') $gotType2

    $err = $null
    try { throw "Cannot delete the default authentication method" } catch { $err = $_ }
    Assert-Mfa 'Default-method error is classified' (Test-MfaDefaultMethodError -ErrorRecord $err)

    $err2 = $null
    try { throw "Too many requests (429 throttling simulated)" } catch { $err2 = $_ }
    Assert-Mfa '429 is retryable' (Test-MfaRetryableError -ErrorRecord $err2)

    $resultObj = New-MfaResultObject -UPN 'a@b.com' -Status 'Success'
    $names = @($resultObj.PSObject.Properties.Name)
    Assert-Mfa 'Result object is ordered (UPN before Status)' ($names.IndexOf('UPN') -lt $names.IndexOf('Status'))

    # Preview must not mutate
    Initialize-MfaDemoTenant
    $before = @(Get-MfaRemovableMethods -Methods (Get-MfaDemoUser -UserId 'alice@contoso.com').Methods).Count
    $prev = Reset-MfaUser -UPN 'alice@contoso.com' -Preview
    $after = @(Get-MfaRemovableMethods -Methods (Get-MfaDemoUser -UserId 'alice@contoso.com').Methods).Count
    Assert-Mfa 'Preview status' ($prev.Status -eq 'Preview') $prev.Status
    Assert-Mfa 'Preview does not remove methods' ($before -eq $after -and $after -eq 3) "before=$before after=$after"
    Assert-Mfa 'Preview reports found methods' ($prev.MethodsFound -eq 3) "$($prev.MethodsFound)"

    # Default-method retry: Alice has default phone + authenticator + fido
    Initialize-MfaDemoTenant
    $script:IssueTap = $false
    $script:SkipRevokeSessions = $false
    $alice = Reset-MfaUser -UPN 'alice@contoso.com'
    Assert-Mfa 'Alice reset succeeds despite default phone' ($alice.Status -eq 'Success') $alice.Message
    Assert-Mfa 'Alice all removable methods gone' ($alice.MethodsRemaining -eq 0) "$($alice.MethodsRemaining)"
    Assert-Mfa 'Alice removed 3 methods' ($alice.MethodsRemoved -eq 3) "$($alice.MethodsRemoved)"
    Assert-Mfa 'Alice sessions revoked' ($alice.SessionsRevoked -eq 'Yes') $alice.SessionsRevoked
    $aliceLeft = @(Get-MfaRemovableMethods -Methods (Get-MfaDemoUser -UserId 'alice@contoso.com').Methods)
    Assert-Mfa 'Alice password method preserved' ((Get-MfaDemoUser -UserId 'alice@contoso.com').Methods.Count -eq 1) "count=$((Get-MfaDemoUser -UserId 'alice@contoso.com').Methods.Count)"
    Assert-Mfa 'Alice leftover is password' ($aliceLeft.Count -eq 0)

    # Original silent-catch bug: remaining default would have been reported Success
    # Bob has many method types including TAP/platform/QR/external/hardware
    Initialize-MfaDemoTenant
    $bob = Reset-MfaUser -UPN 'bob@contoso.com'
    Assert-Mfa 'Bob reset succeeds with extended method types' ($bob.Status -eq 'Success') $bob.Message
    Assert-Mfa 'Bob no remaining methods' ($bob.MethodsRemaining -eq 0) "$($bob.MethodsRemaining) $($bob.RemainingTypes)"
    Assert-Mfa 'Bob removed TAP/platform/QR/external/hardware/WHFB' ($bob.MethodsRemoved -ge 7) "$($bob.MethodsRemoved) $($bob.RemovedTypes)"

    # User with only password
    Initialize-MfaDemoTenant
    $cara = Reset-MfaUser -UPN 'cara@contoso.com'
    Assert-Mfa 'Cara (password only) is Success' ($cara.Status -eq 'Success') $cara.Message
    Assert-Mfa 'Cara found 0 removable methods' ($cara.MethodsFound -eq 0)

    # Not found
    Initialize-MfaDemoTenant
    $missing = Reset-MfaUser -UPN 'nobody@contoso.com'
    Assert-Mfa 'Unknown user is Failed' ($missing.Status -eq 'Failed') $missing.Message
    Assert-Mfa 'Unknown user message mentions not found' ($missing.Message -match 'not found') $missing.Message

    # Self-reset refused
    Initialize-MfaDemoTenant
    $self = Reset-MfaUser -UPN 'admin@contoso.com'
    Assert-Mfa 'Self-reset refused without AllowSelfReset' ($self.Status -eq 'Failed' -and $self.Message -match 'signed-in operator') $self.Message
    $self2 = Reset-MfaUser -UPN 'admin@contoso.com' -AllowSelfReset
    Assert-Mfa 'Self-reset allowed with switch' ($self2.Status -eq 'Success') $self2.Message

    # Guest warning / lookup by mail
    Initialize-MfaDemoTenant
    $guest = Reset-MfaUser -UPN 'guest@fabrikam.com'
    Assert-Mfa 'Guest resolved by mail' ($guest.Status -eq 'Success' -or $guest.UserType -eq 'Guest') $guest.Message
    Assert-Mfa 'Guest UserType recorded' ($guest.UserType -eq 'Guest') $guest.UserType

    # TAP issuance
    Initialize-MfaDemoTenant
    $script:IssueTap = $true
    $script:TapLifetimeMinutes = 60
    $script:TapOneTime = $true
    $aliceTap = Reset-MfaUser -UPN 'alice@contoso.com' -IssueTapForUser
    Assert-Mfa 'TAP issued after clean reset' ($aliceTap.TapIssued -eq 'Yes' -and $aliceTap.TapCode) $aliceTap.TapCode
    Assert-Mfa 'TAP code is non-empty' (-not [string]::IsNullOrWhiteSpace($aliceTap.TapCode))
    Assert-Mfa 'TAP expiry populated' (-not [string]::IsNullOrWhiteSpace($aliceTap.TapExpires)) $aliceTap.TapExpires

    # TAP skipped on preview
    Initialize-MfaDemoTenant
    $script:IssueTap = $true
    $tapPrev = Reset-MfaUser -UPN 'alice@contoso.com' -Preview -IssueTapForUser
    Assert-Mfa 'Preview does not issue TAP' ($tapPrev.TapIssued -eq 'No') $tapPrev.TapIssued

    # Throttle retry
    Initialize-MfaDemoTenant
    $script:IssueTap = $false
    $script:DemoThrottleRemaining = 1
    $throttled = Reset-MfaUser -UPN 'cara@contoso.com'
    # cara has no removable methods so throttle may not fire; force alice
    Initialize-MfaDemoTenant
    $script:DemoThrottleRemaining = 2
    $throttled = Reset-MfaUser -UPN 'alice@contoso.com'
    Assert-Mfa 'Throttle retry still succeeds' ($throttled.Status -eq 'Success') $throttled.Message
    Assert-Mfa 'Throttle counter consumed' ($script:DemoThrottleRemaining -eq 0) "$($script:DemoThrottleRemaining)"

    # Batch + export
    Initialize-MfaDemoTenant
    $script:IssueTap = $false
    $batch = Invoke-MfaResetBatch -UpnList @('alice@contoso.com', 'alice@contoso.com', 'cara@contoso.com')
    Assert-Mfa 'Batch de-duplicates input' ($batch.Count -eq 2) "count=$($batch.Count)"
    $exportPath = Join-Path ([System.IO.Path]::GetTempPath()) "mfa_selftest_$(Get-Random).csv"
    $exported = Export-MfaResults -Path $exportPath
    Assert-Mfa 'Export writes CSV' (Test-Path -LiteralPath $exported) "$exported"
    $exportedRows = @(Import-Csv -Path $exported)
    Assert-Mfa 'Exported CSV row count' ($exportedRows.Count -eq 2) "$($exportedRows.Count)"
    Assert-Mfa 'Exported CSV has Status column first-class' ($exportedRows[0].PSObject.Properties.Name -contains 'Status')
    Remove-Item -LiteralPath $exportPath -ErrorAction SilentlyContinue

    # Scope helper
    $script:GrantedScopes = @('https://graph.microsoft.com/User.Read.All', 'UserAuthenticationMethod.ReadWrite.All')
    Assert-Mfa 'Scope match ignores Graph URI prefix' (Test-MfaScopeGranted -Required 'User.Read.All')
    Assert-Mfa 'Missing scope detected' (-not (Test-MfaScopeGranted -Required 'User.RevokeSessions.All'))

    Write-Host ""
    Write-Host "  Passed: $($script:PassedCount)   Failed: $($script:FailedCount)" -ForegroundColor $(if ($script:FailedCount -eq 0) { 'Green' } else { 'Red' })
    Write-Host ""
    return $script:FailedCount
}

# ============================================================================
# GUI
# ============================================================================

function Test-MfaWindowsForms {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $script:IsWindowsDesktop = $true
        return $true
    }
    catch {
        $script:IsWindowsDesktop = $false
        return $false
    }
}

function New-MfaUiButton {
    param(
        [string]$Text,
        [int]$Width = 140,
        [int]$Height = 32,
        [System.Drawing.Color]$BackColor,
        [scriptblock]$Click
    )
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text = $Text
    $btn.Size = New-Object System.Drawing.Size($Width, $Height)
    $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btn.BackColor = $BackColor
    $btn.ForeColor = [System.Drawing.Color]::White
    $btn.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $btn.FlatAppearance.BorderSize = 0
    $btn.Cursor = [System.Windows.Forms.Cursors]::Hand
    $btn.Margin = New-Object System.Windows.Forms.Padding(0, 0, 6, 6)
    if ($Click) { $btn.Add_Click($Click) }
    return $btn
}

function Update-MfaGuiStatus {
    param([string]$Text)
    if ($script:UiRefs.LblStatus -and -not $script:UiRefs.LblStatus.IsDisposed) {
        $script:UiRefs.LblStatus.Text = $Text
    }
    Invoke-MfaUiPump
}

function Update-MfaGuiConnection {
    if (-not $script:UiRefs.LblConn) { return }
    $ok = Test-MfaGraphConnection
    if ($ok) {
        [void](Update-MfaConnectionState)
        $mode = ''
        if ($script:DemoModeEnabled) { $mode = ' [DEMO]' }
        $script:UiRefs.LblConn.Text = "Connected$mode  $($script:ConnectedAccount)  tenant $($script:ConnectedTenant)"
        $script:UiRefs.LblConn.ForeColor = [System.Drawing.Color]::FromArgb(0, 210, 106)
    }
    else {
        $script:UiRefs.LblConn.Text = 'Not connected — click Connect'
        $script:UiRefs.LblConn.ForeColor = [System.Drawing.Color]::FromArgb(255, 180, 80)
    }
}

function Update-MfaGuiGrid {
    if (-not $script:UiRefs.Grid) { return }
    $grid = $script:UiRefs.Grid
    $grid.Rows.Clear()
    foreach ($r in $script:MfaResults) {
        $idx = $grid.Rows.Add(
            $r.UPN,
            $r.DisplayName,
            $r.Status,
            $r.MethodsRemoved,
            $r.MethodsRemaining,
            $r.SessionsRevoked,
            $r.TapIssued,
            $r.TapCode,
            $r.Message
        )
        $color = [System.Drawing.Color]::White
        switch ($r.Status) {
            'Success' { $color = [System.Drawing.Color]::FromArgb(220, 245, 230) }
            'Partial' { $color = [System.Drawing.Color]::FromArgb(255, 244, 214) }
            'Preview' { $color = [System.Drawing.Color]::FromArgb(220, 235, 250) }
            'Failed'  { $color = [System.Drawing.Color]::FromArgb(252, 228, 226) }
        }
        $grid.Rows[$idx].DefaultCellStyle.BackColor = $color
    }
}

function Read-MfaGuiUpnList {
    $text = ''
    if ($script:UiRefs.TxtUsers) { $text = $script:UiRefs.TxtUsers.Text }
    return (ConvertTo-UpnListFromText -Text $text)
}

function Sync-MfaGuiOptions {
    if ($script:UiRefs.ChkTap) { $script:IssueTap = $script:UiRefs.ChkTap.Checked }
    if ($script:UiRefs.ChkRevoke) { $script:SkipRevokeSessions = -not $script:UiRefs.ChkRevoke.Checked }
    if ($script:UiRefs.ChkPreview) { $script:ForcePreview = $script:UiRefs.ChkPreview.Checked }
    if ($script:UiRefs.NumTapLife) { $script:TapLifetimeMinutes = [int]$script:UiRefs.NumTapLife.Value }
    if ($script:UiRefs.ChkTapOnce) { $script:TapOneTime = $script:UiRefs.ChkTapOnce.Checked }
}

function Show-MfaGuiConfirm {
    param([string[]]$UpnList, [string]$Action)
    $n = @($UpnList).Count
    $preview = @($UpnList | Select-Object -First 15)
    if ($n -gt 15) { $preview += "... and $($n - 15) more" }
    $body = "$Action for $n user(s).`r`n`r`n$($preview -join "`r`n")`r`n`r`nThis removes MFA methods (not the password) and may revoke sessions."
    $r = [System.Windows.Forms.MessageBox]::Show(
        $body,
        'Confirm MFA reset',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    return ($r -eq [System.Windows.Forms.DialogResult]::Yes)
}

function Invoke-MfaGuiConnect {
    Update-MfaGuiStatus 'Connecting...'
    $ok = Connect-MfaGraph -Quiet
    Update-MfaGuiConnection
    if ($ok) { Update-MfaGuiStatus "Connected as $($script:ConnectedAccount)" }
    else {
        Update-MfaGuiStatus 'Connection failed'
        [System.Windows.Forms.MessageBox]::Show('Graph connection failed. See the log for details.', 'Connect failed', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    }
}

function Invoke-MfaGuiDisconnect {
    Disconnect-MfaGraph
    Update-MfaGuiConnection
    Update-MfaGuiStatus 'Disconnected'
}

function Invoke-MfaGuiImportCsv {
    $path = Select-MfaCsvPath
    if ([string]::IsNullOrWhiteSpace($path)) { return }
    try {
        $imported = Import-MfaUpnCsv -Path $path
        if ($imported.Warning) { Write-MfaLog $imported.Warning 'WARN' }
        $script:UiRefs.TxtUsers.Text = ($imported.Upns -join [Environment]::NewLine)
        Write-MfaLog "Imported $($imported.UserCount) UPN(s) from $path (column $($imported.Column))" 'INFO'
        Update-MfaGuiStatus "Imported $($imported.UserCount) users from CSV"
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'CSV import failed', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    }
}

function Invoke-MfaGuiLookup {
    if (-not (Test-MfaGraphConnection)) {
        [System.Windows.Forms.MessageBox]::Show('Connect to Microsoft Graph first.', 'Not connected', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    $upns = Read-MfaGuiUpnList
    if ($upns.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('Paste or import at least one UPN.', 'No users', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    Clear-MfaResults
    $i = 0
    foreach ($upn in $upns) {
        $i++
        Update-MfaGuiStatus "Lookup $i / $($upns.Count): $upn"
        try {
            $user = Get-MfaDirectoryUser -UserId $upn
            $methods = @(Get-MfaDirectoryMethods -User $user)
            $removable = @(Get-MfaRemovableMethods -Methods $methods)
            $names = @($removable | ForEach-Object { Get-MfaMethodDisplayName -OdataType (Get-MfaMethodOdataType -Method $_) })
            $result = New-MfaResultObject -UPN $user.UserPrincipalName -DisplayName $user.DisplayName -UserId $user.Id -UserType $user.UserType -Status 'Preview' -MethodsFound $removable.Count -MethodsRemaining $removable.Count -RemainingTypes ($names -join '; ') -Message "Registered: $($names -join ', ')"
            if ([string]::IsNullOrWhiteSpace($result.UPN)) { $result.UPN = $upn }
            Add-MfaResult -Result $result
            Write-MfaLog "Lookup $($result.UPN): $($removable.Count) removable method(s)" 'INFO'
        }
        catch {
            Add-MfaResult -Result (New-MfaResultObject -UPN $upn -Status 'Failed' -Message $_.Exception.Message)
            Write-MfaLog "Lookup $upn failed: $($_.Exception.Message)" 'ERROR'
        }
    }
    Update-MfaGuiGrid
    Update-MfaGuiStatus "Lookup complete ($($upns.Count) users)"
}

function Invoke-MfaGuiReset {
    param([switch]$Preview)
    if (-not (Test-MfaGraphConnection)) {
        [System.Windows.Forms.MessageBox]::Show('Connect to Microsoft Graph first.', 'Not connected', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        return
    }
    Sync-MfaGuiOptions
    $upns = Read-MfaGuiUpnList
    if ($upns.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('Paste or import at least one UPN.', 'No users', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    $doPreview = [bool]$Preview -or $script:ForcePreview
    if (-not $doPreview) {
        if (-not (Show-MfaGuiConfirm -UpnList $upns -Action 'Reset MFA')) { return }
    }
    Update-MfaGuiStatus $(if ($doPreview) { 'Previewing...' } else { 'Resetting MFA...' })
    $results = Invoke-MfaResetBatch -UpnList $upns -Preview:$doPreview
    Update-MfaGuiGrid
    $path = Export-MfaResults
    $success = @($results | Where-Object { $_.Status -eq 'Success' }).Count
    $failed = @($results | Where-Object { $_.Status -eq 'Failed' }).Count
    $partial = @($results | Where-Object { $_.Status -eq 'Partial' }).Count
    Update-MfaGuiStatus "Done. Success $success  Partial $partial  Failed $failed  Export: $path"
    $tapLines = @($results | Where-Object { $_.TapCode } | ForEach-Object { "$($_.UPN): $($_.TapCode)" })
    if ($tapLines.Count -gt 0) {
        [System.Windows.Forms.MessageBox]::Show("Temporary Access Pass codes (treat as secrets):`r`n`r`n$($tapLines -join "`r`n")", 'TAP issued', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
    }
}

function Invoke-MfaGuiExport {
    if ($script:MfaResults.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('No results to export.', 'Export', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    $dialog = New-Object System.Windows.Forms.SaveFileDialog
    $dialog.Filter = 'CSV Files (*.csv)|*.csv|Log Files (*.log)|*.log|All Files (*.*)|*.*'
    $dialog.FileName = "MFA_Reset_Results_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    $dialog.InitialDirectory = Get-MfaOutputDirectory
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        if ($dialog.FileName -like '*.log') {
            $script:LogEntries | Set-Content -Path $dialog.FileName -Encoding UTF8
            Write-MfaLog "Log exported: $($dialog.FileName)" 'SUCCESS'
        }
        else {
            [void](Export-MfaResults -Path $dialog.FileName)
        }
        Update-MfaGuiStatus "Exported $($dialog.FileName)"
    }
}

function Show-MfaResetGui {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Entra ID MFA Reset Tool v$($script:AppVersion)"
    $form.Size = New-Object System.Drawing.Size(1280, 860)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
    $form.MinimumSize = New-Object System.Drawing.Size(1000, 700)
    try { $form.Icon = [System.Drawing.SystemIcons]::Shield } catch { }

    $header = New-Object System.Windows.Forms.Panel
    $header.Dock = [System.Windows.Forms.DockStyle]::Top
    $header.Height = 58
    $header.BackColor = [System.Drawing.Color]::FromArgb(24, 42, 68)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = 'Entra ID MFA Reset Tool'
    $lblTitle.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
    $lblTitle.ForeColor = [System.Drawing.Color]::White
    $lblTitle.AutoSize = $true
    $lblTitle.Location = New-Object System.Drawing.Point(20, 12)
    $header.Controls.Add($lblTitle)

    $lblVer = New-Object System.Windows.Forms.Label
    $lblVer.Text = "v$($script:AppVersion)  |  PowerShell 5.1+  |  $(whoami)"
    $lblVer.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $lblVer.ForeColor = [System.Drawing.Color]::FromArgb(160, 185, 215)
    $lblVer.AutoSize = $true
    $lblVer.Location = New-Object System.Drawing.Point(360, 20)
    $header.Controls.Add($lblVer)

    $connPanel = New-Object System.Windows.Forms.Panel
    $connPanel.Dock = [System.Windows.Forms.DockStyle]::Top
    $connPanel.Height = 48
    $connPanel.BackColor = [System.Drawing.Color]::FromArgb(32, 52, 80)

    $btnConnect = New-MfaUiButton -Text 'Connect' -Width 110 -Height 28 -BackColor ([System.Drawing.Color]::FromArgb(0, 120, 212)) -Click { Invoke-MfaGuiConnect }
    $btnConnect.Location = New-Object System.Drawing.Point(20, 10)
    $connPanel.Controls.Add($btnConnect)

    $btnDisconnect = New-MfaUiButton -Text 'Disconnect' -Width 110 -Height 28 -BackColor ([System.Drawing.Color]::FromArgb(100, 110, 125)) -Click { Invoke-MfaGuiDisconnect }
    $btnDisconnect.Location = New-Object System.Drawing.Point(140, 10)
    $connPanel.Controls.Add($btnDisconnect)

    $lblConn = New-Object System.Windows.Forms.Label
    $lblConn.AutoSize = $true
    $lblConn.Font = New-Object System.Drawing.Font('Consolas', 9)
    $lblConn.Location = New-Object System.Drawing.Point(270, 15)
    $lblConn.ForeColor = [System.Drawing.Color]::FromArgb(255, 180, 80)
    $lblConn.Text = 'Not connected'
    $connPanel.Controls.Add($lblConn)
    $script:UiRefs.LblConn = $lblConn

    $splitMain = New-Object System.Windows.Forms.SplitContainer
    $splitMain.Dock = [System.Windows.Forms.DockStyle]::Fill
    $splitMain.Orientation = [System.Windows.Forms.Orientation]::Horizontal
    $splitMain.SplitterWidth = 6

    $splitTop = New-Object System.Windows.Forms.SplitContainer
    $splitTop.Dock = [System.Windows.Forms.DockStyle]::Fill
    $splitTop.SplitterWidth = 6

    $grpInput = New-Object System.Windows.Forms.GroupBox
    $grpInput.Text = ' Users (one UPN per line, or comma / semicolon separated) '
    $grpInput.Dock = [System.Windows.Forms.DockStyle]::Fill
    $grpInput.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $grpInput.ForeColor = [System.Drawing.Color]::FromArgb(24, 42, 68)
    $grpInput.Padding = New-Object System.Windows.Forms.Padding(10, 18, 10, 10)

    $txtUsers = New-Object System.Windows.Forms.TextBox
    $txtUsers.Multiline = $true
    $txtUsers.ScrollBars = 'Vertical'
    $txtUsers.Font = New-Object System.Drawing.Font('Consolas', 10)
    $txtUsers.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtUsers.AcceptsReturn = $true
    $txtUsers.WordWrap = $false
    $script:UiRefs.TxtUsers = $txtUsers

    $optPanel = New-Object System.Windows.Forms.Panel
    $optPanel.Dock = [System.Windows.Forms.DockStyle]::Bottom
    $optPanel.Height = 168
    $optPanel.Padding = New-Object System.Windows.Forms.Padding(0, 6, 0, 0)

    $chkRevoke = New-Object System.Windows.Forms.CheckBox
    $chkRevoke.Text = 'Revoke sign-in sessions'
    $chkRevoke.AutoSize = $true
    $chkRevoke.Checked = -not $script:SkipRevokeSessions
    $chkRevoke.Location = New-Object System.Drawing.Point(4, 4)
    $chkRevoke.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:UiRefs.ChkRevoke = $chkRevoke

    $chkTap = New-Object System.Windows.Forms.CheckBox
    $chkTap.Text = 'Issue Temporary Access Pass after reset'
    $chkTap.AutoSize = $true
    $chkTap.Checked = $script:IssueTap
    $chkTap.Location = New-Object System.Drawing.Point(4, 26)
    $chkTap.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:UiRefs.ChkTap = $chkTap

    $chkTapOnce = New-Object System.Windows.Forms.CheckBox
    $chkTapOnce.Text = 'One-time TAP'
    $chkTapOnce.AutoSize = $true
    $chkTapOnce.Checked = $script:TapOneTime
    $chkTapOnce.Location = New-Object System.Drawing.Point(260, 26)
    $chkTapOnce.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:UiRefs.ChkTapOnce = $chkTapOnce

    $lblTapLife = New-Object System.Windows.Forms.Label
    $lblTapLife.Text = 'TAP lifetime (min):'
    $lblTapLife.AutoSize = $true
    $lblTapLife.Location = New-Object System.Drawing.Point(4, 52)
    $lblTapLife.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $numTapLife = New-Object System.Windows.Forms.NumericUpDown
    $numTapLife.Minimum = 10
    $numTapLife.Maximum = 43200
    $numTapLife.Value = [Math]::Max(10, [Math]::Min(43200, $script:TapLifetimeMinutes))
    $numTapLife.Location = New-Object System.Drawing.Point(140, 48)
    $numTapLife.Width = 80
    $script:UiRefs.NumTapLife = $numTapLife

    $chkPreview = New-Object System.Windows.Forms.CheckBox
    $chkPreview.Text = 'Preview only (do not delete methods)'
    $chkPreview.AutoSize = $true
    $chkPreview.Checked = $script:ForcePreview
    $chkPreview.Location = New-Object System.Drawing.Point(4, 76)
    $chkPreview.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:UiRefs.ChkPreview = $chkPreview

    $btnRow = New-Object System.Windows.Forms.FlowLayoutPanel
    $btnRow.Location = New-Object System.Drawing.Point(0, 102)
    $btnRow.Size = New-Object System.Drawing.Size(400, 62)
    $btnRow.FlowDirection = [System.Windows.Forms.FlowDirection]::LeftToRight
    $btnRow.WrapContents = $true

    $btnImport = New-MfaUiButton -Text 'Import CSV' -Width 118 -BackColor ([System.Drawing.Color]::FromArgb(0, 150, 136)) -Click { Invoke-MfaGuiImportCsv }
    $btnLookup = New-MfaUiButton -Text 'Lookup' -Width 90 -BackColor ([System.Drawing.Color]::FromArgb(0, 120, 212)) -Click { Invoke-MfaGuiLookup }
    $btnPreview = New-MfaUiButton -Text 'Preview' -Width 90 -BackColor ([System.Drawing.Color]::FromArgb(202, 131, 0)) -Click { Invoke-MfaGuiReset -Preview }
    $btnReset = New-MfaUiButton -Text 'RESET MFA' -Width 118 -BackColor ([System.Drawing.Color]::FromArgb(196, 43, 28)) -Click { Invoke-MfaGuiReset }
    $btnExport = New-MfaUiButton -Text 'Export' -Width 80 -BackColor ([System.Drawing.Color]::FromArgb(55, 65, 81)) -Click { Invoke-MfaGuiExport }
    $btnClear = New-MfaUiButton -Text 'Clear' -Width 70 -BackColor ([System.Drawing.Color]::FromArgb(100, 110, 125)) -Click {
        $script:UiRefs.TxtUsers.Clear()
        Clear-MfaResults
        Update-MfaGuiGrid
        Update-MfaGuiStatus 'Ready'
        Write-MfaLog 'Input and results cleared.' 'INFO'
    }

    $btnRow.Controls.AddRange(@($btnImport, $btnLookup, $btnPreview, $btnReset, $btnExport, $btnClear))
    $optPanel.Controls.AddRange(@($chkRevoke, $chkTap, $chkTapOnce, $lblTapLife, $numTapLife, $chkPreview, $btnRow))

    $grpInput.Controls.Add($txtUsers)
    $grpInput.Controls.Add($optPanel)
    $splitTop.Panel1.Controls.Add($grpInput)

    $grpResults = New-Object System.Windows.Forms.GroupBox
    $grpResults.Text = ' Results '
    $grpResults.Dock = [System.Windows.Forms.DockStyle]::Fill
    $grpResults.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $grpResults.ForeColor = [System.Drawing.Color]::FromArgb(24, 42, 68)
    $grpResults.Padding = New-Object System.Windows.Forms.Padding(10, 18, 10, 10)

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = [System.Windows.Forms.DockStyle]::Fill
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.ReadOnly = $true
    $grid.AutoSizeColumnsMode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::Fill
    $grid.SelectionMode = [System.Windows.Forms.DataGridViewSelectionMode]::FullRowSelect
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(24, 42, 68)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::White
    $grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersHeight = 32
    $grid.RowTemplate.Height = 26
    $grid.DefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    [void]$grid.Columns.Add('UPN', 'UPN')
    [void]$grid.Columns.Add('DisplayName', 'Name')
    [void]$grid.Columns.Add('Status', 'Status')
    [void]$grid.Columns.Add('Removed', 'Removed')
    [void]$grid.Columns.Add('Remaining', 'Left')
    [void]$grid.Columns.Add('Sessions', 'Sessions')
    [void]$grid.Columns.Add('TAP', 'TAP')
    [void]$grid.Columns.Add('TapCode', 'TAP code')
    [void]$grid.Columns.Add('Message', 'Message')
    $grid.Columns['UPN'].FillWeight = 16
    $grid.Columns['DisplayName'].FillWeight = 12
    $grid.Columns['Status'].FillWeight = 8
    $grid.Columns['Removed'].FillWeight = 7
    $grid.Columns['Remaining'].FillWeight = 6
    $grid.Columns['Sessions'].FillWeight = 8
    $grid.Columns['TAP'].FillWeight = 6
    $grid.Columns['TapCode'].FillWeight = 10
    $grid.Columns['Message'].FillWeight = 27
    $script:UiRefs.Grid = $grid
    $grpResults.Controls.Add($grid)
    $splitTop.Panel2.Controls.Add($grpResults)

    $splitMain.Panel1.Controls.Add($splitTop)

    $grpLog = New-Object System.Windows.Forms.GroupBox
    $grpLog.Text = ' Activity log '
    $grpLog.Dock = [System.Windows.Forms.DockStyle]::Fill
    $grpLog.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $grpLog.ForeColor = [System.Drawing.Color]::FromArgb(24, 42, 68)
    $grpLog.Padding = New-Object System.Windows.Forms.Padding(10, 18, 10, 10)

    $txtLog = New-Object System.Windows.Forms.TextBox
    $txtLog.Multiline = $true
    $txtLog.ScrollBars = 'Both'
    $txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
    $txtLog.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtLog.ReadOnly = $true
    $txtLog.BackColor = [System.Drawing.Color]::FromArgb(18, 18, 22)
    $txtLog.ForeColor = [System.Drawing.Color]::FromArgb(0, 210, 106)
    $txtLog.WordWrap = $false
    $script:TxtLog = $txtLog
    $grpLog.Controls.Add($txtLog)
    $splitMain.Panel2.Controls.Add($grpLog)

    $status = New-Object System.Windows.Forms.StatusStrip
    $status.BackColor = [System.Drawing.Color]::FromArgb(24, 42, 68)
    $lblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel
    $lblStatus.Text = 'Ready'
    $lblStatus.ForeColor = [System.Drawing.Color]::White
    $lblStatus.Spring = $true
    $lblStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    $script:UiRefs.LblStatus = $lblStatus
    [void]$status.Items.Add($lblStatus)

    $form.Controls.Add($status)
    $form.Controls.Add($splitMain)
    $form.Controls.Add($connPanel)
    $form.Controls.Add($header)

    $form.Add_Shown({
        try {
            $splitMain.SplitterDistance = [Math]::Max(200, [int]($form.ClientSize.Height * 0.68))
            $splitTop.SplitterDistance = [Math]::Max(280, [int]($splitTop.Width * 0.38))
        }
        catch { }
        Update-MfaGuiConnection
        Write-MfaLog "Entra ID MFA Reset Tool v$($script:AppVersion) started (GUI)." 'INFO'
        Write-MfaLog 'Connect to Graph, paste UPNs or import CSV, then Lookup / Preview / RESET MFA.' 'INFO'
        Write-MfaLog 'Default MFA methods are deleted last. Password is never removed. TAP codes are secrets.' 'INFO'
        if ($script:DemoModeEnabled) {
            Write-MfaLog 'DEMO MODE is on. Sample users: alice@contoso.com, bob@contoso.com, cara@contoso.com, guest@fabrikam.com' 'WARN'
            $script:UiRefs.TxtUsers.Text = "alice@contoso.com`r`nbob@contoso.com`r`ncara@contoso.com"
        }
    })

    $form.Add_FormClosing({
        param($sender, $e)
        if (Test-MfaGraphConnection -and -not $script:DemoModeEnabled) {
            Disconnect-MfaGraph
        }
    })

    [void]$form.ShowDialog()
}

# ============================================================================
# UNATTENDED
# ============================================================================

function Start-MfaUnattended {
    $upns = New-Object System.Collections.Generic.List[string]
    foreach ($u in @($UserPrincipalName)) {
        if ([string]::IsNullOrWhiteSpace($u)) { continue }
        $split = ConvertTo-UpnListFromText -Text $u
        foreach ($part in $split) { [void]$upns.Add($part) }
    }
    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        $imported = Import-MfaUpnCsv -Path $CsvPath
        if ($imported.Warning) { Write-MfaLog $imported.Warning 'WARN' }
        foreach ($u in @($imported.Upns)) { $upns.Add($u) | Out-Null }
    }
    $list = ConvertTo-UniqueUpnList -Values $upns.ToArray()
    if ($list.Count -eq 0) {
        Write-MfaLog 'No users supplied. Provide -UserPrincipalName and/or -CsvPath.' 'ERROR'
        return 1
    }

    if (-not (Test-MfaGraphConnection)) {
        if (-not (Connect-MfaGraph -Quiet)) { return 1 }
    }

    $preview = Test-MfaPreviewMode
    if (-not $preview -and -not $script:ForceConfirm) {
        if (-not (Read-MfaYesNo -Prompt "Reset MFA for $($list.Count) user(s)?")) {
            Write-MfaLog 'Cancelled.' 'WARN'
            return 0
        }
    }

    $results = Invoke-MfaResetBatch -UpnList $list -Preview:$preview
    $path = Export-MfaResults
    Show-MfaBatchSummary -Results $results
    if ($path) { Write-Host "    Results: $path" -ForegroundColor White }
    $failed = @($results | Where-Object { $_.Status -eq 'Failed' }).Count
    if ($failed -gt 0) { return 1 }
    return 0
}

# ============================================================================
# ENTRY
# ============================================================================

function Start-MfaTool {
    Initialize-MfaLogging
    if ($script:DemoModeEnabled) {
        Initialize-MfaDemoTenant
        Write-MfaLog 'Demo mode enabled — no live Microsoft Graph calls.' 'WARN'
    }

    [void](Test-MfaWindowsForms)

    $hasUnattendedUsers = $false
    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) { $hasUnattendedUsers = $true }
    foreach ($boundUpn in @($UserPrincipalName)) {
        if (-not [string]::IsNullOrWhiteSpace($boundUpn)) { $hasUnattendedUsers = $true }
    }
    if ($hasUnattendedUsers) {
        $code = Start-MfaUnattended
        exit $code
    }

    if ($Console -or -not $script:IsWindowsDesktop) {
        if (-not $script:IsWindowsDesktop -and -not $Console) {
            Write-MfaLog 'Windows Forms is not available; starting console menu.' 'WARN'
        }
        Start-MfaConsoleMenu
        return
    }

    Show-MfaResetGui
}

if ($SelfTest) {
    Initialize-MfaLogging
    $failCount = Invoke-MfaSelfTest
    if ($failCount -gt 0) { exit 1 }
    exit 0
}

Start-MfaTool
