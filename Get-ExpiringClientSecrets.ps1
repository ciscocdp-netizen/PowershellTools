#Requires -Version 5.1
<#
================================================================================
 SCRIPT : Get-ExpiringClientSecrets.ps1
 PURPOSE: Scan Azure AD (Entra ID) App Registrations for expiring CLIENT SECRETS
          only (SAML / OIDC signing certificates are intentionally excluded),
          resolve application owners, then email a branded HTML report with
          Excel/CSV attachments.
 AUTHOR : Anthony Blake
 UPDATED: 2026-12-05  - HTML body: upcoming 10-day expirations first, then
                        secrets that expired in the last 10 days; tolerate ISE
                        / hosts where MyCommand.Path is null
 COMPAT : Windows PowerShell 5.1 (Graph REST API, manual pagination)
================================================================================

.SYNOPSIS
    Scans Azure AD App Registrations for expiring client secrets and emails a report.

.DESCRIPTION
    Designed to run as a Windows Scheduled Task.

    This version ONLY evaluates password credentials (client secrets) on
    Application objects. It does NOT scan servicePrincipal keyCredentials, so
    SAML verification certificates and OIDC signing certificates are ignored.

    The HTML email includes:
      - Owens & Minor logo in the header (CID-embedded; no external image host)
      - Summary cards for the reporting window, the next 10 days, and the last 10 days of expiries
      - A table of OAuth client secrets that expire within the next 10 days
      - A table of OAuth client secrets that expired in the last 10 days (older expired secrets stay in the attachment)

    Exit Codes:
        0 = Success (report generated; email sent unless -SkipEmail / -DemoMode)
        1 = Authentication failure
        2 = Graph API query failure
        3 = Report export failure (Excel/CSV)
        4 = Email send failure
        5 = General/unexpected error

.PARAMETER DemoMode
    Build the reports from synthetic data. Skips Graph authentication and does
    not send email. Use this to preview the HTML locally.

.PARAMETER SkipEmail
    Generate workbooks (and the HTML preview copy) but do not send email.

.PARAMETER OutputDirectory
    Override the default output folder (reports, logs, and the HTML preview).

.NOTES
    Ensure the service account running this has write access to the output directory.
    Place assets\owens-minor-logo.png next to this script (included in the repo).
    Fill in ClientId / ClientSecret before a non-demo run. Do not commit secrets.
#>

[CmdletBinding()]
param(
    [switch]$DemoMode,
    [switch]$SkipEmail,
    [string]$OutputDirectory
)

#region ### 1. CONFIGURATION ###################################################

# --- Azure AD App Registration (used by THIS script to authenticate) ---
# Leave a real client secret out of source control. You can also set
# EXPIRING_SECRETS_CLIENT_ID / EXPIRING_SECRETS_CLIENT_SECRET in the task environment.
$TenantId     = "e18c199f-7bc4-489e-b810-eddee385899b"
$ClientId     = "75bb6448-1dfa-4d95-9752-##############"
$ClientSecret = ""

if (-not [string]::IsNullOrWhiteSpace($env:EXPIRING_SECRETS_TENANT_ID))     { $TenantId     = $env:EXPIRING_SECRETS_TENANT_ID }
if (-not [string]::IsNullOrWhiteSpace($env:EXPIRING_SECRETS_CLIENT_ID))     { $ClientId     = $env:EXPIRING_SECRETS_CLIENT_ID }
if (-not [string]::IsNullOrWhiteSpace($env:EXPIRING_SECRETS_CLIENT_SECRET)) { $ClientSecret = $env:EXPIRING_SECRETS_CLIENT_SECRET }

# --- Reporting window ---
$DaysThreshold      = 35     # Report secrets expiring within this many days
$IncludeExpired     = $true  # $true = also report secrets that have already expired
$HtmlBodyDays              = 10     # Upcoming OAuth secrets listed in the HTML email body
$HtmlExpiredLookbackDays   = 10     # Recently expired OAuth secrets listed after the upcoming table
$HtmlTableMaxRows          = 25     # Cap in-body tables; full list stays in the attachment

# --- Output (use a consistent location accessible by the service account) ---
$OutputDir = "C:\Scripts\ExpiringSecretsReports"
if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDir = $OutputDirectory
}

$strTime = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile = $null  # set after the output directory is known to exist

# Two SEPARATE workbooks are produced:
#   - Expiring : secrets that will expire within $DaysThreshold days (not yet expired)
#   - Expired  : secrets whose expiry date has already passed
# The Expired workbook is only generated when at least one expired secret is found.
$OutputExpiringXlsx = $null
$OutputExpiredXlsx  = $null
$OutputExpiringCsv  = $null
$OutputExpiredCsv   = $null
$OutputHtmlPreview  = $null

# --- Email ---
$SMTPServer = "relay.owens-minor.com"
$SmtpPort   = 25
$FromEmail  = "EnterpriseAppAdmin@owens-minor.com"
$ToEmail    = @("DL-OM-DirectoryServices@owens-minor.com")
$Subject    = "Expiring Client Secrets Report"

# --- Branding ---
$BrandNavy = "#0A2857"   # sampled from the Owens & Minor logo

# --- Misc ---
# Capture the local system date/time and resolve the machine's configured time zone
# dynamically (PS 5.1 compatible) rather than hard-coding it. We honor daylight
# saving by picking the DaylightName vs StandardName based on the current date, and
# fall back gracefully if the time zone cannot be read for any reason.
$CurrentDate = Get-Date
try {
    $LocalTimeZone = [System.TimeZoneInfo]::Local
    if ($LocalTimeZone.IsDaylightSavingTime($CurrentDate)) {
        $TimeZoneLabel = $LocalTimeZone.DaylightName   # e.g. "Central Daylight Time"
    } else {
        $TimeZoneLabel = $LocalTimeZone.StandardName   # e.g. "Central Standard Time"
    }
    # Append the UTC offset for absolute clarity, e.g. "Central Standard Time (UTC-06:00)".
    $utcOffset     = $LocalTimeZone.GetUtcOffset($CurrentDate)
    $offsetSign    = if ($utcOffset.Ticks -lt 0) { "-" } else { "+" }
    $TimeZoneLabel = "{0} (UTC{1}{2:hh\:mm})" -f $TimeZoneLabel, $offsetSign, $utcOffset.Duration()
} catch {
    $TimeZoneLabel = [System.TimeZoneInfo]::Local.StandardName
}

# Resolve the folder that contains this script. $PSScriptRoot and
# $MyInvocation.MyCommand.Path are often $null in ISE, Run Selection (F8),
# or when the file is launched via some scheduled-task / host wrappers.
# Never pass a null path to Split-Path (it throws ParameterBindingValidationException).
$ScriptDir = $null
if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $ScriptDir = $PSScriptRoot
}

if ([string]::IsNullOrWhiteSpace($ScriptDir) -and -not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
    $ScriptDir = Split-Path -Parent $PSCommandPath
}

$invocationPath = $null
if ($null -ne $MyInvocation -and $null -ne $MyInvocation.MyCommand) {
    $invocationPath = $MyInvocation.MyCommand.Path
}
if ([string]::IsNullOrWhiteSpace($ScriptDir) -and -not [string]::IsNullOrWhiteSpace($invocationPath)) {
    $ScriptDir = Split-Path -Parent $invocationPath
}

if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    try {
        if ($psISE -and $psISE.CurrentFile -and -not [string]::IsNullOrWhiteSpace($psISE.CurrentFile.FullPath)) {
            $ScriptDir = Split-Path -Parent $psISE.CurrentFile.FullPath
        }
    } catch {}
}

if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    try {
        $definition = $MyInvocation.MyCommand.Definition
        if (-not [string]::IsNullOrWhiteSpace($definition) -and (Test-Path -LiteralPath $definition)) {
            $ScriptDir = Split-Path -Parent $definition
        }
    } catch {}
}

if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptDir = (Get-Location).ProviderPath
}

# Demo / non-Windows preview: don't force C:\Scripts when that path cannot exist.
if ($DemoMode -and [string]::IsNullOrWhiteSpace($OutputDirectory) -and -not (Test-Path -LiteralPath 'C:\Scripts')) {
    $OutputDir = Join-Path $ScriptDir "reports"
}

$LogoPath = Join-Path (Join-Path $ScriptDir "assets") "owens-minor-logo.png"

#endregion

#region ### 2. LOGGING FUNCTION ################################################

function Write-Log {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARNING', 'ERROR', 'DEBUG')][string]$Level = 'INFO'
    )
    $timestamp  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"

    if ($Level -ne 'DEBUG') {
        switch ($Level) {
            'ERROR'   { Write-Host $logMessage -ForegroundColor Red }
            'WARNING' { Write-Host $logMessage -ForegroundColor Yellow }
            default   { Write-Host $logMessage }
        }
    }

    if ([string]::IsNullOrWhiteSpace($script:LogFile)) { return }

    try {
        $logDir = Split-Path -Parent $script:LogFile
        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
            New-Item -Path $logDir -ItemType Directory -Force | Out-Null
        }
        Add-Content -Path $script:LogFile -Value $logMessage -ErrorAction Stop
    } catch {
        Write-Host "Failed to write to log file: $_" -ForegroundColor Red
    }
}

#endregion

#region ### 3. INITIALIZE ######################################################

try {
    # Create the output folder BEFORE the first log write (previous versions
    # called Write-Log first, so the very first line was lost when the folder
    # did not exist yet).
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
    }

    $script:LogFile         = Join-Path $OutputDir "ExpiringClientSecrets_$($strTime).log"
    $OutputExpiringXlsx     = Join-Path $OutputDir "ClientSecrets_Expiring_$($strTime).xlsx"
    $OutputExpiredXlsx      = Join-Path $OutputDir "ClientSecrets_Expired_$($strTime).xlsx"
    $OutputExpiringCsv      = Join-Path $OutputDir "ClientSecrets_Expiring_$($strTime).csv"
    $OutputExpiredCsv       = Join-Path $OutputDir "ClientSecrets_Expired_$($strTime).csv"
    $OutputHtmlPreview      = Join-Path $OutputDir "ClientSecrets_EmailPreview_$($strTime).html"

    Write-Log "Script started (Client Secrets ONLY mode)" -Level INFO
    Write-Log "Output directory: $OutputDir" -Level INFO
    if ($DemoMode) {
        Write-Log "DEMO MODE enabled - synthetic data will be used; email will not be sent" -Level WARNING
    }
    if (Test-Path -LiteralPath $LogoPath) {
        Write-Log "Brand logo found: $LogoPath" -Level INFO
    } else {
        Write-Log "Brand logo not found at $LogoPath - header will use a text fallback" -Level WARNING
    }

    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    Write-Log "TLS 1.2 enforced" -Level INFO
} catch {
    Write-Host "Initialization failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 5
}

#endregion

#region ### 4. SHARED HELPERS ##################################################

function ConvertTo-HtmlEscaped {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function ConvertTo-LocalDateTime {
    param([Parameter(Mandatory = $true)]$Value)

    # Graph returns ISO-8601 UTC (often with a trailing Z). Invoke-RestMethod may
    # surface that as a DateTime with Kind=Unspecified, which ToUniversalTime()
    # would incorrectly treat as local. DateTimeOffset.Parse preserves the offset.
    try {
        return [DateTimeOffset]::Parse($Value.ToString()).LocalDateTime
    } catch {
        $dt = [datetime]$Value
        if ($dt.Kind -eq [DateTimeKind]::Utc) {
            return $dt.ToLocalTime()
        }
        if ($dt.Kind -eq [DateTimeKind]::Local) {
            return $dt
        }
        return [DateTime]::SpecifyKind($dt, [DateTimeKind]::Utc).ToLocalTime()
    }
}

function New-SecretReportRow {
    param(
        [string]$Name,
        [string]$Status,
        [string]$AppId,
        [string]$SecretName,
        [string]$KeyId,
        [string]$ExpiryDate,
        [int]$DaysRemaining,
        [string]$OwnerNames,
        [string]$OwnerEmails
    )
    [PSCustomObject]@{
        Name          = $Name
        Type          = "Client Secret"
        Status        = $Status
        AppId         = $AppId
        SecretName    = $SecretName
        KeyId         = $KeyId
        ExpiryDate    = $ExpiryDate
        DaysRemaining = $DaysRemaining
        OwnerNames    = $OwnerNames
        OwnerEmails   = $OwnerEmails
    }
}

function Get-DaysRemainingLabel {
    param([Parameter(Mandatory = $true)][int]$DaysRemaining)
    if ($DaysRemaining -lt 0) {
        $ago = [Math]::Abs($DaysRemaining)
        if ($ago -eq 1) { return "Expired 1 day ago" }
        return "Expired $ago days ago"
    }
    if ($DaysRemaining -eq 0) { return "Expires today" }
    if ($DaysRemaining -eq 1) { return "1 day" }
    return "$DaysRemaining days"
}

function Get-GraphErrorDetail {
    param([Parameter(Mandatory = $true)]$ErrorRecord)
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp -and $resp.GetResponseStream) {
            $stream = $resp.GetResponseStream()
            if ($stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                $body   = $reader.ReadToEnd()
                if ($body) { return $body }
            }
        }
    } catch {}
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        return $ErrorRecord.ErrorDetails.Message
    }
    return $ErrorRecord.Exception.Message
}

function Invoke-GraphRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][hashtable]$Headers,
        [ValidateSet('Get', 'Post')][string]$Method = 'Get',
        [int]$MaxRetries = 5
    )
    $attempt = 0
    while ($true) {
        try {
            return Invoke-RestMethod -Uri $Uri -Headers $Headers -Method $Method -ErrorAction Stop
        } catch {
            $attempt++
            $statusCode = 0
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}

            $retryable = ($statusCode -eq 429 -or $statusCode -eq 503 -or $statusCode -eq 504)
            if (-not $retryable -or $attempt -ge $MaxRetries) {
                $detail = Get-GraphErrorDetail -ErrorRecord $_
                throw "Graph $Method failed (HTTP $statusCode): $detail`nURI: $Uri"
            }

            $retryAfter = 5 * $attempt
            try {
                $headerVal = $_.Exception.Response.Headers['Retry-After']
                if ($headerVal) { $retryAfter = [int]$headerVal }
            } catch {}
            Write-Log "Graph HTTP $statusCode on attempt $attempt; retrying in ${retryAfter}s..." -Level WARNING
            Start-Sleep -Seconds $retryAfter
        }
    }
}

function Get-AllGraphItems {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][hashtable]$Headers
    )
    $results = New-Object System.Collections.Generic.List[object]
    do {
        $response = Invoke-GraphRequest -Uri $Uri -Headers $Headers -Method Get
        if ($null -ne $response.value) {
            foreach ($item in @($response.value)) {
                $results.Add($item) | Out-Null
            }
        }
        $Uri = $response.'@odata.nextLink'
    } while ($Uri)
    return @($results.ToArray())
}

#endregion

#region ### 5. EXCEL EXPORT HELPER #############################################

$Script:ExcelAvailable = $false
try {
    if (Get-Module -ListAvailable -Name ImportExcel) {
        Import-Module ImportExcel -ErrorAction Stop
        $Script:ExcelAvailable = $true
        Write-Log "ImportExcel module loaded - reports will be generated as .xlsx" -Level INFO
    } else {
        Write-Log "ImportExcel module not found - falling back to .csv output. (Install with: Install-Module ImportExcel -Scope AllUsers)" -Level WARNING
    }
} catch {
    Write-Log "Failed to load ImportExcel module: $($_.Exception.Message). Falling back to .csv output." -Level WARNING
}

function Export-SecretReport {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][AllowNull()][object[]]$Items,
        [Parameter(Mandatory = $true)][string]$XlsxPath,
        [Parameter(Mandatory = $true)][string]$CsvPath,
        [Parameter(Mandatory = $true)][string]$WorksheetName
    )

    $rows = @($Items | Where-Object { $_ })
    $tableName = ($WorksheetName -replace '[^A-Za-z0-9]', '')
    if ([string]::IsNullOrWhiteSpace($tableName)) { $tableName = "Secrets" }

    if ($rows.Count -eq 0) {
        # Header-only report: one explanatory row so CSV/Excel still write column titles.
        $rows = @(New-SecretReportRow -Name "[No records in this window]" -Status "" -AppId "" -SecretName "" -KeyId "" -ExpiryDate "" -DaysRemaining 0 -OwnerNames "" -OwnerEmails "")
    }

    if ($Script:ExcelAvailable) {
        $rows | Export-Excel -Path $XlsxPath `
            -WorksheetName $WorksheetName `
            -AutoSize -FreezeTopRow -BoldTopRow -AutoFilter `
            -TableName $tableName `
            -TableStyle 'Medium2' `
            -ErrorAction Stop
        return $XlsxPath
    }

    $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Force -ErrorAction Stop
    return $CsvPath
}

#endregion

#region ### 6. OWNER RESOLUTION (APPLICATION OBJECT) ###########################

$OwnerCache = @{}

function Get-ApplicationOwners {
    param(
        [Parameter(Mandatory = $true)][string]$AppObjectId,
        [Parameter(Mandatory = $true)][hashtable]$Headers
    )

    if ($OwnerCache.ContainsKey($AppObjectId)) {
        return $OwnerCache[$AppObjectId]
    }

    $ownersUri = "https://graph.microsoft.com/v1.0/applications/$AppObjectId/owners?`$select=displayName,mail,userPrincipalName"
    try {
        $rawOwners = Get-AllGraphItems -Uri $ownersUri -Headers $Headers
        $owners = @(
            $rawOwners | ForEach-Object {
                $name  = $_.displayName
                $email = if ([string]::IsNullOrWhiteSpace($_.mail)) { $_.userPrincipalName } else { $_.mail }
                if ($name -or $email) {
                    [PSCustomObject]@{ Name = $name; Email = $email }
                }
            }
        )
        $OwnerCache[$AppObjectId] = $owners
        return $owners
    } catch {
        Write-Log "Owner lookup failed for application $($AppObjectId): $($_.Exception.Message)" -Level WARNING
        $OwnerCache[$AppObjectId] = @()
        return @()
    }
}

#endregion

#region ### 7. HTML EMAIL BUILDERS #############################################

function New-StatCardHtml {
    param(
        [Parameter(Mandatory = $true)][string]$Width,
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Caption,
        [Parameter(Mandatory = $true)][string]$Accent,
        [Parameter(Mandatory = $true)][string]$Border,
        [Parameter(Mandatory = $true)][string]$Background,
        [Parameter(Mandatory = $true)][string]$CaptionColor
    )

    $labelEsc   = ConvertTo-HtmlEscaped $Label
    $valueEsc   = ConvertTo-HtmlEscaped $Value
    $captionEsc = ConvertTo-HtmlEscaped $Caption

    return @"
                                    <td width="$Width" valign="top" style="padding:6px;">
                                        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid $Border;background-color:$Background;">
                                            <tr><td style="padding:16px 18px;">
                                                <div style="font-family:Segoe UI,Arial,sans-serif;font-size:11px;letter-spacing:.6px;text-transform:uppercase;color:$Accent;font-weight:700;">$labelEsc</div>
                                                <div style="font-family:Segoe UI,Arial,sans-serif;font-size:30px;line-height:36px;font-weight:700;color:$Accent;padding-top:4px;">$valueEsc</div>
                                                <div style="font-family:Segoe UI,Arial,sans-serif;font-size:12px;color:$CaptionColor;padding-top:2px;">$captionEsc</div>
                                            </td></tr>
                                        </table>
                                    </td>
"@
}

function New-OwnerCellHtml {
    param(
        [AllowNull()][AllowEmptyString()][string]$Names,
        [AllowNull()][AllowEmptyString()][string]$Emails
    )

    $nameList  = @()
    $emailList = @()
    if (-not [string]::IsNullOrWhiteSpace($Names)) {
        $nameList = @($Names -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if (-not [string]::IsNullOrWhiteSpace($Emails)) {
        $emailList = @($Emails -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }

    if ($nameList.Count -eq 0 -and $emailList.Count -eq 0) {
        return '<span style="color:#b00020;font-weight:600;">No owner assigned</span>'
    }

    $parts = New-Object System.Collections.Generic.List[string]
    $max = [Math]::Max($nameList.Count, $emailList.Count)
    for ($i = 0; $i -lt $max; $i++) {
        $n = ""
        $e = ""
        if ($i -lt $nameList.Count)  { $n = $nameList[$i] }
        if ($i -lt $emailList.Count) { $e = $emailList[$i] }
        $nEsc = ConvertTo-HtmlEscaped $n
        $eEsc = ConvertTo-HtmlEscaped $e
        if ($e -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
            if ($nEsc) {
                $parts.Add("<a href=`"mailto:$eEsc`" style=`"color:#0A2857;text-decoration:underline;`">$nEsc</a>") | Out-Null
            } else {
                $parts.Add("<a href=`"mailto:$eEsc`" style=`"color:#0A2857;text-decoration:underline;`">$eEsc</a>") | Out-Null
            }
        } elseif ($nEsc) {
            $parts.Add($nEsc) | Out-Null
        } elseif ($eEsc) {
            $parts.Add($eEsc) | Out-Null
        }
    }
    return ($parts -join "<br />")
}

function New-CredentialTableHtml {
    param(
        [AllowEmptyCollection()][AllowNull()][object[]]$Items,
        [int]$MaxRows = 25,
        [string]$EmptyMessage = "None."
    )

    $rows = @($Items | Where-Object { $_ })
    if ($rows.Count -eq 0) {
        $msg = ConvertTo-HtmlEscaped $EmptyMessage
        return @"
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #d5dde8;background-color:#f8fafc;">
                                <tr>
                                    <td style="padding:14px 16px;font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:20px;color:#5b6b7c;">
                                        $msg
                                    </td>
                                </tr>
                            </table>
"@
    }

    $shown  = @($rows | Select-Object -First $MaxRows)
    $hidden = $rows.Count - $shown.Count
    $sb     = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;border:1px solid #d5dde8;">')
    [void]$sb.AppendLine('<tr>')
    foreach ($col in @('Application', 'OAuth secret', 'Expires', 'Days left', 'Owner')) {
        $colEsc = ConvertTo-HtmlEscaped $col
        [void]$sb.Append("<td style=`"font-family:Segoe UI,Arial,sans-serif;font-size:11px;letter-spacing:.4px;text-transform:uppercase;color:#ffffff;padding:10px 8px;background-color:#0A2857;font-weight:700;border-bottom:1px solid #071C3D;`">$colEsc</td>")
    }
    [void]$sb.AppendLine('</tr>')

    $i = 0
    foreach ($row in $shown) {
        $i++
        $days = 0
        try { $days = [int]$row.DaysRemaining } catch { $days = 0 }

        $bg     = "#ffffff"
        $accent = "#1c2b3a"
        if ($days -lt 0) {
            $bg = "#fdecec"; $accent = "#b00020"
        } elseif ($days -le 2) {
            $bg = "#fdecec"; $accent = "#b00020"
        } elseif ($days -le 6) {
            $bg = "#fff4e5"; $accent = "#b45309"
        } elseif ($i % 2 -eq 0) {
            $bg = "#f4f7fb"
        }

        $appName = ConvertTo-HtmlEscaped $row.Name
        $secret  = $row.SecretName
        if ([string]::IsNullOrWhiteSpace($secret)) { $secret = "(unnamed secret)" }
        $secretEsc = ConvertTo-HtmlEscaped $secret
        $expiryEsc = ConvertTo-HtmlEscaped $row.ExpiryDate
        $daysLabel = ConvertTo-HtmlEscaped (Get-DaysRemainingLabel -DaysRemaining $days)
        $ownerHtml = New-OwnerCellHtml -Names $row.OwnerNames -Emails $row.OwnerEmails

        $td = "font-family:Segoe UI,Arial,sans-serif;font-size:12px;line-height:17px;color:$accent;padding:9px 8px;border-bottom:1px solid #e4e9f0;background-color:$bg;"
        [void]$sb.AppendLine('<tr>')
        [void]$sb.Append("<td style=`"$td font-weight:600;`">$appName</td>")
        [void]$sb.Append("<td style=`"$td`">$secretEsc</td>")
        [void]$sb.Append("<td style=`"$td;white-space:nowrap;`">$expiryEsc</td>")
        [void]$sb.Append("<td style=`"$td;white-space:nowrap;font-weight:700;`">$daysLabel</td>")
        [void]$sb.Append("<td style=`"$td`">$ownerHtml</td>")
        [void]$sb.AppendLine('</tr>')
    }
    [void]$sb.AppendLine('</table>')

    if ($hidden -gt 0) {
        $note = ConvertTo-HtmlEscaped ("Showing {0} of {1}. The remaining {2} are in the attached workbook." -f $shown.Count, $rows.Count, $hidden)
        [void]$sb.AppendLine("<div style=`"font-family:Segoe UI,Arial,sans-serif;font-size:12px;color:#5b6b7c;padding-top:8px;`">$note</div>")
    }

    return $sb.ToString()
}

function New-ReportEmailBody {
    param(
        [Parameter(Mandatory = $true)][int]$ExpiringCount,
        [Parameter(Mandatory = $true)][int]$ExpiredCount,
        [Parameter(Mandatory = $true)][int]$RecentlyExpiredCount,
        [Parameter(Mandatory = $true)][int]$CriticalCount,
        [Parameter(Mandatory = $true)][int]$DaysThreshold,
        [Parameter(Mandatory = $true)][int]$HtmlBodyDays,
        [Parameter(Mandatory = $true)][int]$HtmlExpiredLookbackDays,
        [Parameter(Mandatory = $true)][string]$GeneratedAt,
        [Parameter(Mandatory = $true)][string]$TimeZoneLabel,
        [Parameter(Mandatory = $true)][string]$HeaderColor,
        [Parameter(Mandatory = $true)][string]$HeaderLabel,
        [Parameter(Mandatory = $true)][string]$LogoMarkup,
        [Parameter(Mandatory = $true)][string]$CriticalTableHtml,
        [Parameter(Mandatory = $true)][string]$RecentlyExpiredTableHtml,
        [AllowEmptyString()][string]$ComputerName
    )

    $generatedEsc = ConvertTo-HtmlEscaped "$GeneratedAt ($TimeZoneLabel)"
    $labelEsc     = ConvertTo-HtmlEscaped $HeaderLabel
    $hostEsc      = ConvertTo-HtmlEscaped $ComputerName
    $badgeBg      = "#1f4b86"
    if ($HeaderLabel -eq "ACTION REQUIRED") { $badgeBg = "#b00020" }
    elseif ($HeaderLabel -eq "ATTENTION")   { $badgeBg = "#b45309" }
    $thresholdEsc = ConvertTo-HtmlEscaped ([string]$DaysThreshold)
    $bodyDaysEsc  = ConvertTo-HtmlEscaped ([string]$HtmlBodyDays)
    $lookbackEsc  = ConvertTo-HtmlEscaped ([string]$HtmlExpiredLookbackDays)

    $cardWidth = "33%"

    $expiringCard = New-StatCardHtml -Width $cardWidth -Label "Expiring soon" -Value ([string]$ExpiringCount) `
        -Caption "Within the next $DaysThreshold days" `
        -Accent "#0A2857" -Border "#c5d4e8" -Background "#eef3f9" -CaptionColor "#3b6a99"

    $criticalCard = New-StatCardHtml -Width $cardWidth -Label "Next $HtmlBodyDays days" -Value ([string]$CriticalCount) `
        -Caption "OAuth secrets due this window" `
        -Accent "#b45309" -Border "#f0d3a8" -Background "#fff4e5" -CaptionColor "#9a5b00"

    $expiredCard = New-StatCardHtml -Width $cardWidth -Label "Expired last $HtmlExpiredLookbackDays days" -Value ([string]$RecentlyExpiredCount) `
        -Caption "Recently past expiry" `
        -Accent "#b00020" -Border "#f3c2c2" -Background "#fdecec" -CaptionColor "#8a1a1a"

    $olderExpiredNote = ""
    $olderCount = $ExpiredCount - $RecentlyExpiredCount
    if ($olderCount -gt 0) {
        $olderExpiredNote = @"
                            <tr>
                                <td style="padding:8px 24px 4px 24px;font-family:Segoe UI,Arial,sans-serif;font-size:12px;line-height:18px;color:#5b6b7c;">
                                    $olderCount additional expired secret(s) older than $lookbackEsc days are in the attached <strong>Expired</strong> workbook.
                                </td>
                            </tr>
"@
    }

    $recentlyExpiredSection = @"
                            <tr>
                                <td style="padding:16px 24px 4px 24px;font-family:Segoe UI,Arial,sans-serif;">
                                    <div style="font-size:11px;letter-spacing:.6px;text-transform:uppercase;color:#b00020;font-weight:700;">Recently expired</div>
                                    <div style="font-size:16px;line-height:22px;font-weight:700;color:#1c2b3a;padding:4px 0 6px 0;">OAuth client secrets that expired in the last $lookbackEsc days</div>
                                    <div style="font-size:13px;line-height:19px;color:#5b6b7c;padding:0 0 10px 0;">
                                        These credentials have already lapsed and should be rotated. Secrets that expired more than $lookbackEsc days ago are not listed here.
                                    </div>
                                </td>
                            </tr>
                            <tr>
                                <td style="padding:0 24px 8px 24px;">
$RecentlyExpiredTableHtml
                                </td>
                            </tr>
$olderExpiredNote
"@

    return @"
<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
    <meta charset="utf-8" />
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="color-scheme" content="light" />
    <meta name="supported-color-schemes" content="light" />
    <title>Client Secret Expiration Report</title>
    <!--[if mso]>
    <noscript>
        <xml>
            <o:OfficeDocumentSettings>
                <o:PixelsPerInch>96</o:PixelsPerInch>
            </o:OfficeDocumentSettings>
        </xml>
    </noscript>
    <![endif]-->
</head>
<body style="margin:0;padding:0;background-color:#e8ecf1;">
    <div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">
        $labelEsc : $CriticalCount OAuth client secret(s) expire in the next $bodyDaysEsc days; $RecentlyExpiredCount expired in the last $lookbackEsc days.
    </div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#e8ecf1;" bgcolor="#e8ecf1">
        <tr>
            <td align="center" style="padding:24px 12px;">
                <!--[if mso]>
                <table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0"><tr><td>
                <![endif]-->
                <table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0" style="max-width:640px;width:100%;background-color:#ffffff;" bgcolor="#ffffff">

                    <!-- Header: OM logo + report title on brand navy -->
                    <tr>
                        <td bgcolor="$HeaderColor" style="background-color:$HeaderColor;padding:0;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                                <tr>
                                    <td style="padding:20px 24px 8px 24px;">
                                        $LogoMarkup
                                    </td>
                                </tr>
                                <tr>
                                    <td style="padding:8px 24px 22px 24px;">
                                        <span style="display:inline-block;font-family:Segoe UI,Arial,sans-serif;font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#ffffff;font-weight:700;background-color:$badgeBg;padding:5px 10px;">$labelEsc</span>
                                        <div style="font-family:Segoe UI,Arial,sans-serif;font-size:22px;line-height:28px;font-weight:700;color:#ffffff;padding-top:10px;">Client Secret Expiration Report</div>
                                        <div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#d6deea;padding-top:4px;">Microsoft Entra ID &bull; App Registration OAuth credentials</div>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>
                    <tr>
                        <td bgcolor="#071C3D" style="background-color:#071C3D;height:4px;font-size:0;line-height:0;">&nbsp;</td>
                    </tr>

                    <!-- Intro -->
                    <tr>
                        <td style="padding:24px 24px 8px 24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:22px;color:#1c2b3a;">
                            Hello,<br /><br />
                            Attached are the latest reports for App Registration <strong>OAuth client secrets</strong>.
                            Expiring and expired secrets are split into <strong>separate</strong> workbooks for triage.
                            This message lists secrets that expire in the <strong>next $bodyDaysEsc days</strong>, followed by those that expired in the <strong>last $lookbackEsc days</strong>.
                        </td>
                    </tr>

                    <!-- Summary stat cards -->
                    <tr>
                        <td style="padding:12px 18px 8px 18px;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                                <tr>
$expiringCard
$criticalCard
$expiredCard
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <!-- 10-day upcoming OAuth table -->
                    <tr>
                        <td style="padding:8px 24px 4px 24px;font-family:Segoe UI,Arial,sans-serif;">
                            <div style="font-size:11px;letter-spacing:.6px;text-transform:uppercase;color:#b45309;font-weight:700;">Upcoming window</div>
                            <div style="font-size:16px;line-height:22px;font-weight:700;color:#1c2b3a;padding:4px 0 6px 0;">OAuth client secrets expiring in the next $bodyDaysEsc days</div>
                            <div style="font-size:13px;line-height:19px;color:#5b6b7c;padding:0 0 10px 0;">
                                These password credentials are used for application OAuth client-credential flows. Rotate them before the expiry date. SAML and OIDC signing certificates are not included.
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding:0 24px 8px 24px;">
$CriticalTableHtml
                        </td>
                    </tr>

$recentlyExpiredSection

                    <!-- Metadata -->
                    <tr>
                        <td style="padding:12px 24px 4px 24px;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-top:1px solid #eaecf0;border-bottom:1px solid #eaecf0;">
                                <tr>
                                    <td style="padding:12px 0;font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#5b6b7c;">Report generated</td>
                                    <td align="right" style="padding:12px 0;font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2b3a;font-weight:600;">$generatedEsc</td>
                                </tr>
                                <tr>
                                    <td style="padding:0 0 12px 0;font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#5b6b7c;">Reporting window</td>
                                    <td align="right" style="padding:0 0 12px 0;font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1c2b3a;font-weight:600;">$thresholdEsc days (body: next $bodyDaysEsc / last $lookbackEsc)</td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <!-- Sign-off -->
                    <tr>
                        <td style="padding:16px 24px 24px 24px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:22px;color:#1c2b3a;">
                            Best regards,<br /><strong>Enterprise Application Team</strong>
                        </td>
                    </tr>

                    <!-- Footer -->
                    <tr>
                        <td bgcolor="#f4f7fb" style="background-color:#f4f7fb;padding:16px 24px;border-top:1px solid #eaecf0;font-family:Segoe UI,Arial,sans-serif;font-size:11px;line-height:16px;color:#98a2b3;">
                            This is an automated message generated from <strong>$hostEsc</strong>. Please do not reply directly to this email. Confidential &mdash; Owens &amp; Minor internal use only.
                        </td>
                    </tr>

                </table>
                <!--[if mso]>
                </td></tr></table>
                <![endif]-->
            </td>
        </tr>
    </table>
</body>
</html>
"@
}

function Get-LogoMarkup {
    param([Parameter(Mandatory = $true)][string]$Src)
    $srcEsc = ConvertTo-HtmlEscaped $Src
    return @"
<img src="$srcEsc" alt="Owens &amp; Minor" width="200" height="82" border="0" style="display:block;border:0;outline:none;text-decoration:none;height:auto;" />
"@
}

function Get-LogoTextFallback {
    return '<div style="font-family:Georgia,Times New Roman,serif;font-size:22px;line-height:26px;color:#ffffff;font-weight:700;letter-spacing:.3px;">Owens &amp; Minor</div>'
}

function Send-HtmlReportEmail {
    param(
        [Parameter(Mandatory = $true)][string]$SmtpServer,
        [int]$Port = 25,
        [Parameter(Mandatory = $true)][string]$From,
        [Parameter(Mandatory = $true)][string[]]$To,
        [Parameter(Mandatory = $true)][string]$Subject,
        [Parameter(Mandatory = $true)][string]$HtmlBody,
        [Parameter(Mandatory = $true)][string]$TextBody,
        [string[]]$Attachments,
        [string]$LogoPath,
        [string]$LogoContentId = "om-logo",
        [bool]$HighPriority = $false
    )

    $mail = New-Object System.Net.Mail.MailMessage
    $smtp = New-Object System.Net.Mail.SmtpClient($SmtpServer, $Port)
    try {
        $mail.From = New-Object System.Net.Mail.MailAddress($From)
        foreach ($addr in @($To)) {
            if (-not [string]::IsNullOrWhiteSpace($addr)) {
                $mail.To.Add($addr.Trim())
            }
        }
        if ($mail.To.Count -eq 0) {
            throw "No To: recipients were provided."
        }

        $mail.Subject = $Subject
        $mail.SubjectEncoding = [System.Text.Encoding]::UTF8
        $mail.BodyEncoding    = [System.Text.Encoding]::UTF8
        $mail.IsBodyHtml      = $true
        if ($HighPriority) {
            $mail.Priority = [System.Net.Mail.MailPriority]::High
        }

        $textView = [System.Net.Mail.AlternateView]::CreateAlternateViewFromString(
            $TextBody, [System.Text.Encoding]::UTF8, "text/plain")
        $htmlView = [System.Net.Mail.AlternateView]::CreateAlternateViewFromString(
            $HtmlBody, [System.Text.Encoding]::UTF8, "text/html")

        if ($LogoPath -and (Test-Path -LiteralPath $LogoPath)) {
            $linked = New-Object System.Net.Mail.LinkedResource($LogoPath, "image/png")
            $linked.ContentId = $LogoContentId
            $linked.TransferEncoding = [System.Net.Mime.TransferEncoding]::Base64
            $linked.ContentType.MediaType = "image/png"
            $linked.ContentType.Name = [System.IO.Path]::GetFileName($LogoPath)
            try { $linked.ContentLink = New-Object System.Uri("cid:$LogoContentId") } catch {}
            $htmlView.LinkedResources.Add($linked)
        }

        $mail.AlternateViews.Add($textView)
        $mail.AlternateViews.Add($htmlView)

        foreach ($path in @($Attachments)) {
            if ($path -and (Test-Path -LiteralPath $path)) {
                $mail.Attachments.Add((New-Object System.Net.Mail.Attachment($path))) | Out-Null
            }
        }

        $smtp.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network
        $smtp.Send($mail)
    } finally {
        if ($mail) { $mail.Dispose() }
        if ($smtp) { $smtp.Dispose() }
    }
}

#endregion

#region ### 8. DEMO DATA #######################################################

function Get-DemoSecretRows {
    param([Parameter(Mandatory = $true)][datetime]$Now)

    $rows = New-Object System.Collections.Generic.List[object]
    $samples = @(
        @{ Name = "ServiceNow Integration";      Secret = "prod-sn-2024";        Days = 2;   Owners = "Jane Doe";          Emails = "jane.doe@owens-minor.com" },
        @{ Name = "Finance & Ops API";           Secret = "fo-client-secret";    Days = 7;   Owners = "Carlos Rivera";     Emails = "carlos.rivera@owens-minor.com" },
        @{ Name = "Legacy Warehouse Connector";  Secret = "wh-legacy";           Days = -12; Owners = "";                  Emails = "" },
        @{ Name = "Okta Provisioning";           Secret = "okta-scim";           Days = 9;   Owners = "Priya Shah";        Emails = "priya.shah@owens-minor.com" },
        @{ Name = "Power BI Gateway";            Secret = "pbi-gw";              Days = 22;  Owners = "Analytics Team";    Emails = "dl-om-bi@owens-minor.com" },
        @{ Name = "HR Workday Sync";             Secret = "workday-prod";        Days = -3;  Owners = "Morgan Lee";        Emails = "morgan.lee@owens-minor.com" },
        @{ Name = "Citrix Gateway";              Secret = "citrix-oauth";        Days = -8;  Owners = "Remote Access";     Emails = "remote.access@owens-minor.com" },
        @{ Name = "Azure DevOps Pipeline";       Secret = "ado-deploy";          Days = 0;   Owners = "Platform Engineering"; Emails = "dl-om-platform@owens-minor.com" },
        @{ Name = "Salesforce Connected App";    Secret = "sfdc-prod";           Days = 5;   Owners = "Alex Kim; Sam Patel"; Emails = "alex.kim@owens-minor.com; sam.patel@owens-minor.com" },
        @{ Name = "QualityLabs <PROD>";          Secret = $null;                 Days = 1;   Owners = "QA Operations";     Emails = "qa.ops@owens-minor.com" },
        @{ Name = "Courier Tracking API";        Secret = "tracking-oauth";      Days = 33;  Owners = "Logistics Apps";    Emails = "logistics.apps@owens-minor.com" }
    )

    foreach ($s in $samples) {
        $expiry = $Now.Date.AddDays($s.Days).AddHours(18)
        $status = if ($s.Days -lt 0) { "EXPIRED" } else { "Expiring" }
        $rows.Add((New-SecretReportRow `
            -Name $s.Name -Status $status `
            -AppId ([guid]::NewGuid().ToString()) `
            -SecretName $s.Secret `
            -KeyId ([guid]::NewGuid().ToString()) `
            -ExpiryDate $expiry.ToString("yyyy-MM-dd") `
            -DaysRemaining $s.Days `
            -OwnerNames $s.Owners -OwnerEmails $s.Emails)) | Out-Null
    }
    return @($rows.ToArray())
}

#endregion

#region ### 9. TOKEN ACQUISITION ###############################################

$Headers = $null
if (-not $DemoMode) {
    try {
        Write-Log "Acquiring access token..." -Level INFO

        if ([string]::IsNullOrWhiteSpace($ClientId) -or $ClientId -match '#{2,}' -or [string]::IsNullOrWhiteSpace($ClientSecret)) {
            throw "ClientId / ClientSecret are not configured. Set them in the script or via EXPIRING_SECRETS_CLIENT_ID and EXPIRING_SECRETS_CLIENT_SECRET."
        }

        $Body = @{
            client_id     = $ClientId
            client_secret = $ClientSecret
            scope         = "https://graph.microsoft.com/.default"
            grant_type    = "client_credentials"
        }

        $TokenResponse = Invoke-RestMethod `
            -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -Method Post -Body $Body -ErrorAction Stop

        $AccessToken = $TokenResponse.access_token
        if ([string]::IsNullOrWhiteSpace($AccessToken)) {
            throw "Access token is null or empty"
        }

        $Headers = @{
            Authorization  = "Bearer $AccessToken"
            "Content-Type" = "application/json"
        }

        Write-Log "Access token acquired successfully" -Level INFO
    } catch {
        Write-Log "Authentication failed: $($_.Exception.Message)" -Level ERROR
        exit 1
    }
}

#endregion

#region ### 10. FETCH / SCAN CLIENT SECRETS ####################################

$ExpiringItems     = New-Object System.Collections.Generic.List[object]
$appsWithSecrets   = 0
$secretsEvaluated  = 0
$secretsExpiring   = 0
$secretsExpired    = 0
$secretsWithOwners = 0
$secretsNoOwners   = 0

if ($DemoMode) {
    Write-Log "Loading synthetic demo secrets..." -Level INFO
    foreach ($row in (Get-DemoSecretRows -Now $CurrentDate)) {
        $ExpiringItems.Add($row) | Out-Null
        if ($row.Status -eq 'EXPIRED') { $secretsExpired++ } else { $secretsExpiring++ }
        if ([string]::IsNullOrWhiteSpace($row.OwnerNames) -and [string]::IsNullOrWhiteSpace($row.OwnerEmails)) {
            $secretsNoOwners++
        } else {
            $secretsWithOwners++
        }
        $secretsEvaluated++
    }
    $appsWithSecrets = $ExpiringItems.Count
} else {
    try {
        Write-Log "Fetching App Registrations from Graph API..." -Level INFO
        $AppUri = "https://graph.microsoft.com/v1.0/applications?`$select=id,displayName,appId,passwordCredentials&`$top=999"
        $Apps   = Get-AllGraphItems -Uri $AppUri -Headers $Headers
        Write-Log "Retrieved $(@($Apps).Count) App Registrations" -Level INFO
    } catch {
        Write-Log "Failed to fetch data from Graph API: $($_.Exception.Message)" -Level ERROR
        exit 2
    }

    try {
        Write-Log "Scanning App Registrations for expiring client secrets..." -Level INFO

        foreach ($App in @($Apps)) {
            if (-not $App.passwordCredentials) { continue }
            $appsWithSecrets++

            foreach ($Secret in @($App.passwordCredentials)) {
                if (-not $Secret.endDateTime) { continue }
                $secretsEvaluated++

                $ExpiryDate    = ConvertTo-LocalDateTime -Value $Secret.endDateTime
                $DaysRemaining = [int]([math]::Floor(($ExpiryDate - $CurrentDate).TotalDays))

                if ($DaysRemaining -gt $DaysThreshold) { continue }
                if ($DaysRemaining -lt 0 -and -not $IncludeExpired) { continue }

                if ($DaysRemaining -lt 0) { $secretsExpired++ } else { $secretsExpiring++ }

                $owners      = Get-ApplicationOwners -AppObjectId $App.id -Headers $Headers
                $ownerNames  = ($owners | Select-Object -ExpandProperty Name  -ErrorAction SilentlyContinue | Where-Object { $_ }) -join "; "
                $ownerEmails = ($owners | Select-Object -ExpandProperty Email -ErrorAction SilentlyContinue | Where-Object { $_ }) -join "; "

                if (@($owners).Count -gt 0) { $secretsWithOwners++ } else { $secretsNoOwners++ }

                $status = if ($DaysRemaining -lt 0) { "EXPIRED" } else { "Expiring" }

                $ExpiringItems.Add((New-SecretReportRow `
                    -Name $App.displayName `
                    -Status $status `
                    -AppId $App.appId `
                    -SecretName $Secret.displayName `
                    -KeyId $Secret.keyId `
                    -ExpiryDate $ExpiryDate.ToString("yyyy-MM-dd") `
                    -DaysRemaining $DaysRemaining `
                    -OwnerNames $ownerNames `
                    -OwnerEmails $ownerEmails)) | Out-Null
            }
        }
    } catch {
        Write-Log "Error scanning client secrets: $($_.Exception.Message)" -Level ERROR
        exit 2
    }
}

Write-Log "Applications containing secrets : $appsWithSecrets" -Level INFO
Write-Log "Client secrets evaluated        : $secretsEvaluated" -Level INFO
Write-Log "Reportable secrets (expiring)   : $secretsExpiring" -Level INFO
Write-Log "Reportable secrets (expired)    : $secretsExpired" -Level INFO
Write-Log "  - With owners assigned        : $secretsWithOwners" -Level INFO
Write-Log "  - With NO owners assigned     : $secretsNoOwners" -Level INFO

#endregion

#region ### 11. DEDUPE, SPLIT & EXPORT #########################################

$ExpiringReportPath = $null
$ExpiredReportPath  = $null
$ExpiringCount           = 0
$ExpiredCount            = 0
$CriticalCount           = 0
$RecentlyExpiredCount    = 0
$ExpiringList            = @()
$ExpiredList             = @()
$CriticalList            = @()
$RecentlyExpiredList     = @()

try {
    Write-Log "Deduplicating and splitting results..." -Level INFO

    $uniqueItems = @()
    if ($ExpiringItems.Count -gt 0) {
        $uniqueItems = @(
            $ExpiringItems |
            Group-Object AppId, KeyId, ExpiryDate |
            ForEach-Object { $_.Group[0] } |
            Sort-Object DaysRemaining, Name
        )
    }

    $ExpiredList  = @($uniqueItems | Where-Object { $_.Status -eq 'EXPIRED' })
    $ExpiringList = @($uniqueItems | Where-Object { $_.Status -eq 'Expiring' })
    $CriticalList = @($ExpiringList | Where-Object { $_.DaysRemaining -ge 0 -and $_.DaysRemaining -le $HtmlBodyDays })
    # Most recently expired first (e.g. yesterday before 9 days ago).
    $RecentlyExpiredList = @(
        $ExpiredList |
        Where-Object { $_.DaysRemaining -lt 0 -and $_.DaysRemaining -ge (-1 * $HtmlExpiredLookbackDays) } |
        Sort-Object @{ Expression = 'DaysRemaining'; Descending = $true }, @{ Expression = 'Name'; Descending = $false }
    )
    $ExpiredCount         = $ExpiredList.Count
    $ExpiringCount        = $ExpiringList.Count
    $CriticalCount        = $CriticalList.Count
    $RecentlyExpiredCount = $RecentlyExpiredList.Count

    if ($ExpiringCount -gt 0) {
        $ExpiringReportPath = Export-SecretReport `
            -Items $ExpiringList `
            -XlsxPath $OutputExpiringXlsx -CsvPath $OutputExpiringCsv `
            -WorksheetName "Expiring Secrets"
        Write-Log "Exported $ExpiringCount EXPIRING client secrets to $ExpiringReportPath" -Level INFO
    } else {
        Write-Log "No expiring (not-yet-expired) client secrets found within $DaysThreshold days." -Level INFO
        $ExpiringReportPath = Export-SecretReport `
            -Items @() `
            -XlsxPath $OutputExpiringXlsx -CsvPath $OutputExpiringCsv `
            -WorksheetName "Expiring Secrets"
        Write-Log "Created empty EXPIRING report at $ExpiringReportPath" -Level INFO
    }

    if ($ExpiredCount -gt 0) {
        $ExpiredReportPath = Export-SecretReport `
            -Items $ExpiredList `
            -XlsxPath $OutputExpiredXlsx -CsvPath $OutputExpiredCsv `
            -WorksheetName "Expired Secrets"
        Write-Log "Exported $ExpiredCount EXPIRED client secrets to $ExpiredReportPath" -Level INFO
    } else {
        Write-Log "No expired client secrets found - expired workbook was not generated." -Level INFO
    }

    Write-Log "OAuth secrets expiring within $HtmlBodyDays days (HTML body): $CriticalCount" -Level INFO
    Write-Log "OAuth secrets expired in the last $HtmlExpiredLookbackDays days (HTML body): $RecentlyExpiredCount" -Level INFO
} catch {
    Write-Log "Failed to export report(s): $($_.Exception.Message)" -Level ERROR
    exit 3
}

#endregion

#region ### 12. EMAIL REPORT ###################################################

$sendEmail = -not $DemoMode -and -not $SkipEmail

try {
    Write-Log "Preparing email report..." -Level INFO

    $Attachments = @()
    if ($ExpiringReportPath -and (Test-Path -LiteralPath $ExpiringReportPath)) { $Attachments += $ExpiringReportPath }
    if ($ExpiredReportPath  -and (Test-Path -LiteralPath $ExpiredReportPath))  { $Attachments += $ExpiredReportPath }

    if ($sendEmail -and $Attachments.Count -eq 0) {
        throw "No report files were found to attach."
    }

    $generatedAt = $CurrentDate.ToString("dddd, MMMM d, yyyy 'at' h:mm tt")

    # Header stays brand navy so the (non-transparent) OM logo blends into the banner.
    # Severity is communicated with a badge, the alert strip, and mail priority.
    $headerColor = $BrandNavy
    if ($RecentlyExpiredCount -gt 0) {
        $headerLabel = "ACTION REQUIRED"
    } elseif ($CriticalCount -gt 0) {
        $headerLabel = "ATTENTION"
    } else {
        $headerLabel = "INFORMATIONAL"
    }

    $logoCid = "om-logo"
    if (Test-Path -LiteralPath $LogoPath) {
        $logoMarkup = Get-LogoMarkup -Src "cid:$logoCid"
    } else {
        $logoMarkup = Get-LogoTextFallback
    }

    $criticalEmpty = "No OAuth client secrets expire in the next $HtmlBodyDays days. The attached expiring workbook covers the full $DaysThreshold-day window."
    $recentEmpty   = "No OAuth client secrets expired in the last $HtmlExpiredLookbackDays days."
    $criticalTableHtml        = New-CredentialTableHtml -Items $CriticalList -MaxRows $HtmlTableMaxRows -EmptyMessage $criticalEmpty
    $recentlyExpiredTableHtml = New-CredentialTableHtml -Items $RecentlyExpiredList -MaxRows $HtmlTableMaxRows -EmptyMessage $recentEmpty

    $reportHostName = $env:COMPUTERNAME
    if ([string]::IsNullOrWhiteSpace($reportHostName)) { $reportHostName = $env:HOSTNAME }
    if ([string]::IsNullOrWhiteSpace($reportHostName)) { $reportHostName = [System.Environment]::MachineName }
    if ([string]::IsNullOrWhiteSpace($reportHostName)) { $reportHostName = "unknown-host" }

    $EmailBody = New-ReportEmailBody `
        -ExpiringCount $ExpiringCount `
        -ExpiredCount $ExpiredCount `
        -RecentlyExpiredCount $RecentlyExpiredCount `
        -CriticalCount $CriticalCount `
        -DaysThreshold $DaysThreshold `
        -HtmlBodyDays $HtmlBodyDays `
        -HtmlExpiredLookbackDays $HtmlExpiredLookbackDays `
        -GeneratedAt $generatedAt `
        -TimeZoneLabel $TimeZoneLabel `
        -HeaderColor $headerColor `
        -HeaderLabel $headerLabel `
        -LogoMarkup $logoMarkup `
        -CriticalTableHtml $criticalTableHtml `
        -RecentlyExpiredTableHtml $recentlyExpiredTableHtml `
        -ComputerName $reportHostName

    $textBody = @"
Client Secret Expiration Report
$headerLabel

Generated: $generatedAt ($TimeZoneLabel)

Expiring within $DaysThreshold days : $ExpiringCount
Expiring within $HtmlBodyDays days  : $CriticalCount
Expired in the last $HtmlExpiredLookbackDays days : $RecentlyExpiredCount
Expired (all, in attachment)    : $ExpiredCount

OAuth client secrets expiring in the next $HtmlBodyDays days are listed first in the HTML version of this message, followed by secrets that expired in the last $HtmlExpiredLookbackDays days. Full details are in the attached workbook(s).
SAML and OIDC signing certificates are intentionally excluded.

Enterprise Application Team
"@

    $EmailSubject = $Subject
    if ($RecentlyExpiredCount -gt 0) {
        $EmailSubject = "$Subject - ACTION REQUIRED ($RecentlyExpiredCount expired in last $HtmlExpiredLookbackDays days)"
    } elseif ($CriticalCount -gt 0) {
        $EmailSubject = "$Subject - $CriticalCount expire within $HtmlBodyDays days"
    }

    # Save a browser-openable copy (data-URI logo) so the HTML can be QA'd without Outlook.
    try {
        $previewBody = $EmailBody
        if (Test-Path -LiteralPath $LogoPath) {
            $b64 = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($LogoPath))
            $previewBody = $EmailBody.Replace("cid:$logoCid", "data:image/png;base64,$b64")
        }
        Set-Content -Path $OutputHtmlPreview -Value $previewBody -Encoding UTF8 -ErrorAction Stop
        Write-Log "Wrote HTML email preview to $OutputHtmlPreview" -Level INFO
    } catch {
        Write-Log "Could not write HTML preview copy: $($_.Exception.Message)" -Level WARNING
    }

    if (-not $sendEmail) {
        Write-Log "Email send skipped (DemoMode and/or SkipEmail)." -Level INFO
    } else {
        Write-Log "Sending email with $($Attachments.Count) attachment(s)..." -Level INFO
        Send-HtmlReportEmail `
            -SmtpServer $SMTPServer -Port $SmtpPort `
            -From $FromEmail -To $ToEmail -Subject $EmailSubject `
            -HtmlBody $EmailBody -TextBody $textBody `
            -Attachments $Attachments `
            -LogoPath $LogoPath -LogoContentId $logoCid `
            -HighPriority ($RecentlyExpiredCount -gt 0)
        Write-Log "Email sent successfully to $($ToEmail -join ', ')" -Level INFO
    }
} catch {
    Write-Log "Failed to send email: $($_.Exception.Message)" -Level ERROR
    exit 4
}

#endregion

#region ### 13. SUCCESS ########################################################

Write-Log "Script completed successfully" -Level INFO
exit 0

#endregion
