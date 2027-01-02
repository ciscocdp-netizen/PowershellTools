# AD Password Recovery Studio - commercial GUI for lag-DC password assessment.
# Comment-based help is at the end of this file.
# Do not use #Requires here: a UTF-8 BOM (needed so Windows PowerShell 5.1 reads
# Unicode XAML correctly) makes #Requires fail with "term '# Requires' is not recognized".

# StrictMode Latest + ErrorAction Stop will tear down the WPF dispatcher on any
# missing property in an event handler (placeholder rows, empty ComboBox, etc.).
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

if ($PSVersionTable.PSVersion -lt [version]'5.1') {
    Write-Host "This script requires PowerShell 5.1 or later. Current: $($PSVersionTable.PSVersion)" -ForegroundColor Red
    return
}

$script:AppVersion = '1.0.3'
$script:AppName    = 'AD Password Recovery Studio'

function Show-FatalStartupError {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Red
    try {
        [System.Windows.MessageBox]::Show(
            $Message,
            "$script:AppName - startup failed",
            [System.Windows.MessageBoxButton]::OK,
            [System.Windows.MessageBoxImage]::Error
        ) | Out-Null
    } catch {
        try {
            [System.Windows.Forms.MessageBox]::Show($Message, "$script:AppName - startup failed") | Out-Null
        } catch { }
    }
}

# ---------------------------------------------------------------------------
# STA + assemblies (WPF requires a single-threaded apartment)
# ---------------------------------------------------------------------------
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $hostPath = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($hostPath)) { $hostPath = Join-Path $PSHOME 'powershell.exe' }
    $argList  = @('-STA', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($VerbosePreference -eq 'Continue') { $argList += '-Verbose' }
    Start-Process -FilePath $hostPath -ArgumentList $argList -WorkingDirectory (Split-Path -Parent $PSCommandPath) | Out-Null
    return
}

try {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing -ErrorAction Stop
} catch {
    try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue } catch { }
    Show-FatalStartupError "Failed to load WPF assemblies. .NET Framework 4.5+ / .NET (Windows) is required.`n$($_.Exception.Message)"
    exit 1
}

# ---------------------------------------------------------------------------
# Active Directory module
# ---------------------------------------------------------------------------
try {
    Import-Module ActiveDirectory -ErrorAction Stop
} catch {
    [System.Windows.MessageBox]::Show(
        "The ActiveDirectory PowerShell module is not installed or could not be loaded.`n`nInstall RSAT (Remote Server Administration Tools) or run this on a Domain Controller.`n`n$($_.Exception.Message)",
        "$script:AppName - Module Missing",
        [System.Windows.MessageBoxButton]::OK,
        [System.Windows.MessageBoxImage]::Error
    ) | Out-Null
    exit 1
}

Write-Host ""
Write-Host "  $script:AppName  v$script:AppVersion" -ForegroundColor Cyan
Write-Host "  Read-only lag-DC password assessment  |  $(whoami)" -ForegroundColor DarkCyan
Write-Host ""

# ===========================================================================
#  ENGINE (identical decision rules to Invoke-ADPasswordRecoveryAssessment.ps1)
# ===========================================================================
$script:PasswordAttributes = @('unicodePwd', 'ntPwdHistory', 'supplementalCredentials', 'pwdLastSet')
$script:AccountLdapFilterTemplate = '(&(sAMAccountName={0})(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount)))'
$script:AccountProperties = @('sAMAccountName', 'displayName', 'userPrincipalName', 'objectClass', 'pwdLastSet', 'userAccountControl', 'objectGUID', 'whenChanged', 'distinguishedName')

function ConvertTo-LdapFilterValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return '' }
    $Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00'
}

function Get-RecoveryAccount {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$Server
    )
    $filter = $script:AccountLdapFilterTemplate -f (ConvertTo-LdapFilterValue $SamAccountName)
    $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties $script:AccountProperties -ErrorAction Stop)

    if ($found.Count -eq 0 -and -not $SamAccountName.EndsWith('$')) {
        $filter = $script:AccountLdapFilterTemplate -f (ConvertTo-LdapFilterValue "$SamAccountName`$")
        $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties $script:AccountProperties -ErrorAction Stop)
    }

    if ($found.Count -eq 0) { throw "Account '$SamAccountName' not found on $Server." }
    if ($found.Count -gt 1) { throw "Account '$SamAccountName' is ambiguous on $Server ($($found.Count) matches)." }
    $found[0]
}

function Convert-PwdLastSet {
    param($Value)
    if ($null -eq $Value -or [int64]$Value -le 0) { return $null }
    [DateTime]::FromFileTime([int64]$Value)
}

function Get-PasswordMetadata {
    param(
        [Parameter(Mandatory)][Guid]$ObjectGuid,
        [Parameter(Mandatory)][string]$Server
    )
    $meta = Get-ADReplicationAttributeMetadata -Object $ObjectGuid.ToString() -Server $Server `
        -Properties $script:PasswordAttributes -ErrorAction Stop

    $table = @{}
    foreach ($m in $meta) { $table[$m.AttributeName] = $m }
    $table
}

function Get-RecoveryStatus {
    param($OldPwd, $CurrentPwd, [bool]$IsGmsa)

    if ($IsGmsa) { return 'gMSA - Not Applicable' }
    if (-not $OldPwd -or -not $CurrentPwd) { return 'Manual Review Required' }
    if ($OldPwd.Version -lt $CurrentPwd.Version -and
        $OldPwd.LastOriginatingChangeTime -lt $CurrentPwd.LastOriginatingChangeTime) {
        return 'Potential Recovery Candidate'
    }
    if ($OldPwd.Version -eq $CurrentPwd.Version) { return 'No Password Change Since Lag Point' }
    return 'Manual Review Required'
}

function Invoke-AccountAssessment {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$DelayedDC,
        [Parameter(Mandatory)][string]$ProductionDC
    )

    try {
        $Old     = Get-RecoveryAccount -SamAccountName $SamAccountName -Server $DelayedDC
        $Current = Get-ADObject -Identity $Old.ObjectGUID -Server $ProductionDC -Properties $script:AccountProperties -ErrorAction Stop

        $OldMeta     = Get-PasswordMetadata -ObjectGuid $Old.ObjectGUID -Server $DelayedDC
        $CurrentMeta = Get-PasswordMetadata -ObjectGuid $Old.ObjectGUID -Server $ProductionDC

        $OldPwd     = $OldMeta['unicodePwd']
        $CurrentPwd = $CurrentMeta['unicodePwd']

        $objectClass = @($Old.objectClass) | Select-Object -Last 1
        $isGmsa      = $objectClass -eq 'msDS-GroupManagedServiceAccount'
        $oldEnabled  = -not (([int]$Old.userAccountControl)     -band 0x2)
        $curEnabled  = -not (([int]$Current.userAccountControl) -band 0x2)
        $status      = Get-RecoveryStatus -OldPwd $OldPwd -CurrentPwd $CurrentPwd -IsGmsa $isGmsa

        $oldVer = $null; $curVer = $null; $oldOrig = $null; $curOrig = $null; $origDc = $null
        if ($OldPwd)     { $oldVer = $OldPwd.Version; $oldOrig = $OldPwd.LastOriginatingChangeTime }
        if ($CurrentPwd) {
            $curVer  = $CurrentPwd.Version
            $curOrig = $CurrentPwd.LastOriginatingChangeTime
            $origDc  = $CurrentPwd.LastOriginatingChangeDirectoryServerIdentity
        }

        return [PSCustomObject]@{
            SamAccountName           = $Old.sAMAccountName
            DisplayName              = $Old.displayName
            ObjectClass              = $objectClass
            ObjectGUID               = $Old.ObjectGUID
            DistinguishedName        = $Current.DistinguishedName
            DelayedDistinguishedName = $Old.DistinguishedName
            DelayedDC                = $DelayedDC
            ProductionDC             = $ProductionDC
            DelayedPasswordLastSet   = (Convert-PwdLastSet $Old.pwdLastSet)
            CurrentPasswordLastSet   = (Convert-PwdLastSet $Current.pwdLastSet)
            DelayedUnicodePwdVersion = $oldVer
            CurrentUnicodePwdVersion = $curVer
            DelayedOriginatingTime   = $oldOrig
            CurrentOriginatingTime   = $curOrig
            CurrentOriginatingDC     = $origDc
            DelayedAccountEnabled    = $oldEnabled
            CurrentAccountEnabled    = $curEnabled
            RecoveryStatus           = $status
            Error                    = $null
        }
    } catch {
        return [PSCustomObject]@{
            SamAccountName           = $SamAccountName
            DisplayName              = $null
            ObjectClass              = $null
            ObjectGUID               = $null
            DistinguishedName        = $null
            DelayedDistinguishedName = $null
            DelayedDC                = $DelayedDC
            ProductionDC             = $ProductionDC
            DelayedPasswordLastSet   = $null
            CurrentPasswordLastSet   = $null
            DelayedUnicodePwdVersion = $null
            CurrentUnicodePwdVersion = $null
            DelayedOriginatingTime   = $null
            CurrentOriginatingTime   = $null
            CurrentOriginatingDC     = $null
            DelayedAccountEnabled    = $null
            CurrentAccountEnabled    = $null
            RecoveryStatus           = 'Assessment Failed'
            Error                    = $_.Exception.Message
        }
    }
}

# ===========================================================================
#  DC DISCOVERY / VALIDATION
# ===========================================================================
$script:NTDS_DISABLE_INBOUND  = 0x2
$script:NTDS_DISABLE_OUTBOUND = 0x4

function Get-NtdsReplicationFlags {
    param(
        [Parameter(Mandatory)]$DomainController,
        [string]$Server
    )
    $result = [PSCustomObject]@{
        InboundDisabled  = $null
        OutboundDisabled = $null
        Options          = $null
        Error            = $null
    }
    try {
        $queryServer = $Server
        if ([string]::IsNullOrWhiteSpace($queryServer)) { $queryServer = $DomainController.HostName }
        $ntds = Get-ADObject -Identity $DomainController.NTDSSettingsObjectDN -Server $queryServer -Properties options -ErrorAction Stop
        $opts = [int]$ntds.options
        $result.Options          = $opts
        $result.InboundDisabled  = ($opts -band $script:NTDS_DISABLE_INBOUND)  -ne 0
        $result.OutboundDisabled = ($opts -band $script:NTDS_DISABLE_OUTBOUND) -ne 0
    } catch {
        $result.Error = $_.Exception.Message
    }
    $result
}

function Get-DomainControllerInventory {
    param([Parameter(Mandatory)][string]$DomainOrServer)

    $dcs = @(Get-ADDomainController -Filter * -Server $DomainOrServer -ErrorAction Stop)
    $rows = foreach ($dc in $dcs) {
        $flags = Get-NtdsReplicationFlags -DomainController $dc -Server $dc.HostName
        $inboundLabel = if ($null -eq $flags.InboundDisabled) { 'Unknown' } elseif ($flags.InboundDisabled) { 'DISABLED (frozen)' } else { 'Enabled (live)' }
        $roles = @($dc.OperationMasterRoles)
        $isPdc = $roles -contains 'PDCEmulator'

        [PSCustomObject]@{
            HostName                   = $dc.HostName
            Name                       = $dc.Name
            Site                       = $dc.Site
            IPv4Address                = $dc.IPv4Address
            OperatingSystem            = $dc.OperatingSystem
            IsGlobalCatalog            = [bool]$dc.IsGlobalCatalog
            IsReadOnly                 = [bool]$dc.IsReadOnly
            IsPDC                      = $isPdc
            Roles                      = ($roles -join ', ')
            InboundReplication         = $inboundLabel
            InboundDisabled            = $flags.InboundDisabled
            OutboundDisabled           = $flags.OutboundDisabled
            ReplicationFlagsError      = $flags.Error
            NTDSSettingsObjectDN       = $dc.NTDSSettingsObjectDN
            Domain                     = $dc.Domain
            Forest                     = $dc.Forest
            SortRank                   = $(if ($flags.InboundDisabled -eq $true) { 0 } elseif ($isPdc) { 2 } else { 1 })
        }
    }
    @($rows | Sort-Object SortRank, Site, HostName)
}

function Get-ComboHostName {
    param($ComboBox)
    if ($null -eq $ComboBox) { return '' }
    $text = [string]$ComboBox.Text
    if (-not [string]::IsNullOrWhiteSpace($text)) { return $text.Trim() }
    $item = $ComboBox.SelectedItem
    if ($item -is [System.Windows.Controls.ComboBoxItem]) {
        return ([string]$item.Content).Trim()
    }
    if ($null -ne $item) { return ([string]$item).Trim() }
    return ''
}

function Get-ComboContent {
    param($ComboBox)
    if ($null -eq $ComboBox) { return '' }
    $item = $ComboBox.SelectedItem
    if ($item -is [System.Windows.Controls.ComboBoxItem]) {
        return [string]$item.Content
    }
    if ($null -ne $item) { return [string]$item }
    return [string]$ComboBox.Text
}

function Test-DomainControllerPair {
    param(
        [Parameter(Mandatory)][string]$DelayedDC,
        [Parameter(Mandatory)][string]$ProductionDC
    )

    $source = Get-ADRootDSE -Server $DelayedDC    -ErrorAction Stop
    $target = Get-ADRootDSE -Server $ProductionDC -ErrorAction Stop

    if ($source.defaultNamingContext -ne $target.defaultNamingContext) {
        throw "Domain controllers belong to different domains.`nLag: $($source.defaultNamingContext)`nProduction: $($target.defaultNamingContext)"
    }
    if ($source.dnsHostName -eq $target.dnsHostName) {
        throw 'Source (lag) and production domain controllers must be different.'
    }

    $inboundDisabled = $null
    $inboundError    = $null
    $isRodc          = $false
    try {
        $dcObj = Get-ADDomainController -Identity $DelayedDC -Server $DelayedDC -ErrorAction Stop
        $isRodc = [bool]$dcObj.IsReadOnly
        $flags  = Get-NtdsReplicationFlags -DomainController $dcObj -Server $DelayedDC
        $inboundDisabled = $flags.InboundDisabled
        $inboundError    = $flags.Error
    } catch {
        $inboundError = $_.Exception.Message
    }

    [PSCustomObject]@{
        DelayedHostName          = $source.dnsHostName
        ProductionHostName       = $target.dnsHostName
        NamingContext            = $source.defaultNamingContext
        DomainFunctionality      = $source.domainFunctionality
        InboundReplicationFrozen = $inboundDisabled
        InboundCheckError        = $inboundError
        LagIsReadOnly            = $isRodc
    }
}

# ===========================================================================
#  ACCOUNT SEARCH / QUEUE
# ===========================================================================
function Parse-AccountList {
    param([string]$RawText)
    if ([string]::IsNullOrWhiteSpace($RawText)) { return @() }
    $parts = $RawText -split "[,\r\n;`t]+"
    $clean = foreach ($p in $parts) {
        $t = $p.Trim().Trim('"').Trim("'")
        if ($t) { $t }
    }
    @($clean | Sort-Object -Unique)
}

function Search-RecoveryAccounts {
    param(
        [Parameter(Mandatory)][string]$Query,
        [Parameter(Mandatory)][string]$Server,
        [int]$Limit = 75
    )
    $escaped = ConvertTo-LdapFilterValue $Query.Trim()
    if ([string]::IsNullOrWhiteSpace($escaped)) { return @() }

    $nameClause = "(|(sAMAccountName=*$escaped*)(displayName=*$escaped*)(userPrincipalName=*$escaped*)(cn=*$escaped*))"
    $classClause = '(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount))'
    $filter = "(&$classClause$nameClause)"

    $hits = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties $script:AccountProperties -ResultSetSize $Limit -ErrorAction Stop)
    foreach ($h in $hits) {
        $cls = @($h.objectClass) | Select-Object -Last 1
        $enabled = $true
        if ($null -ne $h.userAccountControl) {
            $enabled = -not (([int]$h.userAccountControl) -band 0x2)
        }
        [PSCustomObject]@{
            SamAccountName     = $h.sAMAccountName
            DisplayName        = $h.displayName
            UserPrincipalName  = $h.userPrincipalName
            ObjectClass        = $cls
            Enabled            = $enabled
            DistinguishedName  = $h.DistinguishedName
        }
    }
}

function Resolve-CsvSamColumn {
    param([object[]]$CsvRows)
    if ($null -eq $CsvRows -or $CsvRows.Count -eq 0) { return $null }
    $headers = @($CsvRows[0].PSObject.Properties.Name)
    $preferred = @(
        'SamAccountName', 'sAMAccountName', 'SAMAccountName',
        'Username', 'UserName', 'User', 'LoginName', 'Account', 'Identity', 'Name'
    )
    foreach ($p in $preferred) {
        $match = $headers | Where-Object { $_ -eq $p } | Select-Object -First 1
        if ($match) { return $match }
    }
    foreach ($h in $headers) {
        if ($h -match 'samaccountname|username|user|loginname|account') { return $h }
    }
    return $headers[0]
}

# ===========================================================================
#  REPORTING / PLAYBOOK
# ===========================================================================
function Get-DefaultOutputDirectory {
    $candidates = @(
        'C:\Temp\ADPasswordRecovery',
        (Join-Path $env:TEMP 'ADPasswordRecovery')
    )
    foreach ($p in $candidates) {
        try {
            if (-not (Test-Path -LiteralPath $p)) {
                New-Item -Path $p -ItemType Directory -Force | Out-Null
            }
            return $p
        } catch { }
    }
    return $env:TEMP
}

function ConvertTo-HtmlEncoded {
    param($Value)
    if ($null -eq $Value) { return '' }
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Format-NullableDate {
    param($Value)
    if ($null -eq $Value -or $Value -eq '') { return '' }
    try { return ([datetime]$Value).ToString('yyyy-MM-dd HH:mm:ss') } catch { return [string]$Value }
}

function New-RestoreCommand {
    param([string]$DistinguishedName)
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return '' }
    'ntdsutil "activate instance ntds" "authoritative restore" "restore object {0}" quit quit' -f $DistinguishedName
}

function New-RecoveryPlaybook {
    param(
        $Results,
        $DelayedDC = '',
        $ProductionDC = '',
        $Domain = ''
    )
    $Results      = @($Results)
    $DelayedDC    = [string]$DelayedDC
    $ProductionDC = [string]$ProductionDC
    $Domain       = [string]$Domain
    $candidates = @($Results | Where-Object { $_.RecoveryStatus -eq 'Potential Recovery Candidate' })
    $nl = [Environment]::NewLine
    $sb = New-Object System.Text.StringBuilder

    [void]$sb.AppendLine("$script:AppName  v$script:AppVersion")
    [void]$sb.AppendLine('Read-only assessment playbook — this studio does not execute restores.')
    [void]$sb.AppendLine(('Generated : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    [void]$sb.AppendLine(('Operator  : {0}' -f $(whoami)))
    [void]$sb.AppendLine(('Domain    : {0}' -f $Domain))
    [void]$sb.AppendLine(('Lag DC    : {0}' -f $DelayedDC))
    [void]$sb.AppendLine(('Prod DC   : {0}' -f $ProductionDC))
    [void]$sb.AppendLine(('Accounts  : {0}' -f @($Results).Count))
    [void]$sb.AppendLine(('Candidates: {0}' -f $candidates.Count))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('IMPORTANT')
    [void]$sb.AppendLine('  • An authoritative restore reverts the WHOLE object, not only the password.')
    [void]$sb.AppendLine('  • Freeze inbound replication on the lag DC before the old password is overwritten.')
    [void]$sb.AppendLine('  • gMSA passwords are KDS-derived and cannot be recovered this way.')
    [void]$sb.AppendLine('  • Perform DSRM work only during an approved change window.')
    [void]$sb.AppendLine('')

    if ($candidates.Count -eq 0) {
        [void]$sb.AppendLine('No potential recovery candidates in the current result set.')
        [void]$sb.AppendLine('Filter Results for "Manual Review Required" if metadata was incomplete.')
        return $sb.ToString()
    }

    [void]$sb.AppendLine('SUPPORTED RECOVERY SEQUENCE')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('1. Freeze inbound replication on the lag DC (skip if already disabled):')
    [void]$sb.AppendLine(("   repadmin /options {0} +DISABLE_INBOUND_REPL" -f $DelayedDC))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine(("2. Restart {0} into Directory Services Restore Mode (DSRM)." -f $DelayedDC))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('3. Authoritatively restore each candidate object:')
    [void]$sb.AppendLine('   ntdsutil "activate instance ntds" "authoritative restore" "restore object <DN>" quit quit')
    [void]$sb.AppendLine('')
    foreach ($c in $candidates) {
        [void]$sb.AppendLine(("   # {0}  ({1})" -f $c.SamAccountName, $c.ObjectClass))
        [void]$sb.AppendLine(("   {0}" -f (New-RestoreCommand -DistinguishedName $c.DelayedDistinguishedName)))
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine(("4. Restart {0} normally, then re-enable inbound replication:" -f $DelayedDC))
    [void]$sb.AppendLine(("   repadmin /options {0} -DISABLE_INBOUND_REPL" -f $DelayedDC))
    [void]$sb.AppendLine(("   (or push outbound only: repadmin /syncall {0} /APeP)" -f $DelayedDC))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('CANDIDATE INDEX')
    foreach ($c in $candidates) {
        [void]$sb.AppendLine(("  {0,-24}  {1}" -f $c.SamAccountName, $c.DelayedDistinguishedName))
    }
    [void]$sb.Append($nl)
    return $sb.ToString()
}

function New-HtmlReport {
    param(
        $Results,
        $DelayedDC = '',
        $ProductionDC = '',
        $Domain = ''
    )
    $Results      = @($Results)
    $DelayedDC    = [string]$DelayedDC
    $ProductionDC = [string]$ProductionDC
    $Domain       = [string]$Domain
    $esc = { param($v) ConvertTo-HtmlEncoded $v }
    $rowsHtml = New-Object System.Text.StringBuilder
    foreach ($r in $Results) {
        $cls = switch ($r.RecoveryStatus) {
            'Potential Recovery Candidate'     { 'candidate' }
            'Assessment Failed'                { 'failed' }
            'gMSA - Not Applicable'            { 'gmsa' }
            'No Password Change Since Lag Point' { 'unchanged' }
            default                            { 'review' }
        }
        [void]$rowsHtml.AppendLine('<tr class="' + $cls + '">')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.RecoveryStatus) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.SamAccountName) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.ObjectClass) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc (Format-NullableDate $r.DelayedPasswordLastSet)) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc (Format-NullableDate $r.CurrentPasswordLastSet)) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.DelayedUnicodePwdVersion) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.CurrentUnicodePwdVersion) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc (Format-NullableDate $r.DelayedOriginatingTime)) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc (Format-NullableDate $r.CurrentOriginatingTime)) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.DelayedDistinguishedName) + '</td>')
        [void]$rowsHtml.AppendLine('<td>' + (& $esc $r.Error) + '</td>')
        [void]$rowsHtml.AppendLine('</tr>')
    }

    $counts = @{
        Total      = @($Results).Count
        Candidates = @($Results | Where-Object RecoveryStatus -eq 'Potential Recovery Candidate').Count
        Review     = @($Results | Where-Object RecoveryStatus -eq 'Manual Review Required').Count
        Unchanged  = @($Results | Where-Object RecoveryStatus -eq 'No Password Change Since Lag Point').Count
        Gmsa       = @($Results | Where-Object RecoveryStatus -eq 'gMSA - Not Applicable').Count
        Failed     = @($Results | Where-Object RecoveryStatus -eq 'Assessment Failed').Count
    }

    @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>$script:AppName Report</title>
<style>
  body { font-family: 'Segoe UI', Calibri, sans-serif; margin: 0; background: #f3f5f8; color: #1b2430; }
  header { background: #152238; color: #fff; padding: 28px 36px; }
  header h1 { margin: 0 0 6px; font-size: 22px; font-weight: 600; }
  header p { margin: 0; color: #9eb4cc; font-size: 13px; }
  .wrap { padding: 24px 36px 48px; }
  .kpis { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 22px; }
  .kpi { background: #fff; border: 1px solid #e1e6ee; border-radius: 6px; padding: 14px 18px; min-width: 120px; }
  .kpi b { display: block; font-size: 22px; }
  .kpi span { color: #66758a; font-size: 11px; letter-spacing: .04em; text-transform: uppercase; }
  table { border-collapse: collapse; width: 100%; background: #fff; font-size: 12.5px; }
  th { background: #152238; color: #fff; text-align: left; padding: 9px 10px; }
  td { padding: 8px 10px; border-bottom: 1px solid #eef1f5; vertical-align: top; }
  tr.candidate { background: #e5f6ec; }
  tr.failed { background: #fdecea; }
  tr.review { background: #fff6e0; }
  tr.unchanged { background: #f4f6f8; }
  tr.gmsa { background: #eef2ff; }
  .meta { color: #5b6b7c; font-size: 13px; margin-bottom: 18px; }
</style>
</head>
<body>
<header>
  <h1>$script:AppName</h1>
  <p>Read-only lag-DC password assessment &bull; v$script:AppVersion &bull; $(ConvertTo-HtmlEncoded (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) &bull; $(ConvertTo-HtmlEncoded $(whoami))</p>
</header>
<div class="wrap">
  <p class="meta">Domain: $(ConvertTo-HtmlEncoded $Domain) &nbsp;|&nbsp; Lag DC: $(ConvertTo-HtmlEncoded $DelayedDC) &nbsp;|&nbsp; Production DC: $(ConvertTo-HtmlEncoded $ProductionDC)</p>
  <div class="kpis">
    <div class="kpi"><b>$($counts.Total)</b><span>Assessed</span></div>
    <div class="kpi"><b>$($counts.Candidates)</b><span>Candidates</span></div>
    <div class="kpi"><b>$($counts.Review)</b><span>Review</span></div>
    <div class="kpi"><b>$($counts.Unchanged)</b><span>Unchanged</span></div>
    <div class="kpi"><b>$($counts.Gmsa)</b><span>gMSA N/A</span></div>
    <div class="kpi"><b>$($counts.Failed)</b><span>Failed</span></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Status</th><th>Account</th><th>Class</th>
        <th>Lag pwdLastSet</th><th>Prod pwdLastSet</th>
        <th>Lag unicodePwd</th><th>Prod unicodePwd</th>
        <th>Lag originating</th><th>Prod originating</th>
        <th>Lag DN</th><th>Error</th>
      </tr>
    </thead>
    <tbody>
      $($rowsHtml.ToString())
    </tbody>
  </table>
</div>
</body>
</html>
"@
}

# ===========================================================================
#  UI STATE + HELPERS
# ===========================================================================
$script:Window            = $null
$script:Ui                = @{}
$script:LogEntries        = New-Object System.Collections.Generic.List[string]
$script:DcInventory       = New-Object System.Collections.Generic.List[object]
$script:AccountQueue      = New-Object System.Collections.Generic.List[object]
$script:SearchHits        = New-Object System.Collections.Generic.List[object]
$script:ResultRows        = New-Object System.Collections.Generic.List[object]
$script:TargetDomain      = $null
$script:NamingContext     = $null
$script:PairValidated     = $false
$script:CancelRequested   = $false
$script:AssessmentRunning = $false
$script:LastLagDc         = $null
$script:LastProdDc        = $null

function Write-StudioLog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'SUCCESS', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss.fff'), $Level, $Message
    $script:LogEntries.Add($line)
    if ($script:LogEntries.Count -gt 4000) { $script:LogEntries.RemoveRange(0, 500) }

    $color = switch ($Level) {
        'SUCCESS' { 'Green' }
        'WARN'    { 'Yellow' }
        'ERROR'   { 'Red' }
        default   { 'Cyan' }
    }
    Write-Host $line -ForegroundColor $color

    try {
        if ($script:Ui -and $script:Ui.ContainsKey('TxtLog') -and $null -ne $script:Ui['TxtLog']) {
            $txt = $script:Ui['TxtLog']
            $update = {
                $txt.AppendText($line + [Environment]::NewLine)
                $txt.ScrollToEnd()
            }
            if ($txt.Dispatcher.CheckAccess()) { & $update } else { [void]$txt.Dispatcher.Invoke([System.Action]$update) }
        }
    } catch { }
}

function Set-StatusBar {
    param(
        $Text,
        $Progress,
        $Maximum
    )
    try {
        if ($script:Ui.ContainsKey('LblStatus') -and $null -ne $script:Ui['LblStatus'] -and $null -ne $Text) {
            $script:Ui['LblStatus'].Text = [string]$Text
        }
        if ($script:Ui.ContainsKey('PrgMain') -and $null -ne $script:Ui['PrgMain']) {
            $bar = $script:Ui['PrgMain']
            if ($null -ne $Maximum -and ([double]$Maximum -ge 0)) {
                $bar.Maximum = [double]$Maximum
            }
            if ($null -ne $Progress -and ([double]$Progress -ge 0)) {
                $val = [double]$Progress
                $max = [double]$bar.Maximum
                if ($val -gt $max) { $val = $max }
                $bar.Value = $val
            }
        }
    } catch { }
}

function Pump-Ui {
    if ($null -eq $script:Window) { return }
    try {
        [void]$script:Window.Dispatcher.Invoke(
            [System.Action]{ },
            [System.Windows.Threading.DispatcherPriority]::Background
        )
    } catch { }
}

function Show-StudioMessage {
    param(
        [string]$Message,
        [string]$Title = $script:AppName,
        [System.Windows.MessageBoxImage]$Icon = [System.Windows.MessageBoxImage]::Information
    )
    if ($null -ne $script:Window) {
        [System.Windows.MessageBox]::Show($script:Window, $Message, $Title, [System.Windows.MessageBoxButton]::OK, $Icon) | Out-Null
    } else {
        [System.Windows.MessageBox]::Show($Message, $Title, [System.Windows.MessageBoxButton]::OK, $Icon) | Out-Null
    }
}

function Confirm-Studio {
    param([string]$Message, [string]$Title = $script:AppName)
    $result = [System.Windows.MessageBox]::Show(
        $script:Window, $Message, $Title,
        [System.Windows.MessageBoxButton]::YesNo,
        [System.Windows.MessageBoxImage]::Question
    )
    return ($result -eq [System.Windows.MessageBoxResult]::Yes)
}

function Set-ClipboardText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    try {
        Set-Clipboard -Value $Text -ErrorAction Stop
        return $true
    } catch {
        try {
            [System.Windows.Clipboard]::SetText($Text)
            return $true
        } catch {
            Write-StudioLog "Clipboard failed: $($_.Exception.Message)" 'ERROR'
            return $false
        }
    }
}

function Get-Brush {
    param([string]$Hex)
    return [System.Windows.Media.BrushConverter]::new().ConvertFromString($Hex)
}

function Find-DcRecord {
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return $null }
    $script:DcInventory | Where-Object {
        $_.HostName -eq $HostName -or $_.Name -eq $HostName -or
        $_.HostName -like "$HostName*" -or $_.Name -eq ($HostName -split '\.')[0]
    } | Select-Object -First 1
}

function Format-DcMetaLine {
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return 'Select a domain controller' }
    $rec = Find-DcRecord -HostName $HostName
    if ($null -eq $rec) {
        return "$HostName  •  not in inventory — connectivity is tested on Validate"
    }
    $bits = @(
        $rec.HostName
        if ($rec.Site) { "Site $($rec.Site)" }
        if ($rec.IPv4Address) { $rec.IPv4Address }
        if ($rec.IsPDC) { 'PDC Emulator' }
        if ($rec.IsReadOnly) { 'RODC' }
        if ($rec.IsGlobalCatalog) { 'GC' }
        "Inbound $($rec.InboundReplication)"
        if ($rec.OperatingSystem) { $rec.OperatingSystem }
    )
    return ($bits -join '  •  ')
}

function Update-DcContextBar {
    if ($null -eq $script:Window -or -not $script:Ui.ContainsKey('CmbLagDc')) { return }
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    $script:Ui['LblLagMeta'].Text  = Format-DcMetaLine $lag
    $script:Ui['LblProdMeta'].Text = Format-DcMetaLine $prod

    $lagRec = Find-DcRecord -HostName $lag
    $banner = $script:Ui['BannerRepl']
    $txt    = $script:Ui['TxtBannerRepl']

    $warnings = New-Object System.Collections.Generic.List[string]
    if ($lagRec -and $lagRec.IsReadOnly) {
        $warnings.Add("Lag DC '$lag' is a Read-Only Domain Controller. RODC password secrets are incomplete; do not use an RODC as the recovery source.")
    }
    if ($lagRec -and $lagRec.InboundDisabled -eq $false) {
        $warnings.Add("Inbound replication is NOT disabled on $lag. Run  repadmin /options $lag +DISABLE_INBOUND_REPL  immediately to freeze old passwords.")
    }
    if ($lagRec -and $null -eq $lagRec.InboundDisabled -and $lagRec.ReplicationFlagsError) {
        $warnings.Add("Could not read NTDS replication options on ${lag}: $($lagRec.ReplicationFlagsError)")
    }
    if ($warnings.Count -gt 0) {
        $banner.Visibility = [System.Windows.Visibility]::Visible
        $txt.Text = $warnings -join '  '
    } elseif ($lagRec -and $lagRec.InboundDisabled -eq $true) {
        $banner.Visibility = [System.Windows.Visibility]::Visible
        $txt.Text = "Inbound replication is disabled on $lag. Old passwords on this DC are frozen — this is the expected lag-DC posture."
    } else {
        $banner.Visibility = [System.Windows.Visibility]::Collapsed
        $txt.Text = ''
    }

    $changed = ($lag -ne $script:LastLagDc) -or ($prod -ne $script:LastProdDc)
    if ($changed) {
        $script:PairValidated = $false
        $script:LastLagDc = $lag
        $script:LastProdDc = $prod
    }
}

function Bind-ComboHostNames {
    $names = @($script:DcInventory | ForEach-Object { $_.HostName })
    foreach ($cmb in @($script:Ui['CmbLagDc'], $script:Ui['CmbProdDc'])) {
        $current = Get-ComboHostName $cmb
        $cmb.Items.Clear()
        foreach ($n in $names) { [void]$cmb.Items.Add($n) }
        $match = $names | Where-Object { $_ -ieq $current } | Select-Object -First 1
        if ($match) {
            $cmb.SelectedItem = $match
        } elseif ($current) {
            $cmb.Text = $current
        }
    }
}

function Bind-ControllerGrid {
    $script:Ui['DgControllers'].ItemsSource = $null
    $script:Ui['DgControllers'].ItemsSource = @($script:DcInventory)
}

function Bind-SearchGrid {
    $script:Ui['DgSearchHits'].ItemsSource = $null
    $script:Ui['DgSearchHits'].ItemsSource = @($script:SearchHits)
}

function Bind-QueueGrid {
    $script:Ui['DgQueue'].ItemsSource = $null
    $script:Ui['DgQueue'].ItemsSource = @($script:AccountQueue)
    $script:Ui['LblQueueCount'].Text = '{0} account(s) queued' -f $script:AccountQueue.Count
}

function Get-FilteredResults {
    $filter = 'All statuses'
    if ($script:Ui.ContainsKey('CmbStatusFilter') -and $null -ne $script:Ui['CmbStatusFilter'].SelectedItem) {
        $filter = Get-ComboContent $script:Ui['CmbStatusFilter']
    }
    $text = ''
    if ($script:Ui.ContainsKey('TxtGridFilter')) { $text = [string]$script:Ui['TxtGridFilter'].Text }

    $rows = @($script:ResultRows)
    switch ($filter) {
        'Candidates'  { $rows = @($rows | Where-Object { $_.RecoveryStatus -eq 'Potential Recovery Candidate' }) }
        'Review'      { $rows = @($rows | Where-Object { $_.RecoveryStatus -eq 'Manual Review Required' }) }
        'Unchanged'   { $rows = @($rows | Where-Object { $_.RecoveryStatus -eq 'No Password Change Since Lag Point' }) }
        'gMSA N/A'    { $rows = @($rows | Where-Object { $_.RecoveryStatus -eq 'gMSA - Not Applicable' }) }
        'Failed'      { $rows = @($rows | Where-Object { $_.RecoveryStatus -eq 'Assessment Failed' }) }
    }
    if (-not [string]::IsNullOrWhiteSpace($text)) {
        $q = $text.Trim()
        $rows = @($rows | Where-Object {
            $_.SamAccountName -like "*$q*" -or
            [string]$_.DistinguishedName -like "*$q*" -or
            [string]$_.DelayedDistinguishedName -like "*$q*" -or
            [string]$_.ObjectClass -like "*$q*" -or
            [string]$_.RecoveryStatus -like "*$q*"
        })
    }
    $rows
}

function Update-KpiCards {
    $all = @($script:ResultRows)
    $script:Ui['KpiTotal'].Text      = [string]@($all).Count
    $script:Ui['KpiCandidates'].Text = [string]@($all | Where-Object RecoveryStatus -eq 'Potential Recovery Candidate').Count
    $script:Ui['KpiReview'].Text     = [string]@($all | Where-Object RecoveryStatus -eq 'Manual Review Required').Count
    $script:Ui['KpiUnchanged'].Text  = [string]@($all | Where-Object RecoveryStatus -eq 'No Password Change Since Lag Point').Count
    $script:Ui['KpiGmsa'].Text       = [string]@($all | Where-Object RecoveryStatus -eq 'gMSA - Not Applicable').Count
    $script:Ui['KpiFailed'].Text     = [string]@($all | Where-Object RecoveryStatus -eq 'Assessment Failed').Count
}

function Bind-ResultsGrid {
    param([switch]$SkipPlaybook)
    Update-KpiCards
    $script:Ui['DgResults'].ItemsSource = $null
    $script:Ui['DgResults'].ItemsSource = @(Get-FilteredResults)
    if (-not $SkipPlaybook) { Refresh-Playbook }
}

function Add-AccountToQueue {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [string]$DisplayName,
        [string]$ObjectClass,
        [string]$DistinguishedName,
        [string]$Source = 'Manual'
    )
    $sam = $SamAccountName.Trim()
    if ([string]::IsNullOrWhiteSpace($sam)) { return $false }
    $exists = $script:AccountQueue | Where-Object { $_.SamAccountName -ieq $sam }
    if ($exists) { return $false }
    $script:AccountQueue.Add([PSCustomObject]@{
        SamAccountName    = $sam
        DisplayName       = $DisplayName
        ObjectClass       = $ObjectClass
        DistinguishedName = $DistinguishedName
        Source            = $Source
    }) | Out-Null
    return $true
}

function Refresh-Playbook {
    try {
        $lag  = ''
        $prod = ''
        $dom  = ''
        try { $lag  = [string](Get-ComboHostName $script:Ui['CmbLagDc']) } catch { }
        try { $prod = [string](Get-ComboHostName $script:Ui['CmbProdDc']) } catch { }
        if ($script:TargetDomain) { $dom = [string]$script:TargetDomain }

        $rows = @()
        if ($null -ne $script:ResultRows -and $script:ResultRows.Count -gt 0) {
            foreach ($r in $script:ResultRows) { $rows += ,$r }
        }

        $playbook = New-RecoveryPlaybook -Results $rows -DelayedDC $lag -ProductionDC $prod -Domain $dom
        if ($script:Ui.ContainsKey('TxtPlaybook') -and $null -ne $script:Ui['TxtPlaybook']) {
            $script:Ui['TxtPlaybook'].Text = [string]$playbook
        }
    } catch {
        Write-StudioLog "Playbook: $($_.Exception.Message)" 'ERROR'
    }
}

function Format-Inspector {
    param($Row)
    if ($null -eq $Row) { return 'Select a result row to inspect password metadata and the restore command.' }
    $lines = @(
        "Account              : $($Row.SamAccountName)"
        "Display name         : $($Row.DisplayName)"
        "Class                : $($Row.ObjectClass)"
        "Status               : $($Row.RecoveryStatus)"
        "Object GUID          : $($Row.ObjectGUID)"
        "Lag DC               : $($Row.DelayedDC)"
        "Production DC        : $($Row.ProductionDC)"
        "Lag DN               : $($Row.DelayedDistinguishedName)"
        "Production DN        : $($Row.DistinguishedName)"
        "Lag pwdLastSet       : $(Format-NullableDate $Row.DelayedPasswordLastSet)"
        "Prod pwdLastSet      : $(Format-NullableDate $Row.CurrentPasswordLastSet)"
        "Lag unicodePwd ver   : $($Row.DelayedUnicodePwdVersion)"
        "Prod unicodePwd ver  : $($Row.CurrentUnicodePwdVersion)"
        "Lag originating time : $(Format-NullableDate $Row.DelayedOriginatingTime)"
        "Prod originating time: $(Format-NullableDate $Row.CurrentOriginatingTime)"
        "Prod originating DC  : $($Row.CurrentOriginatingDC)"
        "Lag enabled          : $($Row.DelayedAccountEnabled)"
        "Prod enabled         : $($Row.CurrentAccountEnabled)"
        "Error                : $($Row.Error)"
        ''
        'Restore command (DSRM on the lag DC):'
        $(New-RestoreCommand -DistinguishedName $Row.DelayedDistinguishedName)
        ''
        'Note: authoritative restore reverts the whole object, not only the password.'
    )
    $lines -join [Environment]::NewLine
}

function Get-SelectedResult {
    $item = $script:Ui['DgResults'].SelectedItem
    if ($null -eq $item) { return $null }
    return $item
}

# ===========================================================================
#  UI ACTIONS
# ===========================================================================
function Invoke-DiscoverDomainControllers {
    $domainInput = $script:Ui['TxtDomain'].Text.Trim()
    Set-StatusBar -Text 'Discovering domain and domain controllers...' -Progress 0 -Maximum 1
    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    Pump-Ui
    try {
        Write-StudioLog "Discovering domain controllers (input: '$(if ($domainInput) { $domainInput } else { '<auto>' })')" 'INFO'

        if ([string]::IsNullOrWhiteSpace($domainInput)) {
            $dom = Get-ADDomain -ErrorAction Stop
        } else {
            $dom = Get-ADDomain -Identity $domainInput -ErrorAction Stop
        }

        $script:TargetDomain = $dom.DNSRoot
        $script:Ui['TxtDomain'].Text = $script:TargetDomain
        $server = $dom.PDCEmulator
        Write-StudioLog "Connected to domain $($script:TargetDomain)  (PDC Emulator: $server)" 'SUCCESS'

        $inventory = @(Get-DomainControllerInventory -DomainOrServer $server)
        $script:DcInventory.Clear()
        foreach ($row in $inventory) { $script:DcInventory.Add($row) }

        Bind-ComboHostNames
        Bind-ControllerGrid

        $pdcMatch = $inventory | Where-Object { $_.IsPDC } | Select-Object -First 1
        $pdcName  = $null
        if ($null -ne $pdcMatch) { $pdcName = $pdcMatch.HostName }
        $frozen   = @($inventory | Where-Object { $_.InboundDisabled -eq $true })
        $writable = @($inventory | Where-Object { -not $_.IsReadOnly })

        if ($pdcName) {
            $script:Ui['CmbProdDc'].SelectedItem = $pdcName
            if (-not $script:Ui['CmbProdDc'].SelectedItem) { $script:Ui['CmbProdDc'].Text = $pdcName }
        }

        if ($frozen.Count -gt 0) {
            $pick = $frozen[0]
            $script:Ui['CmbLagDc'].SelectedItem = $pick.HostName
            if (-not $script:Ui['CmbLagDc'].SelectedItem) { $script:Ui['CmbLagDc'].Text = $pick.HostName }
            Write-StudioLog "Suggested lag DC (inbound replication disabled): $($pick.HostName)" 'SUCCESS'
        } else {
            $lagGuess = $writable | Where-Object { $_.HostName -ne $pdcName } | Select-Object -First 1
            if ($null -ne $lagGuess) {
                $script:Ui['CmbLagDc'].Text = $lagGuess.HostName
            }
            Write-StudioLog 'No DC currently has inbound replication disabled. Select the lag DC manually and freeze it before assessing.' 'WARN'
        }

        $script:Ui['LblOperator'].Text = "$(whoami)  •  $($script:TargetDomain)  •  $($inventory.Count) DC(s)"
        Update-DcContextBar
        $script:PairValidated = $false

        $frozenCount = @($inventory | Where-Object { $_.InboundDisabled -eq $true }).Count
        Write-StudioLog ("Inventory complete: {0} DC(s), {1} with inbound replication disabled." -f $inventory.Count, $frozenCount) 'INFO'
        Set-StatusBar -Text ("Connected to {0} — {1} domain controller(s) discovered." -f $script:TargetDomain, $inventory.Count) -Progress 1 -Maximum 1
    } catch {
        Write-StudioLog "Discovery failed: $($_.Exception.Message)" 'ERROR'
        Set-StatusBar -Text 'Discovery failed'
        Show-StudioMessage -Message "Could not discover the domain or its domain controllers.`n`n$($_.Exception.Message)`n`nEnter a domain FQDN and try again, or type DC host names directly in the Lag / Production boxes." `
            -Title 'Discovery failed' -Icon Error
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
        Pump-Ui
    }
}

function Invoke-ValidatePair {
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if ([string]::IsNullOrWhiteSpace($lag) -or [string]::IsNullOrWhiteSpace($prod)) {
        Show-StudioMessage -Message 'Select or type both a lag (source) DC and a production DC.' -Title 'Domain controllers required' -Icon Warning
        return $false
    }

    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    Set-StatusBar -Text "Validating $lag  vs  $prod ..."
    Pump-Ui
    try {
        $info = Test-DomainControllerPair -DelayedDC $lag -ProductionDC $prod
        $script:NamingContext = $info.NamingContext
        $script:PairValidated = $true
        $script:LastLagDc     = $lag
        $script:LastProdDc    = $prod
        if ([string]::IsNullOrWhiteSpace($script:TargetDomain)) {
            $script:TargetDomain = ($info.NamingContext -replace '^DC=', '' -replace ',DC=', '.')
            $script:Ui['TxtDomain'].Text = $script:TargetDomain
        }
        Update-DcContextBar

        if ($info.LagIsReadOnly) {
            Write-StudioLog "Lag DC $($info.DelayedHostName) is an RODC — not a valid recovery source." 'ERROR'
            Show-StudioMessage -Message "The lag DC is a Read-Only Domain Controller.`n`nRODCs do not hold a full password history. Choose a writable lag DC." -Title 'RODC selected' -Icon Error
            $script:PairValidated = $false
            return $false
        }
        if ($info.InboundReplicationFrozen -eq $false) {
            Write-StudioLog "Validated pair, but inbound replication is LIVE on $($info.DelayedHostName)." 'WARN'
            Show-StudioMessage -Message "Controllers are reachable and in the same domain, but inbound replication is NOT disabled on $($info.DelayedHostName).`n`nOld passwords may be overwritten at any moment.`n`nRun:`nrepadmin /options $($info.DelayedHostName) +DISABLE_INBOUND_REPL" `
                -Title 'Inbound replication still live' -Icon Warning
        } elseif ($info.InboundReplicationFrozen -eq $true) {
            Write-StudioLog "Pair validated. Inbound replication is frozen on $($info.DelayedHostName)." 'SUCCESS'
        } else {
            Write-StudioLog "Pair validated. Could not read replication flags: $($info.InboundCheckError)" 'WARN'
        }

        Set-StatusBar -Text ("Validated  {0}  →  {1}  ({2})" -f $info.DelayedHostName, $info.ProductionHostName, $info.NamingContext)
        return $true
    } catch {
        $script:PairValidated = $false
        Write-StudioLog "Validation failed: $($_.Exception.Message)" 'ERROR'
        Set-StatusBar -Text 'DC validation failed'
        Show-StudioMessage -Message $_.Exception.Message -Title 'Validation failed' -Icon Error
        return $false
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }
}

function Invoke-SwapDcs {
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    $script:Ui['CmbLagDc'].Text  = $prod
    $script:Ui['CmbProdDc'].Text = $lag
    $script:PairValidated = $false
    Update-DcContextBar
    Write-StudioLog "Swapped lag/production DCs ($prod is now lag, $lag is now production)." 'INFO'
}

function Invoke-SetSelectedAsLag {
    $row = $script:Ui['DgControllers'].SelectedItem
    if ($null -eq $row) { Show-StudioMessage 'Select a domain controller in the inventory.' 'No selection' Warning; return }
    $script:Ui['CmbLagDc'].Text = $row.HostName
    $script:PairValidated = $false
    Update-DcContextBar
    Write-StudioLog "Lag (source) DC set to $($row.HostName)" 'INFO'
}

function Invoke-SetSelectedAsProd {
    $row = $script:Ui['DgControllers'].SelectedItem
    if ($null -eq $row) { Show-StudioMessage 'Select a domain controller in the inventory.' 'No selection' Warning; return }
    $script:Ui['CmbProdDc'].Text = $row.HostName
    $script:PairValidated = $false
    Update-DcContextBar
    Write-StudioLog "Production DC set to $($row.HostName)" 'INFO'
}

function Get-SearchTargetServer {
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    $choice = 'Lag DC (source)'
    if ($script:Ui.ContainsKey('CmbSearchTarget') -and $null -ne $script:Ui['CmbSearchTarget'].SelectedItem) {
        $choice = Get-ComboContent $script:Ui['CmbSearchTarget']
    }
    switch ($choice) {
        'Production DC' { if ($prod) { return $prod } }
        default         { if ($lag)  { return $lag }  if ($prod) { return $prod } }
    }
    if ($script:TargetDomain) { return $script:TargetDomain }
    throw 'Select a domain controller before searching. Discover DCs or type a hostname in the Lag DC box.'
}

function Invoke-SearchAccounts {
    $query = $script:Ui['TxtSearch'].Text
    if ([string]::IsNullOrWhiteSpace($query) -or $query.Trim().Length -lt 2) {
        Show-StudioMessage 'Type at least two characters of a sAMAccountName, display name, or UPN.' 'Search' Warning
        return
    }
    try {
        $server = Get-SearchTargetServer
    } catch {
        Show-StudioMessage $_.Exception.Message 'Search' Warning
        return
    }

    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    Set-StatusBar -Text "Searching on $server ..."
    Pump-Ui
    try {
        Write-StudioLog "Account search '$($query.Trim())' against $server" 'INFO'
        $hits = @(Search-RecoveryAccounts -Query $query.Trim() -Server $server -Limit 75)
        $script:SearchHits.Clear()
        foreach ($h in $hits) { $script:SearchHits.Add($h) }
        Bind-SearchGrid
        Write-StudioLog ("Search returned {0} account(s) from {1}" -f $hits.Count, $server) 'INFO'
        Set-StatusBar -Text ("{0} account(s) found on {1}" -f $hits.Count, $server)
        if ($hits.Count -eq 0) {
            Show-StudioMessage "No users, MSAs, or gMSAs matched '$($query.Trim())' on $server." 'No matches' Information
        }
    } catch {
        Write-StudioLog "Search failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'Search failed' Error
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }
}

function Invoke-AddSearchHits {
    $selected = @($script:Ui['DgSearchHits'].SelectedItems)
    if ($selected.Count -eq 0) {
        $selected = @($script:SearchHits)
    }
    if ($selected.Count -eq 0) { return }
    $added = 0
    foreach ($h in $selected) {
        if (Add-AccountToQueue -SamAccountName $h.SamAccountName -DisplayName $h.DisplayName -ObjectClass $h.ObjectClass -DistinguishedName $h.DistinguishedName -Source 'Search') {
            $added++
        }
    }
    Bind-QueueGrid
    Write-StudioLog "Queued $added account(s) from search (skipped duplicates)." 'INFO'
}

function Invoke-AddPastedAccounts {
    $names = Parse-AccountList -RawText $script:Ui['TxtPaste'].Text
    if ($names.Count -eq 0) {
        Show-StudioMessage 'Paste one sAMAccountName per line, or a comma-separated list.' 'Nothing to add' Warning
        return
    }
    $added = 0
    foreach ($n in $names) {
        if (Add-AccountToQueue -SamAccountName $n -Source 'Paste') { $added++ }
    }
    Bind-QueueGrid
    Write-StudioLog "Queued $added account(s) from paste (unique total: $($script:AccountQueue.Count))." 'INFO'
}

function Invoke-ImportCsvAccounts {
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
    $dlg.Title  = 'Import accounts from CSV'
    if ($dlg.ShowDialog($script:Window) -ne $true) { return }

    try {
        $csv = @(Import-Csv -Path $dlg.FileName -ErrorAction Stop)
        if ($csv.Count -eq 0) { throw 'The CSV file has no data rows.' }
        $col = Resolve-CsvSamColumn -CsvRows $csv
        $names = foreach ($row in $csv) {
            $v = [string]$row.$col
            if ($v) { $v.Trim() }
        }
        $names = @($names | Where-Object { $_ } | Sort-Object -Unique)
        if ($names.Count -eq 0) { throw "Column '$col' did not contain any account names." }

        $added = 0
        foreach ($n in $names) {
            if (Add-AccountToQueue -SamAccountName $n -Source 'CSV') { $added++ }
        }
        Bind-QueueGrid
        Write-StudioLog "CSV import from '$($dlg.FileName)' using column '$col': $added new, $($names.Count) unique in file." 'SUCCESS'
        Show-StudioMessage "Imported $added new account(s) from:`n$($dlg.FileName)`n`nColumn used: $col`nUnique names in file: $($names.Count)`nQueue size: $($script:AccountQueue.Count)" 'CSV import complete' Information
    } catch {
        Write-StudioLog "CSV import failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'CSV import failed' Error
    }
}

function Invoke-RemoveQueued {
    $selected = @($script:Ui['DgQueue'].SelectedItems)
    if ($selected.Count -eq 0) { return }
    foreach ($s in @($selected)) {
        [void]$script:AccountQueue.Remove($s)
    }
    Bind-QueueGrid
}

function Invoke-ClearQueue {
    if ($script:AccountQueue.Count -eq 0) { return }
    if (-not (Confirm-Studio -Message "Remove all $($script:AccountQueue.Count) queued account(s)?" -Title 'Clear queue')) { return }
    $script:AccountQueue.Clear()
    Bind-QueueGrid
    Write-StudioLog 'Account queue cleared.' 'INFO'
}

function Invoke-RunAssessment {
    if ($script:AssessmentRunning) { return }

    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if ([string]::IsNullOrWhiteSpace($lag) -or [string]::IsNullOrWhiteSpace($prod)) {
        Show-StudioMessage 'Choose the lag (source) DC and the production DC before running an assessment.' 'Domain controllers required' Warning
        $script:Ui['TabMain'].SelectedIndex = 0
        return
    }
    if ($script:AccountQueue.Count -eq 0) {
        Show-StudioMessage "Queue at least one account.`n`nSearch Active Directory, paste sAMAccountNames, or import a CSV." 'No accounts queued' Warning
        $script:Ui['TabMain'].SelectedIndex = 1
        return
    }
    if (-not $script:PairValidated) {
        if (-not (Invoke-ValidatePair)) { return }
        if (-not $script:PairValidated) { return }
    }

    $accounts = @($script:AccountQueue | ForEach-Object { $_.SamAccountName } | Sort-Object -Unique)
    $script:CancelRequested   = $false
    $script:AssessmentRunning = $true
    $script:Ui['BtnAssess'].IsEnabled = $false
    $script:Ui['BtnCancel'].IsEnabled = $true
    $script:ResultRows.Clear()
    Bind-ResultsGrid
    $script:Ui['TabMain'].SelectedIndex = 2
    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait

    Write-StudioLog '========================================' 'INFO'
    Write-StudioLog ("ASSESSMENT STARTED  accounts={0}  lag={1}  prod={2}" -f $accounts.Count, $lag, $prod) 'INFO'
    Set-StatusBar -Text "Assessing 0 / $($accounts.Count)..." -Progress 0 -Maximum $accounts.Count

    $i = 0
    try {
        foreach ($sam in $accounts) {
            if ($script:CancelRequested) {
                Write-StudioLog 'Assessment cancelled by operator.' 'WARN'
                break
            }
            $i++
            Set-StatusBar -Text "Assessing $sam  ($i / $($accounts.Count))" -Progress $i -Maximum $accounts.Count
            Pump-Ui

            $row = Invoke-AccountAssessment -SamAccountName $sam -DelayedDC $lag -ProductionDC $prod
            $script:ResultRows.Add($row)
            Bind-ResultsGrid -SkipPlaybook
            Pump-Ui

            $level = switch ($row.RecoveryStatus) {
                'Potential Recovery Candidate' { 'SUCCESS' }
                'Assessment Failed'            { 'ERROR' }
                default                        { 'INFO' }
            }
            $detail = $row.RecoveryStatus
            if ($row.Error) { $detail = "$detail — $($row.Error)" }
            Write-StudioLog ("{0}: {1}" -f $row.SamAccountName, $detail) $level
        }
    } finally {
        $script:AssessmentRunning = $false
        $script:Ui['BtnAssess'].IsEnabled = $true
        $script:Ui['BtnCancel'].IsEnabled = $false
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }

    $candidates = @($script:ResultRows | Where-Object RecoveryStatus -eq 'Potential Recovery Candidate').Count
    $failed     = @($script:ResultRows | Where-Object RecoveryStatus -eq 'Assessment Failed').Count
    Write-StudioLog ("ASSESSMENT COMPLETE  total={0}  candidates={1}  failed={2}" -f $script:ResultRows.Count, $candidates, $failed) 'SUCCESS'
    Set-StatusBar -Text ("Complete. {0} assessed, {1} candidate(s), {2} failed." -f $script:ResultRows.Count, $candidates, $failed) -Progress $i -Maximum $accounts.Count
    Refresh-Playbook

    if ($candidates -gt 0) {
        $script:Ui['TabMain'].SelectedIndex = 3
    }
}

function Invoke-CancelAssessment {
    $script:CancelRequested = $true
    Write-StudioLog 'Cancel requested — assessment will stop after the current account.' 'WARN'
}

function Invoke-ExportCsv {
    if ($script:ResultRows.Count -eq 0) {
        Show-StudioMessage 'Run an assessment before exporting.' 'Nothing to export' Warning
        return
    }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter   = 'CSV files (*.csv)|*.csv'
    $dlg.Title    = 'Export assessment CSV'
    $dlg.FileName = 'PasswordRecovery_{0}.csv' -f (Get-Date -Format 'yyyyMMdd_HHmmss')
    $dlg.InitialDirectory = Get-DefaultOutputDirectory
    if ($dlg.ShowDialog($script:Window) -ne $true) { return }
    try {
        @($script:ResultRows) | Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8
        Write-StudioLog "CSV exported: $($dlg.FileName)" 'SUCCESS'
        Show-StudioMessage "Report saved to:`n$($dlg.FileName)" 'Export complete' Information
    } catch {
        Write-StudioLog "CSV export failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'Export failed' Error
    }
}

function Invoke-ExportHtml {
    if ($script:ResultRows.Count -eq 0) {
        Show-StudioMessage 'Run an assessment before exporting.' 'Nothing to export' Warning
        return
    }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter   = 'HTML files (*.html)|*.html'
    $dlg.Title    = 'Export HTML report'
    $dlg.FileName = 'PasswordRecovery_{0}.html' -f (Get-Date -Format 'yyyyMMdd_HHmmss')
    $dlg.InitialDirectory = Get-DefaultOutputDirectory
    if ($dlg.ShowDialog($script:Window) -ne $true) { return }
    try {
        $html = New-HtmlReport -Results @($script:ResultRows) `
            -DelayedDC (Get-ComboHostName $script:Ui['CmbLagDc']) `
            -ProductionDC (Get-ComboHostName $script:Ui['CmbProdDc']) `
            -Domain $script:TargetDomain
        [System.IO.File]::WriteAllText($dlg.FileName, $html, [System.Text.UTF8Encoding]::new($false))
        Write-StudioLog "HTML report exported: $($dlg.FileName)" 'SUCCESS'
        Show-StudioMessage "Report saved to:`n$($dlg.FileName)" 'Export complete' Information
    } catch {
        Write-StudioLog "HTML export failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'Export failed' Error
    }
}

function Invoke-SavePlaybook {
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter   = 'Text files (*.txt)|*.txt'
    $dlg.Title    = 'Save recovery playbook'
    $dlg.FileName = 'PasswordRecovery_Playbook_{0}.txt' -f (Get-Date -Format 'yyyyMMdd_HHmmss')
    $dlg.InitialDirectory = Get-DefaultOutputDirectory
    if ($dlg.ShowDialog($script:Window) -ne $true) { return }
    try {
        [System.IO.File]::WriteAllText($dlg.FileName, $script:Ui['TxtPlaybook'].Text, [System.Text.UTF8Encoding]::new($false))
        Write-StudioLog "Playbook saved: $($dlg.FileName)" 'SUCCESS'
        Show-StudioMessage "Playbook saved to:`n$($dlg.FileName)" 'Saved' Information
    } catch {
        Show-StudioMessage $_.Exception.Message 'Save failed' Error
    }
}

function Invoke-ExportLog {
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter   = 'Log files (*.log)|*.log|Text files (*.txt)|*.txt'
    $dlg.Title    = 'Export activity log'
    $dlg.FileName = 'PasswordRecovery_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss')
    $dlg.InitialDirectory = Get-DefaultOutputDirectory
    if ($dlg.ShowDialog($script:Window) -ne $true) { return }
    try {
        $script:LogEntries | Out-File -FilePath $dlg.FileName -Encoding UTF8
        Write-StudioLog "Log exported: $($dlg.FileName)" 'SUCCESS'
        Show-StudioMessage "Log saved to:`n$($dlg.FileName)" 'Export complete' Information
    } catch {
        Show-StudioMessage $_.Exception.Message 'Export failed' Error
    }
}

# ===========================================================================
#  XAML
# ===========================================================================
$xamlText = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AD Password Recovery Studio"
        Width="1480" Height="940"
        MinWidth="1200" MinHeight="760"
        WindowStartupLocation="CenterScreen"
        Background="#F3F5F8"
        FontFamily="Segoe UI"
        FontSize="13"
        SnapsToDevicePixels="True"
        UseLayoutRounding="True">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Background" Value="#0078D4"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="3" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="bd" Property="Opacity" Value="0.88"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Padding" Value="7,5"/>
      <Setter Property="BorderBrush" Value="#C5CDD8"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Background" Value="White"/>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="MinHeight" Value="28"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#D5DBE3"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#EEF1F5"/>
      <Setter Property="RowHeaderWidth" Value="0"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="SelectionMode" Value="Extended"/>
      <Setter Property="SelectionUnit" Value="FullRow"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserDeleteRows" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="AlternatingRowBackground" Value="#F7F9FC"/>
      <Setter Property="RowBackground" Value="White"/>
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="RowHeight" Value="28"/>
      <Setter Property="EnableRowVirtualization" Value="True"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#152238"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="8,8"/>
      <Setter Property="BorderThickness" Value="0,0,1,0"/>
      <Setter Property="BorderBrush" Value="#2A3F5F"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Padding" Value="16,8"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="FontSize" Value="13"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#E1E6EE"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="6"/>
      <Setter Property="Padding" Value="14,10"/>
      <Setter Property="Margin" Value="0,0,10,0"/>
    </Style>
    <Style x:Key="KpiValue" TargetType="TextBlock">
      <Setter Property="FontSize" Value="22"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#152238"/>
    </Style>
    <Style x:Key="KpiLabel" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Foreground" Value="#66758A"/>
    </Style>
    <Style x:Key="SectionTitle" TargetType="TextBlock">
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#152238"/>
      <Setter Property="Margin" Value="0,0,0,8"/>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="64"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="28"/>
    </Grid.RowDefinitions>

    <!-- Header -->
    <Border Grid.Row="0" Background="#152238">
      <Grid Margin="20,0">
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel VerticalAlignment="Center">
          <TextBlock Text="AD Password Recovery Studio" FontSize="20" FontWeight="SemiBold" Foreground="White"/>
          <TextBlock Text="Read-only lag-DC password assessment  •  unicodePwd metadata  •  authoritative-restore playbook" Foreground="#9EB4CC" FontSize="12" Margin="0,2,0,0"/>
        </StackPanel>
        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="Domain" Foreground="#9EB4CC" VerticalAlignment="Center" Margin="0,0,10,0"/>
          <TextBox x:Name="TxtDomain" Width="240" Background="#0E1724" Foreground="#00D26A" CaretBrush="#00D26A" BorderBrush="#2A3F5F" FontFamily="Consolas" FontSize="14" VerticalContentAlignment="Center"/>
          <Button x:Name="BtnDiscover" Content="Discover DCs" Background="#0078D4" Margin="10,0,0,0"/>
          <TextBlock x:Name="LblOperator" Text="" Foreground="#9EB4CC" VerticalAlignment="Center" Margin="16,0,0,0" FontSize="12"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- DC context bar — always visible -->
    <Border Grid.Row="1" Background="#1C3148" Padding="20,12">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="16"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock Text="LAG / SOURCE DC  (recovery from)" Foreground="#9EB4CC" FontSize="11" FontWeight="SemiBold"/>
          <ComboBox x:Name="CmbLagDc" IsEditable="True" Margin="0,4,0,4" StaysOpenOnEdit="True"/>
          <TextBlock x:Name="LblLagMeta" Text="Select the delayed-replication DC that still holds the old password" Foreground="#C5D4E4" FontSize="11" TextWrapping="Wrap"/>
        </StackPanel>
        <StackPanel Grid.Column="2">
          <TextBlock Text="PRODUCTION DC  (compare against)" Foreground="#9EB4CC" FontSize="11" FontWeight="SemiBold"/>
          <ComboBox x:Name="CmbProdDc" IsEditable="True" Margin="0,4,0,4" StaysOpenOnEdit="True"/>
          <TextBlock x:Name="LblProdMeta" Text="Select the live production DC (PDC Emulator is suggested)" Foreground="#C5D4E4" FontSize="11" TextWrapping="Wrap"/>
        </StackPanel>
        <StackPanel Grid.Column="3" Orientation="Horizontal" VerticalAlignment="Center" Margin="16,0,0,0">
          <Button x:Name="BtnSwap" Content="Swap" Background="#3D5A73" Width="80"/>
          <Button x:Name="BtnValidate" Content="Validate pair" Background="#0F7B3A"/>
          <Button x:Name="BtnAssess" Content="Run assessment" Background="#0078D4"/>
          <Button x:Name="BtnCancel" Content="Cancel" Background="#C42B1C" IsEnabled="False" Margin="0"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- Replication banner -->
    <Border x:Name="BannerRepl" Grid.Row="2" Background="#FFF4D4" BorderBrush="#E0B94A" BorderThickness="0,0,0,1" Padding="20,8" Visibility="Collapsed">
      <TextBlock x:Name="TxtBannerRepl" Text="" Foreground="#6B4F00" TextWrapping="Wrap" FontSize="12.5"/>
    </Border>

    <!-- Tabs -->
    <TabControl x:Name="TabMain" Grid.Row="3" Margin="12,10,12,8" Background="Transparent" Padding="0">

      <TabItem Header="  Domain Controllers  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="160"/>
          </Grid.RowDefinitions>
          <DockPanel Margin="0,0,0,8">
            <Button x:Name="BtnSetLag" Content="Use selected as Lag DC" Background="#C47B00" DockPanel.Dock="Right" Margin="8,0,0,0"/>
            <Button x:Name="BtnSetProd" Content="Use selected as Production DC" Background="#0F7B3A" DockPanel.Dock="Right"/>
            <Button x:Name="BtnRefreshDcs" Content="Refresh inventory" Background="#3D5A73" DockPanel.Dock="Right" Margin="0,0,8,0"/>
            <TextBlock Style="{StaticResource SectionTitle}" Text="Inventory - DCs with inbound replication disabled are listed first and are the preferred recovery source" VerticalAlignment="Center"/>
          </DockPanel>
          <DataGrid x:Name="DgControllers" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Host name" Binding="{Binding HostName}" Width="2*"/>
              <DataGridTextColumn Header="Site" Binding="{Binding Site}" Width="*"/>
              <DataGridTextColumn Header="IPv4" Binding="{Binding IPv4Address}" Width="100"/>
              <DataGridTextColumn Header="OS" Binding="{Binding OperatingSystem}" Width="1.4*"/>
              <DataGridCheckBoxColumn Header="PDC" Binding="{Binding IsPDC, Mode=OneWay}" Width="50"/>
              <DataGridCheckBoxColumn Header="GC" Binding="{Binding IsGlobalCatalog, Mode=OneWay}" Width="50"/>
              <DataGridCheckBoxColumn Header="RODC" Binding="{Binding IsReadOnly, Mode=OneWay}" Width="60"/>
              <DataGridTextColumn Header="Inbound replication" Binding="{Binding InboundReplication}" Width="160"/>
              <DataGridTextColumn Header="FSMO roles" Binding="{Binding Roles}" Width="1.6*"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="2" Style="{StaticResource Card}" Margin="0,10,0,0" Padding="12">
            <ScrollViewer VerticalScrollBarVisibility="Auto">
              <TextBlock x:Name="TxtDcDetails" TextWrapping="Wrap" FontFamily="Consolas" FontSize="12.5" Foreground="#1B2430"
                         Text="Select a domain controller to inspect site, roles, and replication freeze status. You can also type a hostname that is not in the inventory (isolated lag DC)."/>
            </ScrollViewer>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Accounts  ">
        <Grid Margin="8">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="1.15*"/>
            <ColumnDefinition Width="12"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>

          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="160"/>
            </Grid.RowDefinitions>
            <TextBlock Style="{StaticResource SectionTitle}" Text="Search Active Directory  (users, MSAs, gMSAs)"/>
            <Grid Grid.Row="0" Margin="0,24,0,8">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="170"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <TextBox x:Name="TxtSearch" ToolTip="sAMAccountName, display name, or UPN"/>
              <ComboBox x:Name="CmbSearchTarget" Grid.Column="1" Margin="8,0" SelectedIndex="0">
                <ComboBoxItem>Lag DC (source)</ComboBoxItem>
                <ComboBoxItem>Production DC</ComboBoxItem>
              </ComboBox>
              <Button x:Name="BtnSearch" Grid.Column="2" Content="Search" Margin="0"/>
            </Grid>
            <DataGrid x:Name="DgSearchHits" Grid.Row="1">
              <DataGrid.Columns>
                <DataGridTextColumn Header="sAMAccountName" Binding="{Binding SamAccountName}" Width="140"/>
                <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="*"/>
                <DataGridTextColumn Header="Class" Binding="{Binding ObjectClass}" Width="160"/>
                <DataGridCheckBoxColumn Header="Enabled" Binding="{Binding Enabled, Mode=OneWay}" Width="70"/>
                <DataGridTextColumn Header="Distinguished name" Binding="{Binding DistinguishedName}" Width="2*"/>
              </DataGrid.Columns>
            </DataGrid>
            <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,8">
              <Button x:Name="BtnAddHits" Content="Add selected to queue" Background="#0F7B3A"/>
              <TextBlock Text="Double-click a row to add it. With nothing selected, Add queues every hit." Foreground="#66758A" VerticalAlignment="Center"/>
            </StackPanel>
            <Grid Grid.Row="3">
              <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
              </Grid.RowDefinitions>
              <DockPanel>
                <Button x:Name="BtnAddPaste" Content="Add pasted names" Background="#0F7B3A" DockPanel.Dock="Right" Margin="8,0,0,0"/>
                <Button x:Name="BtnImportCsv" Content="Import CSV" Background="#009688" DockPanel.Dock="Right"/>
                <TextBlock Style="{StaticResource SectionTitle}" Text="Paste sAMAccountNames  or import CSV" VerticalAlignment="Center"/>
              </DockPanel>
              <TextBox x:Name="TxtPaste" Grid.Row="1" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" FontFamily="Consolas"
                       ToolTip="One name per line, or comma-separated. CSV columns: SamAccountName, Username, User, LoginName, Account."/>
            </Grid>
          </Grid>

          <Grid Grid.Column="2">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*"/>
              <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>
            <DockPanel Margin="0,0,0,8">
              <TextBlock x:Name="LblQueueCount" Text="0 account(s) queued" Foreground="#66758A" DockPanel.Dock="Right" VerticalAlignment="Center"/>
              <TextBlock Style="{StaticResource SectionTitle}" Text="Assessment queue"/>
            </DockPanel>
            <DataGrid x:Name="DgQueue" Grid.Row="1">
              <DataGrid.Columns>
                <DataGridTextColumn Header="sAMAccountName" Binding="{Binding SamAccountName}" Width="140"/>
                <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="*"/>
                <DataGridTextColumn Header="Class" Binding="{Binding ObjectClass}" Width="140"/>
                <DataGridTextColumn Header="Added from" Binding="{Binding Source}" Width="90"/>
              </DataGrid.Columns>
            </DataGrid>
            <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,8,0,0">
              <Button x:Name="BtnRemoveQueue" Content="Remove selected" Background="#C42B1C"/>
              <Button x:Name="BtnClearQueue" Content="Clear queue" Background="#5B6B7C" Margin="0"/>
            </StackPanel>
          </Grid>
        </Grid>
      </TabItem>

      <TabItem Header="  Results  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="190"/>
          </Grid.RowDefinitions>

          <UniformGrid Rows="1" Columns="6" Margin="0,0,0,10">
            <Border Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock x:Name="KpiTotal" Style="{StaticResource KpiValue}" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="ASSESSED"/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}" BorderBrush="#8FD4A8">
              <StackPanel>
                <TextBlock x:Name="KpiCandidates" Style="{StaticResource KpiValue}" Foreground="#0F7B3A" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="CANDIDATES"/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}" BorderBrush="#E0B94A">
              <StackPanel>
                <TextBlock x:Name="KpiReview" Style="{StaticResource KpiValue}" Foreground="#C47B00" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="REVIEW"/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock x:Name="KpiUnchanged" Style="{StaticResource KpiValue}" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="UNCHANGED"/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock x:Name="KpiGmsa" Style="{StaticResource KpiValue}" Foreground="#3B5BDB" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="GMSA N/A"/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}" BorderBrush="#E28B82" Margin="0">
              <StackPanel>
                <TextBlock x:Name="KpiFailed" Style="{StaticResource KpiValue}" Foreground="#C42B1C" Text="0"/>
                <TextBlock Style="{StaticResource KpiLabel}" Text="FAILED"/>
              </StackPanel>
            </Border>
          </UniformGrid>

          <DockPanel Grid.Row="1" Margin="0,0,0,8">
            <Button x:Name="BtnExportHtml" Content="Export HTML" Background="#5B6B7C" DockPanel.Dock="Right" Margin="0"/>
            <Button x:Name="BtnExportCsv" Content="Export CSV" Background="#5B6B7C" DockPanel.Dock="Right"/>
            <TextBox x:Name="TxtGridFilter" Width="220" DockPanel.Dock="Right" Margin="0,0,8,0" ToolTip="Filter by account, DN, class, or status"/>
            <ComboBox x:Name="CmbStatusFilter" Width="200" DockPanel.Dock="Right" Margin="0,0,8,0" SelectedIndex="0">
              <ComboBoxItem>All statuses</ComboBoxItem>
              <ComboBoxItem>Candidates</ComboBoxItem>
              <ComboBoxItem>Review</ComboBoxItem>
              <ComboBoxItem>Unchanged</ComboBoxItem>
              <ComboBoxItem>gMSA N/A</ComboBoxItem>
              <ComboBoxItem>Failed</ComboBoxItem>
            </ComboBox>
            <TextBlock Text="Filter" VerticalAlignment="Center" Margin="0,0,8,0" Foreground="#66758A"/>
          </DockPanel>

          <DataGrid x:Name="DgResults" Grid.Row="2">
            <DataGrid.ContextMenu>
              <ContextMenu>
                <MenuItem x:Name="MnuCopySam" Header="Copy sAMAccountName"/>
                <MenuItem x:Name="MnuCopyDn" Header="Copy lag distinguished name"/>
                <MenuItem x:Name="MnuCopyCmd" Header="Copy restore command"/>
              </ContextMenu>
            </DataGrid.ContextMenu>
            <DataGrid.Columns>
              <DataGridTextColumn Header="Status" Binding="{Binding RecoveryStatus}" Width="220"/>
              <DataGridTextColumn Header="Account" Binding="{Binding SamAccountName}" Width="140"/>
              <DataGridTextColumn Header="Class" Binding="{Binding ObjectClass}" Width="150"/>
              <DataGridTextColumn Header="Lag pwdLastSet" Binding="{Binding DelayedPasswordLastSet, StringFormat='yyyy-MM-dd HH:mm:ss'}" Width="150"/>
              <DataGridTextColumn Header="Prod pwdLastSet" Binding="{Binding CurrentPasswordLastSet, StringFormat='yyyy-MM-dd HH:mm:ss'}" Width="150"/>
              <DataGridTextColumn Header="Lag ver" Binding="{Binding DelayedUnicodePwdVersion}" Width="70"/>
              <DataGridTextColumn Header="Prod ver" Binding="{Binding CurrentUnicodePwdVersion}" Width="80"/>
              <DataGridTextColumn Header="Lag originating" Binding="{Binding DelayedOriginatingTime, StringFormat='yyyy-MM-dd HH:mm:ss'}" Width="150"/>
              <DataGridTextColumn Header="Prod originating" Binding="{Binding CurrentOriginatingTime, StringFormat='yyyy-MM-dd HH:mm:ss'}" Width="150"/>
              <DataGridTextColumn Header="Error" Binding="{Binding Error}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>

          <Grid Grid.Row="3" Margin="0,10,0,0">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <Border Style="{StaticResource Card}" Margin="0" Padding="12">
              <ScrollViewer VerticalScrollBarVisibility="Auto">
                <TextBox x:Name="TxtInspector" IsReadOnly="True" BorderThickness="0" FontFamily="Consolas" FontSize="12.5" TextWrapping="Wrap"
                         Text="Select a result row to inspect password metadata and the restore command."/>
              </ScrollViewer>
            </Border>
            <StackPanel Grid.Column="1" Margin="10,0,0,0" Width="180">
              <Button x:Name="BtnCopyDn" Content="Copy lag DN" Background="#3D5A73" Margin="0,0,0,8" HorizontalAlignment="Stretch"/>
              <Button x:Name="BtnCopyRestore" Content="Copy restore cmd" Background="#0F7B3A" Margin="0" HorizontalAlignment="Stretch"/>
            </StackPanel>
          </Grid>
        </Grid>
      </TabItem>

      <TabItem Header="  Recovery Playbook  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <DockPanel Margin="0,0,0,8">
            <Button x:Name="BtnSavePlaybook" Content="Save playbook" Background="#5B6B7C" DockPanel.Dock="Right" Margin="0"/>
            <Button x:Name="BtnCopyPlaybook" Content="Copy playbook" Background="#0078D4" DockPanel.Dock="Right"/>
            <TextBlock Style="{StaticResource SectionTitle}" Text="Supported recovery sequence - this studio never executes restores. Authoritative restore reverts the whole object."/>
          </DockPanel>
          <TextBox x:Name="TxtPlaybook" Grid.Row="1" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                   FontFamily="Consolas" FontSize="13" Background="#0E1724" Foreground="#D5E4F5" CaretBrush="White" BorderBrush="#152238"/>
        </Grid>
      </TabItem>

      <TabItem Header="  Activity Log  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <DockPanel Margin="0,0,0,8">
            <Button x:Name="BtnClearLog" Content="Clear" Background="#5B6B7C" DockPanel.Dock="Right" Margin="0"/>
            <Button x:Name="BtnExportLog" Content="Export log" Background="#3D5A73" DockPanel.Dock="Right"/>
            <TextBlock Style="{StaticResource SectionTitle}" Text="Verbose activity log"/>
          </DockPanel>
          <TextBox x:Name="TxtLog" Grid.Row="1" IsReadOnly="True" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                   FontFamily="Consolas" FontSize="12.5" Background="#0E1724" Foreground="#00D26A" BorderBrush="#152238" TextWrapping="NoWrap"/>
        </Grid>
      </TabItem>
    </TabControl>

    <!-- Status bar -->
    <Border Grid.Row="4" Background="#152238">
      <Grid Margin="16,0">
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="260"/>
        </Grid.ColumnDefinitions>
        <TextBlock x:Name="LblStatus" Text="Ready - discover domain controllers, pick a lag DC and a production DC, then queue accounts." Foreground="White" VerticalAlignment="Center" FontSize="12"/>
        <ProgressBar x:Name="PrgMain" Grid.Column="1" Height="10" VerticalAlignment="Center" Minimum="0" Maximum="1" Value="0" Foreground="#0078D4" Background="#2A3F5F"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

# ===========================================================================
#  LOAD WINDOW + WIRE EVENTS
# ===========================================================================
try {
    $script:Window = [System.Windows.Markup.XamlReader]::Parse($xamlText)
} catch {
    try {
        [xml]$xamlDoc = $xamlText
        $reader = New-Object System.Xml.XmlNodeReader $xamlDoc
        $script:Window = [System.Windows.Markup.XamlReader]::Load($reader)
    } catch {
        Show-FatalStartupError "Failed to parse the WPF layout:`n$($_.Exception.Message)"
        exit 1
    }
}

$named = @(
    'TxtDomain','BtnDiscover','LblOperator',
    'CmbLagDc','CmbProdDc','LblLagMeta','LblProdMeta',
    'BtnSwap','BtnValidate','BtnAssess','BtnCancel',
    'BannerRepl','TxtBannerRepl','TabMain',
    'DgControllers','BtnSetLag','BtnSetProd','BtnRefreshDcs','TxtDcDetails',
    'TxtSearch','CmbSearchTarget','BtnSearch','DgSearchHits','BtnAddHits',
    'TxtPaste','BtnAddPaste','BtnImportCsv',
    'DgQueue','BtnRemoveQueue','BtnClearQueue','LblQueueCount',
    'KpiTotal','KpiCandidates','KpiReview','KpiUnchanged','KpiGmsa','KpiFailed',
    'CmbStatusFilter','TxtGridFilter','DgResults','TxtInspector',
    'BtnCopyDn','BtnCopyRestore','BtnExportCsv','BtnExportHtml',
    'TxtPlaybook','BtnCopyPlaybook','BtnSavePlaybook',
    'TxtLog','BtnExportLog','BtnClearLog',
    'LblStatus','PrgMain'
)
$missing = New-Object System.Collections.Generic.List[string]
foreach ($n in $named) {
    $ctrl = $script:Window.FindName($n)
    if ($null -eq $ctrl) {
        $missing.Add($n)
        continue
    }
    $script:Ui[$n] = $ctrl
}
if ($missing.Count -gt 0) {
    Show-FatalStartupError ("Required UI element(s) were not found:`n{0}" -f ($missing -join ', '))
    exit 1
}

try {
    $script:Window.add_DispatcherUnhandledException({
        param($sender, $e)
        $e.Handled = $true
        $msg = $e.Exception.Message
        Write-StudioLog "Unhandled UI exception: $msg" 'ERROR'
        try { Show-StudioMessage $msg 'Unexpected error' Error } catch { }
    })
} catch { }

try {
    $script:BrushCandidate = Get-Brush '#E5F6EC'
    $script:BrushFailed    = Get-Brush '#FDECEA'
    $script:BrushReview    = Get-Brush '#FFF6E0'
    $script:BrushGmsa      = Get-Brush '#EEF2FF'
    $script:BrushUnchanged = Get-Brush '#F4F6F8'
} catch {
    $white = [System.Windows.Media.Brushes]::White
    $script:BrushCandidate = $white
    $script:BrushFailed    = $white
    $script:BrushReview    = $white
    $script:BrushGmsa      = $white
    $script:BrushUnchanged = $white
}

# --- Header / DC bar
$script:Ui['BtnDiscover'].Add_Click({ Invoke-DiscoverDomainControllers })
$script:Ui['BtnRefreshDcs'].Add_Click({ Invoke-DiscoverDomainControllers })
$script:Ui['BtnValidate'].Add_Click({ Invoke-ValidatePair | Out-Null })
$script:Ui['BtnSwap'].Add_Click({ Invoke-SwapDcs })
$script:Ui['BtnAssess'].Add_Click({ Invoke-RunAssessment })
$script:Ui['BtnCancel'].Add_Click({ Invoke-CancelAssessment })
$script:Ui['BtnSetLag'].Add_Click({ Invoke-SetSelectedAsLag })
$script:Ui['BtnSetProd'].Add_Click({ Invoke-SetSelectedAsProd })

$script:Ui['CmbLagDc'].Add_LostFocus({ try { Update-DcContextBar } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['CmbProdDc'].Add_LostFocus({ try { Update-DcContextBar } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['CmbLagDc'].Add_SelectionChanged({ try { Update-DcContextBar } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['CmbProdDc'].Add_SelectionChanged({ try { Update-DcContextBar } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['TxtDomain'].Add_KeyDown({
    param($s, $e)
    if ($e.Key -eq [System.Windows.Input.Key]::Enter) { Invoke-DiscoverDomainControllers }
})

$script:Ui['DgControllers'].Add_SelectionChanged({
    $row = $script:Ui['DgControllers'].SelectedItem
    if ($null -eq $row) { return }
    try {
    $script:Ui['TxtDcDetails'].Text = @(
        "Host              : $($row.HostName)"
        "Site              : $($row.Site)"
        "IPv4              : $($row.IPv4Address)"
        "OS                : $($row.OperatingSystem)"
        "Domain / forest   : $($row.Domain)  /  $($row.Forest)"
        "PDC Emulator      : $($row.IsPDC)"
        "Global Catalog    : $($row.IsGlobalCatalog)"
        "Read-only (RODC)  : $($row.IsReadOnly)"
        "FSMO roles        : $($row.Roles)"
        "Inbound repl      : $($row.InboundReplication)"
        "Outbound disabled : $($row.OutboundDisabled)"
        "NTDS settings     : $($row.NTDSSettingsObjectDN)"
        $(if ($row.ReplicationFlagsError) { "Flags error       : $($row.ReplicationFlagsError)" } else { '' })
        ''
        $(if ($row.InboundDisabled -eq $true) {
            'This DC is frozen (inbound replication disabled) and is the preferred recovery source.'
        } elseif ($row.IsReadOnly) {
            'RODC — do not use as the lag/source DC for password recovery.'
        } else {
            'Writable DC with live inbound replication. Freeze it before relying on old passwords.'
        })
    ) -join [Environment]::NewLine
    } catch {
        Write-StudioLog $_.Exception.Message 'ERROR'
    }
})

$script:Ui['DgControllers'].Add_MouseDoubleClick({
    if ($null -ne $script:Ui['DgControllers'].SelectedItem) { Invoke-SetSelectedAsLag }
})

# --- Accounts
$script:Ui['BtnSearch'].Add_Click({ Invoke-SearchAccounts })
$script:Ui['TxtSearch'].Add_KeyDown({
    param($s, $e)
    if ($e.Key -eq [System.Windows.Input.Key]::Enter) { Invoke-SearchAccounts }
})
$script:Ui['BtnAddHits'].Add_Click({ Invoke-AddSearchHits })
$script:Ui['DgSearchHits'].Add_MouseDoubleClick({
    $hit = $script:Ui['DgSearchHits'].SelectedItem
    if ($null -eq $hit) { return }
    if (Add-AccountToQueue -SamAccountName $hit.SamAccountName -DisplayName $hit.DisplayName -ObjectClass $hit.ObjectClass -DistinguishedName $hit.DistinguishedName -Source 'Search') {
        Bind-QueueGrid
        Write-StudioLog "Queued $($hit.SamAccountName)" 'INFO'
    }
})
$script:Ui['BtnAddPaste'].Add_Click({ Invoke-AddPastedAccounts })
$script:Ui['BtnImportCsv'].Add_Click({ Invoke-ImportCsvAccounts })
$script:Ui['BtnRemoveQueue'].Add_Click({ Invoke-RemoveQueued })
$script:Ui['BtnClearQueue'].Add_Click({ Invoke-ClearQueue })

# --- Results
$script:Ui['CmbStatusFilter'].Add_SelectionChanged({ try { Bind-ResultsGrid -SkipPlaybook } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['TxtGridFilter'].Add_TextChanged({ try { Bind-ResultsGrid -SkipPlaybook } catch { Write-StudioLog $_.Exception.Message 'ERROR' } })
$script:Ui['DgResults'].Add_SelectionChanged({
    try { $script:Ui['TxtInspector'].Text = Format-Inspector (Get-SelectedResult) } catch { }
})
$script:Ui['DgResults'].Add_LoadingRow({
    param($sender, $e)
    try {
        $item = $e.Row.Item
        if ($null -eq $item) { return }
        $prop = $item.PSObject.Properties['RecoveryStatus']
        if ($null -eq $prop) { return }
        switch ([string]$prop.Value) {
            'Potential Recovery Candidate'       { $e.Row.Background = $script:BrushCandidate }
            'Assessment Failed'                  { $e.Row.Background = $script:BrushFailed }
            'Manual Review Required'             { $e.Row.Background = $script:BrushReview }
            'gMSA - Not Applicable'              { $e.Row.Background = $script:BrushGmsa }
            'No Password Change Since Lag Point' { $e.Row.Background = $script:BrushUnchanged }
        }
    } catch { }
})
$script:Ui['BtnCopyDn'].Add_Click({
    $row = Get-SelectedResult
    if ($null -eq $row -or [string]::IsNullOrWhiteSpace($row.DelayedDistinguishedName)) { return }
    if (Set-ClipboardText $row.DelayedDistinguishedName) {
        Write-StudioLog "Copied lag DN for $($row.SamAccountName)" 'INFO'
        Set-StatusBar -Text 'Lag distinguished name copied.'
    }
})
$script:Ui['BtnCopyRestore'].Add_Click({
    $row = Get-SelectedResult
    if ($null -eq $row) { return }
    $cmd = New-RestoreCommand -DistinguishedName $row.DelayedDistinguishedName
    if (Set-ClipboardText $cmd) {
        Write-StudioLog "Copied restore command for $($row.SamAccountName)" 'INFO'
        Set-StatusBar -Text 'Restore command copied.'
    }
})
# ContextMenu lives in its own namescope - Window.FindName cannot see these items.
$resultsMenu = $script:Ui['DgResults'].ContextMenu
if ($null -ne $resultsMenu -and $resultsMenu.Items.Count -ge 3) {
    $resultsMenu.Items[0].Add_Click({
        $row = Get-SelectedResult
        if ($row) { Set-ClipboardText $row.SamAccountName | Out-Null }
    })
    $resultsMenu.Items[1].Add_Click({
        $row = Get-SelectedResult
        if ($row) { Set-ClipboardText $row.DelayedDistinguishedName | Out-Null }
    })
    $resultsMenu.Items[2].Add_Click({
        $row = Get-SelectedResult
        if ($row) { Set-ClipboardText (New-RestoreCommand -DistinguishedName $row.DelayedDistinguishedName) | Out-Null }
    })
}
$script:Ui['BtnExportCsv'].Add_Click({ Invoke-ExportCsv })
$script:Ui['BtnExportHtml'].Add_Click({ Invoke-ExportHtml })

# --- Playbook / log
$script:Ui['BtnCopyPlaybook'].Add_Click({
    if (Set-ClipboardText $script:Ui['TxtPlaybook'].Text) {
        Set-StatusBar -Text 'Playbook copied to clipboard.'
        Write-StudioLog 'Playbook copied to clipboard.' 'INFO'
    }
})
$script:Ui['BtnSavePlaybook'].Add_Click({ Invoke-SavePlaybook })
$script:Ui['BtnExportLog'].Add_Click({ Invoke-ExportLog })
$script:Ui['BtnClearLog'].Add_Click({
    $script:LogEntries.Clear()
    $script:Ui['TxtLog'].Clear()
    Write-StudioLog 'Activity log cleared.' 'INFO'
})

$script:Window.Add_Loaded({
    try {
        $dom = Get-ADDomain -ErrorAction SilentlyContinue
        if ($null -ne $dom -and $dom.DNSRoot) { $script:Ui['TxtDomain'].Text = $dom.DNSRoot }
    } catch { }
    try {
        $script:Ui['LblOperator'].Text = "$(whoami)  •  v$script:AppVersion"
        Write-StudioLog "$script:AppName v$script:AppVersion started" 'INFO'
        Write-StudioLog "Operator: $(whoami)   Host: $env:COMPUTERNAME   PowerShell: $($PSVersionTable.PSVersion)" 'INFO'
        Write-StudioLog 'This console is read-only. It never restores objects or changes passwords.' 'INFO'
        Write-StudioLog '1) Discover DCs  2) Pick lag (source) + production  3) Queue accounts  4) Run assessment  5) Export / playbook' 'INFO'
        Refresh-Playbook
        Set-StatusBar -Text 'Ready - discover domain controllers, pick a lag DC and a production DC, then queue accounts.'
    } catch {
        Write-StudioLog "Startup: $($_.Exception.Message)" 'ERROR'
    }
})

$script:Window.Add_Closing({
    param($s, $e)
    if ($script:AssessmentRunning) {
        if (-not (Confirm-Studio -Message 'An assessment is still running. Cancel it and close?' -Title 'Assessment in progress')) {
            $e.Cancel = $true
            return
        }
        $script:CancelRequested = $true
    }
})

# ===========================================================================
#  SHOW
# ===========================================================================
try {
    [void]$script:Window.ShowDialog()
} catch {
    Show-FatalStartupError "The window closed unexpectedly:`n$($_.Exception.Message)"
    exit 1
}

<#
.SYNOPSIS
    AD Password Recovery Studio - commercial GUI for lag-DC password assessment.

.DESCRIPTION
    Modern WPF console that wraps the read-only AD password recovery assessment
    engine. Discover domain controllers, pick the lag (source) DC and the
    production DC, search or import accounts, compare unicodePwd replication
    metadata, and generate an authoritative-restore playbook.

    This tool does NOT restore passwords or modify directory objects. It
    identifies candidates and produces supported recovery commands.

.NOTES
    Version     : 1.0.3
    Requires    : PowerShell 5.1+ on Windows, RSAT ActiveDirectory module
    Compatible  : Windows PowerShell 5.1 and PowerShell 7+ (Windows)
    Engine      : Same assessment rules as Invoke-ADPasswordRecoveryAssessment.ps1
                  (unicodePwd version + originating change time, GUID lookup,
                   MSA/gMSA support, inbound-replication freeze warning).

.EXAMPLE
    .\AD-PasswordRecoveryStudio.ps1
#>

