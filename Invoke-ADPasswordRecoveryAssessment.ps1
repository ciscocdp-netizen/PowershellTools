#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Read-only assessment: determines which accounts still hold an older password
    on a delayed-replication (lag) DC compared with a production DC.

.DESCRIPTION
    Interactive console edition of the AD Password Recovery engine. Identifies
    candidates for an authoritative restore from the lag DC. Does not restore
    anything.

    For the commercial GUI, run AD-PasswordRecoveryStudio.ps1.

.NOTES
    This script does NOT restore anything. It identifies candidates for an
    authoritative restore from the lag DC (see the guidance at the bottom).
#>

Import-Module ActiveDirectory -ErrorAction Stop
Clear-Host

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " AD Password Recovery Assessment Tool"      -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

$DelayedDC    = (Read-Host "Enter delayed replication DC FQDN").Trim()
$ProductionDC = (Read-Host "Enter production DC FQDN").Trim()

$OutputPath = "C:\Temp\ADPasswordRecovery"
$Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null

# FIX: the real password lives in unicodePwd / ntPwdHistory / supplementalCredentials.
# pwdLastSet alone is only a proxy (it can change without a password change, e.g. "must change at next logon").
$PasswordAttributes = @('unicodePwd', 'ntPwdHistory', 'supplementalCredentials', 'pwdLastSet')

# FIX: service accounts are frequently MSA/gMSA or computer objects - Get-ADUser cannot find those.
$AccountLdapFilterTemplate = '(&(sAMAccountName={0})(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount)))'
$AccountProperties = @('sAMAccountName', 'objectClass', 'pwdLastSet', 'userAccountControl', 'objectGUID', 'whenChanged')

function ConvertTo-LdapFilterValue {
    param([string]$Value)
    $Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00'
}

function Get-RecoveryAccount {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$Server
    )
    $filter = $AccountLdapFilterTemplate -f (ConvertTo-LdapFilterValue $SamAccountName)
    $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties $AccountProperties -ErrorAction Stop)

    # Computer accounts / MSAs use a trailing '$'; retry with it if the user omitted it.
    if ($found.Count -eq 0 -and -not $SamAccountName.EndsWith('$')) {
        $filter = $AccountLdapFilterTemplate -f (ConvertTo-LdapFilterValue "$SamAccountName`$")
        $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties $AccountProperties -ErrorAction Stop)
    }

    if ($found.Count -eq 0) { throw "Account '$SamAccountName' not found on $Server." }
    if ($found.Count -gt 1) { throw "Account '$SamAccountName' is ambiguous on $Server ($($found.Count) matches)." }
    $found[0]
}

function Convert-PwdLastSet {
    param($Value)
    # FIX: pwdLastSet = 0 means "must change password"; -1 / missing can't be converted.
    if ($null -eq $Value -or [int64]$Value -le 0) { return $null }
    [DateTime]::FromFileTime([int64]$Value)
}

function Get-PasswordMetadata {
    param(
        [Parameter(Mandatory)][Guid]$ObjectGuid,
        [Parameter(Mandatory)][string]$Server
    )
    # FIX: query by GUID so a rename/move on production doesn't break the lookup.
    $meta = Get-ADReplicationAttributeMetadata -Object $ObjectGuid.ToString() -Server $Server `
        -Properties $PasswordAttributes -ErrorAction Stop

    $table = @{}
    foreach ($m in $meta) { $table[$m.AttributeName] = $m }
    $table
}

# ---------------------------------------------------------------------------
# Validate Domain Controllers
# ---------------------------------------------------------------------------
try {
    $Source = Get-ADRootDSE -Server $DelayedDC    -ErrorAction Stop
    $Target = Get-ADRootDSE -Server $ProductionDC -ErrorAction Stop

    if ($Source.defaultNamingContext -ne $Target.defaultNamingContext) {
        throw "Domain Controllers belong to different domains."
    }
    if ($Source.dnsHostName -eq $Target.dnsHostName) {
        throw "Source and destination must be different DCs."
    }

    # FIX: warn if the lag DC is still pulling changes - the old password may be about to be overwritten.
    $inboundDisabled = $false
    try {
        $dcObj = Get-ADDomainController -Identity $DelayedDC -Server $DelayedDC -ErrorAction Stop
        $ntdsSettings = Get-ADObject -Identity $dcObj.NTDSSettingsObjectDN -Server $DelayedDC -Properties options -ErrorAction Stop
        # NTDSDSA_OPT_DISABLE_INBOUND_REPL = 0x2
        $inboundDisabled = (([int]$ntdsSettings.options) -band 0x2) -ne 0
    }
    catch {
        Write-Host "Could not read replication options on $DelayedDC : $($_.Exception.Message)" -ForegroundColor Yellow
    }

    if (-not $inboundDisabled) {
        Write-Host "WARNING: Inbound replication is NOT disabled on $DelayedDC." -ForegroundColor Yellow
        Write-Host "         Run 'repadmin /options $DelayedDC +DISABLE_INBOUND_REPL' now to freeze the old passwords." -ForegroundColor Yellow
    }

    Write-Host "Both Domain Controllers validated." -ForegroundColor Green
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    return
}

# ---------------------------------------------------------------------------
# Account input
# ---------------------------------------------------------------------------
Write-Host "`n1. Manually enter accounts"
Write-Host "2. Import accounts from CSV"
$Selection = (Read-Host "Select an option").Trim()

switch ($Selection) {
    "1" {
        $Accounts = (Read-Host "Enter comma-separated sAMAccountNames").Split(",")
    }
    "2" {
        $CSVPath = (Read-Host "Enter CSV file path").Trim('"', ' ')
        $csv = @(Import-Csv -Path $CSVPath -ErrorAction Stop)

        # FIX: fail clearly if the column is missing instead of silently producing an empty report.
        if ($csv.Count -eq 0 -or -not ($csv[0].PSObject.Properties.Name -contains 'SamAccountName')) {
            Write-Host "CSV must contain a 'SamAccountName' column with at least one row." -ForegroundColor Red
            return
        }
        $Accounts = $csv.SamAccountName
    }
    default {
        Write-Host "Invalid selection." -ForegroundColor Red
        return
    }
}

# FIX: normalise, drop blanks and duplicates up-front.
$Accounts = @($Accounts | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
if ($Accounts.Count -eq 0) {
    Write-Host "No accounts supplied." -ForegroundColor Red
    return
}

# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------
$Results = foreach ($Account in $Accounts) {

    Write-Host "`nAssessing $Account..." -ForegroundColor Cyan

    try {
        $Old     = Get-RecoveryAccount -SamAccountName $Account -Server $DelayedDC
        $Current = Get-ADObject -Identity $Old.ObjectGUID -Server $ProductionDC -Properties $AccountProperties -ErrorAction Stop

        $OldMeta     = Get-PasswordMetadata -ObjectGuid $Old.ObjectGUID -Server $DelayedDC
        $CurrentMeta = Get-PasswordMetadata -ObjectGuid $Old.ObjectGUID -Server $ProductionDC

        $OldPwd     = $OldMeta['unicodePwd']
        $CurrentPwd = $CurrentMeta['unicodePwd']

        $OldPwdLastSet     = Convert-PwdLastSet $Old.pwdLastSet
        $CurrentPwdLastSet = Convert-PwdLastSet $Current.pwdLastSet

        $objectClass = $Old.objectClass | Select-Object -Last 1
        $isGmsa      = $objectClass -eq 'msDS-GroupManagedServiceAccount'

        # FIX: 0x2 = ACCOUNTDISABLE. Enabled is not returned by Get-ADObject, so derive it.
        $OldEnabled     = -not (([int]$Old.userAccountControl)     -band 0x2)
        $CurrentEnabled = -not (([int]$Current.userAccountControl) -band 0x2)

        if ($isGmsa) {
            # gMSA passwords are derived from the KDS root key and rotated automatically - restoring is neither needed nor effective.
            $Status = "gMSA - Not Applicable"
            $Color  = "Yellow"
        }
        elseif (-not $OldPwd -or -not $CurrentPwd) {
            $Status = "Manual Review Required"
            $Color  = "Yellow"
        }
        elseif ($OldPwd.Version -lt $CurrentPwd.Version -and
                $OldPwd.LastOriginatingChangeTime -lt $CurrentPwd.LastOriginatingChangeTime) {
            $Status = "Potential Recovery Candidate"
            $Color  = "Green"
        }
        elseif ($OldPwd.Version -eq $CurrentPwd.Version) {
            $Status = "No Password Change Since Lag Point"
            $Color  = "Yellow"
        }
        else {
            # Lag DC is AHEAD of production - it has likely already replicated or the DCs are swapped.
            $Status = "Manual Review Required"
            $Color  = "Yellow"
        }

        Write-Host $Status -ForegroundColor $Color

        [PSCustomObject]@{
            SamAccountName          = $Old.sAMAccountName
            ObjectClass             = $objectClass
            ObjectGUID              = $Old.ObjectGUID
            DistinguishedName       = $Current.DistinguishedName
            DelayedDistinguishedName= $Old.DistinguishedName
            DelayedDC               = $DelayedDC
            ProductionDC            = $ProductionDC
            DelayedPasswordLastSet  = $OldPwdLastSet
            CurrentPasswordLastSet  = $CurrentPwdLastSet
            DelayedUnicodePwdVersion= $OldPwd.Version
            CurrentUnicodePwdVersion= $CurrentPwd.Version
            DelayedOriginatingTime  = $OldPwd.LastOriginatingChangeTime
            CurrentOriginatingTime  = $CurrentPwd.LastOriginatingChangeTime
            CurrentOriginatingDC    = $CurrentPwd.LastOriginatingChangeDirectoryServerIdentity
            DelayedAccountEnabled   = $OldEnabled
            CurrentAccountEnabled   = $CurrentEnabled
            RecoveryStatus          = $Status
            Error                   = $null
        }
    }
    catch {
        Write-Host "Assessment failed: $Account - $($_.Exception.Message)" -ForegroundColor Red

        [PSCustomObject]@{
            SamAccountName          = $Account
            ObjectClass             = $null
            ObjectGUID              = $null
            DistinguishedName       = $null
            DelayedDistinguishedName= $null
            DelayedDC               = $DelayedDC
            ProductionDC            = $ProductionDC
            DelayedPasswordLastSet  = $null
            CurrentPasswordLastSet  = $null
            DelayedUnicodePwdVersion= $null
            CurrentUnicodePwdVersion= $null
            DelayedOriginatingTime  = $null
            CurrentOriginatingTime  = $null
            CurrentOriginatingDC    = $null
            DelayedAccountEnabled   = $null
            CurrentAccountEnabled   = $null
            RecoveryStatus          = "Assessment Failed"
            Error                   = $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
$Results = @($Results)
$Report  = Join-Path $OutputPath "PasswordRecovery_$Timestamp.csv"
$Results | Export-Csv -Path $Report -NoTypeInformation -Encoding UTF8

$Results | Format-Table SamAccountName, ObjectClass, DelayedPasswordLastSet, CurrentPasswordLastSet, RecoveryStatus -AutoSize

Write-Host "`nAssessment Summary" -ForegroundColor Cyan
$Results | Group-Object RecoveryStatus | Select-Object Name, Count | Format-Table -AutoSize

Write-Host "`nReport saved to: $Report" -ForegroundColor Green

$candidates = @($Results | Where-Object RecoveryStatus -eq 'Potential Recovery Candidate')
if ($candidates.Count -gt 0) {
    Write-Host "`nNext step for candidates (supported method - authoritative restore from the lag DC):" -ForegroundColor Cyan
    Write-Host "  1. repadmin /options $DelayedDC +DISABLE_INBOUND_REPL   (if not already set)"
    Write-Host "  2. Restart $DelayedDC into Directory Services Restore Mode"
    Write-Host "  3. ntdsutil `"activate instance ntds`" `"authoritative restore`" `"restore object <DN>`" quit quit"
    foreach ($c in $candidates) { Write-Host "       <DN> = $($c.DelayedDistinguishedName)" -ForegroundColor Gray }
    Write-Host "  4. Restart normally, then: repadmin /options $DelayedDC -DISABLE_INBOUND_REPL"
    Write-Host "     (or push outbound only: repadmin /syncall $DelayedDC /APeP)"
    Write-Host "  NOTE: an authoritative restore reverts the WHOLE object, not only the password." -ForegroundColor Yellow
}
