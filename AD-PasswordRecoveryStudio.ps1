Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
# AD Password Recovery Studio - lag-DC attribute restore and password-hash recovery.
# Save this file as UTF-8 WITHOUT a BOM. Windows PowerShell 5.1 treats a UTF-8 BOM
# as a prefix character ("S et-StrictMode" / "The term '#' is not recognized").
# Keep the script ASCII-only so 5.1 can read it as ANSI or UTF-8. Do not use
# #Requires. StrictMode Latest + ErrorAction Stop tears down the WPF dispatcher.

if ($PSVersionTable.PSVersion -lt [version]'5.1') {
    Write-Host "This script requires PowerShell 5.1 or later. Current: $($PSVersionTable.PSVersion)" -ForegroundColor Red
    return
}

$script:AppVersion = '1.1.4'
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
Write-Host "  Lag-DC attribute restore and password-hash recovery  |  $(whoami)" -ForegroundColor DarkCyan
Write-Host ""

# ===========================================================================
#  ENGINE (identical decision rules to Invoke-ADPasswordRecoveryAssessment.ps1)
# ===========================================================================
[string[]]$script:PasswordAttributes = @('unicodePwd', 'ntPwdHistory', 'supplementalCredentials', 'pwdLastSet')
$script:AccountLdapFilterTemplate = '(&(sAMAccountName={0})(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount)))'
[string[]]$script:AccountProperties = @('sAMAccountName', 'displayName', 'userPrincipalName', 'objectClass', 'pwdLastSet', 'userAccountControl', 'objectGUID', 'whenChanged', 'distinguishedName')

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
    $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties sAMAccountName, displayName, userPrincipalName, objectClass, pwdLastSet, userAccountControl, objectGUID, whenChanged, distinguishedName -ErrorAction Stop)

    if ($found.Count -eq 0 -and -not $SamAccountName.EndsWith('$')) {
        $filter = $script:AccountLdapFilterTemplate -f (ConvertTo-LdapFilterValue "$SamAccountName`$")
        $found  = @(Get-ADObject -LDAPFilter $filter -Server $Server -Properties sAMAccountName, displayName, userPrincipalName, objectClass, pwdLastSet, userAccountControl, objectGUID, whenChanged, distinguishedName -ErrorAction Stop)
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
        -Properties unicodePwd, ntPwdHistory, supplementalCredentials, pwdLastSet -ErrorAction Stop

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
        $Current = Get-ADObject -Identity $Old.ObjectGUID.ToString() -Server $ProductionDC -Properties sAMAccountName, displayName, userPrincipalName, objectClass, pwdLastSet, userAccountControl, objectGUID, whenChanged, distinguishedName -ErrorAction Stop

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

function Get-ParentDistinguishedName {
    param([string]$DistinguishedName)
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return '' }
    $escaped = $false
    for ($i = 0; $i -lt $DistinguishedName.Length; $i++) {
        $ch = $DistinguishedName[$i]
        if ($escaped) { $escaped = $false; continue }
        if ($ch -eq [char]92) { $escaped = $true; continue }
        if ($ch -eq [char]',') { return $DistinguishedName.Substring($i + 1) }
    }
    return ''
}

function Test-SameHostName {
    param($Left, $Right)
    if ([string]::IsNullOrWhiteSpace([string]$Left) -or [string]::IsNullOrWhiteSpace([string]$Right)) { return $false }
    return ([string]$Left).Equals([string]$Right, [StringComparison]::OrdinalIgnoreCase)
}

function New-DcInventoryRow {
    param(
        [string]$HostName,
        [string]$Name,
        [string]$Site,
        [string]$IPv4Address,
        [string]$OperatingSystem,
        [bool]$IsGlobalCatalog,
        [bool]$IsReadOnly,
        [bool]$IsPDC,
        $Roles,
        $InboundDisabled,
        $OutboundDisabled,
        [string]$ReplicationFlagsError,
        [string]$NTDSSettingsObjectDN,
        [string]$Domain,
        [string]$Forest
    )
    $inboundLabel = 'Unknown'
    if ($null -ne $InboundDisabled) {
        $inboundLabel = if ($InboundDisabled) { 'DISABLED (frozen)' } else { 'Enabled (live)' }
    }
    [PSCustomObject]@{
        HostName                   = $HostName
        Name                       = $Name
        Site                       = $Site
        IPv4Address                = $IPv4Address
        OperatingSystem            = $OperatingSystem
        IsGlobalCatalog            = $IsGlobalCatalog
        IsReadOnly                 = $IsReadOnly
        IsPDC                      = $IsPDC
        Roles                      = (@($Roles) | Where-Object { $_ }) -join ', '
        InboundReplication         = $inboundLabel
        InboundDisabled            = $InboundDisabled
        OutboundDisabled           = $OutboundDisabled
        ReplicationFlagsError      = $ReplicationFlagsError
        NTDSSettingsObjectDN       = $NTDSSettingsObjectDN
        Domain                     = $Domain
        Forest                     = $Forest
        SortRank                   = $(if ($InboundDisabled -eq $true) { 0 } elseif ($IsPDC) { 2 } else { 1 })
    }
}

function Get-FsmoRolesForHost {
    param([string]$HostName, $Domain, $Forest)
    $roles = New-Object System.Collections.Generic.List[string]
    if (Test-SameHostName $HostName $Domain.PDCEmulator) { [void]$roles.Add('PDCEmulator') }
    if (Test-SameHostName $HostName $Domain.RIDMaster) { [void]$roles.Add('RIDMaster') }
    if (Test-SameHostName $HostName $Domain.InfrastructureMaster) { [void]$roles.Add('InfrastructureMaster') }
    if ($null -ne $Forest) {
        if (Test-SameHostName $HostName $Forest.SchemaMaster) { [void]$roles.Add('SchemaMaster') }
        if (Test-SameHostName $HostName $Forest.DomainNamingMaster) { [void]$roles.Add('DomainNamingMaster') }
    }
    @($roles)
}

function Get-DomainControllerInventory {
    param(
        [Parameter(Mandatory)][string]$DomainOrServer,
        $Domain
    )

    # Read the configuration partition from ONE DC. Hitting every DC's hostname
    # for NTDS options (and DNS for IPv4) is what made Discover hang on down/slow DCs.
    $root = Get-ADRootDSE -Server $DomainOrServer -ErrorAction Stop
    if ($null -eq $Domain) {
        $Domain = Get-ADDomain -Server $DomainOrServer -ErrorAction Stop
    }
    $forest = $null
    try { $forest = Get-ADForest -Server $DomainOrServer -ErrorAction Stop } catch { }

    $configNC  = [string]$root.configurationNamingContext
    $sitesBase = 'CN=Sites,' + $configNC
    $domainDn = [string]$Domain.DistinguishedName
    [string[]]$ntdsProps = @('options', 'objectClass', 'msDS-HasDomainNCs')
    [string[]]$serverProps = @('dNSHostName', 'serverReference')
    $ntdsList = @(Get-ADObject -LDAPFilter '(objectClass=nTDSDSA)' -SearchBase $sitesBase -Server $DomainOrServer -Properties $ntdsProps -ErrorAction Stop)
    $serverList = @(Get-ADObject -LDAPFilter '(objectClass=server)' -SearchBase $sitesBase -Server $DomainOrServer -Properties $serverProps -ErrorAction Stop)

    $serverByDn = @{}
    foreach ($s in $serverList) {
        if ($s.DistinguishedName) { $serverByDn[[string]$s.DistinguishedName] = $s }
    }

    $osByComputerDn = @{}
    try {
        [string[]]$compProps = @('operatingSystem')
        $computers = @(Get-ADComputer -LDAPFilter '(|(primaryGroupID=516)(primaryGroupID=521))' -Server $DomainOrServer -Properties $compProps -ErrorAction Stop)
        foreach ($c in $computers) {
            if ($c.DistinguishedName) { $osByComputerDn[[string]$c.DistinguishedName] = [string]$c.operatingSystem }
        }
    } catch { }

    $rows = New-Object System.Collections.ArrayList
    foreach ($ntds in $ntdsList) {
        $ntdsDn = [string]$ntds.DistinguishedName
        $dcDomainNc = $ntds.'msDS-HasDomainNCs'
        if ($dcDomainNc -is [System.Array]) { $dcDomainNc = $dcDomainNc[0] }
        $dcDomainNc = [string]$dcDomainNc
        if ($dcDomainNc -and -not $dcDomainNc.Equals($domainDn, [StringComparison]::OrdinalIgnoreCase)) { continue }

        $serverDn = Get-ParentDistinguishedName $ntdsDn
        $server = $null
        if ($serverDn -and $serverByDn.ContainsKey($serverDn)) { $server = $serverByDn[$serverDn] }

        $hostName = ''
        $name = ''
        if ($null -ne $server) {
            $name = [string]$server.Name
            if ($server.dNSHostName) { $hostName = [string]$server.dNSHostName }
        }
        if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = $name }
        if ([string]::IsNullOrWhiteSpace($hostName)) { continue }

        $site = ''
        if ($serverDn -match '(?i)CN=Servers,CN=([^,]+),CN=Sites,') { $site = $Matches[1] }

        $opts = 0
        try { if ($null -ne $ntds.options) { $opts = [int]([int64]$ntds.options) } } catch { $opts = 0 }
        $inboundDisabled  = ($opts -band $script:NTDS_DISABLE_INBOUND) -ne 0
        $outboundDisabled = ($opts -band $script:NTDS_DISABLE_OUTBOUND) -ne 0
        $isGc             = ($opts -band 1) -ne 0
        $isRodc           = (@($ntds.objectClass) -contains 'nTDSDSARO')

        $os = ''
        if ($null -ne $server -and $server.serverReference) {
            $ref = $server.serverReference
            if ($ref -is [System.Array]) { $ref = $ref[0] }
            $ref = [string]$ref
            if ($ref -and $osByComputerDn.ContainsKey($ref)) { $os = $osByComputerDn[$ref] }
        }

        $roles = Get-FsmoRolesForHost -HostName $hostName -Domain $Domain -Forest $forest
        [void]$rows.Add((New-DcInventoryRow -HostName $hostName -Name $name -Site $site -IPv4Address '' `
            -OperatingSystem $os -IsGlobalCatalog $isGc -IsReadOnly $isRodc -IsPDC ($roles -contains 'PDCEmulator') `
            -Roles $roles -InboundDisabled $inboundDisabled -OutboundDisabled $outboundDisabled `
            -ReplicationFlagsError '' -NTDSSettingsObjectDN $ntdsDn -Domain $Domain.DNSRoot -Forest $(if ($forest) { $forest.Name } else { '' })))
    }

    if ($rows.Count -eq 0) {
        Write-StudioLog 'Configuration-partition DC query returned no nTDSDSA objects; falling back to Get-ADDomainController.' 'WARN'
        $dcs = @(Get-ADDomainController -Filter * -Server $DomainOrServer -ErrorAction Stop)
        foreach ($dc in $dcs) {
            $flags = Get-NtdsReplicationFlags -DomainController $dc -Server $DomainOrServer
            $roles = @($dc.OperationMasterRoles)
            [void]$rows.Add((New-DcInventoryRow -HostName $dc.HostName -Name $dc.Name -Site $dc.Site -IPv4Address ([string]$dc.IPv4Address) `
                -OperatingSystem $dc.OperatingSystem -IsGlobalCatalog ([bool]$dc.IsGlobalCatalog) -IsReadOnly ([bool]$dc.IsReadOnly) `
                -IsPDC ($roles -contains 'PDCEmulator') -Roles $roles -InboundDisabled $flags.InboundDisabled -OutboundDisabled $flags.OutboundDisabled `
                -ReplicationFlagsError ([string]$flags.Error) -NTDSSettingsObjectDN $dc.NTDSSettingsObjectDN -Domain $dc.Domain -Forest $dc.Forest))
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

function Get-AdsiPropertyFirst {
    param($Properties, [string]$Name)
    if ($null -eq $Properties) { return $null }
    try {
        if (-not $Properties.Contains($Name)) { return $null }
        $vals = $Properties[$Name]
        if ($null -eq $vals -or $vals.Count -eq 0) { return $null }
        return $vals[0]
    } catch { return $null }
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

    # ADSI DirectorySearcher avoids Get-ADObject -Properties binder failures on PS 5.1.
    $entry = $null
    $searcher = $null
    $results = $null
    $out = New-Object System.Collections.ArrayList
    try {
        $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server")
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($entry)
        $searcher.Filter = $filter
        $searcher.PageSize = 100
        $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
        if ($Limit -gt 0) { $searcher.SizeLimit = $Limit }
        foreach ($p in @('sAMAccountName', 'displayName', 'userPrincipalName', 'objectClass', 'userAccountControl', 'distinguishedName')) {
            [void]$searcher.PropertiesToLoad.Add($p)
        }
        $results = $searcher.FindAll()
        $count = 0
        foreach ($r in $results) {
            if ($Limit -gt 0 -and $count -ge $Limit) { break }
            $props = $r.Properties
            $sam = Get-AdsiPropertyFirst $props 'samaccountname'
            if ([string]::IsNullOrWhiteSpace([string]$sam)) { continue }
            $uac = 0
            try {
                $raw = Get-AdsiPropertyFirst $props 'useraccountcontrol'
                if ($null -ne $raw) { $uac = [int64]$raw }
            } catch { $uac = 0 }
            $oc = $null
            try {
                if ($props.Contains('objectclass')) { $oc = @($props['objectclass']) }
            } catch { }
            $cls = 'user'
            if ($oc -and $oc.Count -gt 0) { $cls = [string]$oc[$oc.Count - 1] }
            [void]$out.Add([PSCustomObject]@{
                SamAccountName    = [string]$sam
                DisplayName       = [string](Get-AdsiPropertyFirst $props 'displayname')
                UserPrincipalName = [string](Get-AdsiPropertyFirst $props 'userprincipalname')
                ObjectClass       = $cls
                Enabled           = -not (($uac -band 2) -eq 2)
                DistinguishedName = [string](Get-AdsiPropertyFirst $props 'distinguishedname')
            })
            $count++
        }
    } finally {
        if ($results) { try { $results.Dispose() } catch { } }
        if ($searcher) { try { $searcher.Dispose() } catch { } }
        if ($entry) { try { $entry.Dispose() } catch { } }
    }
    foreach ($item in $out) { $item }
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
    [void]$sb.AppendLine('Lag-DC restore playbook - LDAP copy for readable attributes; DSRM ntdsutil for password hashes.')
    [void]$sb.AppendLine(('Generated : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    [void]$sb.AppendLine(('Operator  : {0}' -f $(whoami)))
    [void]$sb.AppendLine(('Domain    : {0}' -f $Domain))
    [void]$sb.AppendLine(('Lag DC    : {0}' -f $DelayedDC))
    [void]$sb.AppendLine(('Prod DC   : {0}' -f $ProductionDC))
    [void]$sb.AppendLine(('Accounts  : {0}' -f @($Results).Count))
    [void]$sb.AppendLine(('Candidates: {0}' -f $candidates.Count))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('IMPORTANT')
    [void]$sb.AppendLine('  * LDAP-readable attributes (displayName, member, manager, userAccountControl, etc.)')
    [void]$sb.AppendLine('    can be copied from the lag DC onto production from the Restore tab.')
    [void]$sb.AppendLine('  * Password hashes (unicodePwd) cannot be read or written over LDAP.')
    [void]$sb.AppendLine('  * An authoritative restore reverts the WHOLE object, including the password hash.')
    [void]$sb.AppendLine('  * Freeze inbound replication on the lag DC before the old password is overwritten.')
    [void]$sb.AppendLine('  * After the hash restore, re-apply kept production attributes from the Restore tab.')
    [void]$sb.AppendLine('  * gMSA passwords are KDS-derived and cannot be recovered this way.')
    [void]$sb.AppendLine('  * Perform DSRM work only during an approved change window.')
    [void]$sb.AppendLine('')

    if ($candidates.Count -eq 0) {
        [void]$sb.AppendLine('No potential recovery candidates in the current result set.')
        [void]$sb.AppendLine('Filter Results for "Manual Review Required" if metadata was incomplete.')
        return $sb.ToString()
    }

    [void]$sb.AppendLine('SUPPORTED PASSWORD-HASH RECOVERY SEQUENCE (DSRM)')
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
  <p>Lag-DC attribute restore and password-hash recovery &bull; v$script:AppVersion &bull; $(ConvertTo-HtmlEncoded (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) &bull; $(ConvertTo-HtmlEncoded $(whoami))</p>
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
#  RESTORE ENGINE
#  LDAP-readable attributes are copied lag -> production with Set-ADObject.
#  Password hashes (unicodePwd / ntPwdHistory / supplementalCredentials / ...)
#  cannot be read or written over LDAP. Those use ntdsutil authoritative
#  restore on the lag DC (DSRM), then outbound replication to production.
# ===========================================================================
$script:SecretAttributeNames = @(
    'unicodePwd', 'ntPwdHistory', 'dBCSPwd', 'lmPwdHistory', 'supplementalCredentials',
    'msDS-ManagedPassword', 'msDS-ManagedPasswordId', 'msDS-ManagedPasswordPreviousId',
    'currentValue', 'priorValue', 'trustAuthIncoming', 'trustAuthOutgoing',
    'initialAuthIncoming', 'initialAuthOutgoing'
)
$script:SystemAttributeNames = @(
    'objectGUID', 'objectSid', 'distinguishedName', 'uSNChanged', 'uSNCreated',
    'whenCreated', 'whenChanged', 'instanceType', 'replPropertyMetaData',
    'dSCorePropagationData', 'lastLogon', 'lastLogonTimestamp', 'badPasswordTime',
    'badPwdCount', 'logonCount', 'objectCategory', 'objectClass', 'name', 'cn',
    'canonicalName', 'isDeleted', 'isRecycled', 'parentGUID', 'sAMAccountType',
    'primaryGroupID', 'rid', 'createTimeStamp', 'modifyTimeStamp',
    'allowedAttributes', 'allowedAttributesEffective', 'allowedChildClasses',
    'allowedChildClassesEffective', 'fromEntry', 'sDRightsEffective',
    'tokenGroups', 'tokenGroupsGlobalAndUniversal', 'tokenGroupsNoGCAcceptable',
    'msDS-ReplAttributeMetaData', 'msDS-ReplValueMetaData',
    'msDS-User-Account-Control-Computed', 'msDS-UserPasswordExpiryTimeComputed',
    'msDS-ResultantPSO', 'msDS-AuthenticatedAtDC', 'msDS-Approx-Immed-Subordinates',
    'msDS-KeyVersionNumber', 'memberOf', 'directReports', 'isCriticalSystemObject'
)

function Test-SecretAttribute {
    param($Name)
    return ($script:SecretAttributeNames -contains $Name)
}

function Test-SystemAttribute {
    param($Name)
    return ($script:SystemAttributeNames -contains $Name)
}

function Format-AttributeDisplayValue {
    param($Value, [switch]$Secret)
    if ($Secret) { return '(secret - not readable via LDAP)' }
    if ($null -eq $Value) { return '(not set)' }
    if ($Value -is [byte[]]) { return ('[binary {0} bytes]' -f $Value.Length) }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($Value -is [bool]) { return $Value.ToString() }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $parts = @()
        foreach ($item in $Value) {
            if ($item -is [byte[]]) { $parts += ('[binary {0} bytes]' -f $item.Length) }
            else { $parts += [string]$item }
        }
        $joined = $parts -join '; '
        if ($joined.Length -gt 180) { return $joined.Substring(0, 177) + '...' }
        if ([string]::IsNullOrWhiteSpace($joined)) { return '(not set)' }
        return $joined
    }
    $text = [string]$Value
    if ($text.Length -gt 180) { return $text.Substring(0, 177) + '...' }
    return $text
}

function Get-AdPropertyRaw {
    param($AdObject, [string]$Name)
    if ($null -eq $AdObject) { return $null }
    $prop = $AdObject.PSObject.Properties | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function ConvertTo-ReplaceValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [byte[]] -or $Value -is [bool] -or $Value -is [datetime] -or $Value -is [valuetype]) {
        return $Value
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $arr = @($Value)
        if ($arr.Count -eq 0) { return $null }
        return $arr
    }
    return $Value
}

function Get-AccountAttributeComparison {
    param(
        [Parameter(Mandatory)][Guid]$ObjectGuid,
        [Parameter(Mandatory)][string]$DelayedDC,
        [Parameter(Mandatory)][string]$ProductionDC
    )

    $lagMeta  = @(Get-ADReplicationAttributeMetadata -Object $ObjectGuid.ToString() -Server $DelayedDC -ShowAllLinkedValues -ErrorAction Stop)
    $prodMeta = @(Get-ADReplicationAttributeMetadata -Object $ObjectGuid.ToString() -Server $ProductionDC -ShowAllLinkedValues -ErrorAction Stop)

    $lagTable  = @{}
    $prodTable = @{}
    foreach ($m in $lagMeta)  { if ($m.AttributeName) { $lagTable[$m.AttributeName]  = $m } }
    foreach ($m in $prodMeta) { if ($m.AttributeName) { $prodTable[$m.AttributeName] = $m } }

    $lagObj  = Get-ADObject -Identity $ObjectGuid.ToString() -Server $DelayedDC    -Properties '*' -ErrorAction Stop
    $prodObj = Get-ADObject -Identity $ObjectGuid.ToString() -Server $ProductionDC -Properties '*' -ErrorAction Stop

    $names = @($lagTable.Keys + $prodTable.Keys) | Sort-Object -Unique
    $rows = foreach ($name in $names) {
        $lm = $lagTable[$name]
        $pm = $prodTable[$name]
        $isSecret = Test-SecretAttribute $name
        $isSystem = Test-SystemAttribute $name
        $lagVal   = $null
        $prodVal  = $null
        if (-not $isSecret) {
            $lagVal  = Get-AdPropertyRaw -AdObject $lagObj  -Name $name
            $prodVal = Get-AdPropertyRaw -AdObject $prodObj -Name $name
        }

        $lagVer  = $null; $prodVer = $null
        $lagTime = $null; $prodTime = $null
        $lagOrig = $null; $prodOrig = $null
        if ($lm) {
            $lagVer  = $lm.Version
            $lagTime = $lm.LastOriginatingChangeTime
            $lagOrig = $lm.LastOriginatingChangeDirectoryServerIdentity
        }
        if ($pm) {
            $prodVer  = $pm.Version
            $prodTime = $pm.LastOriginatingChangeTime
            $prodOrig = $pm.LastOriginatingChangeDirectoryServerIdentity
        }

        $lagText  = Format-AttributeDisplayValue -Value $lagVal  -Secret:$isSecret
        $prodText = Format-AttributeDisplayValue -Value $prodVal -Secret:$isSecret

        $differ = $false
        if ($isSecret) {
            if ($lagVer -ne $prodVer) { $differ = $true }
            elseif ($lagTime -and $prodTime -and $lagTime -ne $prodTime) { $differ = $true }
        } else {
            if ($lagText -ne $prodText) { $differ = $true }
            elseif ($lagVer -ne $prodVer) { $differ = $true }
        }

        $method = 'Skip'
        if ($isSecret) { $method = 'Authoritative restore (DSRM)' }
        elseif ($isSystem) { $method = 'System - do not write' }
        else { $method = 'LDAP copy lag -> production' }

        $state = 'Equal'
        if ($differ -and $isSecret) { $state = 'Secret differs' }
        elseif ($differ -and $isSystem) { $state = 'System differs' }
        elseif ($differ) { $state = 'Differs' }

        $restore = [bool]($differ -and -not $isSystem)

        [PSCustomObject]@{
            Restore          = $restore
            Attribute        = $name
            State            = $state
            Method           = $method
            IsSecret         = $isSecret
            IsSystem         = $isSystem
            Differs          = $differ
            LagVersion       = $lagVer
            ProdVersion      = $prodVer
            LagTime          = $lagTime
            ProdTime         = $prodTime
            LagOriginatingDC = $lagOrig
            ProdOriginatingDC= $prodOrig
            LagValue         = $lagText
            ProdValue        = $prodText
            LagRaw           = $lagVal
            ProdRaw          = $prodVal
        }
    }
    @($rows)
}

function Invoke-RepadminCommand {
    param([string[]]$RepadminArgs)
    $cmd = Get-Command repadmin.exe -ErrorAction SilentlyContinue
    $exe = $null
    if ($cmd) { $exe = $cmd.Source }
    if (-not $exe) {
        foreach ($p in @(
            (Join-Path $env:SystemRoot 'System32\repadmin.exe'),
            (Join-Path $env:SystemRoot 'SysWOW64\repadmin.exe')
        )) {
            if (Test-Path -LiteralPath $p) { $exe = $p; break }
        }
    }
    if (-not $exe) { throw 'repadmin.exe was not found. Install RSAT AD DS Tools or run this on a domain controller.' }
    Write-StudioLog ("repadmin {0}" -f ($RepadminArgs -join ' ')) 'INFO'
    $output = & $exe @RepadminArgs 2>&1 | ForEach-Object { [string]$_ }
    $text = ($output | Where-Object { $_ } ) -join [Environment]::NewLine
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        throw "repadmin exited $LASTEXITCODE`n$text"
    }
    return $text
}

function New-NtdsutilRestoreCommand {
    param([string]$DistinguishedName)
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return '' }
    'ntdsutil "activate instance ntds" "authoritative restore" "restore object {0}" quit quit' -f $DistinguishedName
}

function New-AuthRestorePackage {
    param(
        $AccountRow,
        [string]$DelayedDC,
        [string]$ProductionDC,
        [string]$NamingContext
    )
    $dn = [string]$AccountRow.DelayedDistinguishedName
    $sam = [string]$AccountRow.SamAccountName
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $dir = Get-DefaultOutputDirectory
    $cmdPath = Join-Path $dir ("Restore-{0}-{1}.cmd" -f $sam, $stamp)
    $txtPath = Join-Path $dir ("Restore-{0}-{1}.txt" -f $sam, $stamp)

    $lines = @(
        '@echo off'
        'rem AD Password Recovery Studio - run this ONLY in Directory Services Restore Mode'
        ('rem on {0}. Authoritative restore reverts the WHOLE object, including unicodePwd.' -f $DelayedDC)
        'echo.'
        ('echo Authoritative restore of {0}' -f $sam)
        ('echo DN: {0}' -f $dn)
        'echo.'
        'echo If this is not DSRM on the lag DC, press Ctrl+C now.'
        'pause'
        New-NtdsutilRestoreCommand -DistinguishedName $dn
        'echo.'
        'echo Restore command finished. Restart this DC into normal mode, then use the Studio'
        'echo Push outbound replication button.'
        'pause'
    )
    [System.IO.File]::WriteAllLines($cmdPath, $lines)

    $guide = New-Object System.Text.StringBuilder
    [void]$guide.AppendLine("Authoritative restore package for $sam")
    [void]$guide.AppendLine("Lag DC        : $DelayedDC")
    [void]$guide.AppendLine("Production DC : $ProductionDC")
    [void]$guide.AppendLine("Object DN     : $dn")
    [void]$guide.AppendLine("GUID          : $($AccountRow.ObjectGUID)")
    [void]$guide.AppendLine('')
    [void]$guide.AppendLine('Password hashes (unicodePwd, ntPwdHistory, supplementalCredentials) cannot be')
    [void]$guide.AppendLine('copied with LDAP. This package marks the lag DCs copy of the WHOLE object')
    [void]$guide.AppendLine('authoritative so the stored hash replicates to production.')
    [void]$guide.AppendLine('')
    [void]$guide.AppendLine('1. Freeze inbound replication (Studio button, or):')
    [void]$guide.AppendLine("   repadmin /options $DelayedDC +DISABLE_INBOUND_REPL")
    [void]$guide.AppendLine("2. Restart $DelayedDC into Directory Services Restore Mode (DSRM).")
    [void]$guide.AppendLine("3. Log on as the DSRM administrator and run:")
    [void]$guide.AppendLine("   $cmdPath")
    [void]$guide.AppendLine('   or:')
    [void]$guide.AppendLine('   ' + (New-NtdsutilRestoreCommand -DistinguishedName $dn))
    [void]$guide.AppendLine("4. Restart $DelayedDC into normal Directory Services mode.")
    [void]$guide.AppendLine('5. Push outbound (Studio button, or):')
    [void]$guide.AppendLine("   repadmin /replicate $ProductionDC $DelayedDC `"$NamingContext`" /force")
    [void]$guide.AppendLine("   repadmin /syncall $DelayedDC /APeP")
    [void]$guide.AppendLine('6. Unfreeze inbound replication:')
    [void]$guide.AppendLine("   repadmin /options $DelayedDC -DISABLE_INBOUND_REPL")
    [void]$guide.AppendLine('7. Re-assess the account. unicodePwd version on production should match the lag DC.')
    [void]$guide.AppendLine('')
    [void]$guide.AppendLine('WARNING: The whole object reverts to the lag copy. After the hash is restored,')
    [void]$guide.AppendLine('use "Re-apply kept production attributes" for attributes you did not want reverted.')
    [System.IO.File]::WriteAllText($txtPath, $guide.ToString())

    [PSCustomObject]@{ CmdPath = $cmdPath; GuidePath = $txtPath; Command = (New-NtdsutilRestoreCommand -DistinguishedName $dn) }
}

function Invoke-LdapAttributeRestore {
    param(
        [Parameter(Mandatory)][Guid]$ObjectGuid,
        [Parameter(Mandatory)][string]$ProductionDC,
        [Parameter(Mandatory)]$AttributeRows
    )
    $restored = 0
    $failed   = 0
    $skipped  = 0
    foreach ($row in @($AttributeRows)) {
        if (-not $row.Restore) { $skipped++; continue }
        if ($row.IsSecret) { $skipped++; continue }
        if ($row.IsSystem) { $skipped++; continue }

        $name = [string]$row.Attribute
        try {
            $raw = ConvertTo-ReplaceValue $row.LagRaw
            if ($null -eq $raw) {
                Set-ADObject -Identity $ObjectGuid -Server $ProductionDC -Clear $name -ErrorAction Stop
                Write-StudioLog "Cleared $name on production ($ProductionDC)" 'SUCCESS'
            } else {
                Set-ADObject -Identity $ObjectGuid -Server $ProductionDC -Replace @{ $name = $raw } -ErrorAction Stop
                Write-StudioLog "Restored $name from lag copy onto $ProductionDC" 'SUCCESS'
            }
            $row.State = 'Restored'
            $restored++
        } catch {
            $row.State = 'Restore failed'
            $failed++
            Write-StudioLog ("FAILED $name : {0}" -f $_.Exception.Message) 'ERROR'
        }
    }
    [PSCustomObject]@{ Restored = $restored; Failed = $failed; Skipped = $skipped }
}

# ===========================================================================
#  UI STATE + HELPERS
# ===========================================================================
$script:Window            = $null
$script:Ui                = @{}
$script:LogEntries        = New-Object System.Collections.Generic.List[string]
# ArrayList.Add(object) binds on Windows PowerShell 5.1. Generic.List[object].Add(PSCustomObject)
# and WPF ItemCollection.Add(string) throw "Argument types do not match".
$script:DcInventory       = New-Object System.Collections.ArrayList
$script:AccountQueue      = New-Object System.Collections.ArrayList
$script:SearchHits        = New-Object System.Collections.ArrayList
$script:ResultRows        = New-Object System.Collections.ArrayList
$script:AttributeRows     = New-Object System.Collections.ArrayList
$script:RestoreAccount    = $null
$script:ProdSnapshot      = $null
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
        # One-argument Invoke(Action) only. The (Action, DispatcherPriority) overload
        # throws "Argument types do not match" under Windows PowerShell 5.1.
        $noop = [System.Action]{ }
        [void]$script:Window.Dispatcher.Invoke($noop)
    } catch { }
}

function Apply-StudioWindowBounds {
    if ($null -eq $script:Window) { return }
    try {
        $wa = [System.Windows.SystemParameters]::WorkArea
        $pad = 24
        $maxW = [double]$wa.Width - $pad
        $maxH = [double]$wa.Height - $pad
        if ($maxW -lt 640) { $maxW = 640 }
        if ($maxH -lt 480) { $maxH = 480 }
        $script:Window.MaxWidth  = $maxW
        $script:Window.MaxHeight = $maxH
        $minW = 880
        $minH = 540
        if ($minW -gt $maxW) { $minW = $maxW }
        if ($minH -gt $maxH) { $minH = $maxH }
        $script:Window.MinWidth  = $minW
        $script:Window.MinHeight = $minH
        if ([double]$script:Window.Width -gt $maxW) { $script:Window.Width = $maxW }
        if ([double]$script:Window.Height -gt $maxH) { $script:Window.Height = $maxH }
    } catch { }
}

function Update-StudioLayout {
    if ($null -eq $script:Window) { return }
    try {
        $w = [double]$script:Window.ActualWidth
        if ($w -le 0) { $w = [double]$script:Window.Width }
        if (-not $script:Ui.ContainsKey('KpiHost')) { return }
        $hostGrid = $script:Ui['KpiHost']
        $cols = 6
        if ($w -lt 920) { $cols = 2 }
        elseif ($w -lt 1240) { $cols = 3 }
        $hostGrid.Columns = $cols
        $hostGrid.Rows = [int]((6 + $cols - 1) / $cols)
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

function Add-StudioObject {
    param($List, $Item)
    if ($null -eq $List -or $null -eq $Item) { return }
    [void]$List.Add($Item)
}

function Set-ControlItemsSource {
    param($Control, $Items)
    if ($null -eq $Control) { return }
    $Control.ItemsSource = $null
    $list = New-Object System.Collections.ArrayList
    foreach ($item in @($Items)) {
        if ($null -ne $item) { [void]$list.Add($item) }
    }
    if ($list.Count -gt 0) { $Control.ItemsSource = $list }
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
        return "$HostName  *  not in inventory - connectivity is tested on Validate"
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
    return ($bits -join '  *  ')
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

    $warnings = New-Object System.Collections.ArrayList
    if ($lagRec -and $lagRec.IsReadOnly) {
        [void]$warnings.Add("Lag DC '$lag' is a Read-Only Domain Controller. RODC password secrets are incomplete; do not use an RODC as the recovery source.")
    }
    if ($lagRec -and $lagRec.InboundDisabled -eq $false) {
        [void]$warnings.Add("Inbound replication is NOT disabled on $lag. Run  repadmin /options $lag +DISABLE_INBOUND_REPL  immediately to freeze old passwords.")
    }
    if ($lagRec -and $null -eq $lagRec.InboundDisabled -and $lagRec.ReplicationFlagsError) {
        [void]$warnings.Add("Could not read NTDS replication options on ${lag}: $($lagRec.ReplicationFlagsError)")
    }
    if ($warnings.Count -gt 0) {
        $banner.Visibility = [System.Windows.Visibility]::Visible
        $txt.Text = $warnings -join '  '
    } elseif ($lagRec -and $lagRec.InboundDisabled -eq $true) {
        $banner.Visibility = [System.Windows.Visibility]::Visible
        $txt.Text = "Inbound replication is disabled on $lag. Old passwords on this DC are frozen - this is the expected lag-DC posture."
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
    $names = New-Object System.Collections.ArrayList
    foreach ($row in @($script:DcInventory)) {
        $n = [string]$row.HostName
        if (-not [string]::IsNullOrWhiteSpace($n)) { [void]$names.Add($n) }
    }
    foreach ($cmb in @($script:Ui['CmbLagDc'], $script:Ui['CmbProdDc'])) {
        $current = Get-ComboHostName $cmb
        Set-ControlItemsSource -Control $cmb -Items $names
        if ($current) { $cmb.Text = $current }
    }
}

function Bind-ControllerGrid {
    Set-ControlItemsSource -Control $script:Ui['DgControllers'] -Items $script:DcInventory
}

function Bind-SearchGrid {
    Set-ControlItemsSource -Control $script:Ui['DgSearchHits'] -Items $script:SearchHits
}

function Bind-QueueGrid {
    Set-ControlItemsSource -Control $script:Ui['DgQueue'] -Items $script:AccountQueue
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
    Set-ControlItemsSource -Control $script:Ui['DgResults'] -Items (Get-FilteredResults)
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
    Add-StudioObject -List $script:AccountQueue -Item ([PSCustomObject]@{
        SamAccountName    = $sam
        DisplayName       = $DisplayName
        ObjectClass       = $ObjectClass
        DistinguishedName = $DistinguishedName
        Source            = $Source
    })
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
    $step = 'domain-lookup'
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
        Set-StatusBar -Text ("Reading DC inventory from {0}..." -f $server)
        Pump-Ui

        $step = 'read-inventory'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $inventory = @(Get-DomainControllerInventory -DomainOrServer $server -Domain $dom)
        $sw.Stop()
        Write-StudioLog ("Read {0} DC(s) from {1} in {2:n1}s (single-source LDAP, no per-DC connect)." -f $inventory.Count, $server, $sw.Elapsed.TotalSeconds) 'INFO'
        $step = 'store-inventory'
        $script:DcInventory.Clear()
        foreach ($row in $inventory) { Add-StudioObject -List $script:DcInventory -Item $row }

        $step = 'bind-combos'
        Bind-ComboHostNames
        $step = 'bind-grid'
        Bind-ControllerGrid

        $step = 'select-pdc'
        $pdcMatch = $inventory | Where-Object { $_.IsPDC } | Select-Object -First 1
        $pdcName  = $null
        if ($null -ne $pdcMatch) { $pdcName = [string]$pdcMatch.HostName }
        $frozen   = @($inventory | Where-Object { $_.InboundDisabled -eq $true })
        $writable = @($inventory | Where-Object { -not $_.IsReadOnly })

        if ($pdcName) { $script:Ui['CmbProdDc'].Text = $pdcName }

        $step = 'select-lag'
        if ($frozen.Count -gt 0) {
            $pick = $frozen[0]
            $script:Ui['CmbLagDc'].Text = [string]$pick.HostName
            Write-StudioLog "Suggested lag DC (inbound replication disabled): $($pick.HostName)" 'SUCCESS'
        } else {
            $lagGuess = $writable | Where-Object { $_.HostName -ne $pdcName } | Select-Object -First 1
            if ($null -ne $lagGuess) {
                $script:Ui['CmbLagDc'].Text = [string]$lagGuess.HostName
            }
            Write-StudioLog 'No DC currently has inbound replication disabled. Select the lag DC manually and freeze it before assessing.' 'WARN'
        }

        $step = 'status-bar'
        $script:Ui['LblOperator'].Text = "$(whoami)  *  $($script:TargetDomain)  *  $($inventory.Count) DC(s)"
        Update-DcContextBar
        $script:PairValidated = $false

        $frozenCount = @($inventory | Where-Object { $_.InboundDisabled -eq $true }).Count
        Write-StudioLog ("Inventory complete: {0} DC(s), {1} with inbound replication disabled." -f $inventory.Count, $frozenCount) 'INFO'
        Set-StatusBar -Text ("Connected to {0} - {1} domain controller(s) discovered." -f $script:TargetDomain, $inventory.Count) -Progress 1 -Maximum 1
    } catch {
        $where = if ($step) { $step } else { 'domain-lookup' }
        Write-StudioLog "Discovery failed ($where): $($_.Exception.Message)" 'ERROR'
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
            Write-StudioLog "Lag DC $($info.DelayedHostName) is an RODC - not a valid recovery source." 'ERROR'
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

        Set-StatusBar -Text ("Validated  {0}  ->  {1}  ({2})" -f $info.DelayedHostName, $info.ProductionHostName, $info.NamingContext)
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
        foreach ($h in $hits) { Add-StudioObject -List $script:SearchHits -Item $h }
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
            Add-StudioObject -List $script:ResultRows -Item $row
            Bind-ResultsGrid -SkipPlaybook
            Pump-Ui

            $level = switch ($row.RecoveryStatus) {
                'Potential Recovery Candidate' { 'SUCCESS' }
                'Assessment Failed'            { 'ERROR' }
                default                        { 'INFO' }
            }
            $detail = $row.RecoveryStatus
            if ($row.Error) { $detail = "$detail - $($row.Error)" }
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
    Bind-RestoreAccountCombo

    if ($candidates -gt 0) {
        $script:Ui['TabMain'].SelectedIndex = 3
    }
}

function Invoke-CancelAssessment {
    $script:CancelRequested = $true
    Write-StudioLog 'Cancel requested - assessment will stop after the current account.' 'WARN'
}

function Bind-RestoreAccountCombo {
    if (-not $script:Ui.ContainsKey('CmbRestoreAccount')) { return }
    $cmb = $script:Ui['CmbRestoreAccount']
    $current = [string]$cmb.Text
    $names = New-Object System.Collections.ArrayList
    foreach ($row in @($script:ResultRows)) {
        if ($row.ObjectGUID) { [void]$names.Add([string]$row.SamAccountName) }
    }
    Set-ControlItemsSource -Control $cmb -Items $names
    if ($current) {
        $cmb.Text = $current
    } elseif ($names.Count -gt 0) {
        $cand = @($script:ResultRows | Where-Object { $_.RecoveryStatus -eq 'Potential Recovery Candidate' } | Select-Object -First 1)
        if ($cand) { $cmb.Text = [string]$cand.SamAccountName }
        else { $cmb.Text = [string]$names[0] }
    }
}

function Bind-RestoreGrid {
    if (-not $script:Ui.ContainsKey('DgRestoreAttrs')) { return }
    Set-ControlItemsSource -Control $script:Ui['DgRestoreAttrs'] -Items $script:AttributeRows
    $diff = @($script:AttributeRows | Where-Object { $_.Differs }).Count
    $sec  = @($script:AttributeRows | Where-Object { $_.IsSecret -and $_.Differs }).Count
    $sel  = @($script:AttributeRows | Where-Object { $_.Restore }).Count
    if ($script:Ui.ContainsKey('LblRestoreSummary')) {
        $script:Ui['LblRestoreSummary'].Text = ('{0} attributes  |  {1} differ  |  {2} secret  |  {3} selected' -f $script:AttributeRows.Count, $diff, $sec, $sel)
    }
}

function Get-RestoreAccountRow {
    $sam = ''
    if ($script:Ui.ContainsKey('CmbRestoreAccount')) { $sam = [string]$script:Ui['CmbRestoreAccount'].Text }
    if ([string]::IsNullOrWhiteSpace($sam)) {
        $sel = Get-SelectedResult
        if ($sel) { $sam = [string]$sel.SamAccountName }
    }
    if ([string]::IsNullOrWhiteSpace($sam)) { return $null }
    $script:ResultRows | Where-Object { $_.SamAccountName -eq $sam } | Select-Object -First 1
}

function Invoke-LoadAttributeComparison {
    $account = Get-RestoreAccountRow
    if ($null -eq $account -or -not $account.ObjectGUID) {
        Show-StudioMessage 'Assess an account first, then select it here or on the Results tab.' 'No account' Warning
        return
    }
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if ([string]::IsNullOrWhiteSpace($lag) -or [string]::IsNullOrWhiteSpace($prod)) {
        Show-StudioMessage 'Select lag and production domain controllers.' 'Domain controllers required' Warning
        return
    }
    if ($lag -eq $prod) {
        Show-StudioMessage 'Lag and production domain controllers must be different.' 'Same DC' Warning
        return
    }

    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    Set-StatusBar -Text ("Reading attribute metadata for {0}..." -f $account.SamAccountName)
    Pump-Ui
    try {
        Write-StudioLog ("Attribute compare {0}  lag={1}  prod={2}" -f $account.SamAccountName, $lag, $prod) 'INFO'
        $rows = @(Get-AccountAttributeComparison -ObjectGuid $account.ObjectGUID -DelayedDC $lag -ProductionDC $prod)
        $script:AttributeRows.Clear()
        foreach ($r in $rows) { Add-StudioObject -List $script:AttributeRows -Item $r }
        $script:RestoreAccount = $account
        try {
            $script:ProdSnapshot = Get-ADObject -Identity $account.ObjectGUID.ToString() -Server $prod -Properties '*' -ErrorAction Stop
        } catch { $script:ProdSnapshot = $null }
        Bind-RestoreGrid
        if ($script:Ui.ContainsKey('CmbRestoreAccount')) {
            $script:Ui['CmbRestoreAccount'].Text = [string]$account.SamAccountName
        }
        $diff = @($rows | Where-Object { $_.Differs }).Count
        $sec  = @($rows | Where-Object { $_.IsSecret -and $_.Differs }).Count
        Write-StudioLog ("Compared {0} attributes ({1} differ, {2} secret)." -f $rows.Count, $diff, $sec) 'SUCCESS'
        Set-StatusBar -Text ("{0}: {1} attributes, {2} differ." -f $account.SamAccountName, $rows.Count, $diff)
        $script:Ui['TabMain'].SelectedIndex = 3
    } catch {
        Write-StudioLog "Attribute compare failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'Attribute compare failed' Error
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }
}

function Invoke-SelectDifferingAttributes {
    param([switch]$SecretsOnly, [switch]$LdapOnly, [switch]$None)
    foreach ($row in @($script:AttributeRows)) {
        if ($None) { $row.Restore = $false; continue }
        if ($row.IsSystem) { $row.Restore = $false; continue }
        if ($SecretsOnly) { $row.Restore = [bool]($row.IsSecret -and $row.Differs); continue }
        if ($LdapOnly) { $row.Restore = [bool]($row.Differs -and -not $row.IsSecret); continue }
        $row.Restore = [bool]$row.Differs
    }
    Bind-RestoreGrid
}

function Invoke-RestoreLdapAttributes {
    if ($null -eq $script:RestoreAccount) {
        Show-StudioMessage 'Load an assessed account on the Restore tab first.' 'No account loaded' Warning
        return
    }
    $selected = @($script:AttributeRows | Where-Object { $_.Restore -and -not $_.IsSecret -and -not $_.IsSystem })
    if ($selected.Count -eq 0) {
        Show-StudioMessage 'Select one or more LDAP-readable attributes to copy from the lag DC onto production.`n`nPassword hashes cannot go this path - use Authoritative restore for unicodePwd.' 'Nothing selected' Warning
        return
    }
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if ([string]::IsNullOrWhiteSpace($prod) -or $lag -eq $prod) {
        Show-StudioMessage 'Lag and production domain controllers must be different.' 'Same DC' Warning
        return
    }
    $msg = "Copy {0} attribute(s) from the lag DC onto production DC {1} for {2}?`n`nThis writes originating changes on production. It does NOT restore password hashes." -f $selected.Count, $prod, $script:RestoreAccount.SamAccountName
    if (-not (Confirm-Studio -Message $msg -Title 'Restore LDAP attributes')) { return }

    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        $result = Invoke-LdapAttributeRestore -ObjectGuid $script:RestoreAccount.ObjectGUID -ProductionDC $prod -AttributeRows $script:AttributeRows
        Bind-RestoreGrid
        Show-StudioMessage ("LDAP restore finished.`n`nRestored: {0}`nFailed: {1}`nSkipped (secret/system/unselected): {2}" -f $result.Restored, $result.Failed, $result.Skipped) 'LDAP restore' Information
        Set-StatusBar -Text ("LDAP restore {0}: {1} written, {2} failed." -f $script:RestoreAccount.SamAccountName, $result.Restored, $result.Failed)
    } catch {
        Write-StudioLog "LDAP restore failed: $($_.Exception.Message)" 'ERROR'
        Show-StudioMessage $_.Exception.Message 'LDAP restore failed' Error
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }
}

function Invoke-FreezeLagInbound {
    $lag = Get-ComboHostName $script:Ui['CmbLagDc']
    if (-not $lag) { Show-StudioMessage 'Select a lag DC.' 'Lag DC required' Warning; return }
    if (-not (Confirm-Studio -Message "Disable inbound replication on ${lag}?`n`nrepadmin /options $lag +DISABLE_INBOUND_REPL" -Title 'Freeze lag DC')) { return }
    try {
        $out = Invoke-RepadminCommand -RepadminArgs @('/options', $lag, '+DISABLE_INBOUND_REPL')
        Write-StudioLog $out 'INFO'
        Show-StudioMessage "Inbound replication freeze requested on ${lag}.`n`n$out" 'Inbound replication' Information
        Invoke-DiscoverDomainControllers
    } catch {
        Write-StudioLog $_.Exception.Message 'ERROR'
        Show-StudioMessage $_.Exception.Message 'repadmin failed' Error
    }
}

function Invoke-UnfreezeLagInbound {
    $lag = Get-ComboHostName $script:Ui['CmbLagDc']
    if (-not $lag) { Show-StudioMessage 'Select a lag DC.' 'Lag DC required' Warning; return }
    if (-not (Confirm-Studio -Message "Re-enable inbound replication on ${lag}?`n`nrepadmin /options $lag -DISABLE_INBOUND_REPL" -Title 'Unfreeze lag DC')) { return }
    try {
        $out = Invoke-RepadminCommand -RepadminArgs @('/options', $lag, '-DISABLE_INBOUND_REPL')
        Write-StudioLog $out 'INFO'
        Show-StudioMessage "Inbound replication re-enable requested on ${lag}.`n`n$out" 'Inbound replication' Information
        Invoke-DiscoverDomainControllers
    } catch {
        Write-StudioLog $_.Exception.Message 'ERROR'
        Show-StudioMessage $_.Exception.Message 'repadmin failed' Error
    }
}

function Invoke-PushLagOutbound {
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if (-not $lag -or -not $prod) { Show-StudioMessage 'Select lag and production DCs.' 'Domain controllers required' Warning; return }
    $nc = $script:NamingContext
    if ([string]::IsNullOrWhiteSpace($nc)) {
        try { $nc = (Get-ADRootDSE -Server $lag).defaultNamingContext } catch { }
    }
    if ([string]::IsNullOrWhiteSpace($nc)) { Show-StudioMessage 'Could not determine the domain naming context. Validate the DC pair first.' 'Naming context' Warning; return }
    if (-not (Confirm-Studio -Message "Push replication from $lag to ${prod}?`n`nrepadmin /replicate $prod $lag $nc /force" -Title 'Push outbound')) { return }
    $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        $out = Invoke-RepadminCommand -RepadminArgs @('/replicate', $prod, $lag, $nc, '/force')
        Write-StudioLog $out 'INFO'
        Show-StudioMessage "Outbound replicate requested.`n`n$out" 'Replication' Information
        Set-StatusBar -Text "Pushed $lag -> $prod"
    } catch {
        Write-StudioLog $_.Exception.Message 'ERROR'
        Show-StudioMessage $_.Exception.Message 'repadmin failed' Error
    } finally {
        $script:Window.Cursor = [System.Windows.Input.Cursors]::Arrow
    }
}

function Invoke-BuildAuthRestorePackage {
    $account = $script:RestoreAccount
    if ($null -eq $account) { $account = Get-RestoreAccountRow }
    if ($null -eq $account -or [string]::IsNullOrWhiteSpace($account.DelayedDistinguishedName)) {
        Show-StudioMessage 'Load an assessed account with a lag distinguished name first.' 'No account loaded' Warning
        return
    }
    $lag  = Get-ComboHostName $script:Ui['CmbLagDc']
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    $warn = @"
Authoritative restore of $($account.SamAccountName) from $lag.

Password hashes cannot be copied with LDAP. ntdsutil will mark the WHOLE object on the lag DC as authoritative, including unicodePwd, ntPwdHistory, and supplementalCredentials. Other attributes on the object also revert to the lag copy.

This Studio cannot enter DSRM for you. It will:
  1. Save a .cmd you run in DSRM on $lag
  2. Save a step-by-step guide

After DSRM, use Push outbound replication, then Re-apply kept production attributes if you only wanted the hash.

Continue?
"@
    if (-not (Confirm-Studio -Message $warn -Title 'Authoritative restore (password hash)')) { return }
    try {
        $nc = $script:NamingContext
        $pkg = New-AuthRestorePackage -AccountRow $account -DelayedDC $lag -ProductionDC $prod -NamingContext $nc
        if ($script:Ui.ContainsKey('TxtAuthRestore')) {
            $script:Ui['TxtAuthRestore'].Text = (Get-Content -LiteralPath $pkg.GuidePath -Raw)
        }
        Write-StudioLog "Auth restore package: $($pkg.CmdPath)" 'SUCCESS'
        Show-StudioMessage "Saved:`n$($pkg.CmdPath)`n$($pkg.GuidePath)`n`nCommand:`n$($pkg.Command)" 'Authoritative restore package' Information
        Set-ClipboardText $pkg.Command | Out-Null
        Set-StatusBar -Text 'ntdsutil command copied. Run the .cmd in DSRM on the lag DC.'
    } catch {
        Write-StudioLog $_.Exception.Message 'ERROR'
        Show-StudioMessage $_.Exception.Message 'Package failed' Error
    }
}

function Invoke-ReapplyKeptProductionAttributes {
    if ($null -eq $script:RestoreAccount -or $null -eq $script:ProdSnapshot) {
        Show-StudioMessage 'Load attributes before the authoritative restore so production values can be snapshotted.' 'No production snapshot' Warning
        return
    }
    $keep = @($script:AttributeRows | Where-Object { -not $_.Restore -and -not $_.IsSecret -and -not $_.IsSystem })
    if ($keep.Count -eq 0) {
        Show-StudioMessage 'No non-secret attributes are unchecked. Uncheck attributes you want to keep from production, reload is not required - snapshot was taken at Load.' 'Nothing to re-apply' Information
        return
    }
    $prod = Get-ComboHostName $script:Ui['CmbProdDc']
    if (-not (Confirm-Studio -Message ("Write back {0} production attribute(s) that were NOT selected for restore onto {1} after the hash restore?" -f $keep.Count, $script:RestoreAccount.SamAccountName) -Title 'Re-apply production attributes')) { return }

    $ok = 0; $fail = 0
    foreach ($row in $keep) {
        $name = [string]$row.Attribute
        try {
            $raw = ConvertTo-ReplaceValue (Get-AdPropertyRaw -AdObject $script:ProdSnapshot -Name $name)
            if ($null -eq $raw) {
                Set-ADObject -Identity $script:RestoreAccount.ObjectGUID -Server $prod -Clear $name -ErrorAction Stop
            } else {
                Set-ADObject -Identity $script:RestoreAccount.ObjectGUID -Server $prod -Replace @{ $name = $raw } -ErrorAction Stop
            }
            Write-StudioLog "Re-applied production $name" 'SUCCESS'
            $ok++
        } catch {
            Write-StudioLog ("FAILED re-apply $name : {0}" -f $_.Exception.Message) 'ERROR'
            $fail++
        }
    }
    Show-StudioMessage "Re-applied $ok attribute(s), $fail failed." 'Production write-back' Information
}

function Invoke-OpenRestoreFromResults {
    $row = Get-SelectedResult
    if ($null -eq $row) {
        Show-StudioMessage 'Select an assessed account in Results first.' 'No selection' Warning
        return
    }
    Bind-RestoreAccountCombo
    if ($script:Ui.ContainsKey('CmbRestoreAccount')) { $script:Ui['CmbRestoreAccount'].Text = [string]$row.SamAccountName }
    $script:Ui['TabMain'].SelectedIndex = 3
    Invoke-LoadAttributeComparison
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
        MinWidth="880" MinHeight="540"
        ResizeMode="CanResize"
        SizeToContent="Manual"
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
      <Setter Property="HorizontalScrollBarVisibility" Value="Auto"/>
      <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
      <Setter Property="MinHeight" Value="72"/>
    </Style>
    <Style TargetType="GridSplitter">
      <Setter Property="Background" Value="#D0D7E0"/>
      <Setter Property="HorizontalAlignment" Value="Stretch"/>
      <Setter Property="VerticalAlignment" Value="Stretch"/>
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
      <Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto" MinHeight="56"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*" MinHeight="200"/>
      <RowDefinition Height="Auto" MinHeight="28"/>
    </Grid.RowDefinitions>

    <!-- Header -->
    <Border Grid.Row="0" Background="#152238" Padding="16,10">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*" MinWidth="160"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel VerticalAlignment="Center" Margin="0,0,12,0">
          <TextBlock Text="AD Password Recovery Studio" FontSize="20" FontWeight="SemiBold" Foreground="White" TextWrapping="Wrap"/>
          <TextBlock Text="Lag-DC attribute restore  *  unicodePwd hash recovery  *  authoritative restore" Foreground="#9EB4CC" FontSize="12" Margin="0,2,0,0" TextWrapping="Wrap"/>
        </StackPanel>
        <WrapPanel Grid.Column="1" VerticalAlignment="Center" HorizontalAlignment="Right">
          <TextBlock Text="Domain" Foreground="#9EB4CC" VerticalAlignment="Center" Margin="0,0,10,4"/>
          <TextBox x:Name="TxtDomain" MinWidth="140" Width="240" MaxWidth="360" Background="#0E1724" Foreground="#00D26A" CaretBrush="#00D26A" BorderBrush="#2A3F5F" FontFamily="Consolas" FontSize="14" VerticalContentAlignment="Center" Margin="0,0,0,4"/>
          <Button x:Name="BtnDiscover" Content="Discover DCs" Background="#0078D4" Margin="10,0,0,4"/>
          <TextBlock x:Name="LblOperator" Text="" Foreground="#9EB4CC" VerticalAlignment="Center" Margin="16,0,0,4" FontSize="12" TextWrapping="Wrap"/>
        </WrapPanel>
      </Grid>
    </Border>

    <!-- DC context bar - always visible -->
    <Border Grid.Row="1" Background="#1C3148" Padding="16,10">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*" MinWidth="160"/>
          <ColumnDefinition Width="12"/>
          <ColumnDefinition Width="*" MinWidth="160"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock Text="LAG / SOURCE DC  (recovery from)" Foreground="#9EB4CC" FontSize="11" FontWeight="SemiBold" TextWrapping="Wrap"/>
          <ComboBox x:Name="CmbLagDc" IsEditable="True" Margin="0,4,0,4" StaysOpenOnEdit="True" HorizontalAlignment="Stretch"/>
          <TextBlock x:Name="LblLagMeta" Text="Select the delayed-replication DC that still holds the old password" Foreground="#C5D4E4" FontSize="11" TextWrapping="Wrap"/>
        </StackPanel>
        <StackPanel Grid.Column="2">
          <TextBlock Text="PRODUCTION DC  (compare against)" Foreground="#9EB4CC" FontSize="11" FontWeight="SemiBold" TextWrapping="Wrap"/>
          <ComboBox x:Name="CmbProdDc" IsEditable="True" Margin="0,4,0,4" StaysOpenOnEdit="True" HorizontalAlignment="Stretch"/>
          <TextBlock x:Name="LblProdMeta" Text="Select the live production DC (PDC Emulator is suggested)" Foreground="#C5D4E4" FontSize="11" TextWrapping="Wrap"/>
        </StackPanel>
        <WrapPanel Grid.Column="3" VerticalAlignment="Center" Margin="12,8,0,0">
          <Button x:Name="BtnSwap" Content="Swap" Background="#3D5A73" MinWidth="72" Margin="0,0,8,6"/>
          <Button x:Name="BtnValidate" Content="Validate pair" Background="#0F7B3A" Margin="0,0,8,6"/>
          <Button x:Name="BtnAssess" Content="Run assessment" Background="#0078D4" Margin="0,0,8,6"/>
          <Button x:Name="BtnCancel" Content="Cancel" Background="#C42B1C" IsEnabled="False" Margin="0,0,0,6"/>
        </WrapPanel>
      </Grid>
    </Border>

    <!-- Replication banner -->
    <Border x:Name="BannerRepl" Grid.Row="2" Background="#FFF4D4" BorderBrush="#E0B94A" BorderThickness="0,0,0,1" Padding="20,8" Visibility="Collapsed">
      <TextBlock x:Name="TxtBannerRepl" Text="" Foreground="#6B4F00" TextWrapping="Wrap" FontSize="12.5"/>
    </Border>

    <!-- Tabs -->
    <TabControl x:Name="TabMain" Grid.Row="3" Margin="8,8,8,6" Background="Transparent" Padding="0">

      <TabItem Header="  Domain Controllers  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*" MinHeight="100"/>
            <RowDefinition Height="6"/>
            <RowDefinition Height="*" MinHeight="72"/>
          </Grid.RowDefinitions>
          <DockPanel Margin="0,0,0,8" LastChildFill="True">
            <WrapPanel DockPanel.Dock="Right" Margin="8,0,0,0">
              <Button x:Name="BtnRefreshDcs" Content="Refresh inventory" Background="#3D5A73" Margin="0,0,8,4"/>
              <Button x:Name="BtnSetProd" Content="Use selected as Production DC" Background="#0F7B3A" Margin="0,0,8,4"/>
              <Button x:Name="BtnSetLag" Content="Use selected as Lag DC" Background="#C47B00" Margin="0,0,0,4"/>
            </WrapPanel>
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
          <GridSplitter Grid.Row="2" Height="6" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>
          <Border Grid.Row="3" Style="{StaticResource Card}" Margin="0,4,0,0" Padding="12">
            <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
              <TextBlock x:Name="TxtDcDetails" TextWrapping="Wrap" FontFamily="Consolas" FontSize="12.5" Foreground="#1B2430"
                         Text="Select a domain controller to inspect site, roles, and replication freeze status. You can also type a hostname that is not in the inventory (isolated lag DC)."/>
            </ScrollViewer>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Accounts  ">
        <Grid Margin="8">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="1.15*" MinWidth="240"/>
            <ColumnDefinition Width="6"/>
            <ColumnDefinition Width="*" MinWidth="200"/>
          </Grid.ColumnDefinitions>

          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*" MinHeight="80"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="6"/>
              <RowDefinition Height="*" MinHeight="80"/>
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
            <WrapPanel Grid.Row="2" Margin="0,8,0,4">
              <Button x:Name="BtnAddHits" Content="Add selected to queue" Background="#0F7B3A"/>
              <TextBlock Text="Double-click a row to add it. With nothing selected, Add queues every hit." Foreground="#66758A" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,4,0,0"/>
            </WrapPanel>
            <GridSplitter Grid.Row="3" Height="6" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>
            <Grid Grid.Row="4">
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

          <GridSplitter Grid.Column="1" Width="6" ResizeDirection="Columns" ResizeBehavior="PreviousAndNext"/>
          <Grid Grid.Column="2">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*" MinHeight="80"/>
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
            <RowDefinition Height="2*" MinHeight="120"/>
            <RowDefinition Height="6"/>
            <RowDefinition Height="*" MinHeight="80"/>
          </Grid.RowDefinitions>

          <UniformGrid x:Name="KpiHost" Rows="1" Columns="6" Margin="0,0,0,10">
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

          <DockPanel Grid.Row="1" Margin="0,0,0,8" LastChildFill="True">
            <WrapPanel DockPanel.Dock="Right">
              <ComboBox x:Name="CmbStatusFilter" MinWidth="140" Width="180" Margin="0,0,8,4" SelectedIndex="0">
                <ComboBoxItem>All statuses</ComboBoxItem>
                <ComboBoxItem>Candidates</ComboBoxItem>
                <ComboBoxItem>Review</ComboBoxItem>
                <ComboBoxItem>Unchanged</ComboBoxItem>
                <ComboBoxItem>gMSA N/A</ComboBoxItem>
                <ComboBoxItem>Failed</ComboBoxItem>
              </ComboBox>
              <TextBox x:Name="TxtGridFilter" MinWidth="120" Width="200" Margin="0,0,8,4" ToolTip="Filter by account, DN, class, or status"/>
              <Button x:Name="BtnExportCsv" Content="Export CSV" Background="#5B6B7C" Margin="0,0,8,4"/>
              <Button x:Name="BtnExportHtml" Content="Export HTML" Background="#5B6B7C" Margin="0,0,0,4"/>
            </WrapPanel>
            <TextBlock Text="Filter" VerticalAlignment="Center" Margin="0,0,8,4" Foreground="#66758A"/>
          </DockPanel>

          <DataGrid x:Name="DgResults" Grid.Row="2">
            <DataGrid.ContextMenu>
              <ContextMenu>
                <MenuItem x:Name="MnuCopySam" Header="Copy sAMAccountName"/>
                <MenuItem x:Name="MnuCopyDn" Header="Copy lag distinguished name"/>
                <MenuItem x:Name="MnuCopyCmd" Header="Copy ntdsutil command"/>
                <MenuItem Header="Restore this account..."/>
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

          <GridSplitter Grid.Row="3" Height="6" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>
          <Grid Grid.Row="4" Margin="0,4,0,0">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*" MinWidth="160"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <Border Style="{StaticResource Card}" Margin="0" Padding="12">
              <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
                <TextBox x:Name="TxtInspector" IsReadOnly="True" BorderThickness="0" FontFamily="Consolas" FontSize="12.5" TextWrapping="Wrap"
                         Text="Select a result row to inspect password metadata and the restore command."/>
              </ScrollViewer>
            </Border>
            <StackPanel Grid.Column="1" Margin="10,0,0,0" MinWidth="140" Width="180">
              <Button x:Name="BtnCopyDn" Content="Copy lag DN" Background="#3D5A73" Margin="0,0,0,8" HorizontalAlignment="Stretch"/>
              <Button x:Name="BtnCopyRestore" Content="Copy ntdsutil cmd" Background="#3D5A73" Margin="0,0,0,8" HorizontalAlignment="Stretch"/>
              <Button x:Name="BtnOpenRestore" Content="Restore account" Background="#0F7B3A" Margin="0" HorizontalAlignment="Stretch"/>
            </StackPanel>
          </Grid>
        </Grid>
      </TabItem>

      <TabItem Header="  Restore  ">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="2*" MinHeight="120"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="6"/>
            <RowDefinition Height="*" MinHeight="72"/>
          </Grid.RowDefinitions>
          <DockPanel Margin="0,0,0,8" LastChildFill="True">
            <WrapPanel DockPanel.Dock="Right">
              <ComboBox x:Name="CmbRestoreAccount" MinWidth="140" Width="220" Margin="0,0,8,4" IsEditable="True"/>
              <Button x:Name="BtnLoadAttrs" Content="Load attributes" Background="#0078D4" Margin="0,0,0,4"/>
            </WrapPanel>
            <TextBlock Style="{StaticResource SectionTitle}" Text="Compare lag vs production. LDAP copy restores readable attributes. Password hashes require DSRM authoritative restore of the whole object." VerticalAlignment="Center"/>
          </DockPanel>
          <DockPanel Grid.Row="1" Margin="0,0,0,8" LastChildFill="True">
            <WrapPanel DockPanel.Dock="Right" HorizontalAlignment="Right">
              <Button x:Name="BtnSelDiffer" Content="Select differing" Background="#3D5A73" Margin="0,0,8,4"/>
              <Button x:Name="BtnSelLdap" Content="Select LDAP only" Background="#3D5A73" Margin="0,0,8,4"/>
              <Button x:Name="BtnSelSecret" Content="Select secrets" Background="#C47B00" Margin="0,0,8,4"/>
              <Button x:Name="BtnSelNone" Content="Select none" Background="#5B6B7C" Margin="0,0,0,4"/>
            </WrapPanel>
            <TextBlock x:Name="LblRestoreSummary" Text="Assess an account, then load attributes." Foreground="#66758A" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,8,4"/>
          </DockPanel>
          <DataGrid x:Name="DgRestoreAttrs" Grid.Row="2" IsReadOnly="False">
            <DataGrid.Columns>
              <DataGridCheckBoxColumn Header="Restore" Binding="{Binding Restore, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" IsReadOnly="False" Width="70"/>
              <DataGridTextColumn Header="Attribute" Binding="{Binding Attribute}" IsReadOnly="True" Width="170"/>
              <DataGridTextColumn Header="State" Binding="{Binding State}" IsReadOnly="True" Width="120"/>
              <DataGridTextColumn Header="Method" Binding="{Binding Method}" IsReadOnly="True" Width="200"/>
              <DataGridTextColumn Header="Lag ver" Binding="{Binding LagVersion}" IsReadOnly="True" Width="70"/>
              <DataGridTextColumn Header="Prod ver" Binding="{Binding ProdVersion}" IsReadOnly="True" Width="80"/>
              <DataGridTextColumn Header="Lag value" Binding="{Binding LagValue}" IsReadOnly="True" Width="*"/>
              <DataGridTextColumn Header="Prod value" Binding="{Binding ProdValue}" IsReadOnly="True" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <WrapPanel Grid.Row="3" Margin="0,10,0,4">
            <Button x:Name="BtnRestoreLdap" Content="Restore selected LDAP attributes" Background="#0F7B3A" Margin="0,0,8,6"/>
            <Button x:Name="BtnAuthPackage" Content="Password hash: build DSRM package" Background="#C47B00" Margin="0,0,8,6"/>
            <Button x:Name="BtnFreezeInbound" Content="Freeze inbound repl" Background="#3D5A73" Margin="0,0,8,6"/>
            <Button x:Name="BtnPushOutbound" Content="Push outbound repl" Background="#0078D4" Margin="0,0,8,6"/>
            <Button x:Name="BtnUnfreezeInbound" Content="Unfreeze inbound" Background="#5B6B7C" Margin="0,0,8,6"/>
            <Button x:Name="BtnReapplyProd" Content="Re-apply kept production attributes" Background="#009688" Margin="0,0,0,6"/>
          </WrapPanel>
          <GridSplitter Grid.Row="4" Height="6" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>
          <TextBox x:Name="TxtAuthRestore" Grid.Row="5" IsReadOnly="True" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12.5"
                   Background="#0E1724" Foreground="#D5E4F5" BorderBrush="#152238" TextWrapping="Wrap" MinHeight="72"
                   Text="Password hashes (unicodePwd) are never returned by LDAP. To restore the lag hash, freeze inbound replication, reboot the lag DC into DSRM, run the generated ntdsutil package, reboot normally, then push outbound replication."/>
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
            <TextBlock Style="{StaticResource SectionTitle}" Text="DSRM command reference. LDAP attribute restore is on the Restore tab. Authoritative restore reverts the whole object, including the password hash."/>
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
    <Border Grid.Row="4" Background="#152238" Padding="12,6">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*" MinWidth="120"/>
          <ColumnDefinition Width="*" MaxWidth="280" MinWidth="80"/>
        </Grid.ColumnDefinitions>
        <TextBlock x:Name="LblStatus" Text="Ready - discover domain controllers, pick a lag DC and a production DC, then queue accounts." Foreground="White" VerticalAlignment="Center" FontSize="12" TextWrapping="Wrap" Margin="0,0,12,0"/>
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
    'KpiHost','KpiTotal','KpiCandidates','KpiReview','KpiUnchanged','KpiGmsa','KpiFailed',
    'CmbStatusFilter','TxtGridFilter','DgResults','TxtInspector',
    'BtnCopyDn','BtnCopyRestore','BtnOpenRestore','BtnExportCsv','BtnExportHtml',
    'BtnLoadAttrs','CmbRestoreAccount','LblRestoreSummary',
    'BtnSelDiffer','BtnSelLdap','BtnSelSecret','BtnSelNone','DgRestoreAttrs',
    'BtnRestoreLdap','BtnAuthPackage','BtnFreezeInbound','BtnPushOutbound',
    'BtnUnfreezeInbound','BtnReapplyProd','TxtAuthRestore',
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
            'RODC - do not use as the lag/source DC for password recovery.'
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
$script:Ui['DgResults'].Add_MouseDoubleClick({
    if ($null -ne (Get-SelectedResult)) { Invoke-OpenRestoreFromResults }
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
    if ($resultsMenu.Items.Count -ge 4) {
        $resultsMenu.Items[3].Add_Click({ Invoke-OpenRestoreFromResults })
    }
}
$script:Ui['CmbRestoreAccount'].Add_KeyDown({
    param($s, $e)
    if ($e.Key -eq [System.Windows.Input.Key]::Enter) { Invoke-LoadAttributeComparison }
})
$script:Ui['BtnExportCsv'].Add_Click({ Invoke-ExportCsv })
$script:Ui['BtnExportHtml'].Add_Click({ Invoke-ExportHtml })
$script:Ui['BtnOpenRestore'].Add_Click({ Invoke-OpenRestoreFromResults })

# --- Restore
$script:Ui['BtnLoadAttrs'].Add_Click({ Invoke-LoadAttributeComparison })
$script:Ui['BtnSelDiffer'].Add_Click({ Invoke-SelectDifferingAttributes })
$script:Ui['BtnSelLdap'].Add_Click({ Invoke-SelectDifferingAttributes -LdapOnly })
$script:Ui['BtnSelSecret'].Add_Click({ Invoke-SelectDifferingAttributes -SecretsOnly })
$script:Ui['BtnSelNone'].Add_Click({ Invoke-SelectDifferingAttributes -None })
$script:Ui['BtnRestoreLdap'].Add_Click({ Invoke-RestoreLdapAttributes })
$script:Ui['BtnAuthPackage'].Add_Click({ Invoke-BuildAuthRestorePackage })
$script:Ui['BtnFreezeInbound'].Add_Click({ Invoke-FreezeLagInbound })
$script:Ui['BtnPushOutbound'].Add_Click({ Invoke-PushLagOutbound })
$script:Ui['BtnUnfreezeInbound'].Add_Click({ Invoke-UnfreezeLagInbound })
$script:Ui['BtnReapplyProd'].Add_Click({ Invoke-ReapplyKeptProductionAttributes })
$script:Ui['DgRestoreAttrs'].Add_LoadingRow({
    param($sender, $e)
    try {
        $item = $e.Row.Item
        if ($null -eq $item) { return }
        $prop = $item.PSObject.Properties['State']
        if ($null -eq $prop) { return }
        switch ([string]$prop.Value) {
            'Differs'        { $e.Row.Background = $script:BrushReview }
            'Secret differs' { $e.Row.Background = $script:BrushCandidate }
            'Restore failed' { $e.Row.Background = $script:BrushFailed }
            'Restored'       { $e.Row.Background = $script:BrushCandidate }
        }
    } catch { }
})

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
        $script:Ui['LblOperator'].Text = "$(whoami)  *  v$script:AppVersion"
        Write-StudioLog "$script:AppName v$script:AppVersion started" 'INFO'
        Write-StudioLog "Operator: $(whoami)   Host: $env:COMPUTERNAME   PowerShell: $($PSVersionTable.PSVersion)" 'INFO'
        Write-StudioLog 'LDAP restore copies readable attributes. Password hashes use DSRM authoritative restore of the whole object.' 'INFO'
        Write-StudioLog '1) Discover DCs  2) Pick lag + production  3) Queue accounts  4) Assess  5) Restore attributes / password hash' 'INFO'
        Refresh-Playbook
        Set-StatusBar -Text 'Ready - discover domain controllers, pick a lag DC and a production DC, then queue accounts.'
        Apply-StudioWindowBounds
        Update-StudioLayout
    } catch {
        Write-StudioLog "Startup: $($_.Exception.Message)" 'ERROR'
    }
})

$script:Window.Add_SizeChanged({
    try { Update-StudioLayout } catch { }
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
    Apply-StudioWindowBounds
    [void]$script:Window.ShowDialog()
} catch {
    Show-FatalStartupError "The window closed unexpectedly:`n$($_.Exception.Message)"
    exit 1
}

<#
.SYNOPSIS
    AD Password Recovery Studio - lag-DC attribute restore and password-hash recovery.

.DESCRIPTION
    Modern WPF console for lag-DC disaster recovery. Discover domain controllers,
    pick the lag (source) DC and the production DC, search or import accounts,
    compare every replicated attribute (including unicodePwd metadata), copy
    LDAP-readable attributes onto production, and generate a DSRM ntdsutil
    package that authoritatively restores the object including the password hash.

    LDAP-readable attributes can be copied from the lag DC onto production.
    Password hashes cannot be read via LDAP; unicodePwd is restored with
    ntdsutil authoritative restore in DSRM, then outbound replication.

.NOTES
    Version     : 1.1.4
    Requires    : PowerShell 5.1+ on Windows, RSAT ActiveDirectory module
    Compatible  : Windows PowerShell 5.1 and PowerShell 7+ (Windows)
    Engine      : Same assessment rules as Invoke-ADPasswordRecoveryAssessment.ps1
                  (unicodePwd version + originating change time, GUID lookup,
                   MSA/gMSA support, inbound-replication freeze warning).

.EXAMPLE
    .\AD-PasswordRecoveryStudio.ps1
#>

