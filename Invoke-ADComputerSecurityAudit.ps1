#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only security investigation of a single Active Directory computer account.

.DESCRIPTION
    Invoke-ADComputerSecurityAudit.ps1 collects and evaluates security-relevant information
    about one computer account and produces an HTML report, CSV files and a JSON export.

    Assessed areas:
      - Computer account configuration   (status, UAC flags, risky attributes, OS support, LAPS)
      - Direct group memberships         (explicit memberOf + primary group)
      - Nested group memberships         (full recursive path to every group)
      - Privileged memberships           (Domain/Enterprise/Schema Admins, DnsAdmins, operators, ...)
      - Active Directory ACLs            (who controls the computer + what the computer controls)
      - Kerberos delegation              (unconstrained, constrained, protocol transition, RBCD in/out)
      - gMSA / MSA permissions           (password retrieval rights, linked service accounts)
      - Password security                (age, PASSWD_NOTREQD, pre-Windows 2000 indicators, flags)
      - Kerberos encryption              (msDS-SupportedEncryptionTypes, DES / RC4)
      - Domain trusts                    (SID filtering, TGT delegation, selective auth, RC4)
      - Machine account quota            (ms-DS-MachineAccountQuota, creator SID, SeMachineAccountPrivilege)
      - Local group membership           (optional, on servers given in -TargetServers)
      - Certificate templates            (optional, enrollment/control rights, ESC1/2/3/4/9/15 indicators)
      - Authentication activity          (optional, DC Security log 4624/4625/4768/4769/4770/4771/4776)
      - Directory modifications          (replication metadata always; optional 4741/4742/4743/5136/... events)

    The script NEVER modifies Active Directory or any target server.

    If ADWS (the ActiveDirectory module) rejects this logon, the script binds over LDAP/ADSI
    with the current Windows session and still audits the computer object, its OU ACL, and
    Kerberos delegation on that object.

.PARAMETER ComputerName
    Computer to investigate (NAME, NAME$, FQDN or DOMAIN\NAME). Not required with -SelfTest
    or when the GUI is shown (default when this parameter is omitted).

.PARAMETER Gui
    Show the WinForms queue (one or many computers). This is the default when
    -ComputerName is omitted. The window stays in one script; each queued name is
    assessed by a child Windows PowerShell process of this same file.

.PARAMETER SkipStaRelaunch
    Internal. The GUI already relaunched this file in an STA apartment.

.PARAMETER SelfTest
    Parse and run local helper checks, then exit (no directory query).

.PARAMETER Server
    Domain controller to query (FQDN preferred, for example AZOMIVP2202.OMI.COM).
    When omitted, LOGONSERVER / the current domain is used. Never uses only the first
    character of a DC host name.

.PARAMETER Credential
    Alternate credential for AD, WinRM and event log queries.

.PARAMETER TargetServers
    Servers whose local groups (default: Administrators) are checked for the computer account
    or any of its groups.

.PARAMETER LocalGroups
    Local groups to inspect on -TargetServers. Default: Administrators.

.PARAMETER IncludeCertificateTemplates
    Evaluate AD CS certificate template ACLs and ESC indicators.

.PARAMETER IncludeAuthenticationEvents
    Query the Security log of every DC for authentication events of the account.

.PARAMETER IncludeDirectoryChangeEvents
    Query the Security log of every DC for directory change events affecting the account.

.PARAMETER EventDays
    Look-back window for event queries. Default: 7.

.PARAMETER MaxEventsPerDC
    Maximum events returned per DC and per query. Default: 5000.

.PARAMETER DeepAclScan
    Add domain-wide GPO / MSA / DC / privileged-group ACL and outbound RBCD searches (slow).

.PARAMETER FullAudit
    Also load the full schema GUID map, scan domain-root and AdminSDHolder ACLs, gMSA
    password rights, trusts, machine-quota fan-out, and replication metadata. Off by
    default so a normal run stays on the computer object, its OU, memberships, and
    Kerberos delegation.

.PARAMETER MaxParallel
    GUI only: how many computer audits to run at once. Default: 4. Range 1-8.

.PARAMETER PasswordAgeThresholdDays
    Machine password age considered stale. Default: 60 (machines rotate every 30 days by default).

.PARAMETER StaleLogonThresholdDays
    lastLogonTimestamp age considered stale. Default: 90.

.PARAMETER OutputPath
    Output folder. Default: Desktop\ADComputerAudit_<name>_<timestamp>

.PARAMETER AuditLogPath
    Internal. GUI child processes write progress here so the window can tail it.

.EXAMPLE
    .\Invoke-ADComputerSecurityAudit.ps1

.EXAMPLE
    .\Invoke-ADComputerSecurityAudit.ps1 -ComputerName SRV-APP01

.EXAMPLE
    .\Invoke-ADComputerSecurityAudit.ps1 -ComputerName MDDFHFM002VPM19 -Server AZOMIVP2202.OMI.COM

.EXAMPLE
    .\Invoke-ADComputerSecurityAudit.ps1 -ComputerName SRV-APP01 -TargetServers FS01,SQL01 `
        -IncludeCertificateTemplates -IncludeAuthenticationEvents -IncludeDirectoryChangeEvents -EventDays 14

.NOTES
    Requirements
      - Windows PowerShell 5.1
      - RSAT ActiveDirectory module when ADWS is available; LDAP/ADSI is used when it is not
      - Read access to AD (any authenticated user is enough for most checks)
      - Event checks: membership of "Event Log Readers" (or admin) on DCs + RPC access to the event log
      - Event checks need the matching audit policies (Kerberos Authentication Service, Kerberos
        Service Ticket Operations, Credential Validation, Logon, Directory Service Changes + SACLs,
        Computer Account Management, Security Group Management)
      - Local group checks: WinRM or RPC/ADSI access and local admin on the target servers

    Results are candidate findings for investigation; always validate before acting.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$ComputerName,

    [switch]$Gui,

    [switch]$SkipStaRelaunch,

    [switch]$SelfTest,

    [string]$Server,

    [System.Management.Automation.PSCredential]$Credential,

    [string[]]$TargetServers,

    [string[]]$LocalGroups = @('Administrators'),

    [switch]$IncludeCertificateTemplates,

    [switch]$IncludeAuthenticationEvents,

    [switch]$IncludeDirectoryChangeEvents,

    [ValidateRange(1, 365)]
    [int]$EventDays = 7,

    [ValidateRange(1, 100000)]
    [int]$MaxEventsPerDC = 5000,

    [switch]$DeepAclScan,

    [switch]$FullAudit,

    [ValidateRange(1, 8)]
    [int]$MaxParallel = 4,

    [ValidateRange(1, 3650)]
    [int]$PasswordAgeThresholdDays = 60,

    [ValidateRange(1, 3650)]
    [int]$StaleLogonThresholdDays = 90,

    [string]$OutputPath,

    [string]$AuditLogPath
)

$ErrorActionPreference = 'Stop'
$script:HasAdModule = $false
$script:Ldap = $null
$script:FileLog = [string]$env:ADCOMP_AUDIT_LOG
if ([string]::IsNullOrWhiteSpace($script:FileLog) -and $AuditLogPath) { $script:FileLog = [string]$AuditLogPath }
$script:AuditComputer = ''
$script:GuiVersion = '1.7'
try {
    Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false
    $script:HasAdModule = $true
}
catch {
    Write-Warning "ActiveDirectory module not loaded ($($_.Exception.Message)). LDAP/ADSI will be used."
}
try { Add-Type -AssemblyName System.DirectoryServices } catch { }

#region ---------------------------------------------------------------- Constants

$SevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }

$R_CreateChild    = 0x1
$R_Self           = 0x8
$R_ReadProperty   = 0x10
$R_WriteProperty  = 0x20
$R_ExtendedRight  = 0x100
$R_Delete         = 0x10000
$R_WriteDacl      = 0x40000
$R_WriteOwner     = 0x80000
$R_GenericWrite   = 0x20028
$R_GenericAll     = 0xF01FF

$GUID_GetChanges     = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
$GUID_GetChangesAll  = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
$GUID_Enroll         = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
$GUID_AutoEnroll     = 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$EmptyGuid           = '00000000-0000-0000-0000-000000000000'

$UacFlags = [ordered]@{
    SCRIPT                         = 0x1
    ACCOUNTDISABLE                 = 0x2
    HOMEDIR_REQUIRED               = 0x8
    LOCKOUT                        = 0x10
    PASSWD_NOTREQD                 = 0x20
    PASSWD_CANT_CHANGE             = 0x40
    ENCRYPTED_TEXT_PWD_ALLOWED     = 0x80
    TEMP_DUPLICATE_ACCOUNT         = 0x100
    NORMAL_ACCOUNT                 = 0x200
    INTERDOMAIN_TRUST_ACCOUNT      = 0x800
    WORKSTATION_TRUST_ACCOUNT      = 0x1000
    SERVER_TRUST_ACCOUNT           = 0x2000
    DONT_EXPIRE_PASSWORD           = 0x10000
    MNS_LOGON_ACCOUNT              = 0x20000
    SMARTCARD_REQUIRED             = 0x40000
    TRUSTED_FOR_DELEGATION         = 0x80000
    NOT_DELEGATED                  = 0x100000
    USE_DES_KEY_ONLY               = 0x200000
    DONT_REQ_PREAUTH               = 0x400000
    PASSWORD_EXPIRED               = 0x800000
    TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
    PARTIAL_SECRETS_ACCOUNT        = 0x4000000
}

$EncTypeFlags = [ordered]@{
    'DES-CBC-CRC'                 = 0x1
    'DES-CBC-MD5'                 = 0x2
    'RC4-HMAC'                    = 0x4
    'AES128-CTS-HMAC-SHA1-96'     = 0x8
    'AES256-CTS-HMAC-SHA1-96'     = 0x10
    'AES256-CTS-HMAC-SHA1-96-SK'  = 0x20
    'FAST-supported'              = 0x10000
    'Compound-identity-supported' = 0x20000
    'Claims-supported'            = 0x40000
    'Resource-SID-compression-disabled' = 0x80000
}

$SensitiveWrite = @{
    'msDS-AllowedToActOnBehalfOfOtherIdentity' = 'High'
    'msDS-KeyCredentialLink'                   = 'High'
    'msDS-AllowedToDelegateTo'                 = 'High'
    'userAccountControl'                       = 'High'
    'altSecurityIdentities'                    = 'High'
    'primaryGroupID'                           = 'High'
    'sIDHistory'                               = 'Critical'
    'member'                                   = 'High'
    'gPLink'                                   = 'High'
    'gPCFileSysPath'                           = 'High'
    'msDS-GroupMSAMembership'                  = 'High'
    'msDS-ManagedAccountPrecededByLink'        = 'High'
    'msDS-DelegatedMSAState'                   = 'High'
    'Account Restrictions'                     = 'High'
    'servicePrincipalName'                     = 'Medium'
    'dNSHostName'                              = 'Medium'
    'sAMAccountName'                           = 'Medium'
    'userPrincipalName'                        = 'Medium'
    'DNS Host Name Attributes'                 = 'Medium'
    'Public Information'                       = 'Medium'
    'msPKI-Certificate-Name-Flag'              = 'High'
    'msPKI-Enrollment-Flag'                    = 'High'
    'msPKI-RA-Signature'                       = 'High'
    'pKIExtendedKeyUsage'                      = 'High'
    'msPKI-Certificate-Application-Policy'     = 'High'
}

$SensitiveExtended = @{
    'Reset Password'                                 = 'High'
    'Replicating Directory Changes'                  = 'Medium'
    'Replicating Directory Changes All'              = 'High'
    'Replicating Directory Changes In Filtered Set'  = 'Medium'
    'Migrate SID History'                            = 'High'
    'Allowed to Authenticate'                        = 'Low'
}

$LapsAttributes = @('ms-Mcs-AdmPwd', 'msLAPS-Password', 'msLAPS-EncryptedPassword', 'msLAPS-EncryptedDSRMPassword')

$CreateChildClasses = @('All', 'computer', 'user', 'group', 'groupPolicyContainer',
    'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount')

$BroadSids = @{
    'S-1-1-0'      = 'Everyone'
    'S-1-5-11'     = 'Authenticated Users'
    'S-1-5-15'     = 'This Organization'
    'S-1-5-32-545' = 'BUILTIN\Users'
}

$SensitiveReplAttributes = @('msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-KeyCredentialLink', 'servicePrincipalName',
    'userAccountControl', 'nTSecurityDescriptor', 'msDS-AllowedToDelegateTo', 'dNSHostName', 'primaryGroupID',
    'sIDHistory', 'unicodePwd', 'sAMAccountName', 'altSecurityIdentities', 'msDS-SupportedEncryptionTypes',
    'userCertificate', 'managedBy')

$EventNames = @{
    4624 = 'Logon success'; 4625 = 'Logon failure'; 4768 = 'Kerberos TGT request'; 4769 = 'Kerberos service ticket request'
    4770 = 'Kerberos ticket renewed'; 4771 = 'Kerberos pre-authentication failed'; 4776 = 'NTLM credential validation'
    4741 = 'Computer account created'; 4742 = 'Computer account changed'; 4743 = 'Computer account deleted'
    5136 = 'Directory object modified'; 5137 = 'Directory object created'; 5139 = 'Directory object moved'; 5141 = 'Directory object deleted'
    4728 = 'Added to global group'; 4729 = 'Removed from global group'; 4732 = 'Added to local group'
    4733 = 'Removed from local group'; 4756 = 'Added to universal group'; 4757 = 'Removed from universal group'
}

#endregion

#region ---------------------------------------------------------------- Helpers

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Data = [ordered]@{}
$script:SidCache = @{}
$script:SchemaMap = @{}
$script:RightsMap = @{}

function Write-FileLog {
    param([string]$Text)
    $p = [string]$script:FileLog
    if ([string]::IsNullOrWhiteSpace($p) -or $null -eq $Text) { return }
    try { [System.IO.File]::AppendAllText($p, $Text + [Environment]::NewLine) } catch { }
}
function Write-Section {
    param([string]$Text)
    $line = "[*] {0}" -f $Text
    Write-Host $line -ForegroundColor Cyan
    Write-FileLog $line
}

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$Detail = '',
        [string]$Recommendation = ''
    )
    $script:Findings.Add([pscustomobject]@{
            Computer       = [string]$script:AuditComputer
            Severity       = $Severity
            Category       = $Category
            Title          = $Title
            Detail         = $Detail
            Recommendation = $Recommendation
        })
}

function Invoke-AuditSection {
    param([string]$Name, [scriptblock]$Body)
    Write-Section $Name
    try {
        & $Body
    }
    catch {
        Write-Warning ("{0}: {1}" -f $Name, $_.Exception.Message)
        Add-Finding -Category $Name -Severity 'Info' -Title 'Section incomplete' -Detail $_.Exception.Message `
            -Recommendation 'Check permissions, connectivity and prerequisites, then re-run.'
    }
}

function Get-MaxSeverity {
    param([string]$A, [string]$B)
    if ($SevRank[$A] -le $SevRank[$B]) { return $A }
    return $B
}

function Test-Flag {
    param([long]$Value, [long]$Flag)
    return (($Value -band $Flag) -eq $Flag)
}

function ConvertFrom-FileTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    try {
        if ($Value.PSObject.Properties['HighPart'] -and $Value.PSObject.Properties['LowPart']) {
            $Value = ([int64][int]$Value.HighPart -shl 32) -bor [uint32][int]$Value.LowPart
        }
    } catch { }
    try { $v = [long]$Value } catch { return $null }
    if ($v -le 0 -or $v -eq [long]::MaxValue) { return $null }
    try { return [DateTime]::FromFileTimeUtc($v).ToLocalTime() } catch { return $null }
}

function Get-FirstTextValue {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($v in $Value) {
            $s = Get-FirstTextValue $v
            if (-not [string]::IsNullOrWhiteSpace($s)) { return $s }
        }
        return ''
    }
    return [string]$Value
}
function ConvertTo-ByteArray {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [byte[]]) { return $Value }
    if ($Value -is [string]) { return $null }
    if ($Value.PSObject.Properties['Value'] -and $null -ne $Value.Value -and -not [object]::ReferenceEquals($Value, $Value.Value)) {
        $inner = ConvertTo-ByteArray $Value.Value
        if ($inner) { return $inner }
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $tmp = New-Object 'System.Collections.Generic.List[byte]'
        foreach ($item in $Value) {
            if ($item -is [byte[]]) { return $item }
            try { $tmp.Add([byte]$item) } catch { return $null }
        }
        if ($tmp.Count -eq 0) { return $null }
        return [byte[]]$tmp.ToArray()
    }
    try { return [byte[]]$Value } catch { return $null }
}
function Get-SidString {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Security.Principal.SecurityIdentifier]) { return $Value.Value }
    if ($Value -is [string] -and $Value -match '^S-\d(-\d+)+$') { return $Value }
    $bytes = ConvertTo-ByteArray $Value
    if ($bytes -and $bytes.Length -ge 8) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value } catch { }
    }
    $s = [string]$Value
    if ($s -match '^S-\d(-\d+)+$') { return $s }
    return $null
}

function Resolve-Sid {
    param([string]$Sid)
    if ([string]::IsNullOrEmpty($Sid)) { return $Sid }
    if ($script:SidCache.ContainsKey($Sid)) { return $script:SidCache[$Sid] }
    $name = $null
    try {
        $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
    }
    catch { }
    if (-not $name) {
        try {
            $o = $null
            if ($script:Ldap) {
                try { $g = Get-LdapGroup $Sid; if ($g) { $name = $g.SamAccountName; if (-not $name) { $name = $g.Name } } } catch { }
            }
            if (-not $name -and -not $script:Ldap) {
                $o = Get-ADObject -LDAPFilter "(objectSid=$Sid)" -Properties sAMAccountName @AD | Select-Object -First 1
            }
            if ($o) {
                if ($o.sAMAccountName) { $name = $o.sAMAccountName } else { $name = $o.Name }
            }
        }
        catch { }
    }
    if (-not $name) { $name = $Sid }
    $script:SidCache[$Sid] = $name
    return $name
}

function ConvertTo-LdapFilterValue {
    param([string]$Value)
    return ($Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29')
}

function Get-RdnValue {
    param([string]$DistinguishedName)
    if ($DistinguishedName -match '^[A-Za-z]+=((?:\\,|[^,])+)') { return ($Matches[1] -replace '\\,', ',') }
    return $DistinguishedName
}

function ConvertTo-ADSecurity {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.DirectoryServices.ActiveDirectorySecurity]) { return $Value }
    $bytes = ConvertTo-ByteArray $Value
    if ($bytes -and $bytes.Length -ge 20) {
        try {
            $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $sd.SetSecurityDescriptorBinaryForm($bytes)
            return $sd
        }
        catch { }
    }
    if (($Value -is [System.Collections.IEnumerable]) -and -not ($Value -is [string]) -and -not ($Value -is [byte[]])) {
        foreach ($item in $Value) {
            $sd = ConvertTo-ADSecurity $item
            if ($sd) { return $sd }
        }
    }
    return $null
}

function New-LdapEntry {
    param([string]$Path)
    $e = New-Object System.DirectoryServices.DirectoryEntry($Path)
    [void]$e.NativeObject
    return $e
}
function Search-Ldap {
    param([string]$Base, [string]$Filter, [string[]]$Properties, [int]$Limit = 0, [string]$Scope = 'Subtree')
    if (-not $script:Ldap) { throw 'LDAP session is not connected.' }
    if ([string]::IsNullOrWhiteSpace($Base)) { $Base = $script:Ldap.RootDn }
    $root = New-Object System.DirectoryServices.DirectoryEntry($script:Ldap.Prefix + $Base)
    $ds = New-Object System.DirectoryServices.DirectorySearcher($root, $Filter)
    $ds.PageSize = 200
    if ($Scope -ieq 'Base') { $ds.SearchScope = [System.DirectoryServices.SearchScope]::Base }
    else { $ds.SearchScope = [System.DirectoryServices.SearchScope]::Subtree }
    if ($Limit -gt 0) { $ds.SizeLimit = $Limit }
    foreach ($p in @($Properties)) { if ($p) { [void]$ds.PropertiesToLoad.Add($p) } }
    $needSd = $false
    foreach ($p in @($Properties)) { if ($p -and ($p -ieq 'nTSecurityDescriptor')) { $needSd = $true } }
    if ($needSd) {
        $ds.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor [System.DirectoryServices.SecurityMasks]::Owner -bor [System.DirectoryServices.SecurityMasks]::Group
    }
    $col = $null
    $out = New-Object System.Collections.Generic.List[object]
    try {
        $col = $ds.FindAll()
        foreach ($item in $col) {
            $h = @{}
            foreach ($name in $item.Properties.PropertyNames) {
                $c = $item.Properties[$name]
                if ($null -eq $c -or $c.Count -eq 0) { continue }
                if ($c.Count -eq 1) { $h[[string]$name] = $c[0] }
                else {
                    $arr = New-Object object[] $c.Count
                    $c.CopyTo($arr, 0)
                    $h[[string]$name] = $arr
                }
            }
            $out.Add($h)
        }
    }
    finally {
        try { if ($col) { $col.Dispose() } } catch { }
        try { $root.Dispose() } catch { }
        try { $ds.Dispose() } catch { }
    }
    if ($out.Count -eq 0) { return [object[]]@() }
    return $out.ToArray()
}
function Get-ObjectClassName {
    param($Value)
    $list = @(Get-LdapValueList $Value)
    if ($list.Count -eq 0) { return '' }
    return [string]$list[$list.Count - 1]
}
function Get-DirectoryProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object -or -not $Name) { return $null }
    if ($Object -is [hashtable] -or $Object -is [System.Collections.IDictionary]) {
        return Get-LdapHash $Object $Name
    }
    try {
        $p = $Object.PSObject.Properties[$Name]
        if ($p) { return $p.Value }
    } catch { }
    try { return $Object.$Name } catch { return $null }
}
function ConvertTo-AuditDirectoryObject {
    param($Row)
    if ($null -eq $Row) { return $null }
    $dn = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'distinguishedName'))
    if (-not $dn) { $dn = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'DistinguishedName')) }
    $name = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'name'))
    if (-not $name) { $name = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'Name')) }
    $disp = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'displayName'))
    if (-not $name) { $name = $disp }
    return [pscustomobject]@{
        DistinguishedName = $dn
        Name              = $name
        displayName       = $disp
        ObjectClass       = (Get-ObjectClassName (Get-DirectoryProperty $Row 'objectClass'))
        adminCount        = (Get-DirectoryProperty $Row 'adminCount')
        dNSHostName       = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'dNSHostName'))
        sAMAccountName    = [string](Get-FirstTextValue (Get-DirectoryProperty $Row 'sAMAccountName'))
        userAccountControl = (Get-DirectoryProperty $Row 'userAccountControl')
        nTSecurityDescriptor = (Get-DirectoryProperty $Row 'nTSecurityDescriptor')
        'msDS-AllowedToActOnBehalfOfOtherIdentity' = (Get-DirectoryProperty $Row 'msDS-AllowedToActOnBehalfOfOtherIdentity')
        'msDS-AllowedToDelegateTo' = (Get-DirectoryProperty $Row 'msDS-AllowedToDelegateTo')
    }
}
function Search-AuditDirectoryInto {
    param([string]$Base, [string]$LdapFilter, [string[]]$Properties, $Target, [int]$Limit = 0, [string]$Scope = 'Subtree')
    if ($null -eq $Target) { return }
    $props = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($Properties)) { if ($p) { $props.Add($p) } }
    foreach ($need in @('distinguishedName', 'name', 'objectClass')) {
        $found = $false
        foreach ($p in $props) { if ($p -ieq $need) { $found = $true; break } }
        if (-not $found) { $props.Add($need) }
    }
    $propArr = $props.ToArray()
    $rows = @()
    if ($script:Ldap) {
        $rows = @(Search-Ldap $Base $LdapFilter $propArr $Limit $Scope)
    }
    else {
        $p = @{ LDAPFilter = $LdapFilter; Properties = $propArr; ErrorAction = 'Stop'; ResultPageSize = 200 }
        if ($Base) { $p['SearchBase'] = $Base }
        $rows = @(Get-ADObject @p @AD)
    }
    foreach ($r in $rows) {
        $o = ConvertTo-AuditDirectoryObject $r
        if ($o -and $o.DistinguishedName) { [void]$Target.Add($o) }
    }
}
function Get-LdapHash {
    param($Hash, [string]$Name)
    if ($null -eq $Hash) { return $null }
    if ($Hash.ContainsKey($Name)) { return $Hash[$Name] }
    foreach ($k in @($Hash.Keys)) {
        if ([string]$k -ieq $Name) { return $Hash[$k] }
    }
    return $null
}
function Get-LdapValueList {
    param($Value)
    $list = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Value) { return @() }
    if ($Value -is [string] -or $Value -is [byte[]] -or $Value -is [datetime]) {
        $list.Add($Value)
        return $list.ToArray()
    }
    if (($Value -is [System.Collections.IEnumerable]) -and -not ($Value -is [string])) {
        foreach ($item in $Value) {
            if ($null -ne $item) { $list.Add($item) }
        }
        return $list.ToArray()
    }
    $list.Add($Value)
    return $list.ToArray()
}
function Get-LdapGroup {
    param([string]$Identity)
    $de = $null
    try {
        if ($Identity -match '^S-\d-') {
            $de = New-LdapEntry ($script:Ldap.Prefix + '<SID=' + $Identity + '>')
        }
        elseif ($Identity -match '^[A-Za-z]{1,4}=.+,') {
            $de = New-LdapEntry ($script:Ldap.Prefix + $Identity)
        }
        else {
            $esc = ($Identity -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29')
            $rows = @(Search-Ldap $script:Ldap.RootDn "(&(objectClass=group)(|(sAMAccountName=$esc)(cn=$esc)))" @('name','sAMAccountName','objectSid','distinguishedName','memberOf','adminCount','groupType') 3)
            if ($rows.Count -eq 0) { throw "Group not found: $Identity" }
            $h = $rows[0]
            $sid = Get-SidString (Get-LdapHash $h 'objectSid')
            return [pscustomobject]@{
                Name = [string](Get-LdapHash $h 'name')
                SamAccountName = [string](Get-LdapHash $h 'sAMAccountName')
                SID = (New-Object System.Security.Principal.SecurityIdentifier $sid)
                DistinguishedName = [string](Get-LdapHash $h 'distinguishedName')
                memberOf = @(Get-LdapValueList (Get-LdapHash $h 'memberOf'))
                adminCount = (Get-LdapHash $h 'adminCount')
                GroupScope = 'Unknown'
                GroupCategory = 'Security'
            }
        }
        $sid = Get-SidString $de.Properties['objectSid'].Value
        if (-not $sid) { try { $sid = Get-SidString $de.Properties['objectSid'][0] } catch { } }
        $mo = @()
        try { $mo = @(Get-LdapValueList $de.Properties['memberOf'].Value) } catch { }
        $ac = $null
        try { $ac = $de.Properties['adminCount'][0] } catch { }
        return [pscustomobject]@{
            Name = [string]$de.Properties['name'][0]
            SamAccountName = [string]$de.Properties['sAMAccountName'][0]
            SID = (New-Object System.Security.Principal.SecurityIdentifier $sid)
            DistinguishedName = [string]$de.Properties['distinguishedName'][0]
            memberOf = $mo
            adminCount = $ac
            GroupScope = 'Unknown'
            GroupCategory = 'Security'
        }
    }
    finally { try { if ($de) { $de.Dispose() } } catch { } }
}
function Get-AuditGroup {
    param([string]$Identity, [string[]]$Properties = @())
    if ($script:Ldap) { return (Get-LdapGroup $Identity) }
    $p = @{ Identity = $Identity; ErrorAction = 'Stop' }
    if ($Properties.Count) { $p['Properties'] = $Properties }
    return (Get-ADGroup @p @AD)
}
function Get-AuditAdObject {
    param([string]$Identity, [string[]]$Properties = @('nTSecurityDescriptor','distinguishedName','name','objectClass'))
    if ($script:Ldap) {
        $rows = @(Search-Ldap $Identity '(objectClass=*)' $Properties 1 'Base')
        if ($rows.Count -eq 0) { throw "LDAP object not found: $Identity" }
        $h = $rows[0]
        $o = [ordered]@{
            DistinguishedName = [string](Get-LdapHash $h 'distinguishedName')
            Name = [string](Get-LdapHash $h 'name')
            ObjectClass = (Get-LdapHash $h 'objectClass')
            nTSecurityDescriptor = (ConvertTo-ADSecurity (Get-LdapHash $h 'nTSecurityDescriptor'))
        }
        foreach ($p in $Properties) {
            if (-not $p -or $o.Contains($p)) { continue }
            $o[$p] = Get-LdapHash $h $p
        }
        return [pscustomobject]$o
    }
    return (Get-ADObject -Identity $Identity -Properties $Properties -ErrorAction Stop @AD)
}
function Resolve-AuditServer {
    param([string]$Specified)
    $specified = [string]$Specified
    if ($specified) { return $specified.Trim().TrimStart('\') }
    $candidates = New-Object System.Collections.Generic.List[string]
    $ls = ([string]$env:LOGONSERVER).TrimStart('\')
    $dns = [string]$env:USERDNSDOMAIN
    if ($ls) { $candidates.Add($ls) }
    if ($ls -and $dns -and ($ls -notmatch '\.')) { $candidates.Add("$ls.$dns") }
    if ($dns) { $candidates.Add($dns) }
    try {
        $cur = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        if ($cur.PdcRoleOwner -and $cur.PdcRoleOwner.Name) { $candidates.Add([string]$cur.PdcRoleOwner.Name) }
        if ($cur.Name) { $candidates.Add([string]$cur.Name) }
    }
    catch { }
    if ($script:HasAdModule) {
        try {
            $dc = Get-ADDomainController -Discover -ErrorAction Stop
            $n = Get-FirstTextValue $dc.HostName
            if (-not $n) { $n = Get-FirstTextValue $dc.Name }
            if ($n) { $candidates.Add($n) }
        }
        catch { }
    }
    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c)) { return $c }
    }
    return ''
}
function Connect-LdapAudit {
    param([string]$ServerHint)
    $hosts = New-Object System.Collections.Generic.List[string]
    if ($ServerHint) { $hosts.Add($ServerHint) }
    $ls = ([string]$env:LOGONSERVER).TrimStart('\')
    $dns = [string]$env:USERDNSDOMAIN
    if ($ls) { $hosts.Add($ls) }
    if ($ls -and $dns -and ($ls -notmatch '\.')) { $hosts.Add("$ls.$dns") }
    if ($dns) { $hosts.Add($dns) }
    try {
        $cur = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        if ($cur.PdcRoleOwner -and $cur.PdcRoleOwner.Name) { $hosts.Add([string]$cur.PdcRoleOwner.Name) }
        if ($cur.Name) { $hosts.Add([string]$cur.Name) }
    }
    catch { }
    $hosts.Add('')
    $seen = @{}
    foreach ($h in $hosts) {
        $name = [string]$h
        $key = $name.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $rootPath = if ($name) { "LDAP://$name/RootDSE" } else { 'LDAP://RootDSE' }
        Write-Host ("    LDAP $rootPath") -ForegroundColor DarkGray
        try {
            $r = New-LdapEntry $rootPath
            $dn = [string]$r.Properties['defaultNamingContext'][0]
            $dnsHost = ''
            $forestDn = ''
            $config = ''
            $schema = ''
            try { $dnsHost = [string]$r.Properties['dnsHostName'][0] } catch { }
            try { $forestDn = [string]$r.Properties['rootDomainNamingContext'][0] } catch { }
            try { $config = [string]$r.Properties['configurationNamingContext'][0] } catch { }
            try { $schema = [string]$r.Properties['schemaNamingContext'][0] } catch { }
            try { $r.Dispose() } catch { }
            if ([string]::IsNullOrWhiteSpace($dn)) { throw 'RootDSE defaultNamingContext was empty.' }
            $ldapHost = $name
            if ([string]::IsNullOrWhiteSpace($ldapHost)) { $ldapHost = $dnsHost }
            $prefix = "LDAP://$ldapHost/"
            $de = New-LdapEntry ($prefix + $dn)
            $sid = Get-SidString $de.Properties['objectSid'].Value
            if (-not $sid) { $sid = Get-SidString $de.Properties['objectSid'][0] }
            try { $de.Dispose() } catch { }
            if (-not $sid) { throw 'Domain objectSid was not returned over LDAP.' }
            $dnsRoot = (($dn -split ',') | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.'
            $forestDns = $dnsRoot
            if ($forestDn) { $forestDns = (($forestDn -split ',') | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.' }
            $script:Ldap = @{ Server = $ldapHost; Prefix = $prefix; RootDn = $dn }
            $domainObj = [pscustomobject]@{
                DNSRoot = $dnsRoot
                NetBIOSName = [string]$env:USERDOMAIN
                DistinguishedName = $dn
                DomainSID = (New-Object System.Security.Principal.SecurityIdentifier $sid)
                DomainMode = 'Unknown (LDAP)'
                DomainControllersContainer = "OU=Domain Controllers,$dn"
            }
            $forestObj = [pscustomobject]@{
                RootDomain = $forestDns
                Name = $forestDns
                GlobalCatalogs = @($ldapHost)
            }
            $rootDseObj = [pscustomobject]@{
                schemaNamingContext = $schema
                configurationNamingContext = $config
                defaultNamingContext = $dn
            }
            Write-Host ("    LDAP bind succeeded on $ldapHost ($dnsRoot)") -ForegroundColor DarkGray
            Write-FileLog ("    LDAP bind succeeded on {0} ({1})" -f $ldapHost, $dnsRoot)
            return [pscustomobject]@{ Domain = $domainObj; Forest = $forestObj; RootDSE = $rootDseObj; Server = $ldapHost }
        }
        catch {
            Write-Warning ("LDAP $rootPath failed: $($_.Exception.Message)")
        }
    }
    return $null
}
function Get-LdapComputer {
    param([string]$Name)
    $short = $Name.Trim().TrimEnd('$')
    if ($short -match '\\') { $short = $short.Split('\')[-1] }
    if ($short -match '\.' -and $short -notmatch '^S-') { $short = $short.Split('.')[0] }
    $esc = ($short -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29')
    $filter = "(&(objectClass=computer)(|(sAMAccountName=$esc$)(name=$esc)(dNSHostName=$esc)(dNSHostName=$esc*)))"
    $props = @('sAMAccountName','distinguishedName','objectSid','dNSHostName','operatingSystem','operatingSystemVersion','pwdLastSet','lastLogonTimestamp','whenCreated','whenChanged','userAccountControl','primaryGroupID','servicePrincipalName','msDS-AllowedToDelegateTo','msDS-AllowedToActOnBehalfOfOtherIdentity','msDS-SupportedEncryptionTypes','sIDHistory','description','msDS-KeyCredentialLink','cn','name','objectClass','nTSecurityDescriptor','memberOf','adminCount','managedBy','mS-DS-CreatorSID','ms-Mcs-AdmPwdExpirationTime','msLAPS-PasswordExpirationTime','msDS-HostServiceAccount','logonCount','userCertificate','altSecurityIdentities','userPrincipalName','isCriticalSystemObject')
    $rows = @(Search-Ldap $script:Ldap.RootDn $filter $props 5)
    if ($rows.Count -eq 0) { throw "Computer '$Name' not found over LDAP." }
    $h = $rows[0]
    $sid = Get-SidString (Get-LdapHash $h 'objectSid')
    $dn = [string](Get-LdapHash $h 'distinguishedName')
    if (-not $sid -and $dn) {
        $de = $null
        try {
            $de = New-LdapEntry ($script:Ldap.Prefix + $dn)
            $sid = Get-SidString $de.Properties['objectSid'].Value
            if (-not $sid) { $sid = Get-SidString $de.Properties['objectSid'][0] }
        }
        finally { try { if ($de) { $de.Dispose() } } catch { } }
    }
    if (-not $sid) { throw "Computer '$Name' was found but objectSid was empty." }
    $uac = 0
    try { $uac = [int](Get-LdapHash $h 'userAccountControl') } catch { }
    $sd = ConvertTo-ADSecurity (Get-LdapHash $h 'nTSecurityDescriptor')
    $sidObj = New-Object System.Security.Principal.SecurityIdentifier $sid
    return [pscustomobject]@{
        Name = [string](Get-LdapHash $h 'name')
        SamAccountName = [string](Get-LdapHash $h 'sAMAccountName')
        DistinguishedName = $dn
        SID = $sidObj
        Enabled = (($uac -band 0x2) -eq 0)
        dNSHostName = [string](Get-LdapHash $h 'dNSHostName')
        operatingSystem = [string](Get-LdapHash $h 'operatingSystem')
        operatingSystemVersion = [string](Get-LdapHash $h 'operatingSystemVersion')
        whenCreated = (Get-LdapHash $h 'whenCreated')
        whenChanged = (Get-LdapHash $h 'whenChanged')
        pwdLastSet = (Get-LdapHash $h 'pwdLastSet')
        lastLogonTimestamp = (Get-LdapHash $h 'lastLogonTimestamp')
        userAccountControl = $uac
        primaryGroupID = (Get-LdapHash $h 'primaryGroupID')
        servicePrincipalName = @(Get-LdapValueList (Get-LdapHash $h 'servicePrincipalName'))
        'msDS-AllowedToDelegateTo' = @(Get-LdapValueList (Get-LdapHash $h 'msDS-AllowedToDelegateTo'))
        'msDS-AllowedToActOnBehalfOfOtherIdentity' = (Get-LdapHash $h 'msDS-AllowedToActOnBehalfOfOtherIdentity')
        'msDS-SupportedEncryptionTypes' = (Get-LdapHash $h 'msDS-SupportedEncryptionTypes')
        sIDHistory = @(Get-LdapValueList (Get-LdapHash $h 'sIDHistory'))
        adminCount = (Get-LdapHash $h 'adminCount')
        managedBy = (Get-LdapHash $h 'managedBy')
        description = (Get-LdapHash $h 'description')
        'msDS-KeyCredentialLink' = (Get-LdapHash $h 'msDS-KeyCredentialLink')
        'mS-DS-CreatorSID' = (Get-LdapHash $h 'mS-DS-CreatorSID')
        'ms-Mcs-AdmPwdExpirationTime' = (Get-LdapHash $h 'ms-Mcs-AdmPwdExpirationTime')
        'msLAPS-PasswordExpirationTime' = (Get-LdapHash $h 'msLAPS-PasswordExpirationTime')
        'msDS-HostServiceAccount' = (Get-LdapHash $h 'msDS-HostServiceAccount')
        nTSecurityDescriptor = $sd
        logonCount = (Get-LdapHash $h 'logonCount')
        objectSid = $sidObj
        userCertificate = (Get-LdapHash $h 'userCertificate')
        altSecurityIdentities = @(Get-LdapValueList (Get-LdapHash $h 'altSecurityIdentities'))
        userPrincipalName = (Get-LdapHash $h 'userPrincipalName')
        isCriticalSystemObject = (Get-LdapHash $h 'isCriticalSystemObject')
        memberOf = @(Get-LdapValueList (Get-LdapHash $h 'memberOf'))
    }
}

function Get-AceList {
    param($SecurityDescriptor)
    if (-not $SecurityDescriptor) { return @() }
    return @($SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
}

function Get-GuidName {
    param([guid]$Guid, [switch]$PreferRights)
    $g = $Guid.ToString()
    if ($g -eq $EmptyGuid) { return 'All' }
    if ($PreferRights) {
        if ($script:RightsMap.ContainsKey($g)) { return $script:RightsMap[$g] }
        if ($script:SchemaMap.ContainsKey($g)) { return $script:SchemaMap[$g] }
    }
    else {
        if ($script:SchemaMap.ContainsKey($g)) { return $script:SchemaMap[$g] }
        if ($script:RightsMap.ContainsKey($g)) { return $script:RightsMap[$g] }
    }
    return $g
}

function Get-AceRisk {
    <# Returns the security-relevant rights granted by an ACE, or $null. #>
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [string]$Context = 'Generic'
    )
    if ([string]$Rule.AccessControlType -ne 'Allow') { return $null }
    $inheritOnly = (([int]$Rule.PropagationFlags -band 2) -ne 0)
    if ($inheritOnly -and $Context -ne 'Container' -and $Context -ne 'Domain') { return $null }

    $r = [long]$Rule.ActiveDirectoryRights
    $allObj = ($Rule.ObjectType.ToString() -eq $EmptyGuid)
    $attrName = Get-GuidName -Guid $Rule.ObjectType
    $rightName = Get-GuidName -Guid $Rule.ObjectType -PreferRights
    $items = New-Object System.Collections.Generic.List[string]
    $sev = 'Info'

    if (Test-Flag $r $R_GenericAll) {
        $items.Add('GenericAll'); $sev = 'High'
    }
    else {
        $isGenericWrite = (Test-Flag $r $R_GenericWrite) -and $allObj
        if (Test-Flag $r $R_WriteDacl) { $items.Add('WriteDacl'); $sev = Get-MaxSeverity $sev 'High' }
        if (Test-Flag $r $R_WriteOwner) { $items.Add('WriteOwner'); $sev = Get-MaxSeverity $sev 'High' }
        if ($isGenericWrite) { $items.Add('GenericWrite'); $sev = Get-MaxSeverity $sev 'High' }

        if ((Test-Flag $r $R_WriteProperty) -and -not $isGenericWrite) {
            if ($allObj) {
                $items.Add('WriteProperty (all attributes)'); $sev = Get-MaxSeverity $sev 'High'
            }
            elseif ($SensitiveWrite.ContainsKey($attrName)) {
                $s = $SensitiveWrite[$attrName]
                if ($attrName -eq 'member' -and $Context -ne 'PrivilegedGroup') { $s = 'Medium' }
                $items.Add("WriteProperty: $attrName"); $sev = Get-MaxSeverity $sev $s
            }
        }

        if (Test-Flag $r $R_ExtendedRight) {
            if ($allObj) {
                $items.Add('AllExtendedRights'); $sev = Get-MaxSeverity $sev 'High'
            }
            elseif ($SensitiveExtended.ContainsKey($rightName)) {
                $items.Add("ExtendedRight: $rightName"); $sev = Get-MaxSeverity $sev $SensitiveExtended[$rightName]
            }
            elseif ($LapsAttributes -contains $attrName) {
                $items.Add("Read LAPS password ($attrName)"); $sev = Get-MaxSeverity $sev 'High'
            }
        }

        if ((Test-Flag $r $R_ReadProperty) -and -not $allObj -and ($LapsAttributes -contains $attrName)) {
            $items.Add("Read LAPS password ($attrName)"); $sev = Get-MaxSeverity $sev 'High'
        }

        if ((Test-Flag $r $R_Self) -and -not $isGenericWrite) {
            if ($allObj) {
                $s = 'Medium'; if ($Context -eq 'PrivilegedGroup') { $s = 'High' }
                $items.Add('All validated writes'); $sev = Get-MaxSeverity $sev $s
            }
            elseif ($rightName -eq 'Add/Remove self as member') {
                $s = 'Medium'; if ($Context -eq 'PrivilegedGroup') { $s = 'High' }
                $items.Add('Validated write: add/remove self as member'); $sev = Get-MaxSeverity $sev $s
            }
        }

        if (($Context -eq 'Container' -or $Context -eq 'Domain') -and (Test-Flag $r $R_CreateChild)) {
            if ($CreateChildClasses -contains $attrName) {
                $items.Add("CreateChild: $attrName"); $sev = Get-MaxSeverity $sev 'Medium'
            }
        }
    }

    if ($items.Count -eq 0) { return $null }
    $scope = 'This object'
    if ($inheritOnly) { $scope = 'Descendants only' }
    elseif (([int]$Rule.InheritanceFlags) -ne 0) { $scope = 'This object and descendants' }
    if ($Rule.InheritedObjectType.ToString() -ne $EmptyGuid) {
        $scope = "$scope (class: $(Get-GuidName -Guid $Rule.InheritedObjectType))"
    }
    return [pscustomobject]@{
        Rights    = (@($items | Select-Object -Unique) -join ', ')
        Severity  = $sev
        Scope     = $scope
        Inherited = $Rule.IsInherited
    }
}

function Get-ViaLabel {
    param([string]$Sid)
    if ($Sid -eq $CompSid) { return 'Computer account (direct)' }
    if ($BroadSids.ContainsKey($Sid)) { return "Broad principal: $($BroadSids[$Sid])" }
    $g = @($Ctx.Groups | Where-Object { $_.SID -eq $Sid }) | Select-Object -First 1
    if ($g) { return "Group: $($g.Name) [$($g.Path)]" }
    if (@($Ctx.SidHistory) -contains $Sid) { return "sIDHistory: $Sid" }
    return (Resolve-Sid $Sid)
}

function Test-ForeignSid {
    param([string]$Sid)
    return (($Sid -like 'S-1-5-21-*') -and -not $Sid.StartsWith("$DomainSid-") -and -not $Sid.StartsWith("$RootDomainSid-"))
}

function Get-DcEvents {
    param([string]$Dc, [string]$XPath, [int]$Max)
    $p = @{ ComputerName = $Dc; LogName = 'Security'; FilterXPath = $XPath; MaxEvents = $Max; ErrorAction = 'Stop' }
    if ($Credential) { $p['Credential'] = $Credential }
    try {
        return @(Get-WinEvent @p)
    }
    catch {
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $_.Exception.Message -match 'No events were found') {
            return @()
        }
        throw
    }
}

function ConvertFrom-EventRecord {
    param($EventRecord)
    $x = [xml]$EventRecord.ToXml()
    $h = [ordered]@{ TimeCreated = $EventRecord.TimeCreated; EventId = $EventRecord.Id; DC = $EventRecord.MachineName }
    foreach ($d in @($x.Event.EventData.Data)) {
        if ($d -and $d.Name) { $h[$d.Name] = $d.'#text' }
    }
    return [pscustomobject]$h
}

function Get-EvField {
    param($Ev, [string]$Name)
    if ($Ev.PSObject.Properties[$Name]) { return [string]$Ev.$Name }
    return ''
}

function ConvertTo-FlatValue {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($Value -is [bool] -or $Value -is [enum] -or $Value -is [valuetype]) { return [string]$Value }
    if ($Value -is [System.Security.Principal.SecurityIdentifier]) { return $Value.Value }
    if ($Value -is [byte[]]) { return ('byte[{0}]' -f $Value.Length) }
    if ($Value -is [System.Collections.IDictionary]) {
        $bits = New-Object System.Collections.Generic.List[string]
        foreach ($k in $Value.Keys) {
            $bits.Add(('{0}={1}' -f [string]$k, (ConvertTo-FlatValue $Value[$k])))
            if ($bits.Count -ge 40) { $bits.Add('...'); break }
        }
        return ($bits -join '; ')
    }
    if (($Value -is [System.Collections.IEnumerable]) -and -not ($Value -is [string])) {
        $bits = New-Object System.Collections.Generic.List[string]
        foreach ($item in $Value) {
            if ($null -eq $item) { continue }
            if ($item -is [byte[]]) { $bits.Add(('byte[{0}]' -f $item.Length)) }
            else { $bits.Add((ConvertTo-FlatValue $item)) }
            if ($bits.Count -ge 50) { $bits.Add('...'); break }
        }
        return ($bits -join '; ')
    }
    try {
        $s = [string]$Value
        if ($s.Length -gt 4000) { return $s.Substring(0, 4000) + '...' }
        return $s
    }
    catch { return '' }
}
function ConvertTo-FlatObject {
    param($InputObject)
    $out = New-Object System.Collections.Generic.List[object]
    $items = New-Object System.Collections.Generic.List[object]
    if ($null -eq $InputObject) { return @() }
    if ($InputObject -is [string] -or $InputObject -is [byte[]] -or $InputObject -is [System.Collections.IDictionary]) {
        $items.Add($InputObject)
    }
    elseif (($InputObject -is [System.Collections.IEnumerable]) -and -not ($InputObject -is [string])) {
        foreach ($x in $InputObject) { if ($null -ne $x) { $items.Add($x) } }
    }
    else { $items.Add($InputObject) }
    foreach ($o in $items) {
        try {
            if ($o -is [string] -or $o -is [byte[]] -or $o -is [valuetype]) {
                $out.Add([pscustomobject]@{ Value = (ConvertTo-FlatValue $o) })
                continue
            }
            $h = [ordered]@{}
            foreach ($p in $o.PSObject.Properties) {
                try { $h[$p.Name] = ConvertTo-FlatValue $p.Value } catch { $h[$p.Name] = '' }
            }
            if ($h.Count -eq 0) { $h['Value'] = (ConvertTo-FlatValue $o) }
            $out.Add([pscustomobject]$h)
        }
        catch { }
    }
    if ($out.Count -eq 0) { return @() }
    return $out.ToArray()
}
function Get-AuditHtmlFragment {
    param($Rows, [switch]$AsList)
    $htmlEnc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $arr = New-Object System.Collections.ArrayList
    if ($null -ne $Rows) {
        if (($Rows -is [System.Collections.IEnumerable]) -and -not ($Rows -is [string]) -and -not ($Rows -is [System.Collections.IDictionary])) {
            foreach ($r in $Rows) { if ($null -ne $r) { [void]$arr.Add($r) } }
        } else { [void]$arr.Add($Rows) }
    }
    if ($arr.Count -eq 0) { return "<p class='muted'>No data.</p>" }
    $sb = New-Object System.Text.StringBuilder
    $props = New-Object System.Collections.ArrayList
    foreach ($p in $arr[0].PSObject.Properties) { [void]$props.Add($p) }
    if ($AsList -or ($arr.Count -eq 1 -and $props.Count -gt 8)) {
        [void]$sb.Append('<table>')
        foreach ($p in $props) {
            $val = ''
            try { $val = [string]$arr[0].($p.Name) } catch { }
            $tdClass = ''
            if ($val -in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $tdClass = " class='sev sev-$val'" }
            [void]$sb.Append("<tr><th>$(& $htmlEnc $p.Name)</th><td$tdClass>$(& $htmlEnc $val)</td></tr>")
        }
        [void]$sb.Append('</table>')
        return $sb.ToString()
    }
    [void]$sb.Append('<table><tr>')
    foreach ($p in $props) { [void]$sb.Append("<th>$(& $htmlEnc $p.Name)</th>") }
    [void]$sb.Append('</tr>')
    foreach ($row in $arr) {
        [void]$sb.Append('<tr>')
        foreach ($p in $props) {
            $val = ''
            try { $val = [string]$row.($p.Name) } catch { }
            $tdClass = ''
            if ($p.Name -eq 'Severity' -and $val -in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $tdClass = " class='sev sev-$val'" }
            [void]$sb.Append("<td$tdClass>$(& $htmlEnc $val)</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table>')
    return $sb.ToString()
}
function Get-AuditHtmlCss {
    return @'
<style>
body{font-family:"Segoe UI",Arial,sans-serif;margin:24px;color:#1b2430;background:#f4f6f8;line-height:1.45}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:16px;margin:28px 0 6px;padding-bottom:4px;border-bottom:2px solid #1f4e79;color:#1f4e79}
.meta{font-size:12px;color:#4a5563}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff;margin-top:6px}
th{background:#1f4e79;color:#fff;text-align:left;padding:6px 8px;font-weight:600}
td{border-bottom:1px solid #dde3ea;padding:5px 8px;vertical-align:top;word-break:break-word}
.summary{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
.pill{padding:8px 14px;border-radius:6px;font-weight:600;font-size:13px}
.sev{font-weight:600;white-space:nowrap}
.sev-Critical{background:#8b1a1a;color:#fff}.sev-High{background:#d9480f;color:#fff}
.sev-Medium{background:#f2c94c;color:#1b2430}.sev-Low{background:#cfe3f5;color:#1b2430}.sev-Info{background:#e6e9ee;color:#1b2430}
.muted{color:#6b7280;font-size:12px}
</style>
'@
}
function Add-ComputerColumn {
    param($Rows, [string]$Computer, $Target)
    if ($null -eq $Target) { return }
    $list = New-Object System.Collections.ArrayList
    if ($null -eq $Rows) { return }
    if (($Rows -is [System.Collections.IEnumerable]) -and -not ($Rows -is [string]) -and -not ($Rows -is [System.Collections.IDictionary])) {
        foreach ($r in $Rows) { if ($null -ne $r) { [void]$list.Add($r) } }
    } else { [void]$list.Add($Rows) }
    foreach ($r in $list) {
        $h = [ordered]@{ Computer = $Computer }
        try {
            foreach ($p in $r.PSObject.Properties) {
                if ([string]$p.Name -eq 'Computer') {
                    if (-not [string]::IsNullOrWhiteSpace([string]$p.Value)) { $h['Computer'] = [string]$p.Value }
                    continue
                }
                $h[$p.Name] = $p.Value
            }
        } catch { }
        [void]$Target.Add([pscustomobject]$h)
    }
}
function Import-CsvRowsInto {
    param([string]$Path, $Target)
    if ($null -eq $Target) { return }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    $rows = $null
    try { $rows = Import-Csv -LiteralPath $Path } catch { return }
    if ($null -eq $rows) { return }
    if ($rows -is [System.Array]) {
        foreach ($r in $rows) { if ($null -ne $r) { [void]$Target.Add($r) } }
    } else { [void]$Target.Add($rows) }
}
function Add-PathList {
    param($Value, $Target)
    if ($null -eq $Value -or $null -eq $Target) { return }
    if ($Value -is [string]) {
        if ($Value) { [void]$Target.Add($Value) }
        return
    }
    foreach ($v in $Value) {
        if ($null -ne $v -and [string]$v) { [void]$Target.Add([string]$v) }
    }
}
function New-CumulativeAuditReport {
    param([string]$OutputPath, $JsonFile, $WorkDir)
    if ([string]::IsNullOrWhiteSpace($OutputPath)) { throw 'OutputPath is required.' }
    if (-not (Test-Path -LiteralPath $OutputPath)) { [void](New-Item -Path $OutputPath -ItemType Directory -Force) }
    $findings = New-Object System.Collections.ArrayList
    $computers = New-Object System.Collections.ArrayList
    $sections = @{}
    $workDirs = New-Object System.Collections.ArrayList
    $jsonFiles = New-Object System.Collections.ArrayList
    Add-PathList $WorkDir $workDirs
    Add-PathList $JsonFile $jsonFiles
    $usedCsv = $false
    $wdCount = [int]$workDirs.Count
    for ($wi = 0; $wi -lt $wdCount; $wi++) {
        $dir = [string]$workDirs[$wi]
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        $usedCsv = $true
        $name = [System.IO.Path]::GetFileName($dir.TrimEnd('\', '/'))
        $sum = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
        $findPath = Join-Path $dir 'Findings.csv'
        $localFindings = New-Object System.Collections.ArrayList
        Import-CsvRowsInto $findPath $localFindings
        foreach ($r in $localFindings) {
            Add-ComputerColumn $r $name $findings
            $sev = [string]$r.Severity
            if ($sum.ContainsKey($sev)) { $sum[$sev] = [int]$sum[$sev] + 1 }
        }
        $cfgPath = Join-Path $dir 'Computer_configuration.csv'
        $domain = ''
        $dc = ''
        if (Test-Path -LiteralPath $cfgPath) {
            $cfgRows = New-Object System.Collections.ArrayList
            Import-CsvRowsInto $cfgPath $cfgRows
            if ($cfgRows.Count -gt 0) {
                try { $domain = [string]$cfgRows[0].DNSHostName } catch { }
            }
        }
        [void]$computers.Add([pscustomobject]@{
                Computer = $name
                Critical = $sum.Critical
                High     = $sum.High
                Medium   = $sum.Medium
                Low      = $sum.Low
                Info     = $sum.Info
                Domain   = $domain
                DC       = $dc
                Folder   = $dir
            })
        try {
            foreach ($csv in [System.IO.Directory]::GetFiles($dir, '*.csv')) {
                $base = [System.IO.Path]::GetFileNameWithoutExtension($csv)
                if ($base -eq 'Findings' -or $base -eq 'Computers') { continue }
                $key = ($base -replace '_', ' ')
                if (-not $sections.ContainsKey($key)) { $sections[$key] = New-Object System.Collections.ArrayList }
                $secRows = New-Object System.Collections.ArrayList
                Import-CsvRowsInto $csv $secRows
                foreach ($r in $secRows) { Add-ComputerColumn $r $name $sections[$key] }
            }
        } catch { }
    }
    if (-not $usedCsv) {
        $jfCount = [int]$jsonFiles.Count
        for ($ji = 0; $ji -lt $jfCount; $ji++) {
            $path = [string]$jsonFiles[$ji]
            if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
            $j = $null
            try { $j = (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { continue }
            if ($null -eq $j) { continue }
            $name = ''
            try { $name = [string]$j.Metadata.Computer } catch { }
            if (-not $name) {
                try { $name = [System.IO.Path]::GetFileName([System.IO.Path]::GetDirectoryName($path)) } catch { $name = 'Unknown' }
            }
            $sum = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
            try {
                $sum.Critical = [int]$j.Summary.Critical
                $sum.High = [int]$j.Summary.High
                $sum.Medium = [int]$j.Summary.Medium
                $sum.Low = [int]$j.Summary.Low
                $sum.Info = [int]$j.Summary.Info
            } catch { }
            [void]$computers.Add([pscustomobject]@{
                    Computer = $name
                    Critical = $sum.Critical
                    High     = $sum.High
                    Medium   = $sum.Medium
                    Low      = $sum.Low
                    Info     = $sum.Info
                    Domain   = [string]$j.Metadata.Domain
                    DC       = [string]$j.Metadata.DomainController
                    Json     = $path
                })
            if ($j.Findings -is [System.Array]) {
                foreach ($f in $j.Findings) { Add-ComputerColumn $f $name $findings }
            } elseif ($j.Findings) { Add-ComputerColumn $j.Findings $name $findings }
            $sec = $null
            try { $sec = $j.Sections } catch { }
            if ($sec) {
                foreach ($p in $sec.PSObject.Properties) {
                    $key = [string]$p.Name
                    if (-not $sections.ContainsKey($key)) { $sections[$key] = New-Object System.Collections.ArrayList }
                    Add-ComputerColumn $p.Value $name $sections[$key]
                }
            }
        }
    }
    $sorted = @($findings | Sort-Object @{ Expression = { if ($SevRank.ContainsKey([string]$_.Severity)) { $SevRank[$_.Severity] } else { 9 } } }, Computer, Category, Title)
    $counts = [ordered]@{}
    foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $counts[$s] = @($sorted | Where-Object { $_.Severity -eq $s }).Count }
    $css = Get-AuditHtmlCss
    $htmlEnc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $sb = New-Object System.Text.StringBuilder
    $n = [int]$computers.Count
    [void]$sb.Append("<!DOCTYPE html><html><head><meta charset='utf-8'><title>AD computer audit ($n computers)</title>$css</head><body>")
    [void]$sb.Append("<h1>AD computer security audit ($n computers)</h1>")
    [void]$sb.Append("<div class='meta'><div><b>GeneratedAt:</b> $(& $htmlEnc ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')))</div>")
    $deepOn = 0
    $deepRows = $null
    if ($sections.ContainsKey('Deep ACL scan')) { $deepRows = $sections['Deep ACL scan'] }
    if ($deepRows) {
        foreach ($dr in $deepRows) {
            $en = [string]$dr.Enabled
            if ($en -eq 'True' -or $en -eq 'true' -or $en -eq '1') { $deepOn = $deepOn + 1 }
        }
    }
    [void]$sb.Append("<div><b>Computers:</b> $n</div>")
    [void]$sb.Append("<div><b>DeepAclScan:</b> $deepOn of $n computers</div></div><div class='summary'>")
    foreach ($k in $counts.Keys) { [void]$sb.Append("<span class='pill sev-$k'>$k&nbsp;&nbsp;$($counts[$k])</span>") }
    [void]$sb.Append('</div>')
    [void]$sb.Append('<h2>Computers</h2>')
    $compView = New-Object System.Collections.ArrayList
    foreach ($c in $computers) {
        [void]$compView.Add([pscustomobject]@{
                Computer = $c.Computer; Critical = $c.Critical; High = $c.High
                Medium = $c.Medium; Low = $c.Low; Info = $c.Info; Domain = $c.Domain; DC = $c.DC
            })
    }
    [void]$sb.Append((Get-AuditHtmlFragment $compView))
    $secKeys = New-Object System.Collections.ArrayList
    $secSeen = @{}
    foreach ($pref in @('Deep ACL scan', 'ACL rights held by the computer', 'ACL who controls the computer')) {
        if ($sections.ContainsKey($pref)) { [void]$secKeys.Add($pref); $secSeen[$pref] = $true }
    }
    foreach ($key in @($sections.Keys | Sort-Object)) {
        if (-not $secSeen.ContainsKey($key)) { [void]$secKeys.Add($key); $secSeen[$key] = $true }
    }
    $early = @{ 'Deep ACL scan' = $true; 'ACL rights held by the computer' = $true }
    foreach ($key in $secKeys) {
        if (-not $early.ContainsKey([string]$key)) { continue }
        $flat = @(ConvertTo-FlatObject $sections[$key])
        [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2>")
        if ($flat.Count -eq 0) { [void]$sb.Append("<p class='muted'>No data.</p>"); continue }
        $asList = ($flat.Count -eq 1 -and @($flat[0].PSObject.Properties).Count -gt 8)
        [void]$sb.Append((Get-AuditHtmlFragment $flat -AsList:$asList))
    }
    [void]$sb.Append('<h2>Findings</h2>')
    [void]$sb.Append((Get-AuditHtmlFragment $sorted))
    foreach ($key in $secKeys) {
        if ($early.ContainsKey([string]$key)) { continue }
        $flat = @(ConvertTo-FlatObject $sections[$key])
        [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2>")
        if ($flat.Count -eq 0) { [void]$sb.Append("<p class='muted'>No data.</p>"); continue }
        $asList = ($flat.Count -eq 1 -and @($flat[0].PSObject.Properties).Count -gt 8)
        [void]$sb.Append((Get-AuditHtmlFragment $flat -AsList:$asList))
    }
    [void]$sb.Append("<p class='muted'>Read-only assessment. Combined report for every computer in this queue.</p></body></html>")
    $reportPath = Join-Path $OutputPath 'Report.html'
    [System.IO.File]::WriteAllText($reportPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding $false))
    $findCsv = @(ConvertTo-FlatObject $sorted)
    if ($findCsv.Count -gt 0) {
        $findCsv | Export-Csv -Path (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation -Encoding UTF8
    }
    $compCsvList = New-Object System.Collections.ArrayList
    foreach ($c in $computers) { [void]$compCsvList.Add($c) }
    if ($compCsvList.Count -gt 0) {
        @(ConvertTo-FlatObject $compCsvList) | Export-Csv -Path (Join-Path $OutputPath 'Computers.csv') -NoTypeInformation -Encoding UTF8
    }
    foreach ($key in $secKeys) {
        $safe = (($key -replace '[^\w]+', '_').Trim('_'))
        if (-not $safe) { $safe = 'Section' }
        $flat = @(ConvertTo-FlatObject $sections[$key])
        if ($flat.Count -eq 0) { continue }
        $flat | Export-Csv -Path (Join-Path $OutputPath "$safe.csv") -NoTypeInformation -Encoding UTF8
    }
    return $reportPath
}

#endregion


#region ---------------------------------------------------------------- GUI helpers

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
function Get-GuiScriptPath {
    if ($PSCommandPath) { return $PSCommandPath }
    if ($MyInvocation.MyCommand.Path) { return $MyInvocation.MyCommand.Path }
    return ''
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
    $sb = New-Object System.Text.StringBuilder
    foreach ($p in @($Part)) {
        if ($null -eq $p) { continue }
        if ($sb.Length -gt 0) { [void]$sb.Append(' ') }
        [void]$sb.Append((ConvertTo-QuotedArgument ([string]$p)))
    }
    return $sb.ToString()
}
function Split-ComputerNameList {
    param([string]$Text)
    $out = New-GuiList
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$out }
    foreach ($line in ($Text -split "`r`n|`n|`r")) {
        $line = $line.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -match '^[A-Za-z]{1,4}=.+,([A-Za-z]{1,4}=.+)+$') { $out.Add($line); continue }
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
        $account = Get-CsvPropertyValue $item @('ComputerName','Account','SamAccountName','Name','DNSHostName','DistinguishedName')
        if ([string]::IsNullOrWhiteSpace($account)) { continue }
        $rows.Add([pscustomobject]@{
            Computer = $account.Trim()
            Server   = (Get-CsvPropertyValue $item @('Server','DC','DomainController'))
        })
    }
    return ,$rows
}
function New-QueueItem {
    param([string]$Computer, [string]$Server = '')
    return [pscustomobject]@{
        Computer = $Computer.Trim(); Server = ([string]$Server).Trim()
        Status = 'Queued'; Critical = ''; High = ''; Medium = ''; Report = ''; Message = ''; WorkDir = ''
    }
}
function Add-QueueItems {
    param($Queue, $Incoming)
    $added = 0
    $skipped = 0
    $seen = @{}
    foreach ($existing in (Get-ObjectList $Queue)) {
        $seen[("$($existing.Computer)|$($existing.Server)").ToLowerInvariant()] = $true
    }
    foreach ($row in (Get-ObjectList $Incoming)) {
        $account = [string]$row.Computer
        if ([string]::IsNullOrWhiteSpace($account)) { continue }
        $item = New-QueueItem -Computer $account -Server ([string]$row.Server)
        $key = ("$($item.Computer)|$($item.Server)").ToLowerInvariant()
        if ($seen.ContainsKey($key)) { $skipped++; continue }
        $seen[$key] = $true
        $Queue.Add($item)
        $added++
    }
    return [pscustomobject]@{ Added = $added; Skipped = $skipped }
}
function ConvertTo-IntSafe {
    param($Value, [int]$Default = 0)
    try { return [int]([string]$Value) } catch { return $Default }
}
function Search-GuiDirectoryComputers {
    param([string]$Term, [string]$ServerHint)
    $safe = $Term.Trim()
    foreach ($ch in @('\', '*', '(', ')')) { $safe = $safe.Replace($ch, '') }
    if ($safe.Length -lt 2) { throw 'Type at least two characters (no wildcards).' }
    $filter = "(&(objectClass=computer)(|(name=*$safe*)(sAMAccountName=*$safe*)(dNSHostName=*$safe*)))"
    $hosts = New-Object System.Collections.Generic.List[string]
    if ($ServerHint) { $hosts.Add($ServerHint.Trim().TrimStart('\')) }
    $ls = ([string]$env:LOGONSERVER).TrimStart('\')
    $dns = [string]$env:USERDNSDOMAIN
    if ($ls) { $hosts.Add($ls) }
    if ($ls -and $dns -and ($ls -notmatch '\.')) { $hosts.Add("$ls.$dns") }
    $hosts.Add('')
    $seen = @{}
    $last = ''
    foreach ($h in $hosts) {
        $key = ([string]$h).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $root = $null
        $rse = $null
        $ds = $null
        $col = $null
        try {
            if ($h) {
                $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$h")
                [void]$root.NativeObject
            }
            else {
                $rse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
                [void]$rse.NativeObject
                $dn = [string]$rse.Properties['defaultNamingContext'][0]
                $root = New-Object System.DirectoryServices.DirectoryEntry('LDAP://' + $dn)
                [void]$root.NativeObject
            }
            $ds = New-Object System.DirectoryServices.DirectorySearcher($root, $filter)
            $ds.PageSize = 50
            $ds.SizeLimit = 200
            foreach ($p in @('name', 'sAMAccountName', 'dNSHostName', 'operatingSystem', 'distinguishedName')) {
                [void]$ds.PropertiesToLoad.Add($p)
            }
            $col = $ds.FindAll()
            $out = New-Object System.Collections.Generic.List[object]
            foreach ($item in $col) {
                $name = ''; $sam = ''; $dnsn = ''; $os = ''; $dn = ''
                if ($item.Properties['name'].Count) { $name = [string]$item.Properties['name'][0] }
                if ($item.Properties['samaccountname'].Count) { $sam = [string]$item.Properties['samaccountname'][0] }
                if ($item.Properties['dnshostname'].Count) { $dnsn = [string]$item.Properties['dnshostname'][0] }
                if ($item.Properties['operatingsystem'].Count) { $os = [string]$item.Properties['operatingsystem'][0] }
                if ($item.Properties['distinguishedname'].Count) { $dn = [string]$item.Properties['distinguishedname'][0] }
                $out.Add([pscustomobject]@{ Name = $name; SamAccountName = $sam; DNSHostName = $dnsn; OperatingSystem = $os; DistinguishedName = $dn })
            }
            return ,$out
        }
        catch { $last = $_.Exception.Message }
        finally {
            try { if ($col) { $col.Dispose() } } catch { }
            try { if ($ds) { $ds.Dispose() } } catch { }
            try { if ($root) { $root.Dispose() } } catch { }
            try { if ($rse) { $rse.Dispose() } } catch { }
        }
    }
    if ($last) { throw "LDAP computer search failed: $last" }
    throw 'LDAP computer search failed. Type the name or set Directory DC.'
}

function Show-AdComputerAuditGui {
    $isWindows = $true
    try { $isWindows = [System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Unix } catch { }
    if (-not $isWindows) {
        throw 'The audit GUI requires Windows (WinForms). Use -SelfTest on this host, or run with -ComputerName on Windows PowerShell 5.1.'
    }
    if (-not $SkipStaRelaunch -and -not (Test-IsStaApartment)) {
        $exe = Get-WindowsPowerShellExe
        if (-not $exe) { throw 'Cannot relaunch in STA: powershell.exe was not found.' }
        $self = [string](Get-GuiScriptPath)
        if (-not $self) { throw 'Cannot relaunch in STA: script path is unknown.' }
        $parts = @(
            '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $self, '-Gui', '-SkipStaRelaunch'
        )
        if ($ComputerName) { $parts += @('-ComputerName', [string]$ComputerName) }
        if ($Server) { $parts += @('-Server', [string]$Server) }
        if ($OutputPath) { $parts += @('-OutputPath', [string]$OutputPath) }
        if ($DeepAclScan) { $parts += '-DeepAclScan' }
        $p = Start-Process -FilePath $exe -ArgumentList (ConvertTo-ProcessArgumentString $parts) -PassThru -Wait
        if ($null -ne $p -and $p.ExitCode -ne 0) {
            Write-Host ("GUI process exited with code {0}." -f $p.ExitCode) -ForegroundColor Red
        }
        return
    }

    $ErrorActionPreference = 'Continue'
    $script:GuiCrashLog = Join-Path ([System.IO.Path]::GetTempPath()) 'adcomp-audit-gui-crash.log'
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

    $script:colBg       = [System.Drawing.Color]::FromArgb(241, 245, 249)
    $script:colHeader   = [System.Drawing.Color]::FromArgb(16, 38, 59)
    $script:colCard     = [System.Drawing.Color]::White
    $script:colText     = [System.Drawing.Color]::FromArgb(23, 40, 59)
    $script:colMuted    = [System.Drawing.Color]::FromArgb(81, 99, 117)
    $script:colLine     = [System.Drawing.Color]::FromArgb(213, 225, 234)
    $script:colAccent   = [System.Drawing.Color]::FromArgb(14, 116, 144)
    $script:colGridHead = [System.Drawing.Color]::FromArgb(231, 239, 245)
    $script:fontTitle   = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)
    $script:fontBody    = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $script:fontSmall   = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $script:fontMono    = New-Object System.Drawing.Font('Consolas', 9)
    $script:Queue = New-GuiList
    $script:Proc = $null
    $script:Workers = New-Object System.Collections.ArrayList
    $script:LogPath = ''
    $script:LogOffset = 0
    $script:CurrentItem = $null
    $script:LastReport = ''
    $script:LastFolder = ''
    $script:CurrentOutDir = ''
    $script:CompletingRun = $false
    $script:SplitLayoutBusy = $false
    $script:CancelRequested = $false
    $script:RunActive = $false
    $script:RunFolder = ''
    $script:WorkFolder = ''
    $script:GuiDeepAcl = $false
    $script:GuiFullAudit = $false
    $placeholder = 'Computer name (SAM, DNS, DN) - paste several lines'

    $form = New-Object System.Windows.Forms.Form
    $form.Text = ("AD computer security audit  |  GUI {0}" -f $script:GuiVersion)
    $form.StartPosition = 'CenterScreen'
    $form.MinimumSize = New-Object System.Drawing.Size(1100, 740)
    $form.Size = New-Object System.Drawing.Size(1260, 840)
    $form.BackColor = $script:colBg
    $form.Font = $script:fontBody
    $form.KeyPreview = $true

    $status = New-Object System.Windows.Forms.StatusStrip
    $statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLabel.Spring = $true
    $statusLabel.TextAlign = 'MiddleLeft'
    $statusLabel.Text = 'Read-only: computer object, OU ACL, and Kerberos delegation. Add names, then Run.'
    [void]$status.Items.Add($statusLabel)
    $form.Controls.Add($status)

    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'
    $root.ColumnCount = 1
    $root.RowCount = 4
    $root.Padding = New-Object System.Windows.Forms.Padding(0, 0, 0, 4)
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 78)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 58)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 58)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 42)))
    $form.Controls.Add($root)

    $header = New-Object System.Windows.Forms.Panel
    $header.Dock = 'Fill'
    $header.BackColor = $script:colHeader
    $hdrKicker = New-Label 'ACTIVE DIRECTORY  |  COMPUTER ACCOUNT AUDIT' $script:fontSmall ([System.Drawing.Color]::FromArgb(203, 220, 232)) -Auto
    $hdrKicker.Location = New-Object System.Drawing.Point(22, 8)
    $hdrTitle = New-Label 'AD computer security audit' $script:fontTitle ([System.Drawing.Color]::White) -Auto
    $hdrTitle.Location = New-Object System.Drawing.Point(20, 26)
    $hdrSub = New-Label ("v{0}  |  one script  |  LDAP if ADWS rejects  |  no passwords or tickets" -f $script:GuiVersion) $script:fontSmall ([System.Drawing.Color]::FromArgb(203, 220, 232)) -Auto
    $hdrSub.Location = New-Object System.Drawing.Point(22, 54)
    $header.Controls.AddRange(@($hdrKicker, $hdrTitle, $hdrSub))
    $root.Controls.Add($header, 0, 0)

    $splitTop = New-Object System.Windows.Forms.SplitContainer
    $splitTop.Dock = 'Fill'
    $splitTop.SplitterWidth = 8
    $splitTop.BackColor = $script:colLine
    $splitTop.Panel1.BackColor = $script:colBg
    $splitTop.Panel2.BackColor = $script:colBg
    $splitTop.Panel1.Padding = New-Object System.Windows.Forms.Padding(16, 12, 8, 8)
    $splitTop.Panel2.Padding = New-Object System.Windows.Forms.Padding(8, 12, 16, 8)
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
    $lblQueue = New-Label 'Audit queue' (New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)) $script:colText -Auto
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
    $txtAdd.Text = $placeholder
    $txtAdd.ForeColor = $script:colMuted
    $txtAdd.Add_GotFocus({
        if ($txtAdd.ForeColor -eq $script:colMuted) { $txtAdd.Text = ''; $txtAdd.ForeColor = $script:colText }
    })
    $btnAdd = New-Button 'Add' $script:colAccent ([System.Drawing.Color]::White)
    $btnCsv = New-Button 'CSV' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnAd  = New-Button 'Find AD' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnDel = New-Button 'Remove' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnClr = New-Button 'Clear' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    foreach ($b in @($btnAdd, $btnCsv, $btnAd, $btnDel, $btnClr)) { $b.Dock = 'Fill'; $b.Margin = New-Object System.Windows.Forms.Padding(4, 2, 0, 2) }
    $addRow.Controls.Add($txtAdd, 0, 0)
    $addRow.Controls.Add($btnAdd, 1, 0)
    $addRow.Controls.Add($btnCsv, 2, 0)
    $addRow.Controls.Add($btnAd, 3, 0)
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
    $dgv.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(207, 250, 254)
    $dgv.DefaultCellStyle.SelectionForeColor = $script:colText
    $dgv.RowTemplate.Height = 28
    $dgv.AutoGenerateColumns = $false
    Set-DoubleBuffered $dgv
    foreach ($col in @(@{ N = 'Computer'; W = 160 }, @{ N = 'Server'; W = 90 }, @{ N = 'Status'; W = 80 }, @{ N = 'Critical'; W = 55 }, @{ N = 'High'; W = 45 }, @{ N = 'Medium'; W = 55 })) {
        $c = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $c.Name = $col.N; $c.HeaderText = $col.N; $c.FillWeight = $col.W
        $c.ValueType = [string]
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
    [void]$opt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 130)))
    [void]$opt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $optCard.Controls.Add($opt)
    $lblOpt = New-Label 'Run options' (New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)) $script:colText -Auto
    $opt.SetColumnSpan($lblOpt, 2)
    [void]$opt.Controls.Add($lblOpt)
    function Add-OptLabel([string]$Text) {
        $l = New-Label $Text $script:fontSmall $script:colMuted -Auto
        $l.Anchor = 'Left'
        $l.Margin = New-Object System.Windows.Forms.Padding(0, 8, 8, 0)
        return $l
    }
    $txtServer = New-TextBox; $txtServer.Dock = 'Fill'
    $outRow = New-Object System.Windows.Forms.TableLayoutPanel
    $outRow.Dock = 'Fill'; $outRow.ColumnCount = 2; $outRow.Height = 28
    [void]$outRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$outRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 80)))
    $txtOut = New-TextBox; $txtOut.Dock = 'Fill'
    $btnBrowse = New-Button 'Browse' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnBrowse.Dock = 'Fill'; $btnBrowse.Margin = New-Object System.Windows.Forms.Padding(4, 0, 0, 0)
    $outRow.Controls.Add($txtOut, 0, 0); $outRow.Controls.Add($btnBrowse, 1, 0)
    $numAge = New-Object System.Windows.Forms.NumericUpDown
    $numAge.Minimum = 1; $numAge.Maximum = 3650; $numAge.Value = $PasswordAgeThresholdDays; $numAge.Dock = 'Left'; $numAge.Width = 90
    $chkDeep = New-Object System.Windows.Forms.CheckBox
    $chkDeep.Text = 'Deep ACL scan (GPOs, MSAs, DC objects; slow)'
    $chkDeep.AutoSize = $true; $chkDeep.ForeColor = $script:colText; $chkDeep.Checked = [bool]$DeepAclScan
    $chkFull = New-Object System.Windows.Forms.CheckBox
    $chkFull.Text = 'Full audit (schema, trusts, gMSA, replication; slower)'
    $chkFull.AutoSize = $true; $chkFull.ForeColor = $script:colText; $chkFull.Checked = [bool]$FullAudit
    $numParallel = New-Object System.Windows.Forms.NumericUpDown
    $numParallel.Minimum = 1; $numParallel.Maximum = 8; $numParallel.Value = $MaxParallel; $numParallel.Dock = 'Left'; $numParallel.Width = 90
    $chkOpen = New-Object System.Windows.Forms.CheckBox
    $chkOpen.Text = 'Open HTML report when each account finishes'
    $chkOpen.AutoSize = $true; $chkOpen.ForeColor = $script:colText; $chkOpen.Checked = $false
    $lblScope = New-Label 'Default is a fast pass: computer object, OU ACL, group memberships (one LDAP in-chain query), and Kerberos delegation on that object. Several accounts run at once. Check Full audit or Deep ACL only when you need the extra domain-wide work.' $script:fontSmall $script:colMuted -Auto
    $lblScope.MaximumSize = New-Object System.Drawing.Size(440, 0)
    $opt.Controls.Add((Add-OptLabel 'Directory DC'), 0, 1); $opt.Controls.Add($txtServer, 1, 1)
    $opt.Controls.Add((Add-OptLabel 'Output folder'), 0, 2); $opt.Controls.Add($outRow, 1, 2)
    $opt.Controls.Add((Add-OptLabel 'Password-age days'), 0, 3); $opt.Controls.Add($numAge, 1, 3)
    $opt.Controls.Add((Add-OptLabel 'Parallel audits'), 0, 4); $opt.Controls.Add($numParallel, 1, 4)
    $opt.SetColumnSpan($chkDeep, 2); $opt.Controls.Add($chkDeep, 0, 5)
    $opt.SetColumnSpan($chkFull, 2); $opt.Controls.Add($chkFull, 0, 6)
    $opt.SetColumnSpan($chkOpen, 2); $opt.Controls.Add($chkOpen, 0, 7)
    $opt.SetColumnSpan($lblScope, 2); $opt.Controls.Add($lblScope, 0, 8)

    $action = New-Object System.Windows.Forms.Panel
    $action.Dock = 'Fill'
    $action.BackColor = $script:colCard
    $action.Padding = New-Object System.Windows.Forms.Padding(16, 10, 16, 10)
    $root.Controls.Add($action, 0, 2)
    $btnRun = New-Button 'Run queued audit' $script:colAccent ([System.Drawing.Color]::White)
    $btnRun.Width = 180; $btnRun.Location = New-Object System.Drawing.Point(16, 12)
    $btnCancel = New-Button 'Cancel' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnCancel.Width = 100; $btnCancel.Location = New-Object System.Drawing.Point(204, 12); $btnCancel.Enabled = $false
    $btnFolder = New-Button 'Open folder' ([System.Drawing.Color]::FromArgb(226, 232, 240)) $script:colText
    $btnFolder.Width = 110; $btnFolder.Location = New-Object System.Drawing.Point(312, 12)
    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Location = New-Object System.Drawing.Point(438, 16)
    $progress.Anchor = 'Top,Left,Right'
    $progress.Height = 22
    $progress.Width = 760
    $action.Controls.AddRange(@($btnRun, $btnCancel, $btnFolder, $progress))
    $action.Add_Resize({ $progress.Width = [Math]::Max(120, $action.ClientSize.Width - 458) })

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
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
    $txtLog.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)
    $tabLog.Controls.Add($txtLog)
    [void]$tabs.TabPages.Add($tabLog)
    $root.Controls.Add($tabs, 0, 3)

    $ctx = New-Object System.Windows.Forms.ContextMenuStrip
    $miOpen = $ctx.Items.Add('Open HTML report')
    $miFolder = $ctx.Items.Add('Open report folder')
    $miCopy = $ctx.Items.Add('Copy computer')
    $dgv.ContextMenuStrip = $ctx

    $defaultOut = $OutputPath
    if ([string]::IsNullOrWhiteSpace($defaultOut)) {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if (-not $desktop) { $desktop = [string]$env:TEMP }
        $defaultOut = Join-Path $desktop 'ADComputerAudit'
    }
    $txtOut.Text = $defaultOut
    if ($Server) { $txtServer.Text = $Server }
    elseif ($env:LOGONSERVER) { $txtServer.Text = $env:LOGONSERVER.TrimStart('\') }
    if ($ComputerName) { [void](Add-QueueItems $script:Queue @((New-QueueItem $ComputerName $txtServer.Text))) }

    function Write-UiLog {
        param([string]$Message, [string]$Level = 'INFO')
        $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
        if ($txtLog.Text.Length -gt 0) { $txtLog.AppendText("`r`n") }
        $txtLog.AppendText($line)
        $txtLog.SelectionStart = $txtLog.Text.Length
        $txtLog.ScrollToCaret()
    }
    function Set-Status([string]$Text) { $statusLabel.Text = $Text }
    function Copy-WorkerList {
        $copy = New-Object System.Collections.ArrayList
        if ($null -eq $script:Workers) { return ,$copy }
        $total = 0
        try { $total = [int]$script:Workers.Count } catch { return ,$copy }
        for ($i = 0; $i -lt $total; $i++) {
            try {
                $item = $script:Workers[$i]
                if ($null -ne $item) { [void]$copy.Add($item) }
            } catch { }
        }
        return ,$copy
    }
    function Get-LiveWorkerCount {
        $n = 0
        $total = 0
        if ($null -eq $script:Workers) { return 0 }
        try { $total = [int]$script:Workers.Count } catch { return 0 }
        if ($total -le 0) { return 0 }
        for ($i = 0; $i -lt $total; $i++) {
            try {
                $w = $script:Workers[$i]
                if ($null -eq $w) { continue }
                $p = $null
                try { $p = $w.Proc } catch { continue }
                if ($null -eq $p) { continue }
                $exited = $true
                try { $exited = [bool]$p.HasExited } catch { $exited = $true }
                if (-not $exited) { $n = $n + 1 }
            } catch { }
        }
        return [int]$n
    }
    function Test-IsRunning {
        try {
            if ((Get-LiveWorkerCount) -gt 0) { return $true }
        } catch { }
        return $false
    }
    function Test-GuiCheckBox {
        param($Box)
        if ($null -eq $Box) { return $false }
        try {
            if ([string]$Box.CheckState -eq 'Checked') { return $true }
        } catch { }
        return $false
    }
    function Collect-QueueWorkDirs {
        param($Target)
        if ($null -eq $Target) { return }
        $seen = @{}
        foreach ($q in $script:Queue) {
            $dir = [string]$q.WorkDir
            if (-not $dir) { continue }
            $key = $dir.ToLowerInvariant()
            if ((Test-Path -LiteralPath $dir) -and -not $seen.ContainsKey($key)) {
                [void]$Target.Add($dir)
                $seen[$key] = $true
            }
        }
        if ($script:WorkFolder -and (Test-Path -LiteralPath $script:WorkFolder)) {
            try {
                foreach ($d in [System.IO.Directory]::GetDirectories($script:WorkFolder)) {
                    $key = ([string]$d).ToLowerInvariant()
                    if (-not $seen.ContainsKey($key)) { [void]$Target.Add([string]$d); $seen[$key] = $true }
                }
            } catch { }
        }
    }
    function Write-CumulativeQueueReport {
        if (-not $script:RunFolder) { return }
        $dirs = New-Object System.Collections.ArrayList
        Collect-QueueWorkDirs $dirs
        $n = 0
        try { $n = [int]$dirs.Count } catch { $n = 0 }
        if ($n -lt 1) {
            Write-UiLog 'No per-computer export folders to combine yet.' 'WARN'
            return
        }
        Write-UiLog ("Combining {0} computer export folder(s)..." -f $n)
        try {
            $report = New-CumulativeAuditReport -OutputPath $script:RunFolder -WorkDir $dirs
            $script:LastReport = $report
            $script:LastFolder = $script:RunFolder
            foreach ($q in $script:Queue) {
                if ([string]$q.Status -eq 'Done' -or [string]$q.Status -eq 'Failed') { $q.Report = $report }
            }
            $csv = Join-Path $script:RunFolder 'Computers.csv'
            if (Test-Path -LiteralPath $csv) { Write-UiLog ("Combined CSV: {0}" -f $csv) }
            else { Write-UiLog 'Combined Computers.csv was not written.' 'WARN' }
            Write-UiLog ("Combined report: {0}" -f $report)
        } catch {
            Write-UiLog ("Combined report failed: {0}" -f $_.Exception.Message) 'ERROR'
        }
    }
    function Set-QueueGridRow {
        param($Row, $Item)
        $Row.Cells[0].Value = [string]$Item.Computer
        $Row.Cells[1].Value = [string]$Item.Server
        $Row.Cells[2].Value = [string]$Item.Status
        $Row.Cells[3].Value = [string]$Item.Critical
        $Row.Cells[4].Value = [string]$Item.High
        $Row.Cells[5].Value = [string]$Item.Medium
        $Row.Tag = $Item
        $st = [string]$Item.Status
        $bg = [System.Drawing.Color]::White
        if ($st -eq 'Running') { $bg = [System.Drawing.Color]::FromArgb(219, 234, 254) }
        elseif ($st -eq 'Done') {
            if ((ConvertTo-IntSafe $Item.Critical) -gt 0) { $bg = [System.Drawing.Color]::FromArgb(254, 226, 226) }
            elseif ((ConvertTo-IntSafe $Item.High) -gt 0) { $bg = [System.Drawing.Color]::FromArgb(255, 237, 213) }
            else { $bg = [System.Drawing.Color]::FromArgb(220, 252, 231) }
        }
        elseif ($st -eq 'Failed' -or $st -eq 'Cancelled') { $bg = [System.Drawing.Color]::FromArgb(254, 226, 226) }
        $Row.DefaultCellStyle.BackColor = $bg
    }
    function Update-QueueGrid {
        $qcount = 0
        try { $qcount = [int]$script:Queue.Count } catch { $qcount = 0 }
        if ($dgv.RowCount -ne $qcount) {
            $dgv.Rows.Clear()
            if ($qcount -gt 0) { $dgv.RowCount = $qcount }
        }
        for ($i = 0; $i -lt $qcount; $i++) {
            Set-QueueGridRow $dgv.Rows[$i] $script:Queue[$i]
        }
        $lblQueue.Text = "Audit queue ($qcount)"
    }
    function Get-SelectedQueueItems {
        $items = New-GuiList
        foreach ($row in $dgv.SelectedRows) {
            if ($row.Tag) { $items.Add($row.Tag); continue }
            if ($row.Index -ge 0 -and $row.Index -lt $script:Queue.Count) { $items.Add($script:Queue[$row.Index]) }
        }
        return ,$items
    }
    function Add-AccountsFromText([string]$Text) {
        $incoming = New-GuiList
        foreach ($n in (Get-ObjectList (Split-ComputerNameList $Text))) {
            $incoming.Add((New-QueueItem $n $txtServer.Text))
        }
        $result = Add-QueueItems $script:Queue $incoming
        Update-QueueGrid
        Write-UiLog ("Added {0} computer(s), skipped {1} duplicate(s)." -f $result.Added, $result.Skipped)
        Set-Status ("Queue: {0} computer(s)." -f $script:Queue.Count)
    }
    function Drain-WorkerLog {
        param($Worker)
        if (-not $Worker -or -not $Worker.LogPath -or -not (Test-Path -LiteralPath $Worker.LogPath)) { return }
        try {
            $fs = [System.IO.File]::Open($Worker.LogPath, 'Open', 'Read', 'ReadWrite')
            try {
                [void]$fs.Seek([int]$Worker.LogOffset, 'Begin')
                $sr = New-Object System.IO.StreamReader($fs)
                $chunk = $sr.ReadToEnd()
                $Worker.LogOffset = $fs.Position
                $sr.Dispose()
            } finally { $fs.Dispose() }
            if ([string]::IsNullOrWhiteSpace($chunk)) { return }
            $item = $Worker.Item
            foreach ($line in ($chunk -split "`r`n|`n")) {
                if (-not $line) { continue }
                $level = 'INFO'
                if ($line -match 'WARNING|ERROR|failed|throw') { $level = 'WARN' }
                Write-UiLog ("{0} | {1}" -f $item.Computer, $line) $level
                if ($line -match '^Findings\s+Critical:\s+(\d+)\s+High:\s+(\d+)\s+Medium:\s+(\d+)\s+Low:\s+(\d+)\s+Info:\s+(\d+)') {
                    $item.Critical = $Matches[1]; $item.High = $Matches[2]; $item.Medium = $Matches[3]
                }
                if ($line -match '^Report:\s*(.+\.html)\s*$') {
                    $item.Report = $Matches[1].Trim()
                    if ($script:RunFolder) { $script:LastFolder = $script:RunFolder }
                    else {
                        $script:LastReport = $item.Report
                        try { $script:LastFolder = [System.IO.Path]::GetDirectoryName($item.Report) } catch { }
                    }
                }
            }
            Update-QueueGrid
        } catch { }
    }
    function Complete-Worker {
        param($Worker, [int]$ExitCode)
        if (-not $Worker -or $Worker.Finished) { return }
        $Worker.Finished = $true
        try { Drain-WorkerLog $Worker } catch { }
        $item = $Worker.Item
        $outDir = $Worker.OutDir
        try { [void]$script:Workers.Remove($Worker) } catch { }
        if ($item) {
            $hasExport = $false
            if ($outDir -and (Test-Path -LiteralPath $outDir)) {
                foreach ($name in @('Report.html', 'Findings.csv', 'Computer_configuration.csv', 'Computers.csv', 'Audit.json')) {
                    if (Test-Path -LiteralPath (Join-Path $outDir $name)) { $hasExport = $true; break }
                }
            }
            if (-not $item.Report -and $outDir) {
                $html = Join-Path $outDir 'Report.html'
                if (Test-Path -LiteralPath $html) { $item.Report = $html }
            }
            if ($script:RunFolder) { $script:LastFolder = $script:RunFolder }
            elseif ($outDir) { $script:LastFolder = $outDir }
            if ($script:CancelRequested) { $item.Status = 'Cancelled' }
            elseif ($hasExport) { $item.Status = 'Done' }
            elseif ($item.Report -and (Test-Path -LiteralPath $item.Report)) { $item.Status = 'Done' }
            elseif ($ExitCode -eq 0) { $item.Status = 'Done' }
            else {
                $item.Status = 'Failed'
                if (-not $item.Message) { $item.Message = "Exit code $ExitCode" }
            }
            Update-QueueGrid
            if ($item.Status -eq 'Done' -or $item.Status -eq 'Failed') { Write-CumulativeQueueReport }
        }
    }
    function Start-OneAuditProcess {
        param($next)
        $stage = 'init'
        try {
            $stage = 'paths'
            $self = [string](Get-GuiScriptPath)
            $exe = [string](Get-WindowsPowerShellExe)
            $computer = [string]$next.Computer
            if (-not $self -or -not $exe) {
                Write-UiLog 'Windows PowerShell 5.1 or this script path was not found.' 'ERROR'
                $next.Status = 'Failed'
                Update-QueueGrid
                return
            }
            $workRoot = [string]$script:WorkFolder
            if (-not $workRoot) { $workRoot = [string]$txtOut.Text.Trim() }
            if (-not (Test-Path -LiteralPath $workRoot)) { [void](New-Item -Path $workRoot -ItemType Directory -Force) }
            $short = $computer.Trim().TrimEnd('$')
            if ($short -match '\\') { $short = $short.Split('\')[-1] }
            if ($short -match '\.' -and $short -notmatch '^S-') { $short = $short.Split('.')[0] }
            $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
            $out = Join-Path $workRoot $short
            if (Test-Path -LiteralPath $out) { $out = Join-Path $workRoot ("{0}_{1}" -f $short, $stamp) }
            [void](New-Item -Path $out -ItemType Directory -Force)
            $log = Join-Path ([System.IO.Path]::GetTempPath()) ("adcomp-audit-{0}-{1}.log" -f $short, $stamp)
            try { [System.IO.File]::WriteAllText($log, '') } catch { }
            $next.WorkDir = $out
            $script:LastFolder = $script:RunFolder
            $stage = 'grid'
            $next.Status = 'Running'
            $next.Message = ''
            Update-QueueGrid
            $stage = 'arguments'
            $age = '60'
            try {
                $ageText = [string]$numAge.Text
                if ($ageText -match '^\d+$') { $age = $ageText }
            } catch { }
            $dc = [string]$txtServer.Text.Trim()
            if (-not $dc) { $dc = [string]$next.Server }
            $sb = New-Object System.Text.StringBuilder
            foreach ($piece in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $self, '-ComputerName', $computer, '-OutputPath', [string]$out, '-PasswordAgeThresholdDays', $age, '-AuditLogPath', [string]$log)) {
                if ($sb.Length -gt 0) { [void]$sb.Append(' ') }
                [void]$sb.Append((ConvertTo-QuotedArgument ([string]$piece)))
            }
            if ($dc) {
                [void]$sb.Append(' ')
                [void]$sb.Append((ConvertTo-QuotedArgument '-Server'))
                [void]$sb.Append(' ')
                [void]$sb.Append((ConvertTo-QuotedArgument $dc))
            }
            if ($script:GuiDeepAcl) {
                [void]$sb.Append(' ')
                [void]$sb.Append('-DeepAclScan')
            }
            if ($script:GuiFullAudit) {
                [void]$sb.Append(' ')
                [void]$sb.Append('-FullAudit')
            }
            $stage = 'process-start'
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $exe
            $psi.Arguments = $sb.ToString()
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $false
            $psi.RedirectStandardError = $false
            try { $psi.WorkingDirectory = [System.IO.Path]::GetDirectoryName($self) } catch { }
            Write-UiLog ("Starting {0} (DeepAclScan={1} FullAudit={2})" -f $computer, $script:GuiDeepAcl, $script:GuiFullAudit)
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            $started = $proc.Start()
            if (-not $started) { throw 'Windows PowerShell did not start.' }
            $stage = 'worker-add'
            $worker = New-Object PSObject
            Add-Member -InputObject $worker -NotePropertyName Proc -NotePropertyValue $proc
            Add-Member -InputObject $worker -NotePropertyName Item -NotePropertyValue $next
            Add-Member -InputObject $worker -NotePropertyName LogPath -NotePropertyValue ([string]$log)
            Add-Member -InputObject $worker -NotePropertyName OutDir -NotePropertyValue ([string]$out)
            Add-Member -InputObject $worker -NotePropertyName LogOffset -NotePropertyValue 0
            Add-Member -InputObject $worker -NotePropertyName Finished -NotePropertyValue $false
            [void]$script:Workers.Add($worker)
            Write-UiLog ("{0} | Process Id {1}" -f $computer, $proc.Id)
        } catch {
            throw ("Start {0} at {1}: {2}" -f [string]$next.Computer, $stage, $_.Exception.Message)
        }
    }
    function Start-NextQueuedAudit {
        if ($script:CancelRequested) {
            if (-not (Test-IsRunning)) {
                foreach ($q in $script:Queue) { if ($q.Status -eq 'Queued') { $q.Status = 'Cancelled' } }
                Update-QueueGrid
                $script:RunActive = $false
                $btnRun.Enabled = $true
                $btnCancel.Enabled = $false
                $progress.Style = [System.Windows.Forms.ProgressBarStyle]::Continuous
                Set-Status 'Cancelled.'
                Write-UiLog 'Queue cancelled.' 'WARN'
            }
            return
        }
        $max = 4
        try {
            $ptext = [string]$numParallel.Text
            if ($ptext -match '^\d+$') { $max = [int]$ptext }
        } catch { }
        if ($max -lt 1) { $max = 1 }
        if ($max -gt 8) { $max = 8 }
        while ((Get-LiveWorkerCount) -lt $max) {
            $next = $null
            foreach ($q in $script:Queue) { if ($q.Status -eq 'Queued') { $next = $q; break } }
            if (-not $next) { break }
            try { Start-OneAuditProcess $next } catch {
                Write-UiLog $_.Exception.Message 'ERROR'
                $next.Status = 'Failed'
                Update-QueueGrid
            }
        }
        $live = Get-LiveWorkerCount
        $queued = @($script:Queue | Where-Object { $_.Status -eq 'Queued' }).Count
        $running = @($script:Queue | Where-Object { $_.Status -eq 'Running' }).Count
        if ($live -eq 0 -and $queued -eq 0) {
            $script:RunActive = $false
            $btnRun.Enabled = $true
            $btnCancel.Enabled = $false
            $progress.Style = [System.Windows.Forms.ProgressBarStyle]::Continuous
            if ($progress.Maximum -lt 1) { $progress.Maximum = 1 }
            $progress.Value = [int]$progress.Maximum
            $done = @($script:Queue | Where-Object { $_.Status -eq 'Done' }).Count
            $fail = @($script:Queue | Where-Object { $_.Status -eq 'Failed' }).Count
            Write-CumulativeQueueReport
            $combinedCsv = ''
            if ($script:RunFolder) { $combinedCsv = Join-Path $script:RunFolder 'Computers.csv' }
            if ($combinedCsv -and (Test-Path -LiteralPath $combinedCsv) -and $script:WorkFolder -and (Test-Path -LiteralPath $script:WorkFolder)) {
                try { Remove-Item -LiteralPath $script:WorkFolder -Recurse -Force -ErrorAction SilentlyContinue } catch { }
            } elseif ($script:WorkFolder -and (Test-Path -LiteralPath $script:WorkFolder)) {
                Write-UiLog ("Kept per-computer exports in {0} because the combined CSV was not written." -f $script:WorkFolder) 'WARN'
            }
            Set-Status ("Finished. Done: {0}. Failed: {1}." -f $done, $fail)
            Write-UiLog 'Queue complete.' 'SUCCESS'
            if ((Test-GuiCheckBox $chkOpen) -and $script:LastReport -and (Test-Path -LiteralPath $script:LastReport)) {
                try { Start-Process -FilePath $script:LastReport } catch { }
            }
            return
        }
        $btnRun.Enabled = $false
        $btnCancel.Enabled = $true
        $progress.Style = [System.Windows.Forms.ProgressBarStyle]::Marquee
        $progress.MarqueeAnimationSpeed = 30
        Set-Status ("Running {0} of {1}, {2} queued..." -f $running, $max, $queued)
    }
    function Start-QueuedAudit {
        if (Test-IsRunning) { return }
        if ($script:Queue.Count -eq 0) {
            [void][System.Windows.Forms.MessageBox]::Show($form, 'Add at least one computer account to the queue.', 'Nothing to audit', 'OK', 'Information')
            return
        }
        if (-not $txtOut.Text.Trim()) {
            [void][System.Windows.Forms.MessageBox]::Show($form, 'Choose an output folder.', 'Output folder', 'OK', 'Warning')
            return
        }
        $stage = 'reset'
        try {
            $script:CancelRequested = $false
            $script:RunActive = $true
            $script:Workers = New-Object System.Collections.ArrayList
            $script:GuiDeepAcl = Test-GuiCheckBox $chkDeep
            $script:GuiFullAudit = Test-GuiCheckBox $chkFull
            $outRoot = [string]$txtOut.Text.Trim()
            if (-not (Test-Path -LiteralPath $outRoot)) { [void](New-Item -Path $outRoot -ItemType Directory -Force) }
            $script:RunFolder = Join-Path $outRoot ("ADComputerAudit_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
            $script:WorkFolder = Join-Path $script:RunFolder '_work'
            [void](New-Item -Path $script:RunFolder -ItemType Directory -Force)
            [void](New-Item -Path $script:WorkFolder -ItemType Directory -Force)
            $script:LastFolder = $script:RunFolder
            Write-UiLog ("Run folder: {0}" -f $script:RunFolder)
            Write-UiLog ("Options: DeepAclScan={0} FullAudit={1}" -f $script:GuiDeepAcl, $script:GuiFullAudit)
            foreach ($q in $script:Queue) {
                if ([string]$q.Status -ne 'Done') {
                    $q.Status = 'Queued'
                    $q.Message = ''
                    $q.WorkDir = ''
                    $q.Report = ''
                    $q.Critical = ''
                    $q.High = ''
                    $q.Medium = ''
                }
            }
            $stage = 'grid'
            Update-QueueGrid
            $stage = 'start'
            Start-NextQueuedAudit
        } catch {
            $script:RunActive = $false
            try { $btnRun.Enabled = $true } catch { }
            try { $btnCancel.Enabled = $false } catch { }
            $detail = "Run failed at {0}: {1}`r`n{2}`r`n{3}" -f $stage, $_.Exception.Message, $_.InvocationInfo.PositionMessage, $_.ScriptStackTrace
            Write-UiLog $detail 'ERROR'
            Write-GuiCrashLog $detail
            throw $detail
        }
    }
    function Stop-QueuedAudit {
        $script:CancelRequested = $true
        if (-not (Test-IsRunning)) { return }
        Write-UiLog 'Cancelling running audit process(es)...' 'WARN'
        foreach ($w in (Copy-WorkerList)) {
            try {
                if ($w.Proc -and -not $w.Proc.HasExited -and $w.Proc.Id -ne $PID) { $w.Proc.Kill() }
            } catch { Write-UiLog $_.Exception.Message 'ERROR' }
        }
    }
    function Open-SelectedReport {
        $items = Get-SelectedQueueItems
        $path = ''
        if ($items.Count -gt 0) { $path = [string]$items[0].Report }
        if (-not $path) { $path = $script:LastReport }
        if ($path -and (Test-Path -LiteralPath $path)) { Start-Process -FilePath $path }
        else { [void][System.Windows.Forms.MessageBox]::Show($form, 'No report is available for the selection yet.', 'Report', 'OK', 'Information') }
    }
    function Show-AdSearchDialog {
        $dlg = New-Object System.Windows.Forms.Form
        $dlg.Text = 'Find computer accounts (LDAP)'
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
        [void]$list.Columns.Add('Name', 160)
        [void]$list.Columns.Add('DNS', 240)
        [void]$list.Columns.Add('OS', 180)
        [void]$list.Columns.Add('OU', 140)
        $dlg.Controls.AddRange(@($searchBox, $btnGo, $btnPick, $list))
        $doSearch = {
            $term = $searchBox.Text.Trim()
            $list.BeginUpdate(); $list.Items.Clear()
            try {
                $rows = Search-GuiDirectoryComputers -Term $term -ServerHint $txtServer.Text.Trim()
                foreach ($c in $rows) {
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
                [void][System.Windows.Forms.MessageBox]::Show($dlg, $_.Exception.Message, 'Search failed', 'OK', 'Error')
            }
            $list.EndUpdate()
        }
        $btnGo.Add_Click($doSearch)
        $searchBox.Add_KeyDown({ if ($_.KeyCode -eq 'Enter') { & $doSearch; $_.SuppressKeyPress = $true } })
        $btnPick.Add_Click({
            $incoming = New-GuiList
            foreach ($it in $list.SelectedItems) {
                $c = $it.Tag
                $name = [string]$c.SamAccountName
                if (-not $name) { $name = [string]$c.Name }
                $incoming.Add((New-QueueItem $name $txtServer.Text))
            }
            $result = Add-QueueItems $script:Queue $incoming
            Update-QueueGrid
            Write-UiLog ("Added {0} from LDAP search ({1} duplicate(s) skipped)." -f $result.Added, $result.Skipped)
            $dlg.Close()
        })
        [void]$dlg.ShowDialog($form)
    }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 400
    $timer.Add_Tick({
        try {
            foreach ($w in (Copy-WorkerList)) {
                try { Drain-WorkerLog $w } catch { }
                if ($w.Proc -and $w.Proc.HasExited -and -not $w.Finished) {
                    $code = 1
                    try { $code = $w.Proc.ExitCode } catch { }
                    Complete-Worker -Worker $w -ExitCode $code
                }
            }
            if ($script:RunActive) { Start-NextQueuedAudit }
        } catch { }
    })
    $timer.Start()

    $btnAdd.Add_Click({
        try {
            $text = $txtAdd.Text
            if ($txtAdd.ForeColor -eq $script:colMuted) { $text = '' }
            if ([string]::IsNullOrWhiteSpace($text)) {
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Enter a computer account, or paste a list.', 'Add', 'OK', 'Information')
                return
            }
            Add-AccountsFromText $text
            $txtAdd.Text = $placeholder
            $txtAdd.ForeColor = $script:colMuted
        } catch { [void][System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Add failed', 'OK', 'Error') }
    })
    $txtAdd.Add_KeyDown({
        if ($_.KeyCode -eq 'Enter' -and -not $_.Shift) { $btnAdd.PerformClick(); $_.SuppressKeyPress = $true }
    })
    $btnCsv.Add_Click({
        try {
            $dlg = New-Object System.Windows.Forms.OpenFileDialog
            $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
            $dlg.Title = 'Import computer accounts'
            if ($dlg.ShowDialog($form) -ne 'OK') { return }
            $raw = @(Import-Csv -LiteralPath $dlg.FileName)
            $rows = ConvertTo-QueueRowsFromCsv $raw
            $result = Add-QueueItems $script:Queue $rows
            Update-QueueGrid
            Write-UiLog ("Imported {0} from CSV ({1} duplicate(s) skipped): {2}" -f $result.Added, $result.Skipped, $dlg.FileName)
        } catch { [void][System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'CSV import failed', 'OK', 'Error') }
    })
    $btnAd.Add_Click({ try { Show-AdSearchDialog } catch { [void][System.Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'AD search', 'OK', 'Error') } })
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
        $fb.Description = 'Audit output folder'
        if ($txtOut.Text -and (Test-Path -LiteralPath $txtOut.Text)) { $fb.SelectedPath = $txtOut.Text }
        if ($fb.ShowDialog($form) -eq 'OK') { $txtOut.Text = $fb.SelectedPath }
    })
    $btnRun.Add_Click({
        try { Start-QueuedAudit } catch {
            $detail = [string]$_.Exception.Message
            if ($_.ScriptStackTrace) { $detail = $detail + "`r`n" + [string]$_.ScriptStackTrace }
            Write-UiLog $detail 'ERROR'
            Write-GuiCrashLog $detail
            [void][System.Windows.Forms.MessageBox]::Show($form, $detail, 'Run', 'OK', 'Error')
        }
    })
    $btnCancel.Add_Click({ try { Stop-QueuedAudit } catch { } })
    $btnFolder.Add_Click({
        $folder = $script:LastFolder
        if (-not $folder) { $folder = $txtOut.Text.Trim() }
        if ($folder -and (Test-Path -LiteralPath $folder)) { Start-Process -FilePath $folder }
    })
    $dgv.Add_CellDoubleClick({ Open-SelectedReport })
    $miOpen.Add_Click({ Open-SelectedReport })
    $miFolder.Add_Click({ $btnFolder.PerformClick() })
    $miCopy.Add_Click({
        $items = Get-SelectedQueueItems
        if ($items.Count) { [System.Windows.Forms.Clipboard]::SetText($items[0].Computer) }
    })
    $form.Add_KeyDown({
        if ($_.Control -and $_.KeyCode -eq 'Enter') { $btnRun.PerformClick() }
        if ($_.KeyCode -eq 'Delete' -and $dgv.Focused) { $btnDel.PerformClick() }
    })
    $form.Add_Shown({ Set-SplitContainerLayout $splitTop })
    $splitTop.Add_SizeChanged({ Set-SplitContainerLayout $splitTop })
    $form.Add_FormClosing({
        $timer.Stop()
        foreach ($w in (Copy-WorkerList)) {
            if ($w.Proc -and -not $w.Proc.HasExited -and $w.Proc.Id -ne $PID) {
                try { $w.Proc.Kill() } catch { }
            }
        }
    })
    $txtAdd.Add_LostFocus({
        if ([string]::IsNullOrWhiteSpace($txtAdd.Text)) {
            $txtAdd.Text = $placeholder
            $txtAdd.ForeColor = $script:colMuted
        }
    })
    Update-QueueGrid
    Write-UiLog ("GUI {0} ready. File: {1}" -f $script:GuiVersion, (Get-GuiScriptPath))
    Write-UiLog ("If the window ever closes, the crash log is {0}" -f $script:GuiCrashLog)
    Set-Status 'Ready. Add computer accounts, then Run queued audit.'
    try {
        [void]$form.ShowDialog()
    } catch {
        Write-GuiCrashLog ("$($_.Exception.Message)`r`n$($_.ScriptStackTrace)")
        throw
    }
}

#endregion

#region ---------------------------------------------------------------- Bootstrap

if ($SelfTest) {
    $failures = New-Object System.Collections.Generic.List[string]
    if ((Get-FirstTextValue 'AZOMIVP2202') -ne 'AZOMIVP2202') { $failures.Add('Get-FirstTextValue string') }
    if ((Get-FirstTextValue @('AZOMIVP2202.OMI.COM', 'other')) -ne 'AZOMIVP2202.OMI.COM') { $failures.Add('Get-FirstTextValue array') }
    $wrong = [string]('AZOMIVP2202'[0])
    if ($wrong -ne 'A') { $failures.Add('character-index pitfall changed') }
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $sidBytes = New-Object byte[] $sidObj.BinaryLength
        $sidObj.GetBinaryForm($sidBytes, 0)
        if ((Get-SidString $sidBytes) -ne 'S-1-5-32-544') { $failures.Add('Get-SidString byte[]') }
        $asObjects = New-Object object[] $sidBytes.Length
        for ($i = 0; $i -lt $sidBytes.Length; $i++) { $asObjects[$i] = $sidBytes[$i] }
        if ((Get-SidString $asObjects) -ne 'S-1-5-32-544') { $failures.Add('Get-SidString object[]') }
        if ((Get-SidString 'S-1-5-32-544') -ne 'S-1-5-32-544') { $failures.Add('Get-SidString string') }
    }
    catch {
        if ("$($_.Exception.Message)$($_.Exception.InnerException.Message)" -notmatch 'not supported on this platform') {
            $failures.Add("Get-SidString: $($_.Exception.Message)")
        }
    }
    $one = @(Get-LdapValueList 'CN=Test,DC=x')
    if ($one.Count -ne 1 -or $one[0] -ne 'CN=Test,DC=x') { $failures.Add('Get-LdapValueList string') }
    $names = Split-ComputerNameList "APP01`n# comment`nFILE01$; DC01"
    if ($names.Count -ne 3 -or $names[0] -ne 'APP01' -or $names[2] -ne 'DC01') { $failures.Add('Split-ComputerNameList') }
    $dn = 'CN=APP01,OU=Servers,DC=contoso,DC=com'
    $dnList = Split-ComputerNameList $dn
    if ($dnList.Count -ne 1 -or $dnList[0] -ne $dn) { $failures.Add('DN not split on commas') }
    $q = New-GuiList
    $r1 = Add-QueueItems $q @((New-QueueItem 'APP01$' 'dc01'), (New-QueueItem 'APP01$' 'dc01'))
    if ($r1.Added -ne 1 -or $r1.Skipped -ne 1 -or $q.Count -ne 1) { $failures.Add('Queue dedupe') }
    if ((ConvertTo-QuotedArgument '-File') -ne '-File') { $failures.Add('Switch is quoted') }
    if ((ConvertTo-QuotedArgument 'APP01$') -ne '"APP01$"') { $failures.Add('SAM $ is not quoted') }
    $src = Get-Content -LiteralPath $PSCommandPath -Raw
    if ($src -match '\.HostName\[0\]') { $failures.Add('DC HostName indexed as a character') }
    if ($src -notmatch 'function Show-AdComputerAuditGui') { $failures.Add('GUI is missing from this script') }
    if ($src -notmatch 'chkFull' -or $src -notmatch 'numParallel') { $failures.Add('GUI speed options missing') }
    if ($src -notmatch 'AuditLogPath') { $failures.Add('Child audit log path parameter missing') }
    if ($src -notmatch "GuiVersion = '1.7'") { $failures.Add('GUI version is not 1.7') }
    if ($src -match 'DeepAclScan -and -not \$script:Ldap') { $failures.Add('Deep ACL still skips LDAP') }
    if ($src -notmatch 'Search-AuditDirectoryInto') { $failures.Add('Directory search helper missing') }
    if ($src -notmatch 'Deep ACL scan completed') { $failures.Add('Deep ACL completion finding missing') }
    $clsName = Get-ObjectClassName @('top', 'organizationalUnit')
    if ($clsName -ne 'organizationalUnit') { $failures.Add('Get-ObjectClassName last class') }
    if ($src -match 'GuiDeepAcl -or \$script:GuiFullAudit\) \{ \$max = 1 \}') { $failures.Add('Deep ACL still forces serial workers') }
    if ($src -notmatch 'RowCount = \$qcount') { $failures.Add('Grid RowCount path missing') }
    if ($src -match '@\(\$script:Workers\)') { $failures.Add('Workers still enumerated with @()') }
    if ($src -notmatch 'New-CumulativeAuditReport') { $failures.Add('Combined queue report missing') }
    if ($src -notmatch 'GuiDeepAcl') { $failures.Add('Deep ACL snapshot missing') }
    if ($src -match '\$jsons = @\(Get-QueueJsonFiles\)') { $failures.Add('Combined report still wraps JSON list with @()') }
    if ($src -notmatch 'Import-CsvRowsInto') { $failures.Add('CSV combine helper missing') }
    if ($src -notmatch 'combinedCsv') { $failures.Add('Combined CSV gate before deleting _work is missing') }
    $cumulDir = Join-Path ([System.IO.Path]::GetTempPath()) ('adcomp-cumul-' + [guid]::NewGuid().ToString('n'))
    try {
        [void](New-Item -Path $cumulDir -ItemType Directory -Force)
        $j1 = [ordered]@{
            Metadata = @{ Computer = 'APP01'; Domain = 'contoso.com'; DomainController = 'dc01' }
            Summary  = @{ Critical = 1; High = 0; Medium = 0; Low = 0; Info = 0 }
            Findings = @(@{ Computer = 'APP01'; Severity = 'Critical'; Category = 't'; Title = 'one'; Detail = ''; Recommendation = '' })
            Sections = @{ 'Computer configuration' = @(@{ Name = 'APP01'; Enabled = 'True' }) }
        }
        $j2 = [ordered]@{
            Metadata = @{ Computer = 'APP02'; Domain = 'contoso.com'; DomainController = 'dc01' }
            Summary  = @{ Critical = 0; High = 1; Medium = 0; Low = 0; Info = 0 }
            Findings = @(@{ Computer = 'APP02'; Severity = 'High'; Category = 't'; Title = 'two'; Detail = ''; Recommendation = '' })
            Sections = @{ 'Computer configuration' = @(@{ Name = 'APP02'; Enabled = 'True' }) }
        }
        $p1 = Join-Path $cumulDir 'a.json'; $p2 = Join-Path $cumulDir 'b.json'
        [System.IO.File]::WriteAllText($p1, (ConvertTo-Json $j1 -Depth 6), (New-Object System.Text.UTF8Encoding $false))
        [System.IO.File]::WriteAllText($p2, (ConvertTo-Json $j2 -Depth 6), (New-Object System.Text.UTF8Encoding $false))
        $html = New-CumulativeAuditReport -OutputPath $cumulDir -JsonFile @($p1, $p2)
        if (-not (Test-Path -LiteralPath $html)) { $failures.Add('Combined HTML missing') }
        if (-not (Test-Path -LiteralPath (Join-Path $cumulDir 'Findings.csv'))) { $failures.Add('Combined Findings.csv missing') }
        if (-not (Test-Path -LiteralPath (Join-Path $cumulDir 'Computers.csv'))) { $failures.Add('Combined Computers.csv missing') }
        $csv = Get-Content -LiteralPath (Join-Path $cumulDir 'Findings.csv') -Raw
        if ($csv -notmatch 'APP01' -or $csv -notmatch 'APP02') { $failures.Add('Combined Findings.csv missing both computers') }
        $wroot = Join-Path $cumulDir 'work'
        $w1 = Join-Path $wroot 'HOST01'
        $w2 = Join-Path $wroot 'HOST02'
        $outCsv = Join-Path $cumulDir 'fromcsv'
        [void](New-Item -Path $w1 -ItemType Directory -Force)
        [void](New-Item -Path $w2 -ItemType Directory -Force)
        [void](New-Item -Path $outCsv -ItemType Directory -Force)
        $utf8 = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText((Join-Path $w1 'Findings.csv'), "Computer,Severity,Category,Title,Detail,Recommendation`r`nHOST01,Critical,t,one,,`r`n", $utf8)
        [System.IO.File]::WriteAllText((Join-Path $w2 'Findings.csv'), "Computer,Severity,Category,Title,Detail,Recommendation`r`nHOST02,High,t,two,,`r`n", $utf8)
        [System.IO.File]::WriteAllText((Join-Path $w1 'Computer_configuration.csv'), "Name,Enabled`r`nHOST01,True`r`n", $utf8)
        [System.IO.File]::WriteAllText((Join-Path $w2 'Computer_configuration.csv'), "Name,Enabled`r`nHOST02,True`r`n", $utf8)
        $workList = New-Object System.Collections.ArrayList
        [void]$workList.Add($w1)
        [void]$workList.Add($w2)
        $htmlCsv = New-CumulativeAuditReport -OutputPath $outCsv -WorkDir $workList
        if (-not (Test-Path -LiteralPath $htmlCsv)) { $failures.Add('CSV combined HTML missing') }
        if (-not (Test-Path -LiteralPath (Join-Path $outCsv 'Computers.csv'))) { $failures.Add('CSV combined Computers.csv missing') }
        $compCsv = Get-Content -LiteralPath (Join-Path $outCsv 'Computers.csv') -Raw
        if ($compCsv -notmatch 'HOST01' -or $compCsv -notmatch 'HOST02') { $failures.Add('CSV combined Computers.csv missing both computers') }
        $findCsv2 = Get-Content -LiteralPath (Join-Path $outCsv 'Findings.csv') -Raw
        if ($findCsv2 -notmatch 'HOST01' -or $findCsv2 -notmatch 'HOST02') { $failures.Add('CSV combined Findings.csv missing both computers') }
        $outOne = Join-Path $cumulDir 'fromone'
        [void](New-Item -Path $outOne -ItemType Directory -Force)
        $htmlOne = New-CumulativeAuditReport -OutputPath $outOne -WorkDir $w1
        if (-not (Test-Path -LiteralPath (Join-Path $outOne 'Computers.csv'))) { $failures.Add('Single WorkDir Computers.csv missing') }
        $oneCsv = Get-Content -LiteralPath (Join-Path $outOne 'Computers.csv') -Raw
        if ($oneCsv -notmatch 'HOST01') { $failures.Add('Single WorkDir did not keep the folder path') }
    } catch {
        $failures.Add("Cumulative report: $($_.Exception.Message)")
    } finally {
        try { Remove-Item -LiteralPath $cumulDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
    $argLine = ConvertTo-ProcessArgumentString @('-File', 'C:\Tools\Invoke-ADComputerSecurityAudit.ps1', '-ComputerName', 'APP01$')
    if ($argLine -notmatch '-File' -or $argLine -notmatch 'APP01') { $failures.Add('ConvertTo-ProcessArgumentString array') }
    if ($src -match 'exit \$p\.ExitCode') { $failures.Add('STA relaunch exits the host') }
    if ($src -match '\$splitTop\.Panel2MinSize = 220') { $failures.Add('Splitter mins set at construct') }
    $emptyFlat = @(ConvertTo-FlatObject @())
    if ($emptyFlat.Count -ne 0) { $failures.Add('ConvertTo-FlatObject empty') }
    $frag = Get-AuditHtmlFragment @()
    if ($frag -notmatch 'No data') { $failures.Add('Get-AuditHtmlFragment empty') }
    $frag2 = Get-AuditHtmlFragment @([pscustomobject]@{ Severity = 'High'; Title = 't' })
    if ($frag2 -notmatch 'High' -or $frag2 -notmatch '<table') { $failures.Add('Get-AuditHtmlFragment row') }
    $bytes = [System.IO.File]::ReadAllBytes($PSCommandPath)
    if ($bytes.Length -eq 0 -or $bytes[0] -ne 0x23) { $failures.Add('Script does not start with # (BOM?)') }
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { $failures.Add('Script is not 7-bit ASCII') }
    if ($failures.Count) { throw ("Self-test failed:`n - " + ($failures -join "`n - ")) }
    Write-Host 'Self-test passed' -ForegroundColor Green
    return
}

$wantGui = [bool]$Gui
if (-not $wantGui -and [string]::IsNullOrWhiteSpace($ComputerName)) { $wantGui = $true }
if ($wantGui) {
    Show-AdComputerAuditGui
    return
}

$Identity = $ComputerName.Trim()
if ($Identity -match '\\') { $Identity = $Identity.Split('\')[-1] }
if ($Identity -match '\.' -and $Identity -notmatch '^S-') { $Identity = $Identity.Split('.')[0] }
$Identity = $Identity.TrimEnd('$')

if (-not $OutputPath) {
    $base = ''
    try { $base = [Environment]::GetFolderPath('Desktop') } catch { }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = [string]$env:TEMP }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = (Get-Location).Path }
    $OutputPath = Join-Path -Path $base -ChildPath ("ADComputerAudit_{0}_{1}" -f $Identity, (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

$AD = @{}
if ($Credential) { $AD['Credential'] = $Credential }
$Server = Resolve-AuditServer $Server
if (-not $Server) {
    throw 'Could not discover a domain controller. Specify -Server with a DC FQDN (for example AZOMIVP2202.OMI.COM).'
}
$AD['Server'] = $Server

Write-Host ''
Write-Host "AD Computer Security Audit - $Identity (DC: $Server)" -ForegroundColor White
Write-Host ('-' * 70)
Write-FileLog ("AD Computer Security Audit - {0} (DC: {1})" -f $Identity, $Server)

$Domain = $null
$Forest = $null
$RootDSE = $null
if ($script:HasAdModule) {
    try {
        $Domain = Get-ADDomain @AD
        $Forest = Get-ADForest @AD
        $RootDSE = Get-ADRootDSE @AD
    }
    catch {
        Write-Warning "ADWS via $Server failed: $($_.Exception.Message)"
        Write-FileLog ("WARNING: ADWS via {0} failed: {1}" -f $Server, $_.Exception.Message)
        Write-Host '[*] ADWS rejected this logon. Binding with LDAP/ADSI...' -ForegroundColor Cyan
        Write-FileLog '[*] ADWS rejected this logon. Binding with LDAP/ADSI...'
    }
}
else {
    Write-Host '[*] Binding with LDAP/ADSI...' -ForegroundColor Cyan
    Write-FileLog '[*] Binding with LDAP/ADSI...'
}
if (-not $Domain) {
    $ldapConn = Connect-LdapAudit $Server
    if (-not $ldapConn) { throw "Unable to query Active Directory via $Server (ADWS and LDAP both failed)." }
    $Domain = $ldapConn.Domain
    $Forest = $ldapConn.Forest
    $RootDSE = $ldapConn.RootDSE
    $Server = $ldapConn.Server
    $AD['Server'] = $Server
}

$DomainSid = Get-SidString $Domain.DomainSID
if (-not $DomainSid) { $DomainSid = [string]$Domain.DomainSID }
$RootDomainSid = $DomainSid
if ($Forest.RootDomain -ne $Domain.DNSRoot) {
    try {
        $rdParams = @{ Identity = $Forest.RootDomain; Server = $Forest.RootDomain }
        if ($Credential) { $rdParams['Credential'] = $Credential }
        $RootDomainSid = (Get-ADDomain @rdParams).DomainSID.Value
    }
    catch { Write-Warning "Could not resolve forest root domain SID; Enterprise-level groups will be matched by name only." }
}

Write-Section 'Loading schema and extended-rights GUID map'
$SchemaAttributes = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
$script:SchemaMap['5b47d60f-6090-40b2-9f37-2a4de88f3063'] = 'msDS-KeyCredentialLink'
$script:SchemaMap['3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'] = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
$script:SchemaMap['bf967a68-0de6-11d0-a285-00aa003049e2'] = 'userAccountControl'
$script:SchemaMap['f3a64788-5306-11d1-a9c5-0000f80367c1'] = 'servicePrincipalName'
$script:RightsMap['00299570-246d-11d0-a768-00aa006e0529'] = 'Reset Password'
$script:RightsMap['1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'] = 'Replicating Directory Changes'
$script:RightsMap['1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'] = 'Replicating Directory Changes All'
try {
    if ($FullAudit -and -not $script:Ldap -and $RootDSE.schemaNamingContext) {
        Get-ADObject -SearchBase $RootDSE.schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName, schemaIDGUID -ResultPageSize 1000 @AD |
            ForEach-Object {
                $script:SchemaMap[([guid]$_.schemaIDGUID).ToString()] = $_.lDAPDisplayName
                [void]$SchemaAttributes.Add($_.lDAPDisplayName)
            }
        Get-ADObject -SearchBase ("CN=Extended-Rights," + $RootDSE.configurationNamingContext) -LDAPFilter '(objectClass=controlAccessRight)' -Properties displayName, rightsGuid -ResultPageSize 1000 @AD |
            ForEach-Object { $script:RightsMap[([guid]$_.rightsGuid).ToString()] = $_.displayName }
    }
}
catch { Write-Warning "Schema GUID map was not loaded: $($_.Exception.Message). Well-known GUIDs are still used." }

$wantedProps = @('userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'whenCreated', 'whenChanged', 'operatingSystem',
    'operatingSystemVersion', 'dNSHostName', 'servicePrincipalName', 'msDS-AllowedToDelegateTo',
    'msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-SupportedEncryptionTypes', 'mS-DS-CreatorSID', 'memberOf',
    'primaryGroupID', 'sIDHistory', 'adminCount', 'managedBy', 'description', 'msDS-KeyCredentialLink',
    'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime', 'msDS-HostServiceAccount', 'nTSecurityDescriptor',
    'logonCount', 'objectSid', 'userCertificate', 'altSecurityIdentities', 'userPrincipalName', 'isCriticalSystemObject')
if ($SchemaAttributes.Count -eq 0) {
    foreach ($p in $wantedProps) { [void]$SchemaAttributes.Add($p) }
}
$computerProps = @($wantedProps | Where-Object { $SchemaAttributes.Contains($_) })
if ($computerProps.Count -eq 0) { $computerProps = $wantedProps }

if ($script:Ldap) {
    $Computer = Get-LdapComputer $Identity
}
else {
    try { $Computer = Get-ADComputer -Identity $Identity -Properties $computerProps @AD }
    catch { throw "Computer '$Identity' not found in $($Domain.DNSRoot): $($_.Exception.Message)" }
}

$Sam = $Computer.SamAccountName
$DN = $Computer.DistinguishedName
$script:AuditComputer = [string]$Computer.Name
if (-not $script:AuditComputer) { $script:AuditComputer = [string]$Identity }
$CompSid = Get-SidString $Computer.SID
if (-not $CompSid) { $CompSid = Get-SidString $Computer.objectSid }
if (-not $CompSid) { throw "Computer '$Identity' was found but objectSid was empty." }

$DCs = @()
if ($FullAudit -or $DeepAclScan) {
    $dcRows = New-Object System.Collections.ArrayList
    try {
        Search-AuditDirectoryInto -Base $Domain.DistinguishedName -LdapFilter '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' -Properties @('name', 'dNSHostName', 'distinguishedName', 'userAccountControl') -Target $dcRows
        foreach ($d in $dcRows) {
            $uacDc = 0
            try { $uacDc = [long]$d.userAccountControl } catch { $uacDc = 0 }
            $hostName = [string]$d.dNSHostName
            if (-not $hostName) { $hostName = [string]$d.Name }
            $DCs += [pscustomobject]@{
                HostName         = $hostName
                Name             = [string]$d.Name
                ComputerObjectDN = [string]$d.DistinguishedName
                IsReadOnly       = [bool]($uacDc -band 0x04000000)
            }
        }
    }
    catch { Write-Warning "Could not enumerate domain controllers: $($_.Exception.Message)" }
}
if ($DCs.Count -eq 0) {
    $shortDc = ($Server -split '\.')[0]
    $DCs = @([pscustomobject]@{ HostName = $Server; Name = $shortDc; ComputerObjectDN = ''; IsReadOnly = $false })
}
$DcHostNames = @($DCs | ForEach-Object { Get-FirstTextValue $_.HostName })
$DcNameSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($d in $DCs) {
    [void]$DcNameSet.Add((Get-FirstTextValue $d.HostName))
    [void]$DcNameSet.Add((Get-FirstTextValue $d.Name))
}

$Ctx = @{
    IsDC       = [bool](@($DCs | Where-Object { $_.ComputerObjectDN -eq $DN }).Count)
    IsRODC     = [bool](@($DCs | Where-Object { $_.ComputerObjectDN -eq $DN -and $_.IsReadOnly }).Count)
    Groups     = New-Object System.Collections.Generic.List[object]
    TokenSids  = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    EffectiveSids = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    SidHistory = @()
}
[void]$Ctx.TokenSids.Add($CompSid)
[void]$Ctx.EffectiveSids.Add($CompSid)
foreach ($b in $BroadSids.Keys) { [void]$Ctx.EffectiveSids.Add($b) }

$PrivilegedSids = @{
    "$DomainSid-512"     = @('Domain Admins', 'Critical')
    "$RootDomainSid-519" = @('Enterprise Admins', 'Critical')
    "$RootDomainSid-518" = @('Schema Admins', 'Critical')
    'S-1-5-32-544'       = @('Administrators (BUILTIN)', 'Critical')
    "$DomainSid-516"     = @('Domain Controllers', 'Critical')
    "$DomainSid-521"     = @('Read-only Domain Controllers', 'High')
    "$RootDomainSid-498" = @('Enterprise Read-only Domain Controllers', 'High')
    "$DomainSid-526"     = @('Key Admins', 'High')
    "$RootDomainSid-527" = @('Enterprise Key Admins', 'High')
    "$DomainSid-520"     = @('Group Policy Creator Owners', 'High')
    "$DomainSid-517"     = @('Cert Publishers', 'Medium')
    'S-1-5-32-548'       = @('Account Operators', 'High')
    'S-1-5-32-549'       = @('Server Operators', 'High')
    'S-1-5-32-550'       = @('Print Operators', 'High')
    'S-1-5-32-551'       = @('Backup Operators', 'High')
    'S-1-5-32-552'       = @('Replicator', 'Medium')
    'S-1-5-32-557'       = @('Incoming Forest Trust Builders', 'Medium')
    'S-1-5-32-578'       = @('Hyper-V Administrators', 'Medium')
    'S-1-5-32-582'       = @('Storage Replica Administrators', 'Medium')
    'S-1-5-32-569'       = @('Cryptographic Operators', 'Low')
    'S-1-5-32-573'       = @('Event Log Readers', 'Low')
}
$PrivilegedNames = @{
    'DnsAdmins'                    = 'High'
    'DnsUpdateProxy'               = 'Medium'
    'Exchange Windows Permissions' = 'Critical'
    'Exchange Trusted Subsystem'   = 'High'
    'Organization Management'      = 'High'
}
$DcExpectedGroupSids = @("$DomainSid-516", "$DomainSid-521", "$RootDomainSid-498", 'S-1-5-32-544')

$ExpectedAdminSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', 'S-1-3-0', 'S-1-5-32-560', 'S-1-5-32-561',
    "$DomainSid-512", "$RootDomainSid-519", "$DomainSid-516", "$DomainSid-521", "$RootDomainSid-498",
    "$DomainSid-526", "$RootDomainSid-527", "$DomainSid-517")
$DefaultNotableSids = @{ 'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-550' = 'Print Operators' }
$HighRiskTrustees = @('S-1-1-0', 'S-1-5-11', 'S-1-5-15', 'S-1-5-7', 'S-1-5-32-545', 'S-1-5-32-554',
    "$DomainSid-513", "$DomainSid-514", "$DomainSid-515")

#endregion

#region ---------------------------------------------------------------- 1. Computer account configuration

Invoke-AuditSection 'Computer account configuration' {
    $cat = 'Computer account configuration'
    $uac = [long]$Computer.userAccountControl
    $flagNames = @($UacFlags.Keys | Where-Object { Test-Flag $uac $UacFlags[$_] })
    $pwdSet = ConvertFrom-FileTime $Computer.pwdLastSet
    $lastLogon = ConvertFrom-FileTime $Computer.lastLogonTimestamp
    $sidHistory = @(@($Computer.sIDHistory) | Where-Object { $_ } | ForEach-Object { Get-SidString $_ })
    $creatorSid = Get-SidString $Computer.'mS-DS-CreatorSID'
    $creatorName = ''
    if ($creatorSid) { $creatorName = "$(Resolve-Sid $creatorSid) ($creatorSid)" }
    $lapsLegacy = ConvertFrom-FileTime $Computer.'ms-Mcs-AdmPwdExpirationTime'
    $lapsWindows = ConvertFrom-FileTime $Computer.'msLAPS-PasswordExpirationTime'
    $keyCreds = @($Computer.'msDS-KeyCredentialLink' | Where-Object { $_ }).Count
    $altSec = @($Computer.altSecurityIdentities | Where-Object { $_ })

    $Ctx.UacFlagNames = $flagNames
    $Ctx.PwdLastSet = $pwdSet
    $Ctx.LastLogon = $lastLogon
    $Ctx.SidHistory = $sidHistory
    $Ctx.CreatorSid = $creatorSid
    $Ctx.LapsLegacyExpiry = $lapsLegacy
    $Ctx.LapsWindowsExpiry = $lapsWindows
    foreach ($s in $sidHistory) { [void]$Ctx.TokenSids.Add($s); [void]$Ctx.EffectiveSids.Add($s) }

    $script:Data['Computer configuration'] = [pscustomobject][ordered]@{
        Name                   = $Computer.Name
        SamAccountName         = $Sam
        DistinguishedName      = $DN
        SID                    = $CompSid
        Enabled                = $Computer.Enabled
        IsDomainController     = $Ctx.IsDC
        IsReadOnlyDC           = $Ctx.IsRODC
        DNSHostName            = $Computer.dNSHostName
        OperatingSystem        = ("{0} {1}" -f $Computer.operatingSystem, $Computer.operatingSystemVersion).Trim()
        Created                = $Computer.whenCreated
        Modified               = $Computer.whenChanged
        LastLogonTimestamp     = $lastLogon
        PasswordLastSet        = $pwdSet
        LogonCount             = $Computer.logonCount
        UserAccountControl     = ("{0} ({1})" -f $uac, ($flagNames -join ', '))
        PrimaryGroupID         = $Computer.primaryGroupID
        AdminCount             = $Computer.adminCount
        ManagedBy              = $Computer.managedBy
        Creator                = $creatorName
        SIDHistory             = ($sidHistory -join '; ')
        ServicePrincipalNames  = (@($Computer.servicePrincipalName) -join '; ')
        KeyCredentialLinkCount = $keyCreds
        AltSecurityIdentities  = ($altSec -join '; ')
        UserCertificateCount   = @($Computer.userCertificate | Where-Object { $_ }).Count
        LegacyLapsExpiry       = $lapsLegacy
        WindowsLapsExpiry      = $lapsWindows
        Description            = $Computer.description
        DeepAclScan            = [bool]$DeepAclScan
        DirectoryTransport     = $(if ($script:Ldap) { 'LDAP' } else { 'ADWS' })
    }

    if (-not $Computer.Enabled) {
        Add-Finding $cat 'Info' 'Account is disabled' 'Disabled accounts cannot authenticate, but their ACLs, delegation and group memberships remain and could be re-enabled.' 'Delete the account if the device is decommissioned.'
    }
    if ($Computer.Enabled -and $lastLogon -and ((Get-Date) - $lastLogon).TotalDays -gt $StaleLogonThresholdDays) {
        Add-Finding $cat 'Medium' "Stale enabled account (last logon $([int]((Get-Date) - $lastLogon).TotalDays) days ago)" "lastLogonTimestamp: $lastLogon" 'Disable and later remove stale computer accounts; stale accounts are attractive for takeover.'
    }
    if ($Computer.Enabled -and -not $lastLogon -and $Computer.whenCreated -and ((Get-Date) - $Computer.whenCreated).TotalDays -gt 14) {
        Add-Finding $cat 'Medium' 'Enabled account has never logged on' "Created $($Computer.whenCreated)." 'Verify the device exists. Pre-staged accounts that were never joined may have predictable passwords.'
    }
    if (-not $Ctx.IsDC -and ($Computer.primaryGroupID -eq 516 -or $Computer.primaryGroupID -eq 521)) {
        Add-Finding $cat 'Critical' "Non-DC account has domain controller primary group ($($Computer.primaryGroupID))" 'A primaryGroupID of 516/521 grants DC-level rights (e.g. replication) and is a known persistence technique.' 'Reset primaryGroupID to 515 (Domain Computers) and investigate who changed it.'
    }
    if (-not $Ctx.IsDC -and (Test-Flag $uac $UacFlags.SERVER_TRUST_ACCOUNT)) {
        Add-Finding $cat 'Critical' 'SERVER_TRUST_ACCOUNT flag on non-DC account' 'The account is flagged as a domain controller in userAccountControl.' 'Investigate immediately and set the WORKSTATION_TRUST_ACCOUNT flag.'
    }
    if (-not $Ctx.IsRODC -and (Test-Flag $uac $UacFlags.PARTIAL_SECRETS_ACCOUNT)) {
        Add-Finding $cat 'Critical' 'PARTIAL_SECRETS_ACCOUNT (RODC) flag on non-RODC account' 'The account is flagged as a read-only DC.' 'Investigate immediately.'
    }
    if ($sidHistory.Count -gt 0) {
        $sev = 'High'
        foreach ($s in $sidHistory) {
            if ($s -match '-(512|516|518|519|498|521)$' -or $s -eq 'S-1-5-32-544') { $sev = 'Critical' }
        }
        $names = ($sidHistory | ForEach-Object { "$(Resolve-Sid $_) ($_)" }) -join '; '
        Add-Finding $cat $sev 'sIDHistory is populated' $names 'Remove sIDHistory once migration is complete; privileged SIDs in sIDHistory grant those privileges.'
    }
    if ($Computer.adminCount -eq 1) {
        Add-Finding $cat 'Medium' 'adminCount = 1 (AdminSDHolder protected now or in the past)' 'The account is or was a member of a protected group; its ACL is managed by SDProp.' 'Confirm whether the privileged membership is still required; clear adminCount and restore inheritance if not.'
    }
    if ($keyCreds -gt 0) {
        Add-Finding $cat 'Low' "msDS-KeyCredentialLink contains $keyCreds value(s)" 'Key credentials can be legitimate (Windows Hello / device registration) but are also used for Shadow Credentials attacks.' 'Verify each key credential maps to a known device registration.'
    }
    if ($altSec.Count -gt 0) {
        Add-Finding $cat 'Medium' 'altSecurityIdentities explicit certificate mapping present' ($altSec -join '; ') 'Weak mappings (Issuer/Subject, Subject only, RFC822) enable certificate impersonation (ESC14). Prefer strong mappings (X509IssuerSerialNumber / SKI / SHA1-PUKEY).'
    }
    $os = [string]$Computer.operatingSystem
    if ($os -match 'Windows (XP|Vista|7|8)\b|Windows Server (2000|2003|2008|2012)|Windows 2000') {
        Add-Finding $cat 'High' "Unsupported operating system: $os" 'No security updates are available.' 'Upgrade or isolate the host.'
    }
    elseif ($os -match 'Windows 10') {
        Add-Finding $cat 'Medium' "Operating system past end of support: $os" 'Windows 10 support ended October 2025 unless enrolled in Extended Security Updates.' 'Confirm ESU enrollment or upgrade.'
    }
    if ($Computer.managedBy) {
        Add-Finding $cat 'Info' "managedBy is set: $($Computer.managedBy)" 'The managing principal often holds delegated write permissions (see ACL section).' 'Confirm the owner is still appropriate.'
    }
}

#endregion

#region ---------------------------------------------------------------- 2/3. Direct and nested group memberships

Invoke-AuditSection 'Group memberships' {
    $cat = 'Group memberships'
    $directDns = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dn in @(Get-LdapValueList $Computer.memberOf)) {
        if ($dn) { [void]$directDns.Add([string]$dn) }
    }
    $pgSid = "$DomainSid-$($Computer.primaryGroupID)"
    try {
        $pg = Get-AuditGroup -Identity $pgSid
        $gsid = Get-SidString $pg.SID
        $Ctx.Groups.Add([pscustomobject]@{
                Name = $pg.Name; SID = $gsid; Scope = [string]$pg.GroupScope; Category = [string]$pg.GroupCategory
                Depth = 1; Membership = 'Direct'; Via = 'primary group'; Path = "$($Computer.Name) > $($pg.Name)"
                AdminCount = $pg.adminCount; DistinguishedName = $pg.DistinguishedName
            })
        if ($gsid) { [void]$Ctx.TokenSids.Add($gsid); [void]$Ctx.EffectiveSids.Add($gsid) }
        if ($pg.DistinguishedName) { [void]$directDns.Add([string]$pg.DistinguishedName) }
    }
    catch { Write-Verbose "Primary group $pgSid not resolved." }

    $chainOk = $false
    try {
        $escDn = ConvertTo-LdapFilterValue $DN
        $chainFilter = "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=$escDn))"
        if ($script:Ldap) {
            $chainRows = @(Search-Ldap $script:Ldap.RootDn $chainFilter @('name', 'sAMAccountName', 'objectSid', 'distinguishedName', 'adminCount', 'groupType') 0)
            foreach ($h in $chainRows) {
                $gdn = [string](Get-LdapHash $h 'distinguishedName')
                $gsid = Get-SidString (Get-LdapHash $h 'objectSid')
                if ($gsid -and $Ctx.TokenSids.Contains($gsid)) { continue }
                $membership = 'Nested'
                $via = 'in-chain query'
                if ($gdn -and $directDns.Contains($gdn)) { $membership = 'Direct'; $via = 'memberOf' }
                $gname = [string](Get-LdapHash $h 'name')
                $Ctx.Groups.Add([pscustomobject]@{
                        Name = $gname; SID = $gsid; Scope = 'Unknown'; Category = 'Security'
                        Depth = $(if ($membership -eq 'Direct') { 1 } else { '' })
                        Membership = $membership; Via = $via
                        Path = $(if ($membership -eq 'Direct') { "$($Computer.Name) > $gname" } else { '(LDAP_MATCHING_RULE_IN_CHAIN)' })
                        AdminCount = (Get-LdapHash $h 'adminCount'); DistinguishedName = $gdn
                    })
                if ($gsid) { [void]$Ctx.TokenSids.Add($gsid); [void]$Ctx.EffectiveSids.Add($gsid) }
            }
            $chainOk = $true
        }
        else {
            $chain = @(Get-ADGroup -LDAPFilter $chainFilter -Properties adminCount @AD)
            foreach ($cg in $chain) {
                $gsid = Get-SidString $cg.SID
                if ($gsid -and $Ctx.TokenSids.Contains($gsid)) { continue }
                $gdn = [string]$cg.DistinguishedName
                $membership = 'Nested'
                $via = 'in-chain query'
                if ($gdn -and $directDns.Contains($gdn)) { $membership = 'Direct'; $via = 'memberOf' }
                $Ctx.Groups.Add([pscustomobject]@{
                        Name = $cg.Name; SID = $gsid; Scope = [string]$cg.GroupScope; Category = [string]$cg.GroupCategory
                        Depth = $(if ($membership -eq 'Direct') { 1 } else { '' })
                        Membership = $membership; Via = $via
                        Path = $(if ($membership -eq 'Direct') { "$($Computer.Name) > $($cg.Name)" } else { '(LDAP_MATCHING_RULE_IN_CHAIN)' })
                        AdminCount = $cg.adminCount; DistinguishedName = $gdn
                    })
                if ($gsid) { [void]$Ctx.TokenSids.Add($gsid); [void]$Ctx.EffectiveSids.Add($gsid) }
            }
            $chainOk = $true
        }
    }
    catch { Write-Verbose "In-chain query failed: $($_.Exception.Message)" }

    if (-not $chainOk) {
        $visited = @{}
        $queue = New-Object System.Collections.Queue
        foreach ($dn in @($directDns)) {
            $queue.Enqueue([pscustomobject]@{ DN = $dn; Depth = 1; Parent = $Computer.Name; Note = 'memberOf' })
        }
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($visited.ContainsKey($item.DN)) { continue }
            $visited[$item.DN] = $true
            $g = $null
            try { $g = Get-AuditGroup -Identity $item.DN -Properties @('memberOf', 'adminCount') } catch { }
            $path = "$($item.Parent) > $(Get-RdnValue $item.DN)"
            if (-not $g) {
                $Ctx.Groups.Add([pscustomobject]@{
                        Name = (Get-RdnValue $item.DN); SID = ''; Scope = ''; Category = ''; Depth = $item.Depth
                        Membership = 'Unresolved'; Via = $item.Note; Path = $path; AdminCount = ''; DistinguishedName = $item.DN
                    })
                continue
            }
            $gsid = Get-SidString $g.SID
            if ($gsid -and $Ctx.TokenSids.Contains($gsid)) { continue }
            $membership = 'Nested'
            if ($item.Depth -eq 1) { $membership = 'Direct' }
            $Ctx.Groups.Add([pscustomobject]@{
                    Name = $g.Name; SID = $gsid; Scope = [string]$g.GroupScope; Category = [string]$g.GroupCategory
                    Depth = $item.Depth; Membership = $membership; Via = $item.Note; Path = $path
                    AdminCount = $g.adminCount; DistinguishedName = $g.DistinguishedName
                })
            if ($gsid) { [void]$Ctx.TokenSids.Add($gsid); [void]$Ctx.EffectiveSids.Add($gsid) }
            if ($FullAudit) {
                foreach ($p in @(Get-LdapValueList $g.memberOf)) {
                    if ($p -and -not $visited.ContainsKey($p)) {
                        $queue.Enqueue([pscustomobject]@{ DN = $p; Depth = $item.Depth + 1; Parent = $path; Note = 'nested' })
                    }
                }
            }
        }
    }

    $script:Data['Group memberships'] = $Ctx.Groups
    $direct = @($Ctx.Groups | Where-Object { $_.Membership -eq 'Direct' }).Count
    $nested = @($Ctx.Groups | Where-Object { $_.Membership -eq 'Nested' }).Count
    Add-Finding $cat 'Info' "$direct direct and $nested nested group memberships" 'Memberships in other domains reached only through foreign security principals are not enumerated.' ''

    $unresolved = @($Ctx.Groups | Where-Object { $_.Membership -eq 'Unresolved' })
    if ($unresolved.Count -gt 0) {
        Add-Finding $cat 'Low' "$($unresolved.Count) group(s) could not be resolved" (($unresolved | ForEach-Object { $_.DistinguishedName }) -join '; ') 'Re-run against a Global Catalog or the owning domain.'
    }
}

#endregion

#region ---------------------------------------------------------------- 4. Privileged memberships

Invoke-AuditSection 'Privileged memberships' {
    $cat = 'Privileged memberships'
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($g in $Ctx.Groups) {
        if (-not $g.SID) { continue }
        $label = $null; $sev = $null
        if ($PrivilegedSids.ContainsKey($g.SID)) { $label = $PrivilegedSids[$g.SID][0]; $sev = $PrivilegedSids[$g.SID][1] }
        elseif ($PrivilegedNames.ContainsKey($g.Name)) { $label = $g.Name; $sev = $PrivilegedNames[$g.Name] }
        elseif ($g.AdminCount -eq 1) { $label = "$($g.Name) (AdminSDHolder-protected)"; $sev = 'Medium' }
        elseif ($g.SID -eq "$DomainSid-525") {
            Add-Finding $cat 'Info' 'Member of Protected Users' 'Protected Users is designed for user accounts; for computers it can break authentication.' 'Verify this membership is intentional.'
            continue
        }
        if (-not $label) { continue }
        if ($Ctx.IsDC -and ($DcExpectedGroupSids -contains $g.SID)) { $sev = 'Info'; $label = "$label (expected for a domain controller)" }

        $rows.Add([pscustomobject]@{ PrivilegedGroup = $label; Severity = $sev; Membership = $g.Membership; Path = $g.Path; SID = $g.SID })
        Add-Finding $cat $sev "Member of $label ($($g.Membership.ToLower()))" "Path: $($g.Path)" 'Compromise of this computer (local SYSTEM) yields the privileges of this group. Remove the membership or treat the host as Tier 0.'
    }
    $script:Data['Privileged memberships'] = $rows
    if ($rows.Count -eq 0) { Add-Finding $cat 'Info' 'No privileged group memberships found' '' '' }
}

#endregion

#region ---------------------------------------------------------------- 5a. ACLs on the computer object

Invoke-AuditSection 'ACLs on the computer object' {
    $cat = 'Active Directory ACLs'
    $rows = New-Object System.Collections.Generic.List[object]
    $sd = ConvertTo-ADSecurity $Computer.nTSecurityDescriptor
    if (-not $sd) { throw 'nTSecurityDescriptor could not be read.' }

    $ownerSid = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $ownerName = Resolve-Sid $ownerSid
    $okOwners = @('S-1-5-18', 'S-1-5-32-544', "$DomainSid-512", "$RootDomainSid-519")
    if ($okOwners -notcontains $ownerSid) {
        $sev = 'Medium'
        if ($HighRiskTrustees -contains $ownerSid) { $sev = 'Critical' }
        Add-Finding $cat $sev "Non-default owner: $ownerName" "Owner SID $ownerSid has implicit WriteDacl/ReadControl on the computer object." 'Set the owner to Domain Admins.'
    }
    $rows.Add([pscustomobject]@{ Trustee = $ownerName; SID = $ownerSid; Rights = 'Owner (implicit WriteDacl)'; Severity = 'Info'; Scope = 'This object'; Inherited = $false; Note = '' })

    $applicableClasses = @('All', 'computer', 'user', 'organizationalPerson', 'person', 'top')
    foreach ($rule in Get-AceList $sd) {
        if ((([int]$rule.PropagationFlags) -band 2) -ne 0) { continue }
        $ioName = Get-GuidName -Guid $rule.InheritedObjectType
        if ($applicableClasses -notcontains $ioName) { continue }
        $sid = $rule.IdentityReference.Value
        if ($ExpectedAdminSids -contains $sid) { continue }

        $risk = Get-AceRisk -Rule $rule -Context 'Computer'
        if (-not $risk) { continue }
        if ($sid -eq 'S-1-5-10' -and $risk.Rights -notmatch 'GenericAll|WriteDacl|WriteOwner') { continue }

        $sev = $risk.Severity
        $note = ''
        if ($DefaultNotableSids.ContainsKey($sid)) { $sev = 'Low'; $note = 'Default permission for this built-in group (still abusable)' }
        if ($HighRiskTrustees -contains $sid) { $sev = 'Critical'; $note = 'Broad principal: every account in scope holds this right' }
        if (Test-ForeignSid $sid) { $sev = Get-MaxSeverity $sev 'High'; $note = 'Principal from another domain' }
        if ($Ctx.CreatorSid -and $sid -eq $Ctx.CreatorSid) { $note = 'Creator of the computer account (MachineAccountQuota)' }
        if ($Ctx.IsDC -and $sev -eq 'High') { $sev = 'Critical'; $note = ("$note Tier 0 object (domain controller)").Trim() }

        $trustee = Resolve-Sid $sid
        $rows.Add([pscustomobject]@{ Trustee = $trustee; SID = $sid; Rights = $risk.Rights; Severity = $sev; Scope = $risk.Scope; Inherited = $risk.Inherited; Note = $note })
        Add-Finding $cat $sev "$trustee can control the computer object: $($risk.Rights)" "Inherited: $($risk.Inherited). $note" 'Remove unnecessary delegations. Write access to RBCD, KeyCredentialLink, SPN or UAC allows takeover of the computer (and of the services it hosts).'
    }
    $comma = $DN.IndexOf(',')
    if ($comma -gt 0) {
        $parentDn = $DN.Substring($comma + 1)
        try {
            $ou = Get-AuditAdObject -Identity $parentDn -Properties @('nTSecurityDescriptor', 'objectClass', 'distinguishedName', 'name')
            $osd = ConvertTo-ADSecurity $ou.nTSecurityDescriptor
            if ($osd) {
                foreach ($rule in Get-AceList $osd) {
                    $sid = $rule.IdentityReference.Value
                    if ($ExpectedAdminSids -contains $sid) { continue }
                    $risk = Get-AceRisk -Rule $rule -Context 'Container'
                    if (-not $risk) { continue }
                    if ($sid -eq 'S-1-5-10' -and $risk.Rights -notmatch 'GenericAll|WriteDacl|WriteOwner') { continue }
                    $sev = $risk.Severity
                    $note = 'OU / container of the computer'
                    if ($DefaultNotableSids.ContainsKey($sid)) { $sev = 'Low'; $note = 'Default permission for this built-in group (still abusable)' }
                    if ($HighRiskTrustees -contains $sid) { $sev = 'Critical'; $note = 'Broad principal on the computer OU' }
                    if (Test-ForeignSid $sid) { $sev = Get-MaxSeverity $sev 'High'; $note = 'Principal from another domain' }
                    $trustee = Resolve-Sid $sid
                    $rows.Add([pscustomobject]@{ Trustee = $trustee; SID = $sid; Rights = $risk.Rights; Severity = $sev; Scope = $risk.Scope; Inherited = $risk.Inherited; Note = $note })
                    Add-Finding $cat $sev "$trustee can control the computer OU: $($risk.Rights)" "OU: $parentDn. Inherited: $($risk.Inherited). $note" 'Delegated OU rights can change this computer object (reset password, write SPN, RBCD, KeyCredentialLink).'
                }
            }
        }
        catch { Write-Warning "Computer OU ACL was not read: $($_.Exception.Message)" }
    }
    $script:Data['ACL - who controls the computer'] = $rows
}

#endregion

#region ---------------------------------------------------------------- 5b. Rights held by the computer

function Test-OutboundAcl {
    param($Object, [string]$Context, [string]$Label, [switch]$Tier0, $Rows)
    $sd = ConvertTo-ADSecurity $Object.nTSecurityDescriptor
    if (-not $sd) { return }

    $ownerSid = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($Ctx.EffectiveSids.Contains($ownerSid) -and -not $PrivilegedSids.ContainsKey($ownerSid)) {
        $sev = 'High'; if ($Tier0) { $sev = 'Critical' }
        $Rows.Add([pscustomobject]@{ Target = $Label; TargetDN = $Object.DistinguishedName; Via = (Get-ViaLabel $ownerSid); Rights = 'Owner (implicit WriteDacl)'; Severity = $sev; Scope = 'This object' })
    }

    $hasGet = $false; $hasAll = $false; $dcsVia = New-Object System.Collections.Generic.List[string]
    foreach ($rule in Get-AceList $sd) {
        $sid = $rule.IdentityReference.Value
        if (-not $Ctx.EffectiveSids.Contains($sid)) { continue }
        if ($PrivilegedSids.ContainsKey($sid) -or $ExpectedAdminSids -contains $sid) { continue }
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }

        if ($Context -eq 'Domain') {
            $r = [long]$rule.ActiveDirectoryRights
            $og = $rule.ObjectType.ToString()
            if ((Test-Flag $r $R_GenericAll) -or ((Test-Flag $r $R_ExtendedRight) -and $og -eq $EmptyGuid)) { $hasGet = $true; $hasAll = $true; $dcsVia.Add((Get-ViaLabel $sid)) }
            elseif (Test-Flag $r $R_ExtendedRight) {
                if ($og -eq $GUID_GetChanges) { $hasGet = $true; $dcsVia.Add((Get-ViaLabel $sid)) }
                if ($og -eq $GUID_GetChangesAll) { $hasAll = $true; $dcsVia.Add((Get-ViaLabel $sid)) }
            }
        }

        $risk = Get-AceRisk -Rule $rule -Context $Context
        if (-not $risk) { continue }
        $sev = $risk.Severity
        if ($Tier0 -and $sev -eq 'High') { $sev = 'Critical' }
        $Rows.Add([pscustomobject]@{ Target = $Label; TargetDN = $Object.DistinguishedName; Via = (Get-ViaLabel $sid); Rights = $risk.Rights; Severity = $sev; Scope = $risk.Scope })
    }
    if ($Context -eq 'Domain' -and $hasGet -and $hasAll) {
        $Rows.Add([pscustomobject]@{ Target = $Label; TargetDN = $Object.DistinguishedName; Via = (@($dcsVia | Select-Object -Unique) -join '; '); Rights = 'DCSync (Replicating Directory Changes + All)'; Severity = 'Critical'; Scope = 'Domain' })
    }
}

Invoke-AuditSection 'Rights held by the computer (candidate delegated permissions)' {
    $cat = 'Active Directory ACLs'
    $rows = New-Object System.Collections.Generic.List[object]
    $done = @{}
    $domainDN = $Domain.DistinguishedName

    $targets = New-Object System.Collections.Generic.List[object]
    if ($FullAudit -or $DeepAclScan) {
        $targets.Add([pscustomobject]@{ DN = $domainDN; Context = 'Domain'; Label = "Domain root ($($Domain.DNSRoot))"; Tier0 = $true })
        $targets.Add([pscustomobject]@{ DN = "CN=AdminSDHolder,CN=System,$domainDN"; Context = 'Generic'; Label = 'AdminSDHolder'; Tier0 = $true })
    }
    $comma = $DN.IndexOf(',')
    if ($comma -gt 0) {
        $targets.Add([pscustomobject]@{ DN = $DN.Substring($comma + 1); Context = 'Container'; Label = 'Computer OU / container'; Tier0 = $false })
    }
    if ($DeepAclScan) {
        $targets.Add([pscustomobject]@{ DN = $Domain.DomainControllersContainer; Context = 'Container'; Label = 'Domain Controllers OU'; Tier0 = $true })
        foreach ($dc in $DCs) {
            if ($dc.ComputerObjectDN -and $dc.ComputerObjectDN -ne $DN) {
                $targets.Add([pscustomobject]@{ DN = $dc.ComputerObjectDN; Context = 'Computer'; Label = "DC computer object $($dc.Name)"; Tier0 = $true })
            }
        }
        foreach ($ps in $PrivilegedSids.Keys) {
            if ($ps.StartsWith("$DomainSid-") -or $ps.StartsWith('S-1-5-32-')) {
                try {
                    $pg = Get-AuditGroup -Identity $ps
                    $targets.Add([pscustomobject]@{ DN = $pg.DistinguishedName; Context = 'PrivilegedGroup'; Label = "Group $($pg.Name)"; Tier0 = ($PrivilegedSids[$ps][1] -eq 'Critical') })
                }
                catch { }
            }
        }
        foreach ($pn in $PrivilegedNames.Keys) {
            try {
                $pg = Get-AuditGroup -Identity $pn
                if ($pg) { $targets.Add([pscustomobject]@{ DN = $pg.DistinguishedName; Context = 'PrivilegedGroup'; Label = "Group $($pg.Name)"; Tier0 = ($PrivilegedNames[$pn] -eq 'Critical') }) }
            }
            catch { }
        }
        $tier0Gpos = @{}
        foreach ($linkDN in @($domainDN, $Domain.DomainControllersContainer)) {
            try {
                $gl = (Get-AuditAdObject -Identity $linkDN -Properties @('gPLink')).gPLink
                foreach ($m in [regex]::Matches([string]$gl, 'cn=(\{[0-9A-Fa-f\-]+\})', 'IgnoreCase')) { $tier0Gpos[$m.Groups[1].Value.ToUpper()] = $true }
            }
            catch { }
        }
        try {
            $gpoRows = New-Object System.Collections.ArrayList
            Search-AuditDirectoryInto -Base "CN=Policies,CN=System,$domainDN" -LdapFilter '(objectClass=groupPolicyContainer)' -Properties @('displayName', 'name', 'distinguishedName') -Target $gpoRows
            foreach ($gpo in $gpoRows) {
                $gpoName = [string]$gpo.displayName
                if (-not $gpoName) { $gpoName = [string]$gpo.Name }
                $targets.Add([pscustomobject]@{ DN = $gpo.DistinguishedName; Context = 'Generic'; Label = "GPO $gpoName"; Tier0 = $tier0Gpos.ContainsKey(([string]$gpo.Name).ToUpper()) })
            }
        }
        catch { }
        try {
            $msaRows = New-Object System.Collections.ArrayList
            Search-AuditDirectoryInto -Base $domainDN -LdapFilter '(|(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))' -Properties @('name', 'distinguishedName') -Target $msaRows
            foreach ($msa in $msaRows) {
                $targets.Add([pscustomobject]@{ DN = $msa.DistinguishedName; Context = 'ServiceAccount'; Label = "Service account $($msa.Name)"; Tier0 = $false })
            }
        }
        catch { }
    }

    foreach ($t in $targets) {
        if (-not $t.DN -or $done.ContainsKey($t.DN)) { continue }
        $done[$t.DN] = $true
        try {
            $obj = Get-AuditAdObject -Identity $t.DN -Properties @('nTSecurityDescriptor', 'distinguishedName', 'name', 'objectClass')
            Test-OutboundAcl -Object $obj -Context $t.Context -Label $t.Label -Tier0:([bool]$t.Tier0) -Rows $rows
        }
        catch { Write-Verbose "ACL read failed for $($t.DN): $($_.Exception.Message)" }
    }

    $transport = 'ADWS'
    if ($script:Ldap) { $transport = 'LDAP' }
    $deepStatus = 'Skipped'
    $deepDetail = 'Deep ACL scan was not requested.'
    $deepReturned = 0
    $deepTested = 0
    $ouCount = 0
    $containerCount = 0
    $gpoCount = 0
    $adminCountN = 0
    $dcCount = 0
    $msaCount = 0
    $privCount = 0
    foreach ($t in $targets) {
        if (-not $t) { continue }
        if ($t.Context -eq 'Computer') { $dcCount = $dcCount + 1 }
        elseif ($t.Context -eq 'PrivilegedGroup') { $privCount = $privCount + 1 }
        elseif ($t.Context -eq 'ServiceAccount') { $msaCount = $msaCount + 1 }
        elseif ([string]$t.Label -like 'GPO *') { $gpoCount = $gpoCount + 1 }
    }
    if ($DeepAclScan) {
        Write-Host ("    Deep ACL scan via {0}: OUs, containers, GPOs and adminCount=1 objects (may take a while)..." -f $transport) -ForegroundColor DarkGray
        Write-FileLog ("Deep ACL scan starting via {0} (OU/container/GPO/adminCount=1)" -f $transport)
        $deep = New-Object System.Collections.ArrayList
        $deepOk = $false
        $deepErr = ''
        for ($attempt = 1; $attempt -le 4; $attempt++) {
            try {
                if ($attempt -gt 1) { Start-Sleep -Seconds (2 * $attempt) }
                $deep = New-Object System.Collections.ArrayList
                Search-AuditDirectoryInto -Base $domainDN -LdapFilter '(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=groupPolicyContainer)(adminCount=1))' -Properties @('nTSecurityDescriptor', 'objectClass', 'adminCount', 'name', 'distinguishedName') -Target $deep
                $deepOk = $true
                break
            }
            catch {
                $deepErr = $_.Exception.Message
                Write-Warning ("Deep ACL query attempt {0} failed: {1}" -f $attempt, $deepErr)
                Write-FileLog ("Deep ACL query attempt {0} failed: {1}" -f $attempt, $deepErr)
            }
        }
        $deepReturned = 0
        try { $deepReturned = [int]$deep.Count } catch { $deepReturned = 0 }
        if (-not $deepOk) {
            $deepStatus = 'Failed'
            $deepDetail = "Domain-wide OU/container/GPO/adminCount=1 query failed over $transport after retries. $deepErr"
            Add-Finding $cat 'High' "Deep ACL scan failed ($transport)" $deepDetail 'Re-run this computer, or lower Parallel audits if several Deep ACL scans hit the DC at once.'
        }
        else {
            $deepStatus = 'Completed'
            Write-FileLog ("Deep ACL query returned {0} object(s) via {1}" -f $deepReturned, $transport)
            $ouCount = 0; $containerCount = 0; $gpoCount = 0; $adminCountN = 0
            $di = 0
            $dmax = $deepReturned
            while ($di -lt $dmax) {
                $o = $deep[$di]
                $di = $di + 1
                if ($null -eq $o -or -not $o.DistinguishedName) { continue }
                $cls = Get-ObjectClassName $o.ObjectClass
                if ($cls -eq 'organizationalUnit') { $ouCount = $ouCount + 1 }
                elseif ($cls -eq 'container') { $containerCount = $containerCount + 1 }
                elseif ($cls -eq 'groupPolicyContainer') { $gpoCount = $gpoCount + 1 }
                $isAdmin = $false
                try { if ([int]$o.adminCount -eq 1) { $isAdmin = $true; $adminCountN = $adminCountN + 1 } } catch { }
                if ($done.ContainsKey($o.DistinguishedName)) { continue }
                $done[$o.DistinguishedName] = $true
                $context = 'Generic'
                if ($cls -eq 'organizationalUnit' -or $cls -eq 'container') { $context = 'Container' }
                elseif ($cls -eq 'group' -and $isAdmin) { $context = 'PrivilegedGroup' }
                elseif ($cls -eq 'computer') { $context = 'Computer' }
                $deepTested = $deepTested + 1
                Test-OutboundAcl -Object $o -Context $context -Label "$cls $($o.Name)" -Tier0:$isAdmin -Rows $rows
            }
            $deepDetail = ("Tested {0} extra objects ({1} OUs, {2} containers, {3} GPOs, {4} adminCount=1) plus explicit Domain root, AdminSDHolder, DC OU, DC computer objects, privileged groups and MSAs." -f $deepTested, $ouCount, $containerCount, $gpoCount, $adminCountN)
        }
    }

    $hitCount = 0
    try { $hitCount = [int]$rows.Count } catch { $hitCount = 0 }
    $script:Data['Deep ACL scan'] = @([pscustomobject]@{
            Computer         = [string]$script:AuditComputer
            Enabled          = [bool]$DeepAclScan
            Transport        = $transport
            QueryStatus      = $deepStatus
            ObjectsReturned  = $deepReturned
            ObjectsTested    = $deepTested
            Hits             = $hitCount
            OUs              = $ouCount
            Containers       = $containerCount
            GPOs             = $gpoCount
            AdminCount       = $adminCountN
            DCs              = $dcCount
            MSAs             = $msaCount
            PrivilegedGroups = $privCount
            Detail           = $deepDetail
        })
    if ($DeepAclScan -and $deepStatus -eq 'Completed') {
        Add-Finding $cat 'Info' ("Deep ACL scan completed ({0})" -f $transport) ("{0} Dangerous outbound ACEs: {1}." -f $deepDetail, $hitCount) ''
    }

    if ($hitCount -eq 0) {
        $rows.Add([pscustomobject]@{ Target = '(none)'; TargetDN = ''; Via = ''; Rights = 'No dangerous outbound ACEs'; Severity = 'Info'; Scope = $deepDetail })
    }
    $script:Data['ACL - rights held by the computer'] = $rows
    foreach ($row in $rows) {
        if ([string]$row.Target -eq '(none)') { continue }
        Add-Finding $cat $row.Severity "Computer holds '$($row.Rights)' on $($row.Target)" "Via: $($row.Via). Scope: $($row.Scope). DN: $($row.TargetDN)" 'Anyone with SYSTEM on this computer inherits these rights. Remove the delegation or treat the computer at the same tier as the target.'
    }
    if ($hitCount -eq 0) {
        $scope = 'the computer OU'
        if ($FullAudit -or $DeepAclScan) { $scope = 'Domain root, AdminSDHolder, and the computer OU' }
        if ($DeepAclScan) { $scope = "$scope plus GPOs, MSAs, DC objects, privileged groups, OUs, containers and adminCount=1 objects ($transport)" }
        else { $scope = "$scope. Check Deep ACL scan for domain-wide GPO/OU/adminCount coverage." }
        Add-Finding $cat 'Info' 'No dangerous outbound permissions found' "Scanned: $scope." $(if ($DeepAclScan) { '' } else { 'Check Deep ACL scan in the GUI or pass -DeepAclScan for broader coverage.' })
    }
}

#endregion

#region ---------------------------------------------------------------- 6. Kerberos delegation

Invoke-AuditSection 'Kerberos delegation' {
    $cat = 'Kerberos delegation'
    $rows = New-Object System.Collections.Generic.List[object]
    $uac = [long]$Computer.userAccountControl
    $unconstrained = Test-Flag $uac $UacFlags.TRUSTED_FOR_DELEGATION
    $protocolTransition = Test-Flag $uac $UacFlags.TRUSTED_TO_AUTH_FOR_DELEGATION
    $a2d = @($Computer.'msDS-AllowedToDelegateTo' | Where-Object { $_ })

    if ($unconstrained) {
        $rows.Add([pscustomobject]@{ Direction = 'Outbound'; Type = 'Unconstrained'; Principal = $Sam; Target = 'Any service'; Detail = 'TRUSTED_FOR_DELEGATION' })
        if ($Ctx.IsDC) {
            Add-Finding $cat 'Info' 'Unconstrained delegation (expected on domain controllers)' '' ''
        }
        else {
            Add-Finding $cat 'Critical' 'Unconstrained delegation enabled' 'TGTs of every account that authenticates to this host are cached in LSASS. Combined with authentication coercion this allows capture of a DC TGT.' 'Replace with constrained or resource-based delegation; mark privileged accounts as sensitive / add them to Protected Users.'
        }
    }

    if ($a2d.Count -gt 0) {
        $toDc = $false
        foreach ($spn in $a2d) {
            $hostPart = (($spn -split '/')[1] -split ':')[0]
            $isDcTarget = $DcNameSet.Contains($hostPart)
            if ($isDcTarget) { $toDc = $true }
            $mode = 'Kerberos only'
            if ($protocolTransition) { $mode = 'Any protocol (protocol transition)' }
            $rows.Add([pscustomobject]@{ Direction = 'Outbound'; Type = 'Constrained'; Principal = $Sam; Target = $spn; Detail = "$mode; target is DC: $isDcTarget" })
        }
        $sev = 'Medium'; $mode = 'Kerberos only'
        if ($protocolTransition) { $sev = 'High'; $mode = 'with protocol transition (S4U2Self to any user)' }
        if ($toDc) { $sev = 'Critical' }
        Add-Finding $cat $sev "Constrained delegation configured ($mode)" ($a2d -join '; ') 'The computer can impersonate users to the listed services; the service class in the SPN is not enforced, so any service on those hosts is reachable. Limit targets and avoid DC targets.'
    }
    elseif ($protocolTransition) {
        Add-Finding $cat 'Medium' 'TRUSTED_TO_AUTH_FOR_DELEGATION set without delegation targets' 'Protocol transition is enabled but msDS-AllowedToDelegateTo is empty; combined with RBCD on other hosts this enables S4U abuse.' 'Clear the flag if unused.'
    }

    # Inbound RBCD: principals allowed to impersonate users to THIS computer
    $rbcd = ConvertTo-ADSecurity $Computer.'msDS-AllowedToActOnBehalfOfOtherIdentity'
    if ($rbcd) {
        $principals = New-Object System.Collections.Generic.List[string]
        $sev = 'High'
        foreach ($rule in Get-AceList $rbcd) {
            $sid = $rule.IdentityReference.Value
            $name = Resolve-Sid $sid
            $principals.Add("$name ($sid)")
            if ($HighRiskTrustees -contains $sid) { $sev = 'Critical' }
            $rows.Add([pscustomobject]@{ Direction = 'Inbound'; Type = 'Resource-based'; Principal = $name; Target = $Sam; Detail = 'Listed in msDS-AllowedToActOnBehalfOfOtherIdentity' })
        }
        if ($Ctx.IsDC) { $sev = 'Critical' }
        Add-Finding $cat $sev 'Resource-based constrained delegation configured on this computer' ($principals -join '; ') 'Each listed principal can obtain service tickets to this computer as any user (including administrators). Verify every entry; unexpected entries are a common takeover technique.'
    }

    # Outbound RBCD: other objects that trust THIS computer (domain-wide; optional)
    try {
        if (-not $DeepAclScan) { throw 'skip-outbound-rbcd' }
        $rbcdTargets = New-Object System.Collections.ArrayList
        Search-AuditDirectoryInto -Base $Domain.DistinguishedName -LdapFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties @('msDS-AllowedToActOnBehalfOfOtherIdentity', 'dNSHostName', 'name', 'distinguishedName') -Target $rbcdTargets
        foreach ($t in $rbcdTargets) {
            if ($t.DistinguishedName -eq $DN) { continue }
            $tsd = ConvertTo-ADSecurity $t.'msDS-AllowedToActOnBehalfOfOtherIdentity'
            foreach ($rule in Get-AceList $tsd) {
                $sid = $rule.IdentityReference.Value
                if (-not $Ctx.EffectiveSids.Contains($sid)) { continue }
                $isDc = [bool](@($DCs | Where-Object { $_.ComputerObjectDN -eq $t.DistinguishedName }).Count)
                $rows.Add([pscustomobject]@{ Direction = 'Outbound'; Type = 'Resource-based'; Principal = $Sam; Target = $t.Name; Detail = "Via $(Get-ViaLabel $sid)" })
                $sev = 'High'; if ($isDc) { $sev = 'Critical' }
                Add-Finding $cat $sev "This computer can impersonate any user to $($t.Name) (RBCD)" "Via $(Get-ViaLabel $sid). Target DN: $($t.DistinguishedName)" 'Remove the entry if not required.'
            }
        }
    }
    catch { Write-Verbose "RBCD outbound scan failed: $($_.Exception.Message)" }

    # Inbound constrained: accounts allowed to delegate to services on THIS host
    try {
        if ($script:Ldap -or -not $FullAudit) { throw 'skip-inbound-constrained-adws' }
        $short = ConvertTo-LdapFilterValue $Computer.Name
        $filter = "(msDS-AllowedToDelegateTo=*/$short*)"
        if ($Computer.dNSHostName) { $filter = "(|$filter(msDS-AllowedToDelegateTo=*/$(ConvertTo-LdapFilterValue $Computer.dNSHostName)*))" }
        $inbound = @(Get-ADObject -LDAPFilter $filter -Properties 'msDS-AllowedToDelegateTo', userAccountControl, sAMAccountName @AD)
        foreach ($o in $inbound) {
            $matched = @($o.'msDS-AllowedToDelegateTo' | Where-Object {
                    $h = ((($_ -split '/')[1]) -split ':')[0]
                    $h -ieq $Computer.Name -or $h -ieq $Computer.dNSHostName
                })
            if ($matched.Count -eq 0) { continue }
            $pt = Test-Flag ([long]$o.userAccountControl) $UacFlags.TRUSTED_TO_AUTH_FOR_DELEGATION
            $rows.Add([pscustomobject]@{ Direction = 'Inbound'; Type = 'Constrained'; Principal = $o.sAMAccountName; Target = ($matched -join '; '); Detail = "Protocol transition: $pt" })
            $sev = 'Low'; if ($pt) { $sev = 'Medium' }
            Add-Finding $cat $sev "$($o.sAMAccountName) can delegate to services on this computer" "SPNs: $($matched -join '; '). Protocol transition: $pt" 'Compromise of that account allows impersonating users to this host. Confirm the delegation is required.'
        }
    }
    catch { Write-Verbose "Inbound constrained delegation scan failed: $($_.Exception.Message)" }

    $script:Data['Kerberos delegation'] = $rows
    if ($rows.Count -eq 0) { Add-Finding $cat 'Info' 'No Kerberos delegation configured to or from this computer' '' '' }
}

#endregion

#region ---------------------------------------------------------------- 7. gMSA / MSA permissions

Invoke-AuditSection 'Managed service account permissions' {
    $cat = 'gMSA permissions'
    $rows = New-Object System.Collections.Generic.List[object]
    if ($script:Ldap -or -not $FullAudit) {
        Add-Finding $cat 'Info' 'gMSA scan skipped (use -FullAudit with ADWS for a domain-wide gMSA check)' '' ''
        return
    }
    $classes = @('msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount') |
        Where-Object { $SchemaAttributes.Contains($_) }
    if (@($classes).Count -eq 0) { Add-Finding $cat 'Info' 'Managed service account classes not present in schema' '' ''; return }
    $filter = '(|' + ((@($classes) | ForEach-Object { "(objectClass=$_)" }) -join '') + ')'
    $props = @('msDS-GroupMSAMembership', 'msDS-HostServiceAccountBL', 'adminCount', 'memberOf', 'servicePrincipalName') |
        Where-Object { $SchemaAttributes.Contains($_) }
    $accounts = @(Get-ADObject -LDAPFilter $filter -Properties $props @AD)

    foreach ($sa in $accounts) {
        $cls = @($sa.ObjectClass)[-1]
        $allowed = New-Object System.Collections.Generic.List[string]
        $viaList = New-Object System.Collections.Generic.List[string]
        $msd = ConvertTo-ADSecurity $sa.'msDS-GroupMSAMembership'
        foreach ($rule in Get-AceList $msd) {
            if ([string]$rule.AccessControlType -ne 'Allow') { continue }
            $sid = $rule.IdentityReference.Value
            $allowed.Add((Resolve-Sid $sid))
            if ($Ctx.EffectiveSids.Contains($sid)) { $viaList.Add((Get-ViaLabel $sid)) }
        }
        $hosts = @($sa.'msDS-HostServiceAccountBL' | Where-Object { $_ })
        $linkedHere = $hosts -contains $DN
        $privileged = ($sa.adminCount -eq 1)
        foreach ($m in @($sa.memberOf)) {
            foreach ($pv in $PrivilegedSids.Values) { if ((Get-RdnValue $m) -eq $pv[0]) { $privileged = $true } }
        }
        $canRetrieve = $viaList.Count -gt 0
        if (-not $canRetrieve -and -not $linkedHere) { continue }

        $rows.Add([pscustomobject]@{
                Account            = $sa.Name
                Type               = $cls
                ComputerCanRetrieve = $canRetrieve
                Via                = ($viaList -join '; ')
                LinkedToComputer   = $linkedHere
                AllowedPrincipals  = ($allowed -join '; ')
                PrivilegedAccount  = $privileged
            })

        if ($canRetrieve) {
            $sev = 'Info'
            $viaText = $viaList -join '; '
            if ($viaText -notmatch 'Computer account \(direct\)') { $sev = 'Medium' }
            if ($viaText -match 'Broad principal|Domain Computers') { $sev = 'High' }
            if ($privileged) { $sev = 'Critical' }
            Add-Finding $cat $sev "Computer can retrieve the password of $($sa.Name)" "Via: $viaText. Privileged service account: $privileged" 'Restrict PrincipalsAllowedToRetrieveManagedPassword to the specific hosts that run the service. Never grant broad groups.'
        }
        elseif ($linkedHere) {
            Add-Finding $cat 'Info' "Standalone MSA $($sa.Name) is linked to this computer" '' ''
        }
    }
    $script:Data['Managed service accounts'] = $rows
    if ($rows.Count -eq 0) { Add-Finding $cat 'Info' "No managed service account passwords are retrievable by this computer ($($accounts.Count) accounts checked)" '' '' }
}

#endregion

#region ---------------------------------------------------------------- 8. Password security

Invoke-AuditSection 'Password security' {
    $cat = 'Password security'
    $uac = [long]$Computer.userAccountControl
    $pwdSet = $Ctx.PwdLastSet
    $age = $null
    if ($pwdSet) { $age = [int]((Get-Date) - $pwdSet).TotalDays }
    $lastLogon = $Ctx.LastLogon
    $pwdAtCreate = $false
    if ($pwdSet -and $Computer.whenCreated) { $pwdAtCreate = ([math]::Abs(($pwdSet - $Computer.whenCreated).TotalMinutes) -lt 2) }

    $script:Data['Password security'] = [pscustomobject][ordered]@{
        PasswordLastSet          = $pwdSet
        PasswordAgeDays          = $age
        PasswordSetAtCreation    = $pwdAtCreate
        PASSWD_NOTREQD           = (Test-Flag $uac $UacFlags.PASSWD_NOTREQD)
        DONT_EXPIRE_PASSWORD     = (Test-Flag $uac $UacFlags.DONT_EXPIRE_PASSWORD)
        ENCRYPTED_TEXT_PWD_ALLOWED = (Test-Flag $uac $UacFlags.ENCRYPTED_TEXT_PWD_ALLOWED)
        DONT_REQ_PREAUTH         = (Test-Flag $uac $UacFlags.DONT_REQ_PREAUTH)
        USE_DES_KEY_ONLY         = (Test-Flag $uac $UacFlags.USE_DES_KEY_ONLY)
        PASSWORD_EXPIRED         = (Test-Flag $uac $UacFlags.PASSWORD_EXPIRED)
        LegacyLapsExpiry         = $Ctx.LapsLegacyExpiry
        WindowsLapsExpiry        = $Ctx.LapsWindowsExpiry
    }

    if (-not $pwdSet) {
        Add-Finding $cat 'High' 'Machine password has never been set (pwdLastSet = 0)' '' 'Reset the computer account or rejoin the device.'
    }
    elseif ($Computer.Enabled -and $age -gt $PasswordAgeThresholdDays) {
        Add-Finding $cat 'Medium' "Machine password not rotated for $age days" 'Default rotation is 30 days. Old passwords suggest an offline/stale device, DisablePasswordChange, or a cloned/restored image.' 'Verify the device; enforce machine password rotation.'
    }
    if (Test-Flag $uac $UacFlags.PASSWD_NOTREQD) {
        Add-Finding $cat 'High' 'PASSWD_NOTREQD flag set' 'The account may have an empty password.' 'Clear the flag and reset the password.'
    }
    if (-not $lastLogon -and ((Test-Flag $uac $UacFlags.PASSWD_NOTREQD) -or $pwdAtCreate)) {
        Add-Finding $cat 'High' 'Possible pre-created / pre-Windows 2000 computer account' 'Never logged on and password set at creation; pre-Windows 2000 compatible accounts use the lowercase computer name as password.' 'Reset the password or delete the account if unused.'
    }
    if (Test-Flag $uac $UacFlags.DONT_EXPIRE_PASSWORD) {
        Add-Finding $cat 'Low' 'DONT_EXPIRE_PASSWORD flag set' 'Unusual for computer accounts; usually set manually.' 'Clear the flag.'
    }
    if (Test-Flag $uac $UacFlags.ENCRYPTED_TEXT_PWD_ALLOWED) {
        Add-Finding $cat 'High' 'Reversible password encryption allowed' 'The password is stored using reversible encryption at the next change.' 'Clear the flag and reset the password.'
    }
    if (Test-Flag $uac $UacFlags.DONT_REQ_PREAUTH) {
        Add-Finding $cat 'High' 'Kerberos pre-authentication not required' 'Enables AS-REP roasting of the account.' 'Clear DONT_REQ_PREAUTH.'
    }
    if (Test-Flag $uac $UacFlags.USE_DES_KEY_ONLY) {
        Add-Finding $cat 'High' 'USE_DES_KEY_ONLY flag set' 'Forces DES Kerberos keys.' 'Clear the flag.'
    }
    if (-not $Ctx.IsDC -and -not $Ctx.LapsLegacyExpiry -and -not $Ctx.LapsWindowsExpiry) {
        Add-Finding $cat 'Medium' 'No LAPS password detected' 'Neither legacy LAPS nor Windows LAPS expiration attributes are populated.' 'Deploy Windows LAPS so the local Administrator password is unique and rotated.'
    }
    else {
        foreach ($exp in @($Ctx.LapsLegacyExpiry, $Ctx.LapsWindowsExpiry)) {
            if ($exp -and $exp -lt (Get-Date).AddDays(-7)) {
                Add-Finding $cat 'Low' "LAPS password expired on $exp and has not rotated" '' 'Check the LAPS client/policy on the device.'
            }
        }
    }
}

#endregion

#region ---------------------------------------------------------------- 9. Kerberos encryption

Invoke-AuditSection 'Kerberos encryption' {
    $cat = 'Kerberos encryption'
    $raw = $Computer.'msDS-SupportedEncryptionTypes'
    $value = 0
    if ($null -ne $raw -and "$raw" -ne '') { $value = [long]$raw }
    $names = @($EncTypeFlags.Keys | Where-Object { Test-Flag $value $EncTypeFlags[$_] })
    $des = ($value -band 0x3) -ne 0
    $rc4 = ($value -band 0x4) -ne 0
    $aes = ($value -band 0x18) -ne 0
    $display = 'Not set'
    if ($value) { $display = ('{0} (0x{0:X})' -f $value) }

    $script:Data['Kerberos encryption'] = [pscustomobject][ordered]@{
        'msDS-SupportedEncryptionTypes' = $display
        DecodedTypes                    = ($names -join ', ')
        DES                             = $des
        RC4                             = $rc4
        AES                             = $aes
        DomainFunctionalLevel           = [string]$Domain.DomainMode
    }

    if ($value -eq 0) {
        Add-Finding $cat 'Medium' 'msDS-SupportedEncryptionTypes not set' 'The KDC falls back to DefaultDomainSupportedEncTypes, which may still include RC4.' 'Set the "Network security: Configure encryption types allowed for Kerberos" policy to AES only on the device.'
    }
    else {
        if ($des) { Add-Finding $cat 'High' 'DES Kerberos encryption enabled' ($names -join ', ') 'Remove DES; it is broken and disabled by default since Windows 7 / 2008 R2.' }
        if ($rc4) { Add-Finding $cat 'Medium' 'RC4-HMAC Kerberos encryption enabled' ($names -join ', ') 'Remove RC4 (Microsoft is phasing out RC4 in Kerberos); allow AES128/AES256 only.' }
        if (-not $aes) { Add-Finding $cat 'High' 'AES Kerberos encryption not enabled' ($names -join ', ') 'Enable AES128/AES256.' }
        if ($aes -and -not $rc4 -and -not $des) { Add-Finding $cat 'Info' 'AES-only Kerberos encryption configured' ($names -join ', ') '' }
    }
}

#endregion

#region ---------------------------------------------------------------- 10. Domain trusts

Invoke-AuditSection 'Domain trusts' {
    $cat = 'Domain trusts'
    $rows = New-Object System.Collections.Generic.List[object]
    if ($script:Ldap -or -not $FullAudit) {
        Add-Finding $cat 'Info' 'Trust scan skipped (use -FullAudit with ADWS)' '' ''
        return
    }
    $trusts = @(Get-ADTrust -Filter * @AD)
    $unconstrained = Test-Flag ([long]$Computer.userAccountControl) $UacFlags.TRUSTED_FOR_DELEGATION

    foreach ($t in $trusts) {
        $attr = [long]$t.TrustAttributes
        $withinForest = Test-Flag $attr 0x20
        $forestTrust = Test-Flag $attr 0x8
        $quarantined = Test-Flag $attr 0x4
        $selectiveAuth = Test-Flag $attr 0x10
        $treatAsExternal = Test-Flag $attr 0x40
        $rc4Only = Test-Flag $attr 0x80
        $tgtDelegation = Test-Flag $attr 0x800
        $direction = [string]$t.Direction
        $foreignCanAccess = ($direction -eq 'Outbound' -or $direction -eq 'BiDirectional')
        $kind = 'External'
        if ($withinForest) { $kind = 'Within forest' } elseif ($forestTrust) { $kind = 'Forest' }

        $rows.Add([pscustomobject]@{
                Trust = $t.Name; Direction = $direction; Kind = $kind; TrustAttributes = ('0x{0:X}' -f $attr)
                SIDFiltering = ($quarantined -or ($forestTrust -and -not $treatAsExternal)); SelectiveAuthentication = $selectiveAuth
                TGTDelegation = $tgtDelegation; RC4Only = $rc4Only
            })

        if ($withinForest) { continue }
        if ($kind -eq 'External' -and -not $quarantined -and $foreignCanAccess) {
            Add-Finding $cat 'High' "SID filtering disabled on external trust $($t.Name)" 'Principals from the trusted domain can inject arbitrary SIDs (e.g. via sIDHistory).' 'Enable SID filtering (netdom trust /quarantine:yes).'
        }
        if ($forestTrust -and $treatAsExternal) {
            Add-Finding $cat 'High' "SID history enabled on forest trust $($t.Name)" 'TREAT_AS_EXTERNAL relaxes SID filtering across the forest boundary.' 'Disable SID history on the trust unless a migration requires it.'
        }
        if ($tgtDelegation) {
            $sev = 'High'; if ($unconstrained -and -not $Ctx.IsDC) { $sev = 'Critical' }
            Add-Finding $cat $sev "TGT delegation enabled across trust $($t.Name)" "Unconstrained-delegation hosts may receive TGTs from the trusted forest. This computer has unconstrained delegation: $unconstrained." 'Disable TGT delegation across forest trusts.'
        }
        if ($foreignCanAccess -and -not $selectiveAuth) {
            Add-Finding $cat 'Low' "Trust $($t.Name) uses forest/domain-wide authentication" 'All authenticated users from the trusted side can authenticate to this computer (subject to its ACLs).' 'Consider selective authentication and grant "Allowed to Authenticate" only where needed.'
        }
        if ($rc4Only) {
            Add-Finding $cat 'Medium' "Trust $($t.Name) uses RC4 encryption" '' 'Enable AES for the trust.'
        }
    }
    $script:Data['Domain trusts'] = $rows
    if ($trusts.Count -eq 0) { Add-Finding $cat 'Info' 'No trusts configured for this domain' '' '' }

    $foreign = @($Ctx.SidHistory | Where-Object { Test-ForeignSid $_ })
    if ($foreign.Count -gt 0) {
        Add-Finding $cat 'Critical' 'sIDHistory contains SIDs from other domains' ($foreign -join '; ') 'Remove the SIDs unless an active migration requires them.'
    }
}

#endregion

#region ---------------------------------------------------------------- 11. Machine account quota

Invoke-AuditSection 'Machine account quota' {
    $cat = 'Machine account quota'
    if (-not $FullAudit) {
        Add-Finding $cat 'Info' 'Machine-quota fan-out skipped (use -FullAudit)' '' ''
        return
    }
    $maq = 10
    try {
        $domObj = Get-AuditAdObject -Identity $Domain.DistinguishedName -Properties @('ms-DS-MachineAccountQuota', 'distinguishedName', 'name')
        if ($null -ne $domObj.'ms-DS-MachineAccountQuota' -and "$($domObj.'ms-DS-MachineAccountQuota')" -ne '') {
            $maq = [int]$domObj.'ms-DS-MachineAccountQuota'
        }
    }
    catch { Write-Verbose "Machine account quota was not read: $($_.Exception.Message)" }
    $creatorSid = $Ctx.CreatorSid
    $creatorName = ''; $createdBySame = 0
    if ($creatorSid) {
        $creatorName = Resolve-Sid $creatorSid
        try {
            if (-not $script:Ldap) { $createdBySame = @(Get-ADComputer -LDAPFilter "(mS-DS-CreatorSID=$creatorSid)" @AD).Count }
        }
        catch { }
    }

    $privHolders = ''
    try {
        $inf = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        $line = Get-Content -Path $inf | Where-Object { $_ -match '^\s*SeMachineAccountPrivilege\s*=' } | Select-Object -First 1
        if ($line) {
            $privHolders = ((($line -split '=', 2)[1]).Split(',') | ForEach-Object {
                    $v = $_.Trim().TrimStart('*')
                    if ($v -like 'S-1-*') { Resolve-Sid $v } else { $v }
                }) -join '; '
        }
    }
    catch { $privHolders = 'Unable to read Default Domain Controllers Policy' }

    $script:Data['Machine account quota'] = [pscustomobject][ordered]@{
        MachineAccountQuota             = $maq
        SeMachineAccountPrivilege       = $privHolders
        ComputerCreatedByNonAdmin       = [bool]$creatorSid
        CreatorPrincipal                = $creatorName
        ComputersCreatedBySameCreator   = $createdBySame
    }

    if ($maq -gt 0) {
        Add-Finding $cat 'Medium' "ms-DS-MachineAccountQuota = $maq" "Holders of SeMachineAccountPrivilege ($privHolders) can each create up to $maq computer accounts, a common foothold for RBCD and relay attacks." 'Set the quota to 0 and delegate computer creation to dedicated groups on specific OUs.'
    }
    if ($creatorSid) {
        Add-Finding $cat 'Medium' "Computer was created via MachineAccountQuota by $creatorName" "$createdBySame computer account(s) created by this principal. The creator keeps write permissions on the object." 'Verify the creator is expected; transfer ownership to a managed group.'
    }
}

#endregion

#region ---------------------------------------------------------------- 12. Local group membership on target servers

if ($TargetServers) {
    Invoke-AuditSection 'Local group membership on target servers' {
        $cat = 'Local administrators'
        $rows = New-Object System.Collections.Generic.List[object]
        $collector = {
            param($Target, $Groups)
            if (-not $Target) { $Target = $env:COMPUTERNAME }
            foreach ($lg in $Groups) {
                try {
                    $g = [ADSI]"WinNT://$Target/$lg,group"
                    foreach ($m in @($g.Invoke('Members'))) {
                        $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                        $path = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                        $cls = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
                        [pscustomobject]@{ Group = $lg; Member = $path; Class = $cls; Sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value; Error = '' }
                    }
                }
                catch {
                    [pscustomobject]@{ Group = $lg; Member = ''; Class = ''; Sid = ''; Error = $_.Exception.Message }
                }
            }
        }

        foreach ($srv in $TargetServers) {
            $members = $null; $method = ''
            try {
                $icm = @{ ComputerName = $srv; ScriptBlock = $collector; ArgumentList = @('', $LocalGroups); ErrorAction = 'Stop' }
                if ($Credential) { $icm['Credential'] = $Credential }
                $members = @(Invoke-Command @icm); $method = 'WinRM'
            }
            catch {
                try { $members = @(& $collector $srv $LocalGroups); $method = 'ADSI' }
                catch { $members = $null }
            }
            if ($null -eq $members) {
                Add-Finding $cat 'Info' "Could not enumerate local groups on $srv" 'WinRM and ADSI/RPC both failed.' 'Verify connectivity and permissions.'
                continue
            }
            foreach ($m in $members) {
                if ($m.Error) {
                    $rows.Add([pscustomobject]@{ Server = $srv; Group = $m.Group; Member = "ERROR: $($m.Error)"; SID = ''; MatchesComputer = $false; Via = ''; Method = $method })
                    continue
                }
                $match = $Ctx.EffectiveSids.Contains([string]$m.Sid)
                $via = ''
                if ($match) { $via = Get-ViaLabel $m.Sid }
                $rows.Add([pscustomobject]@{ Server = $srv; Group = $m.Group; Member = ($m.Member -replace '^WinNT://', ''); SID = $m.Sid; MatchesComputer = $match; Via = $via; Method = $method })
                if ($match) {
                    $sev = 'Medium'
                    if ($m.Group -eq 'Administrators') { $sev = 'High' }
                    if ($BroadSids.ContainsKey([string]$m.Sid)) { $sev = 'Critical' }
                    Add-Finding $cat $sev "Computer has '$($m.Group)' membership on $srv" "Via: $via" 'SYSTEM on this computer grants admin on the target via network logon as the machine account. Remove unless required (e.g. cluster or backup roles).'
                }
            }
        }
        $script:Data['Local group membership'] = $rows
    }
}

#endregion

#region ---------------------------------------------------------------- 13. Certificate templates

if ($IncludeCertificateTemplates) {
    Invoke-AuditSection 'Certificate templates' {
        $cat = 'Certificate templates'
        $rows = New-Object System.Collections.Generic.List[object]
        if ($script:Ldap) {
            Add-Finding $cat 'Info' 'Certificate template scan skipped (LDAP mode)' 'Use ADWS / the ActiveDirectory module for this optional check.' ''
            return
        }
        $pks = "CN=Public Key Services,CN=Services,$($RootDSE.configurationNamingContext)"
        $published = @{}
        try {
            Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties certificateTemplates @AD |
                ForEach-Object {
                    $ca = $_.Name
                    foreach ($tn in @($_.certificateTemplates)) {
                        if (-not $published.ContainsKey($tn)) { $published[$tn] = New-Object System.Collections.Generic.List[string] }
                        $published[$tn].Add($ca)
                    }
                }
        }
        catch { Write-Verbose 'No enterprise CA found.' }

        $tplProps = @('displayName', 'nTSecurityDescriptor', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature',
            'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy', 'msPKI-Template-Schema-Version') | Where-Object { $SchemaAttributes.Contains($_) }
        $templates = @(Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties $tplProps @AD)
        $authEkus = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0')

        foreach ($tpl in $templates) {
            $enrollVia = New-Object System.Collections.Generic.List[string]
            $controlVia = New-Object System.Collections.Generic.List[string]
            $ownerSid = $tpl.nTSecurityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($Ctx.EffectiveSids.Contains($ownerSid) -and -not $PrivilegedSids.ContainsKey($ownerSid)) { $controlVia.Add("Owner via $(Get-ViaLabel $ownerSid)") }

            foreach ($rule in Get-AceList $tpl.nTSecurityDescriptor) {
                $sid = $rule.IdentityReference.Value
                if (-not $Ctx.EffectiveSids.Contains($sid)) { continue }
                if ([string]$rule.AccessControlType -ne 'Allow') { continue }
                $r = [long]$rule.ActiveDirectoryRights
                $og = $rule.ObjectType.ToString()
                $via = Get-ViaLabel $sid
                if (Test-Flag $r $R_GenericAll) { $enrollVia.Add("GenericAll via $via"); $controlVia.Add("GenericAll via $via"); continue }
                if ((Test-Flag $r $R_ExtendedRight) -and ($og -eq $EmptyGuid -or $og -eq $GUID_Enroll -or $og -eq $GUID_AutoEnroll)) {
                    $right = 'Enroll'; if ($og -eq $GUID_AutoEnroll) { $right = 'AutoEnroll' } elseif ($og -eq $EmptyGuid) { $right = 'AllExtendedRights' }
                    $enrollVia.Add("$right via $via")
                }
                if ($PrivilegedSids.ContainsKey($sid) -or $ExpectedAdminSids -contains $sid) { continue }
                $risk = Get-AceRisk -Rule $rule -Context 'Template'
                if ($risk -and $risk.Rights -match 'WriteDacl|WriteOwner|GenericWrite|WriteProperty') { $controlVia.Add("$($risk.Rights) via $via") }
            }
            if ($enrollVia.Count -eq 0 -and $controlVia.Count -eq 0) { continue }

            $ekus = @($tpl.pKIExtendedKeyUsage) + @($tpl.'msPKI-Certificate-Application-Policy') | Where-Object { $_ } | Select-Object -Unique
            $noEku = (@($ekus).Count -eq 0)
            $authCapable = $noEku -or (@($ekus | Where-Object { $authEkus -contains $_ }).Count -gt 0)
            $nameFlag = [long]$tpl.'msPKI-Certificate-Name-Flag'
            $enrollFlag = [long]$tpl.'msPKI-Enrollment-Flag'
            $suppliesSubject = Test-Flag $nameFlag 0x1
            $managerApproval = Test-Flag $enrollFlag 0x2
            $raSignatures = [int]$tpl.'msPKI-RA-Signature'
            $noSecurityExt = Test-Flag $enrollFlag 0x80000
            $schemaVersion = [int]$tpl.'msPKI-Template-Schema-Version'
            $isPublished = $published.ContainsKey($tpl.Name)
            $canEnroll = $enrollVia.Count -gt 0
            $noIssuanceGate = (-not $managerApproval) -and ($raSignatures -eq 0)

            $esc = New-Object System.Collections.Generic.List[string]
            if ($canEnroll -and $noIssuanceGate -and $suppliesSubject -and $authCapable) { $esc.Add('ESC1') }
            if ($canEnroll -and $noIssuanceGate -and ($noEku -or (@($ekus) -contains '2.5.29.37.0'))) { $esc.Add('ESC2') }
            if ($canEnroll -and $noIssuanceGate -and (@($ekus) -contains '1.3.6.1.4.1.311.20.2.1')) { $esc.Add('ESC3') }
            if ($controlVia.Count -gt 0) { $esc.Add('ESC4') }
            if ($canEnroll -and $noSecurityExt -and $authCapable) { $esc.Add('ESC9') }
            if ($canEnroll -and $noIssuanceGate -and $suppliesSubject -and $schemaVersion -eq 1) { $esc.Add('ESC15') }

            $sev = 'Info'
            if ($esc -contains 'ESC9') { $sev = Get-MaxSeverity $sev 'Medium' }
            if ($esc -contains 'ESC2' -or $esc -contains 'ESC3' -or $esc -contains 'ESC15') { $sev = Get-MaxSeverity $sev 'High' }
            if ($esc -contains 'ESC4') { $sev = Get-MaxSeverity $sev 'High' }
            if ($esc -contains 'ESC1') { $sev = Get-MaxSeverity $sev 'Critical' }
            if ($isPublished -and $esc -contains 'ESC4') { $sev = 'Critical' }
            if (-not $isPublished -and $sev -ne 'Info' -and $esc -notcontains 'ESC4') { $sev = 'Low' }

            $caList = ''
            if ($isPublished) { $caList = ($published[$tpl.Name] -join ', ') }
            $rows.Add([pscustomobject]@{
                    Template = $tpl.displayName; CN = $tpl.Name; PublishedOn = $caList; Severity = $sev
                    Indicators = ($esc -join ', '); EnrollmentRights = ($enrollVia -join '; '); ControlRights = ($controlVia -join '; ')
                    EKUs = (@($ekus) -join '; '); EnrolleeSuppliesSubject = $suppliesSubject; ManagerApproval = $managerApproval
                    RASignatures = $raSignatures; SchemaVersion = $schemaVersion
                })
            if ($sev -ne 'Info') {
                Add-Finding $cat $sev "Template '$($tpl.displayName)': $($esc -join ', ')" "Published: $isPublished $caList. Enroll: $($enrollVia -join '; '). Control: $($controlVia -join '; ')" 'Remove enrollment/control rights for this computer (and its groups), require manager approval, or disable "Supply in the request".'
            }
        }
        $script:Data['Certificate templates'] = $rows
        Add-Finding $cat 'Info' "Computer can enroll in or control $($rows.Count) of $($templates.Count) templates" 'CA-level checks (ESC6/7/8/11) are not covered.' ''
    }
}

#endregion

#region ---------------------------------------------------------------- 14. Authentication activity

if ($IncludeAuthenticationEvents) {
    Invoke-AuditSection 'Authentication activity' {
        $cat = 'Authentication activity'
        $rows = New-Object System.Collections.Generic.List[object]
        $ms = [long]$EventDays * 86400000
        $time = "TimeCreated[timediff(@SystemTime) <= $ms]"
        $upn = "$Sam@$($Domain.DNSRoot.ToUpper())"
        $queries = @(
            @{ Role = 'Client'; X = "*[System[(EventID=4624 or EventID=4625 or EventID=4768 or EventID=4769 or EventID=4770 or EventID=4771 or EventID=4776) and $time]] and *[EventData[Data[@Name='TargetUserName']='$Sam' or Data[@Name='TargetUserName']='$upn']]" },
            @{ Role = 'Service'; X = "*[System[(EventID=4769) and $time]] and *[EventData[Data[@Name='ServiceName']='$Sam']]" }
        )

        foreach ($dc in $DcHostNames) {
            foreach ($q in $queries) {
                try {
                    $evs = @(Get-DcEvents -Dc $dc -XPath $q.X -Max $MaxEventsPerDC)
                    if ($evs.Count -ge $MaxEventsPerDC) { Write-Warning "$dc ($($q.Role)): result truncated at $MaxEventsPerDC events." }
                    foreach ($e in $evs) {
                        $p = ConvertFrom-EventRecord $e
                        $status = Get-EvField $p 'Status'
                        $sub = Get-EvField $p 'SubStatus'
                        if ($sub -and $sub -ne '0x0') { $status = "$status / $sub" }
                        $result = 'Success'
                        if ($p.EventId -eq 4625 -or $p.EventId -eq 4771) { $result = 'Failure' }
                        elseif ($p.EventId -ne 4624 -and $status -and $status -notmatch '^0x0') { $result = 'Failure' }
                        $ws = Get-EvField $p 'WorkstationName'; if (-not $ws) { $ws = Get-EvField $p 'Workstation' }
                        $pkg = Get-EvField $p 'AuthenticationPackageName'; if (-not $pkg) { $pkg = Get-EvField $p 'PackageName' }
                        $rows.Add([pscustomobject]@{
                                Time = $p.TimeCreated; DC = $p.DC; EventId = $p.EventId; Event = $EventNames[[int]$p.EventId]; Role = $q.Role
                                Result = $result; Account = (Get-EvField $p 'TargetUserName'); Service = (Get-EvField $p 'ServiceName')
                                SourceIP = ((Get-EvField $p 'IpAddress') -replace '^::ffff:', ''); Workstation = $ws; Status = $status
                                LogonType = (Get-EvField $p 'LogonType'); TicketEncryption = (Get-EvField $p 'TicketEncryptionType'); AuthPackage = $pkg
                            })
                    }
                }
                catch {
                    Add-Finding $cat 'Info' "Could not read the Security log on $dc" $_.Exception.Message 'Requires Event Log Readers membership and the Remote Event Log Management firewall rule.'
                    break
                }
            }
        }
        $script:Data['Authentication events'] = $rows
        $script:Data['Authentication summary'] = @($rows | Group-Object Role, Event, Result | Sort-Object Count -Descending |
                ForEach-Object { [pscustomobject]@{ RoleEventResult = $_.Name; Count = $_.Count } })

        $client = @($rows | Where-Object { $_.Role -eq 'Client' })
        $fail = @($client | Where-Object { $_.Result -eq 'Failure' })
        Add-Finding $cat 'Info' "$($client.Count) client and $(@($rows).Count - $client.Count) service authentication events in $EventDays day(s)" "$($fail.Count) failures." ''
        if ($fail.Count -ge 10) {
            $codes = ($fail | Group-Object Status | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
            $ips = ($fail | Group-Object SourceIP | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
            Add-Finding $cat 'Medium' "$($fail.Count) failed authentications for the computer account" "Status codes: $codes. Sources: $ips" 'Failures for a machine account typically indicate a broken secure channel or someone guessing / replaying its credentials.'
        }

        $hostIps = @()
        if ($Computer.dNSHostName) { try { $hostIps = @([System.Net.Dns]::GetHostAddresses($Computer.dNSHostName) | ForEach-Object { $_.IPAddressToString }) } catch { } }
        $ignore = @('', '-', '::1', '127.0.0.1')
        $srcIps = @($client | Where-Object { $ignore -notcontains $_.SourceIP } | Select-Object -ExpandProperty SourceIP -Unique)
        $unexpected = @($srcIps | Where-Object { $hostIps -notcontains $_ })
        if (-not $Ctx.IsDC -and $hostIps.Count -gt 0 -and $unexpected.Count -gt 0) {
            Add-Finding $cat 'Medium' 'Computer account authenticated from unexpected IP addresses' "Seen: $($unexpected -join ', '). DNS: $($hostIps -join ', ')" 'Machine accounts should authenticate only from their own host. Rule out DHCP changes, multi-homing and clusters, then investigate possible credential misuse (e.g. stolen machine hash / ticket).'
        }

        $weak = @($rows | Where-Object { $_.TicketEncryption -in @('0x17', '0x18', '0x1', '0x3') })
        if ($weak.Count -gt 0) {
            $byType = ($weak | Group-Object TicketEncryption | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
            $sev = 'Medium'; if (@($weak | Where-Object { $_.TicketEncryption -in @('0x1', '0x3') }).Count -gt 0) { $sev = 'High' }
            Add-Finding $cat $sev 'Kerberos tickets issued with legacy encryption' "Types: $byType (0x17/0x18 = RC4, 0x1/0x3 = DES)" 'Move the account and its clients to AES-only Kerberos.'
        }
        $ntlm = @($client | Where-Object { $_.EventId -eq 4776 -or $_.AuthPackage -match 'NTLM' })
        if ($ntlm.Count -gt 0) {
            Add-Finding $cat 'Low' "$($ntlm.Count) NTLM authentications by the computer account" (($ntlm | Group-Object Workstation | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') 'Machine-account NTLM can indicate relay / coercion activity. Restrict NTLM where possible.'
        }
    }
}

#endregion

#region ---------------------------------------------------------------- 15. Directory modifications

Invoke-AuditSection 'Directory modifications (replication metadata)' {
    $cat = 'Directory modifications'
    $rows = New-Object System.Collections.Generic.List[object]
    if ($script:Ldap -or -not $FullAudit) {
        Add-Finding $cat 'Info' 'Replication metadata skipped (use -FullAudit with ADWS)' '' ''
        return
    }
    $attrs = @($SensitiveReplAttributes | Where-Object { $SchemaAttributes.Contains($_) })
    $recentWindow = [math]::Max(30, $EventDays)
    $md = @(Get-ADReplicationAttributeMetadata -Object $DN -Properties $attrs @AD)
    foreach ($m in $md) {
        $rows.Add([pscustomobject]@{
                Object = $Computer.Name; Attribute = $m.AttributeName; LastChange = $m.LastOriginatingChangeTime
                OriginatingDC = $m.LastOriginatingChangeDirectoryServerIdentity; Version = $m.Version
            })
        if ($m.AttributeName -in @('unicodePwd', 'dNSHostName', 'servicePrincipalName', 'userCertificate')) { continue }
        if ($m.Version -gt 1 -and $m.LastOriginatingChangeTime -and $m.LastOriginatingChangeTime -gt (Get-Date).AddDays(-$recentWindow)) {
            $sev = 'Low'
            if ($m.AttributeName -in @('msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-KeyCredentialLink', 'sIDHistory', 'primaryGroupID', 'msDS-AllowedToDelegateTo', 'altSecurityIdentities')) { $sev = 'High' }
            elseif ($m.AttributeName -in @('nTSecurityDescriptor', 'userAccountControl', 'sAMAccountName')) { $sev = 'Medium' }
            Add-Finding $cat $sev "$($m.AttributeName) changed on $($m.LastOriginatingChangeTime)" "Originating DC: $($m.LastOriginatingChangeDirectoryServerIdentity). Version: $($m.Version)" 'Confirm the change was authorized (enable Directory Service Changes auditing to see who made it).'
        }
    }

    # When was the computer added to each direct group (linked-value metadata)
    foreach ($g in @($Ctx.Groups | Where-Object { $_.Membership -eq 'Direct' -and $_.Via -ne 'primary group' -and $_.SID })) {
        try {
            $lv = @(Get-ADReplicationAttributeMetadata -Object $g.DistinguishedName -Properties member -ShowAllLinkedValues @AD | Where-Object { $_.AttributeValue -eq $DN })
            foreach ($v in $lv) {
                $rows.Add([pscustomobject]@{
                        Object = "Group $($g.Name)"; Attribute = 'member (this computer)'; LastChange = $v.LastOriginatingChangeTime
                        OriginatingDC = $v.LastOriginatingChangeDirectoryServerIdentity; Version = $v.Version
                    })
                $isPriv = $PrivilegedSids.ContainsKey($g.SID) -or $PrivilegedNames.ContainsKey($g.Name)
                if ($isPriv -and $v.FirstOriginatingCreateTime -gt (Get-Date).AddDays(-$recentWindow)) {
                    Add-Finding $cat 'High' "Recently added to privileged group $($g.Name)" "Added: $($v.FirstOriginatingCreateTime) on $($v.LastOriginatingChangeDirectoryServerIdentity)" 'Verify the change was authorized.'
                }
            }
        }
        catch { Write-Verbose "Linked-value metadata failed for $($g.Name)" }
    }
    $script:Data['Directory changes (replication metadata)'] = $rows
}

if ($IncludeDirectoryChangeEvents) {
    Invoke-AuditSection 'Directory change events' {
        $cat = 'Directory modifications'
        $rows = New-Object System.Collections.Generic.List[object]
        $ms = [long]$EventDays * 86400000
        $time = "TimeCreated[timediff(@SystemTime) <= $ms]"
        $queries = New-Object System.Collections.Generic.List[string]
        $queries.Add("*[System[(EventID=4741 or EventID=4742 or EventID=4743) and $time]] and *[EventData[Data[@Name='TargetUserName']='$Sam']]")
        if ($DN -notmatch "'") {
            $queries.Add("*[System[(EventID=5136 or EventID=5137 or EventID=5139 or EventID=5141) and $time]] and *[EventData[Data[@Name='ObjectDN']='$DN']]")
            $queries.Add("*[System[(EventID=4728 or EventID=4729 or EventID=4732 or EventID=4733 or EventID=4756 or EventID=4757) and $time]] and *[EventData[Data[@Name='MemberName']='$DN']]")
        }
        $fields4742 = @('SamAccountName', 'DnsHostName', 'ServicePrincipalNames', 'UserAccountControl', 'AllowedToDelegateTo', 'SidHistory', 'PrimaryGroupId', 'UserPrincipalName', 'OldUacValue', 'NewUacValue')
        $sensitive5136 = @('msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-KeyCredentialLink', 'servicePrincipalName', 'userAccountControl', 'msDS-AllowedToDelegateTo', 'dNSHostName', 'primaryGroupID', 'sIDHistory', 'nTSecurityDescriptor', 'altSecurityIdentities', 'sAMAccountName')

        foreach ($dc in $DcHostNames) {
            foreach ($x in $queries) {
                try {
                    foreach ($e in @(Get-DcEvents -Dc $dc -XPath $x -Max $MaxEventsPerDC)) {
                        $p = ConvertFrom-EventRecord $e
                        $by = "$(Get-EvField $p 'SubjectDomainName')\$(Get-EvField $p 'SubjectUserName')"
                        $attr = ''; $detail = ''
                        switch ([int]$p.EventId) {
                            5136 {
                                $attr = Get-EvField $p 'AttributeLDAPDisplayName'
                                $op = Get-EvField $p 'OperationType'
                                if ($op -eq '%%14674') { $op = 'Value added' } elseif ($op -eq '%%14675') { $op = 'Value deleted' }
                                $val = Get-EvField $p 'AttributeValue'
                                if ($val.Length -gt 200) { $val = $val.Substring(0, 200) + '...' }
                                $detail = "$op : $val"
                            }
                            4742 {
                                $changed = @($fields4742 | Where-Object { $v = Get-EvField $p $_; $v -and $v -ne '-' } | ForEach-Object { "$_=$(Get-EvField $p $_)" })
                                $detail = $changed -join '; '
                            }
                            { $_ -in @(4728, 4729, 4732, 4733, 4756, 4757) } { $detail = "Group: $(Get-EvField $p 'TargetDomainName')\$(Get-EvField $p 'TargetUserName')" }
                            default { $detail = Get-EvField $p 'ObjectDN' }
                        }
                        $row = [pscustomobject]@{ Time = $p.TimeCreated; DC = $p.DC; EventId = $p.EventId; Event = $EventNames[[int]$p.EventId]; ChangedBy = $by; Attribute = $attr; Detail = $detail }
                        $rows.Add($row)

                        $isSelf = ((Get-EvField $p 'SubjectUserName') -eq $Sam)
                        if ($p.EventId -eq 5136 -and $sensitive5136 -contains $attr -and -not $isSelf) {
                            Add-Finding $cat 'High' "$attr modified by $by" "$($p.TimeCreated) on $($p.DC): $detail" 'Confirm the change was authorized.'
                        }
                        if ($p.EventId -eq 4742 -and -not $isSelf -and $detail -match 'AllowedToDelegateTo|SidHistory|UserAccountControl|PrimaryGroupId|ServicePrincipalNames') {
                            Add-Finding $cat 'Medium' "Computer account changed by $by" "$($p.TimeCreated): $detail" 'Confirm the change was authorized.'
                        }
                        if ($p.EventId -in @(4728, 4732, 4756)) {
                            $tsid = Get-EvField $p 'TargetSid'
                            if ($PrivilegedSids.ContainsKey($tsid) -or $PrivilegedNames.ContainsKey((Get-EvField $p 'TargetUserName'))) {
                                Add-Finding $cat 'High' "Computer added to privileged group by $by" "$($p.TimeCreated): $detail" 'Verify the change was authorized.'
                            }
                        }
                    }
                }
                catch {
                    Add-Finding $cat 'Info' "Could not read directory change events on $dc" $_.Exception.Message 'Requires Event Log Readers membership; 5136 also requires Directory Service Changes auditing and a SACL.'
                    break
                }
            }
        }
        $script:Data['Directory change events'] = $rows
        Add-Finding $cat 'Info' "$($rows.Count) directory change events in $EventDays day(s)" '' ''
    }
}

#endregion

#region ---------------------------------------------------------------- Reporting

Write-Section 'Writing report'
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$sortedFindings = @($script:Findings | Sort-Object @{ Expression = { $SevRank[$_.Severity] } }, Category, Title)
$counts = [ordered]@{}
foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $counts[$s] = @($sortedFindings | Where-Object { $_.Severity -eq $s }).Count }

Write-Host ''
Write-Host ('-' * 70)
Write-Host ("Findings  Critical: {0}  High: {1}  Medium: {2}  Low: {3}  Info: {4}" -f $counts.Critical, $counts.High, $counts.Medium, $counts.Low, $counts.Info)
Write-FileLog ("Findings  Critical: {0}  High: {1}  Medium: {2}  Low: {3}  Info: {4}" -f $counts.Critical, $counts.High, $counts.Medium, $counts.Low, $counts.Info)

$runAs = ''
try { $runAs = [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { $runAs = [string]$env:USERNAME }
$meta = [ordered]@{
    Computer            = [string]$Computer.Name
    DistinguishedName   = [string]$DN
    Domain              = [string]$Domain.DNSRoot
    DomainController    = [string]$Server
    GeneratedAt         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    RunAs               = $runAs
    DirectoryTransport  = $(if ($script:Ldap) { 'LDAP' } else { 'ADWS' })
    DeepAclScan         = [string][bool]$DeepAclScan
    Options             = ("EventDays={0}; CertTemplates={1}; AuthEvents={2}; ChangeEvents={3}; DeepAclScan={4}; TargetServers={5}" -f $EventDays, [bool]$IncludeCertificateTemplates, [bool]$IncludeAuthenticationEvents, [bool]$IncludeDirectoryChangeEvents, [bool]$DeepAclScan, (@($TargetServers) -join ','))
}

$css = Get-AuditHtmlCss

$reportPath = Join-Path $OutputPath 'Report.html'
try {
    $htmlEnc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<!DOCTYPE html><html><head><meta charset='utf-8'><title>AD computer audit - $(& $htmlEnc $Computer.Name)</title>$css</head><body>")
    [void]$sb.Append("<h1>AD computer security audit: $(& $htmlEnc $Computer.Name)</h1>")
    [void]$sb.Append("<div class='meta'>")
    foreach ($k in $meta.Keys) { [void]$sb.Append("<div><b>$(& $htmlEnc $k):</b> $(& $htmlEnc $meta[$k])</div>") }
    [void]$sb.Append("</div><div class='summary'>")
    foreach ($k in $counts.Keys) { [void]$sb.Append("<span class='pill sev-$k'>$k&nbsp;&nbsp;$($counts[$k])</span>") }
    [void]$sb.Append('</div>')
    $dataKeys = New-Object System.Collections.ArrayList
    $dataSeen = @{}
    foreach ($pref in @('Deep ACL scan', 'ACL - rights held by the computer', 'ACL - who controls the computer')) {
        if ($script:Data.Contains($pref)) { [void]$dataKeys.Add($pref); $dataSeen[$pref] = $true }
    }
    foreach ($key in @($script:Data.Keys)) {
        if (-not $dataSeen.ContainsKey($key)) { [void]$dataKeys.Add($key); $dataSeen[$key] = $true }
    }
    $early = @{ 'Deep ACL scan' = $true; 'ACL - rights held by the computer' = $true }
    foreach ($key in $dataKeys) {
        if (-not $early.ContainsKey([string]$key)) { continue }
        try {
            $flat = @(ConvertTo-FlatObject $script:Data[$key])
            [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2>")
            if ($flat.Count -eq 0) { [void]$sb.Append("<p class='muted'>No data.</p>"); continue }
            $asList = ($flat.Count -eq 1 -and @($flat[0].PSObject.Properties).Count -gt 8)
            [void]$sb.Append((Get-AuditHtmlFragment $flat -AsList:$asList))
        }
        catch {
            [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2><p class='muted'>Section could not be rendered: $(& $htmlEnc $_.Exception.Message)</p>")
        }
    }
    [void]$sb.Append('<h2>Findings</h2>')
    [void]$sb.Append((Get-AuditHtmlFragment $sortedFindings))
    foreach ($key in $dataKeys) {
        if ($early.ContainsKey([string]$key)) { continue }
        try {
            $flat = @(ConvertTo-FlatObject $script:Data[$key])
            [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2>")
            if ($flat.Count -eq 0) { [void]$sb.Append("<p class='muted'>No data.</p>"); continue }
            $asList = ($flat.Count -eq 1 -and @($flat[0].PSObject.Properties).Count -gt 8)
            [void]$sb.Append((Get-AuditHtmlFragment $flat -AsList:$asList))
        }
        catch {
            [void]$sb.Append("<h2>$(& $htmlEnc $key)</h2><p class='muted'>Section could not be rendered: $(& $htmlEnc $_.Exception.Message)</p>")
        }
    }
    [void]$sb.Append("<p class='muted'>Read-only assessment. Findings are candidates for investigation and should be validated before remediation.</p></body></html>")
    [System.IO.File]::WriteAllText($reportPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding $false))
    Write-Host "Report: $reportPath" -ForegroundColor Green
    Write-FileLog ("Report: {0}" -f $reportPath)
}
catch {
    Write-Warning "HTML report failed: $($_.Exception.Message)"
    Write-FileLog ("ERROR: HTML report failed: {0}" -f $_.Exception.Message)
    try {
        $fallback = "<html><body><h1>AD computer security audit</h1><p>$([System.Net.WebUtility]::HtmlEncode($_.Exception.Message))</p></body></html>"
        [System.IO.File]::WriteAllText($reportPath, $fallback, (New-Object System.Text.UTF8Encoding $false))
        Write-Host "Report: $reportPath" -ForegroundColor Yellow
        Write-FileLog ("Report: {0}" -f $reportPath)
    }
    catch { }
}

try {
    $findCsv = @(ConvertTo-FlatObject $sortedFindings)
    if ($findCsv.Count -gt 0) {
        $findCsv | Export-Csv -Path (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation -Encoding UTF8
    }
}
catch { Write-Warning "Findings.csv failed: $($_.Exception.Message)" }

$dataKeys = @($script:Data.Keys)
foreach ($key in $dataKeys) {
    try {
        $safe = (($key -replace '[^\w]+', '_').Trim('_'))
        if (-not $safe) { $safe = 'Section' }
        $flat = @(ConvertTo-FlatObject $script:Data[$key])
        if ($flat.Count -eq 0) { continue }
        $flat | Export-Csv -Path (Join-Path $OutputPath "$safe.csv") -NoTypeInformation -Encoding UTF8
    }
    catch { Write-Warning ("CSV for '{0}' failed: {1}" -f $key, $_.Exception.Message) }
}

try {
    $json = [ordered]@{ Metadata = [hashtable]$meta; Summary = [hashtable]$counts; Findings = @(ConvertTo-FlatObject $sortedFindings); Sections = [ordered]@{} }
    foreach ($key in @($script:Data.Keys)) { $json.Sections[$key] = @(ConvertTo-FlatObject $script:Data[$key]) }
    $jsonText = ConvertTo-Json -InputObject $json -Depth 6 -Compress:$false
    [System.IO.File]::WriteAllText((Join-Path $OutputPath 'Audit.json'), $jsonText, (New-Object System.Text.UTF8Encoding $false))
}
catch { Write-Warning "Audit.json failed: $($_.Exception.Message)" }

$top = @($sortedFindings | Where-Object { $_.Severity -in @('Critical', 'High') })
foreach ($f in $top) {
    $color = 'Yellow'; if ($f.Severity -eq 'Critical') { $color = 'Red' }
    Write-Host ("  [{0}] {1}: {2}" -f $f.Severity, $f.Category, $f.Title) -ForegroundColor $color
}

[pscustomobject]@{
    Computer   = $Computer.Name
    Critical   = $counts.Critical
    High       = $counts.High
    Medium     = $counts.Medium
    Low        = $counts.Low
    Info       = $counts.Info
    ReportPath = $reportPath
    OutputPath = $OutputPath
}

#endregion
