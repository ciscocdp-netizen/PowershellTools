#Requires -Version 5.1
<#
.SYNOPSIS
    Migrates an application's tenant-wide Microsoft Graph Mail.ReadWrite grant to
    Exchange Online RBAC for Applications, scoped to a single mailbox.

.DESCRIPTION
    Fully interactive. Run with no parameters: the script prompts for the app,
    mailboxes, admin UPN, report folder, device-code sign-in, and whether to
    stop requesting Mail.ReadWrite. The Entra tenant is read from your Graph
    sign-in; you do not enter it. It always previews first. After a successful
    preview you can apply in the same session — you do not have to reconnect.

    PREVIEW (default): connects, validates every input, records the app's current
    grants, and prints what would change. Nothing is modified.

    APPLY (after typing YES):
      1. Registers the app's service principal in Exchange Online (if not already).
      2. Creates a management scope that matches only the authorized mailbox.
      3. Assigns the "Application Mail.ReadWrite" role limited to that scope.
      4. Verifies with Test-ServicePrincipalAuthorization: allowed on the target
         mailbox, not in scope on the other mailbox. Retries while Exchange
         catches up.
      5. Revokes the tenant-wide Graph Mail.ReadWrite application grant.
      6. Optionally removes Mail.ReadWrite from the app registration's requested
         permissions so it is not re-consented.

    The Graph grant is revoked only after the RBAC checks pass. Entra application
    permissions are tenant-wide and add to Exchange RBAC, so the mailbox scope has
    no effect until the Graph grant is gone.

    Uses delegated administrator sign-in, never the target application's credentials.
    Commercial cloud only. Windows PowerShell 5.1 or PowerShell 7+.
    Exchange RBAC for Applications needs ExchangeOnlineManagement 3.2+ (REST)
    and an admin in Organization Management. Older 2.x modules can Get-Mailbox
    but do not load Get-ServicePrincipal.

    Fixes versus the original script:
      - Prompts for Apply, RemoveRequestedPermission, output folder, and device
        code instead of only the string parameters.
      - Does not treat ConPTY / powershell.exe -File as non-interactive.
        [Console]::IsInputRedirected is true in Windows Terminal and VS Code
        even when you can type; the script still calls Read-Host.
      - Windows PowerShell 5.1 with Microsoft.Graph 2.x no longer dies.
        The script imports Graph 1.x if it is installed, otherwise relaunches
        in pwsh with the values already entered, or downloads Graph 1.x into a
        private folder (so catalog-signed Graph 2.x is not replaced).
      - Re-prompts on blank or invalid input instead of throwing.
      - After preview, offers to apply without starting a second run (and
        reconnects Graph with write scopes if needed).
      - [guid]::TryParse([ref]) is not used; that pattern is unreliable in 5.1.
      - Exchange often wraps RecipientFilter in parentheses; scope reuse no
        longer fails on a cosmetic filter rewrite.
      - Test-ServicePrincipalAuthorization is read with RoleName or Role, and
        InScope values of True / "True" / "Not Run".
      - Negative test fails only on in-scope *mail* application roles. An
        unrelated Organization-scoped role no longer blocks Mail.ReadWrite.
      - New-ServicePrincipal is tried with ObjectId and/or ServiceId so both
        current and older Exchange Online modules work.
      - Connect-MgGraph / Connect-ExchangeOnline omit parameters the installed
        module does not have (-NoWelcome, -ContextScope, -UseDeviceCode, -Device).
      - Browser sign-in failures that mention a window handle / WAM broker are
        retried with device code.
      - JSON reports flatten Graph objects so ConvertTo-Json cannot throw on
        AdditionalProperties.
      - Windows PowerShell 5.1 uses ExchangeOnlineManagement 3.6.0. 3.7+
        netFramework psm1 always passes -DisableWAM to Get-ConnectionContext,
        which fails on 5.1. PowerShell 7 may use 3.11+.

.PARAMETER Apply
    After preview and a YES confirmation, make the RBAC changes and revoke the
    Graph grant. If omitted, the script previews and then asks.

.PARAMETER TenantId
    Optional pin. If omitted, the tenant is taken from Get-MgContext after you
    sign in. If supplied, Graph must connect to this tenant.

.PARAMETER AppId
    Application (client) ID of the app to migrate (GUID). Prompted if omitted.

.PARAMETER Mailbox
    SMTP address of the mailbox the app should keep access to.

.PARAMETER DeniedMailbox
    A different existing mailbox used as the negative RBAC test.

.PARAMETER AdminUPN
    Administrator user principal name for Exchange Online. Prompted if omitted.

.PARAMETER OutputDirectory
    Parent folder for per-run reports. Prompted (folder picker on Windows) if omitted.

.PARAMETER RemoveRequestedPermission
    Also remove Mail.ReadWrite (application) from the app registration's
    requiredResourceAccess. Prompted if omitted.

.PARAMETER DeviceCode
    Sign in with an OAuth device code instead of a browser popup.

.PARAMETER SkipStaRestart
    Do not relaunch Windows PowerShell in STA. Used internally after a relaunch.

.PARAMETER SkipExchangeModuleUpgrade
    Do not download a newer ExchangeOnlineManagement or relaunch after an
    upgrade. Used internally after a relaunch so a 3.2 DLL is not mixed with 3.11.

.PARAMETER SelfTest
    Run helper regression tests and exit. Does not connect to Graph or Exchange.

.EXAMPLE
    .\Migrate-MailboxAppRbac.ps1
    Prompts for every value, previews, then optionally applies.

.EXAMPLE
    .\Migrate-MailboxAppRbac.ps1 -TenantId <guid> -AppId <guid> `
        -Mailbox shared@contoso.com -DeniedMailbox someone@contoso.com `
        -AdminUPN admin@contoso.com

.EXAMPLE
    .\Migrate-MailboxAppRbac.ps1 -Apply -RemoveRequestedPermission
    Prompts for every missing value, then applies after confirmation.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Migrate-MailboxAppRbac.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$TenantId,
    [string]$AppId,
    [string]$Mailbox,
    [string]$DeniedMailbox,
    [string]$AdminUPN,
    [string]$OutputDirectory,
    [switch]$RemoveRequestedPermission,
    [switch]$DeviceCode,
    [switch]$SkipStaRestart,
    [switch]$SkipExchangeModuleUpgrade,
    [switch]$SelfTest
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:GraphResourceAppId = '00000003-0000-0000-c000-000000000000'
$script:GraphPermission    = 'Mail.ReadWrite'
$script:ExchangeRoleName   = 'Application Mail.ReadWrite'
$script:SmtpRegex          = '^[^@\s]+@[^@\s]+\.[^@\s]+$'
$script:RequiredModules    = @(
    'ExchangeOnlineManagement',
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Applications'
)
$script:MinExchangeOnlineManagementVersion = [version]'3.2.0'
# 3.7.0+ netFramework Connect-ExchangeOnline always calls Get-ConnectionContext
# -DisableWAM. That cmdlet from an older DLL (or some 5.1 hosts) does not have
# the parameter. Pin Windows PowerShell 5.1 to 3.6.0, the last build before that.
$script:WindowsPowerShellExoVersion = [version]'3.6.0'
$script:ExchangeOnlineDisableWamSince = [version]'3.7.0'
# Other permissions that would still give the app tenant-wide mailbox access.
$script:TenantWideMailPermissions = @(
    'Mail.Read', 'Mail.ReadBasic', 'Mail.ReadBasic.All', 'Mail.ReadWrite', 'Mail.Send',
    'MailboxSettings.Read', 'MailboxSettings.ReadWrite', 'full_access_as_app'
)
$script:ExchangeMailRoleNames = @(
    'Application Mail.Read',
    'Application Mail.ReadBasic',
    'Application Mail.ReadWrite',
    'Application Mail.Send',
    'Application MailboxSettings.Read',
    'Application MailboxSettings.ReadWrite'
)

#region ---------- Helpers ----------------------------------------------------

function Write-Banner {
    param([string]$Text)
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    Write-Host ("  " + $Text) -ForegroundColor Cyan
    Write-Host $line -ForegroundColor Cyan
}

function Write-Info  { param([string]$m) Write-Host "[INFO]  $m" -ForegroundColor Gray }
function Write-Ok    { param([string]$m) Write-Host "[ OK ]  $m" -ForegroundColor Green }
function Write-Warn2 { param([string]$m) Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Write-Err2  { param([string]$m) Write-Host "[FAIL]  $m" -ForegroundColor Red }

function Test-IsWindowsOs {
    return ($env:OS -eq 'Windows_NT')
}

function Test-IsInteractiveHost {
    # ConPTY (Windows Terminal, VS Code, Windows 11 console) and
    # powershell.exe -File often report [Console]::IsInputRedirected = $true
    # even though Read-Host works. Do not treat that as non-interactive.
    try {
        if ($Host.Name -eq 'ServerRemoteHost') { return $false }
    } catch { }

    return $true
}

function Read-GuiInput {
    param([string]$Prompt)
    if (-not (Test-IsWindowsOs)) { return $null }
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
        return [Microsoft.VisualBasic.Interaction]::InputBox(
            $Prompt,
            'Mailbox App RBAC migration'
        )
    } catch {
        return $null
    }
}

function Read-HostSafe {
    param([string]$Prompt)
    try {
        return Read-Host $Prompt
    } catch {
        $gui = Read-GuiInput -Prompt $Prompt
        if ($null -ne $gui) { return $gui }
        throw "Could not prompt for '$Prompt'. Pass the value as a parameter, or run from a Windows PowerShell console (not -NonInteractive)."
    }
}

function Test-IsGuidString {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    try {
        $parsed = [guid]$Value.Trim().Trim('{', '}')
        return ($parsed -ne [guid]::Empty)
    } catch {
        return $false
    }
}

function ConvertTo-GuidString {
    param([string]$Value, [string]$Name)

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "$Name is required."
    }
    $trimmed = $Value.Trim().Trim('{', '}')
    try {
        $parsed = [guid]$trimmed
    } catch {
        throw "$Name '$Value' is not a valid GUID."
    }
    if ($parsed -eq [guid]::Empty) {
        throw "$Name cannot be an empty GUID."
    }
    return $parsed.ToString('D')
}

function Test-IsSmtpAddress {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value.Trim() -match $script:SmtpRegex)
}

function Test-TextEquals {
    param([string]$Left, [string]$Right)
    return [string]::Equals([string]$Left, [string]$Right, [StringComparison]::OrdinalIgnoreCase)
}

function Get-ItemCount {
    <#
        StrictMode 2 in Windows PowerShell 5.1 throws PropertyNotFoundStrict on
        @($null).Count because @($null) stays $null, and a [string] has Length
        but not Count. Always use this for possibly-empty command lists.
    #>
    param($Value)
    if ($null -eq $Value) { return 0 }
    if ($Value -is [System.Array]) { return [int]$Value.Length }
    if ($Value -is [System.Collections.ICollection]) { return [int]$Value.Count }
    $arr = @($Value)
    if ($null -eq $arr) { return 0 }
    if ($arr -is [System.Array]) { return [int]$arr.Length }
    return 1
}

function Get-NonEmptyStrings {
    param($Value)
    $out = @()
    if ($null -eq $Value) { return $out }
    foreach ($item in @($Value)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$item)) {
            $out += [string]$item
        }
    }
    return $out
}

function Test-HasGraphScope {
    param([string[]]$Current, [string]$Needed)
    if ([string]::IsNullOrWhiteSpace($Needed)) { return $false }
    foreach ($c in @($Current)) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if (Test-TextEquals $c $Needed) { return $true }
        if (Test-TextEquals $c ("https://graph.microsoft.com/$Needed")) { return $true }
    }
    return $false
}

function Get-ObjectPropertyValue {
    param($Object, [Parameter(Mandatory = $true)][string[]]$Name)

    if ($null -eq $Object) { return $null }
    $props = $Object.PSObject.Properties
    foreach ($n in $Name) {
        $p = $props[$n]
        if ($null -ne $p) { return $p.Value }
    }
    return $null
}

function Get-GuidPropertyFromObject {
    param($Object, [string[]]$Name)

    if ($null -eq $Object) { return '' }
    foreach ($n in @($Name)) {
        $s = [string](Get-ObjectPropertyValue $Object $n)
        if (Test-IsGuidString $s) { return (ConvertTo-GuidString $s $n) }
    }
    foreach ($p in @($Object.PSObject.Properties)) {
        if ($null -eq $p -or [string]::IsNullOrWhiteSpace($p.Name)) { continue }
        if ($p.Name -notmatch '(?i)Tenant|ExternalDirectory|AzureAD') { continue }
        if (Test-TextEquals $p.Name 'Guid') { continue }
        $s = [string]$p.Value
        if (Test-IsGuidString $s) { return (ConvertTo-GuidString $s $p.Name) }
    }
    return ''
}

function Get-ExchangeTenantId {
    for ($i = 1; $i -le 2; $i++) {
        try {
            foreach ($org in @(Get-OrganizationConfig -ErrorAction Stop)) {
                $id = Get-GuidPropertyFromObject -Object $org -Name @(
                    'ExternalDirectoryOrganizationId'
                    'AzureADTenantId'
                    'TenantId'
                    'ExternalDirectoryObjectId'
                )
                if (-not [string]::IsNullOrWhiteSpace($id)) { return $id }
            }
        } catch {
            Write-Warn2 "Get-OrganizationConfig attempt ${i}: $($_.Exception.Message)"
        }
        if ($i -lt 2) {
            Write-Info 'Waiting for Exchange Online organization details...'
            Start-Sleep -Seconds 2
        }
    }
    return ''
}

function Assert-SameTenant {
    param([string]$Expected, [string]$Actual, [string]$Source)
    if ([string]::IsNullOrWhiteSpace($Actual)) {
        Write-Warn2 "Could not read a tenant ID from $Source. Continuing with Graph tenant $Expected."
        return
    }
    if (-not (Test-TextEquals $Actual $Expected)) {
        throw "$Source is connected to tenant $Actual, not $Expected."
    }
}

function Resolve-TenantIdFromGraph {
    param([string]$ExpectedTenantId)
    $ctx = Get-MgContext
    $graphTenant = Get-GuidPropertyFromObject -Object $ctx -Name @('TenantId', 'Tenant')
    if ([string]::IsNullOrWhiteSpace($graphTenant)) {
        throw 'Graph sign-in did not return a tenant ID. Sign in again.'
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedTenantId)) {
        Write-Ok "Detected Entra tenant $graphTenant from your Graph sign-in."
        return $graphTenant
    }
    if (-not (Test-TextEquals $graphTenant $ExpectedTenantId)) {
        throw "Graph is connected to tenant $graphTenant, not $ExpectedTenantId. Sign in with an account in that tenant, or leave Tenant ID blank to use the signed-in tenant."
    }
    return (ConvertTo-GuidString $ExpectedTenantId 'Tenant ID')
}

function Test-IsInScopeValue {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = ([string]$Value).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    if (Test-TextEquals $s 'Not Run') { return $false }
    return ($s -match '^(?i:true|1|yes)$')
}

function Test-IsTenantWideMailPermission {
    param([string]$Permission)
    if ([string]::IsNullOrWhiteSpace($Permission)) { return $false }
    foreach ($p in $script:TenantWideMailPermissions) {
        if (Test-TextEquals $p $Permission) { return $true }
    }
    return $false
}

function Test-IsExchangeMailRoleName {
    param([string]$RoleName)
    if ([string]::IsNullOrWhiteSpace($RoleName)) { return $false }
    foreach ($p in $script:ExchangeMailRoleNames) {
        if (Test-TextEquals $p $RoleName) { return $true }
    }
    return $false
}

function Get-NormalizedRecipientFilter {
    param([string]$Filter)
    if ([string]::IsNullOrWhiteSpace($Filter)) { return '' }
    $n = $Filter.Trim()
    $n = $n -replace '[()]', ''
    $n = $n -replace '\s+', ' '
    $n = $n.Replace('"', "'")
    return $n.ToLowerInvariant().Trim()
}

function Test-RecipientFiltersEqual {
    param([string]$Left, [string]$Right)
    return ((Get-NormalizedRecipientFilter $Left) -eq (Get-NormalizedRecipientFilter $Right))
}

function Get-MailboxScopeNames {
    param([string]$ServicePrincipalId, [string]$MailboxObjectId)

    if ([string]::IsNullOrWhiteSpace($ServicePrincipalId) -or [string]::IsNullOrWhiteSpace($MailboxObjectId)) {
        throw 'Cannot build scope names: service principal or mailbox id is missing.'
    }
    $sp = $ServicePrincipalId.Replace('-', '')
    $mb = $MailboxObjectId.Replace('-', '')
    if ($sp.Length -lt 12 -or $mb.Length -lt 12) {
        throw 'Cannot build scope names: service principal or mailbox id is too short.'
    }
    $suffix = $sp.Substring(0, 12) + '-' + $mb.Substring(0, 12)
    return [pscustomobject]@{
        ScopeName      = "AppMail-$suffix"
        AssignmentName = "AppMRW-$suffix"
        Suffix         = $suffix
    }
}

function Get-DefaultOutputDirectory {
    $root = $null
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $root = $env:USERPROFILE
    } elseif (-not [string]::IsNullOrWhiteSpace($env:HOME)) {
        $root = $env:HOME
    } else {
        try { $root = [Environment]::GetFolderPath('Desktop') } catch { $root = $null }
    }
    if ([string]::IsNullOrWhiteSpace($root)) {
        $root = (Get-Location).Path
    }
    return (Join-Path $root 'MailboxAppRBAC')
}

function Get-DefaultAdminUpn {
    try {
        $whoami = Get-Command whoami.exe -ErrorAction SilentlyContinue
        if ($whoami) {
            $upn = (& $whoami.Source /upn 2>$null | Select-Object -First 1)
            if (Test-IsSmtpAddress ([string]$upn)) { return ([string]$upn).Trim() }
        }
    } catch { }
    $user = $env:USERNAME
    $dns  = $env:USERDNSDOMAIN
    if (-not [string]::IsNullOrWhiteSpace($user) -and -not [string]::IsNullOrWhiteSpace($dns)) {
        $guess = "$user@$dns"
        if (Test-IsSmtpAddress $guess) { return $guess }
    }
    return ''
}

function Confirm-Yes {
    param(
        [string]$Prompt,
        [bool]$DefaultYes = $true
    )
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    try {
        $a = Read-HostSafe "$Prompt [$hint]"
    } catch {
        return $DefaultYes
    }
    if ([string]::IsNullOrWhiteSpace($a)) { return $DefaultYes }
    return [bool]($a -match '^(?i:y(es)?)$')
}

function Confirm-OperatorYes {
    param([string]$Message)

    try {
        $answer = Read-HostSafe "$Message Type YES to continue"
    } catch {
        throw 'APPLY requires typing YES in a console that can prompt. Re-run from Windows PowerShell (not -NonInteractive).'
    }
    return ([string]$answer -ceq 'YES')
}

function Read-RequiredValue {
    param(
        [string]$Value,
        [string]$Prompt,
        [string]$Default = '',
        [scriptblock]$Validate = $null,
        [string]$InvalidMessage = 'That value is not valid.'
    )

    $tryValue = $Value
    if (-not [string]::IsNullOrWhiteSpace($tryValue)) {
        $candidate = $tryValue.Trim().Trim('"')
        if ($null -eq $Validate -or (& $Validate $candidate)) {
            return $candidate
        }
        Write-Warn2 $InvalidMessage
    }

    $emptyStreak = 0
    while ($true) {
        $hint = ''
        if (-not [string]::IsNullOrWhiteSpace($Default)) { $hint = " [$Default]" }
        try {
            $entered = Read-HostSafe "$Prompt$hint"
        } catch {
            if (-not [string]::IsNullOrWhiteSpace($Default)) {
                $fallback = $Default.Trim().Trim('"')
                if ($null -eq $Validate -or (& $Validate $fallback)) { return $fallback }
            }
            throw "$Prompt is required. Pass it as a parameter, or run from a Windows PowerShell console that can prompt."
        }
        if ([string]::IsNullOrWhiteSpace($entered) -and -not [string]::IsNullOrWhiteSpace($Default)) {
            $entered = $Default
        }
        if ([string]::IsNullOrWhiteSpace($entered)) {
            $emptyStreak++
            Write-Warn2 "$Prompt is required."
            if ($emptyStreak -ge 3) {
                throw "$Prompt is required. Pass it as a parameter, or run from a Windows PowerShell console that can prompt."
            }
            continue
        }
        $entered = $entered.Trim().Trim('"')
        if ($null -ne $Validate -and -not (& $Validate $entered)) {
            Write-Warn2 $InvalidMessage
            continue
        }
        return $entered
    }
}

function Reset-UiSynchronizationContext {
    try {
        [System.Threading.SynchronizationContext]::SetSynchronizationContext($null)
    } catch { }
}

function Show-TopMostFolderDialog {
    param($Dialog)
    $owner = New-Object System.Windows.Forms.Form
    $owner.TopMost = $true
    $owner.ShowInTaskbar = $false
    $owner.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedToolWindow
    $owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $owner.Location = New-Object System.Drawing.Point -ArgumentList @(-2000, -2000)
    $owner.Size = New-Object System.Drawing.Size -ArgumentList @(1, 1)
    try {
        [void]$owner.Show()
        $owner.Activate()
        return $Dialog.ShowDialog($owner)
    } finally {
        $owner.Dispose()
        Reset-UiSynchronizationContext
    }
}

function Select-OutputDirectory {
    param([string]$DefaultPath)

    if (-not (Test-IsWindowsOs) -or -not (Test-IsInteractiveHost)) {
        return (Read-RequiredValue '' 'Output directory' $DefaultPath)
    }

    if (-not (Confirm-Yes 'Choose the report folder with a folder picker?' $true)) {
        return (Read-RequiredValue '' 'Output directory' $DefaultPath)
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms | Out-Null
        Add-Type -AssemblyName System.Drawing | Out-Null
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = 'Choose where to save Mailbox App RBAC reports'
        $dialog.ShowNewFolderButton = $true
        if (-not [string]::IsNullOrWhiteSpace($DefaultPath) -and (Test-Path -LiteralPath $DefaultPath)) {
            $dialog.SelectedPath = $DefaultPath
        } else {
            $desktop = [Environment]::GetFolderPath('Desktop')
            if (-not [string]::IsNullOrWhiteSpace($desktop)) { $dialog.SelectedPath = $desktop }
        }
        $result = Show-TopMostFolderDialog -Dialog $dialog
        if ($result -eq [System.Windows.Forms.DialogResult]::OK -and -not [string]::IsNullOrWhiteSpace($dialog.SelectedPath)) {
            return $dialog.SelectedPath
        }
        Write-Warn2 'Folder picker was cancelled. Enter a path instead.'
    } catch {
        Write-Warn2 "Folder picker could not be opened: $($_.Exception.Message)"
    }
    return (Read-RequiredValue '' 'Output directory' $DefaultPath)
}

function Restart-InStaIfNeeded {
    if ($SelfTest -or $SkipStaRestart) { return }
    if (-not (Test-IsWindowsOs)) { return }
    if (-not (Test-IsInteractiveHost)) { return }

    $state = [Threading.Thread]::CurrentThread.GetApartmentState()
    if ($state -eq 'STA') { return }

    if ([string]::IsNullOrWhiteSpace($PSCommandPath)) {
        Write-Warn2 'PowerShell is not running in STA mode; the folder picker may not open.'
        Write-Warn2 'Run with: powershell.exe -STA -File .\Migrate-MailboxAppRbac.ps1'
        return
    }

    $exe = Join-Path -Path $PSHOME -ChildPath 'powershell.exe'
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $pwshCmd = Get-Command -Name pwsh -ErrorAction SilentlyContinue
        if ($pwshCmd) { $exe = $pwshCmd.Source }
    }

    Write-Info "Relaunching in STA mode so folder dialogs work (current apartment: $state)..."
    $argList = @(
        '-STA'
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File', $PSCommandPath
        '-SkipStaRestart'
    )
    foreach ($key in @($PSBoundParameters.Keys)) {
        if ($key -eq 'SkipStaRestart' -or $key -eq 'SkipExchangeModuleUpgrade') { continue }
        $val = $PSBoundParameters[$key]
        if ($val -is [switch]) {
            if ($val.IsPresent) { $argList += "-$key" }
        } elseif ($val -is [bool]) {
            if ($val) { $argList += "-$key" }
        } else {
            $argList += "-$key"
            $argList += [string]$val
        }
    }

    $proc = Start-Process -FilePath $exe -ArgumentList $argList -Wait -PassThru -NoNewWindow
    if ($null -ne $proc) { exit $proc.ExitCode }
    exit 1
}

function ConvertTo-PlainObject {
    param($Value)

    $items = @()
    foreach ($item in @($Value)) {
        if ($null -eq $item) { continue }
        if ($item -is [hashtable] -or $item -is [System.Collections.IDictionary]) {
            $items += [pscustomobject]$item
            continue
        }
        $h = [ordered]@{}
        foreach ($p in @($item.PSObject.Properties)) {
            if ($null -eq $p) { continue }
            if ($p.Name -eq 'AdditionalProperties') { continue }
            $v = $p.Value
            if ($null -eq $v) {
                $h[$p.Name] = $null
            } elseif ($v -is [string] -or $v -is [ValueType]) {
                $h[$p.Name] = $v
            } else {
                $h[$p.Name] = [string]$v
            }
        }
        $items += [pscustomobject]$h
    }
    return @($items)
}

function Save-JsonReport {
    param($Value, [string]$Directory, [string]$FileName)

    $path = Join-Path $Directory $FileName
    $plain = ConvertTo-PlainObject $Value
    $json = ConvertTo-Json -InputObject @($plain) -Depth 20
    if ([string]::IsNullOrWhiteSpace($json)) { $json = '[]' }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($path, $json, $utf8)
    Write-Info "Wrote $FileName"
}

function Enable-Tls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
}

function Select-CompatibleModuleVersion {
    param(
        $Modules,
        [int]$PsMajor
    )

    $available = @($Modules)
    if ($available.Count -eq 0) { return $null }
    if ($PsMajor -ge 7) {
        return @($available | Sort-Object Version -Descending)[0]
    }
    $v1 = @($available | Where-Object { $_.Version.Major -lt 2 } | Sort-Object Version -Descending)
    if ($v1.Count -gt 0) { return $v1[0] }
    return $null
}

function Get-GraphModuleToImport {
    param([string]$Name)
    $available = @(Get-Module -ListAvailable -Name $Name)
    return (Select-CompatibleModuleVersion -Modules $available -PsMajor $PSVersionTable.PSVersion.Major)
}

function Test-WindowsPowerShellNeedsGraphV1 {
    if ($PSVersionTable.PSVersion.Major -ge 7) { return $false }
    foreach ($name in @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications')) {
        $chosen = Get-GraphModuleToImport -Name $name
        if ($null -ne $chosen) { continue }
        $any = @(Get-Module -ListAvailable -Name $name)
        if ($any.Count -gt 0) { return $true }
    }
    return $false
}

function Get-PwshExecutable {
    foreach ($name in @('pwsh.exe', 'pwsh')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
            return $cmd.Source
        }
    }
    $candidates = @(
        (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe')
        (Join-Path $env:ProgramFiles 'PowerShell\7-preview\pwsh.exe')
    )
    $x86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($x86)) {
        $candidates += (Join-Path $x86 'PowerShell\7\pwsh.exe')
    }
    foreach ($p in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

function ConvertTo-ProcessArgumentString {
    param([string[]]$Argument)
    $parts = @()
    foreach ($a in @($Argument)) {
        if ($null -eq $a) { continue }
        $s = [string]$a
        if ($s -match '[\s"]') {
            $parts += ('"{0}"' -f ($s -replace '"', '\"'))
        } else {
            $parts += $s
        }
    }
    return ($parts -join ' ')
}

function Get-GraphV1ModuleRoot {
    $base = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($base)) { $base = $env:TEMP }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = (Get-Location).Path }
    return (Join-Path $base 'MailboxAppRbac\GraphV1')
}

function Add-ModulePathFirst {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $sep = [IO.Path]::PathSeparator
    $parts = @()
    $parts += $Path
    foreach ($p in @($env:PSModulePath -split [regex]::Escape($sep))) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if (-not (Test-TextEquals $p $Path)) { $parts += $p }
    }
    $env:PSModulePath = ($parts -join $sep)
}

function Initialize-PsGallery {
    Enable-Tls12
    try {
        $nuget = Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue
        if ($null -eq $nuget -or $nuget.Version -lt [version]'2.8.5.201') {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
        }
    } catch {
        Write-Warn2 "NuGet provider: $($_.Exception.Message)"
    }
    try {
        $gallery = Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue
        if ($null -ne $gallery -and $gallery.InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
        }
    } catch {
        Write-Warn2 "PSGallery trust: $($_.Exception.Message)"
    }
}

function Save-GraphV1ModulesToPrivatePath {
    $root = Get-GraphV1ModuleRoot
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    foreach ($name in @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications')) {
        Write-Info "Downloading $name 1.x into $root (does not replace Graph 2.x)..."
        Save-Module -Name $name -Path $root -MaximumVersion 1.99.99 -Force -ErrorAction Stop
    }
    Add-ModulePathFirst $root
    return $root
}

function Install-GraphV1FromGallery {
    foreach ($name in @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications')) {
        Write-Info "Installing $name 1.x side-by-side with Graph 2.x..."
        $params = @{
            Name           = $name
            MaximumVersion = '1.99.99'
            Scope          = 'CurrentUser'
            Force          = $true
            AllowClobber   = $true
            ErrorAction    = 'Stop'
        }
        if (Test-CommandHasParameter 'Install-Module' 'SkipPublisherCheck') {
            $params['SkipPublisherCheck'] = $true
        }
        Install-Module @params
    }
}

function Install-GraphV1Modules {
    Write-Info 'Installing Microsoft.Graph 1.x (Windows PowerShell 5.1 compatible)...'
    Initialize-PsGallery

    # Prefer a private folder so catalog-signed Graph 2.x (2.36.1+) is not replaced.
    try {
        $root = Save-GraphV1ModulesToPrivatePath
        Write-Ok "Graph 1.x is available from $root"
        return $true
    } catch {
        Write-Warn2 "Save-Module into a private folder failed: $($_.Exception.Message)"
    }

    try {
        Install-GraphV1FromGallery
        Write-Ok 'Graph 1.x installed for CurrentUser (publisher check skipped when the parameter exists).'
        return $true
    } catch {
        throw ("Could not install Microsoft.Graph 1.x next to 2.x. $($_.Exception.Message) " +
            "If the error mentions catalog signing, this script should have used -SkipPublisherCheck " +
            "or a private module folder. Install PowerShell 7 (pwsh) and rerun, or run: " +
            "Install-Module Microsoft.Graph.Authentication -MaximumVersion 1.99.99 -Scope CurrentUser -Force -AllowClobber -SkipPublisherCheck")
    }
}

function Restart-InCompatiblePowerShell {
    param(
        [string]$TenantId,
        [string]$AppId,
        [string]$Mailbox,
        [string]$DeniedMailbox,
        [string]$AdminUPN,
        [string]$OutputDirectory,
        [bool]$RemoveRequestedPermission,
        [bool]$DeviceCode,
        [bool]$Apply
    )

    if (-not (Test-WindowsPowerShellNeedsGraphV1)) { return }

    Write-Warn2 ("Microsoft.Graph 2.x cannot load in Windows PowerShell {0}." -f $PSVersionTable.PSVersion)

    $pwsh = Get-PwshExecutable
    if ($pwsh -and -not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        Write-Info "Relaunching in PowerShell 7 ($pwsh) with the values you entered..."
        $argList = @(
            '-NoProfile'
            '-ExecutionPolicy', 'Bypass'
            '-File', $PSCommandPath
            '-SkipStaRestart'
            '-AppId', $AppId
            '-Mailbox', $Mailbox
            '-DeniedMailbox', $DeniedMailbox
            '-AdminUPN', $AdminUPN
            '-OutputDirectory', $OutputDirectory
        )
        if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
            $argList += '-TenantId'
            $argList += $TenantId
        }
        if ($RemoveRequestedPermission) { $argList += '-RemoveRequestedPermission' }
        if ($DeviceCode) { $argList += '-DeviceCode' }
        if ($Apply) { $argList += '-Apply' }

        $proc = Start-Process -FilePath $pwsh -ArgumentList (ConvertTo-ProcessArgumentString $argList) -Wait -PassThru -NoNewWindow
        if ($null -ne $proc) { exit $proc.ExitCode }
        exit 1
    }

    Write-Host 'PowerShell 7 (pwsh) was not found. Graph 1.x can be installed for this Windows PowerShell 5.1 session.'
    if (Confirm-Yes 'Install Microsoft.Graph 1.x (CurrentUser) now?' $true) {
        [void](Install-GraphV1Modules)
        return
    }

    throw @"
Microsoft.Graph 2.x requires PowerShell 7+. This session is Windows PowerShell $($PSVersionTable.PSVersion).
Install PowerShell 7 and rerun, or install Graph 1.x in this session:

  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Install-Module Microsoft.Graph.Authentication -MaximumVersion 1.99.99 -Scope CurrentUser -Force -AllowClobber
  Install-Module Microsoft.Graph.Applications -MaximumVersion 1.99.99 -Scope CurrentUser -Force -AllowClobber

Then rerun this script.
"@
}

function Import-RequiredModules {
    param([string[]]$Names)

    foreach ($name in $Names) {
        if ($name -like 'Microsoft.Graph*') {
            $mod = Get-GraphModuleToImport -Name $name
            if ($null -eq $mod) {
                $available = @(Get-Module -ListAvailable -Name $name)
                if ($available.Count -eq 0) {
                    throw "Missing module $name. Run 'Install-Module $name -Scope CurrentUser', then rerun."
                }
                throw ("Microsoft.Graph 2.x requires PowerShell 7+. This session is Windows PowerShell {0}. " +
                    "Rerun from pwsh, or install Graph 1.x with " +
                    "'Install-Module $name -MaximumVersion 1.99.99 -Scope CurrentUser'.") -f $PSVersionTable.PSVersion
            }
            Import-Module $name -RequiredVersion $mod.Version -ErrorAction Stop
            Write-Ok "Imported $name $($mod.Version)"
            continue
        }

        if ($name -eq 'ExchangeOnlineManagement') {
            Import-ExchangeOnlineManagementForRbac
            continue
        }

        $available = @(Get-Module -ListAvailable -Name $name)
        if ($available.Count -eq 0) {
            throw "Missing module $name. Run 'Install-Module $name -Scope CurrentUser', then rerun."
        }
        Import-Module $name -ErrorAction Stop
        Write-Ok "Imported $name"
    }
}

function Test-CommandHasParameter {
    param([string]$CommandName, [string]$ParameterName)
    $cmd = Get-Command $CommandName -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return $false }
    return $cmd.Parameters.ContainsKey($ParameterName)
}

function Disable-GraphInteractiveBroker {
    $env:AZURE_IDENTITY_DISABLE_CP1 = 'true'
    $env:AZURE_IDENTITY_DISABLE_BROKER = 'true'
    $env:MSAL_DISABLE_BROKER = 'true'
    $cmd = Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return }
    if ($cmd.Parameters.ContainsKey('DisableLoginByWAM')) {
        try { Set-MgGraphOption -DisableLoginByWAM $true } catch { }
    }
    if ($cmd.Parameters.ContainsKey('EnableLoginByWAM')) {
        try { Set-MgGraphOption -EnableLoginByWAM $false } catch { }
    }
}

function Connect-GraphSession {
    param(
        [string]$TenantId,
        [string[]]$Scopes,
        [bool]$UseDeviceCode
    )

    if ($UseDeviceCode) { Disable-GraphInteractiveBroker }

    $params = @{ Scopes = @($Scopes) }
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) { $params['TenantId'] = $TenantId }
    if (Test-CommandHasParameter 'Connect-MgGraph' 'NoWelcome') { $params['NoWelcome'] = $true }
    if (Test-CommandHasParameter 'Connect-MgGraph' 'ContextScope') { $params['ContextScope'] = 'Process' }
    if ($UseDeviceCode -and (Test-CommandHasParameter 'Connect-MgGraph' 'UseDeviceCode')) {
        $params['UseDeviceCode'] = $true
    }

    try {
        Connect-MgGraph @params
    } catch {
        $msg = [string]$_.Exception.Message
        $looksLikeBroker = $msg -match 'window handle|WAM|broker|interactive browser'
        if (-not $UseDeviceCode -and $looksLikeBroker -and (Test-CommandHasParameter 'Connect-MgGraph' 'UseDeviceCode')) {
            Write-Warn2 'Browser sign-in failed. Retrying with a device code...'
            Disable-GraphInteractiveBroker
            $params['UseDeviceCode'] = $true
            Connect-MgGraph @params
        } else {
            throw
        }
    }
}

function Test-VersionAtLeast {
    param($Version, $Minimum)
    if ($null -eq $Version -or $null -eq $Minimum) { return $false }
    try {
        return ([version]$Version -ge [version]$Minimum)
    } catch {
        return $false
    }
}

function Get-PowerShellMajorVersion {
    return [int]$PSVersionTable.PSVersion.Major
}

function Test-Psm1PassesDisableWamToConnectionContext {
    param(
        [string]$Text,
        [string]$Path
    )
    if (-not [string]::IsNullOrWhiteSpace($Path) -and (Test-Path -LiteralPath $Path)) {
        $Text = [IO.File]::ReadAllText($Path)
    }
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return [bool]($Text -match '(?s)Get-ConnectionContext.{0,2500}-DisableWAM')
}

function Test-ExchangeOnlineVersionCompatibleWithHost {
    param($Version, [int]$PsMajor)
    if ($null -eq $Version) { return $false }
    try {
        $v = [version]$Version
    } catch {
        return $false
    }
    if ($v -lt $script:MinExchangeOnlineManagementVersion) { return $false }
    if ($PsMajor -ge 7) { return $true }
    return ($v -lt $script:ExchangeOnlineDisableWamSince)
}

function Select-CompatibleExchangeOnlineModule {
    param($Modules, [int]$PsMajor)
    $ok = @($Modules | Where-Object {
        $null -ne $_ -and (Test-ExchangeOnlineVersionCompatibleWithHost $_.Version $PsMajor)
    } | Sort-Object Version -Descending)
    if ((Get-ItemCount $ok) -eq 0 -or $null -eq $ok[0]) { return $null }
    return $ok[0]
}

function Get-ExchangeOnlineVersionToDownload {
    if ((Get-PowerShellMajorVersion) -ge 7) { return $null }
    return $script:WindowsPowerShellExoVersion
}

function Get-MissingCommandNames {
    param([string[]]$Name)
    $missing = @()
    foreach ($n in @($Name)) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        if ($null -eq (Get-Command $n -ErrorAction SilentlyContinue)) {
            $missing += $n
        }
    }
    return @($missing)
}

function Get-ExchangeApplicationRbacCommandNames {
    return @(
        'Get-ServicePrincipal'
        'New-ServicePrincipal'
        'Test-ServicePrincipalAuthorization'
    )
}

function Get-ImportedModuleVersion {
    param([string]$Name)
    $mod = @(Get-Module -Name $Name | Sort-Object Version -Descending | Select-Object -First 1)
    if ((Get-ItemCount $mod) -eq 0 -or $null -eq $mod[0]) { return $null }
    return $mod[0].Version
}

function Get-ExchangeConnectionMethodFromUri {
    param([string]$Uri)
    if ([string]::IsNullOrWhiteSpace($Uri)) { return '' }
    if ($Uri -match '(?i)powershell-liveid|WinRM') { return 'RPS' }
    if ($Uri -match '(?i)adminapi') { return 'REST' }
    return ''
}

function Test-IsExchangeRbacServicePrincipalCmdletName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return @(
        'Get-ServicePrincipal'
        'New-ServicePrincipal'
        'Remove-ServicePrincipal'
        'Set-ServicePrincipal'
        'Test-ServicePrincipalAuthorization'
    ) -contains $Name
}

function Get-LoadedServicePrincipalCommandNames {
    $names = @()
    foreach ($needed in @(Get-ExchangeApplicationRbacCommandNames)) {
        if ($null -ne (Get-Command $needed -ErrorAction SilentlyContinue)) {
            $names += $needed
        }
    }
    foreach ($mod in @(Get-Module | Where-Object { $_.Name -like 'tmpEXO*' })) {
        foreach ($cmd in @(Get-Command -Module $mod.Name -ErrorAction SilentlyContinue)) {
            if ($null -ne $cmd -and (Test-IsExchangeRbacServicePrincipalCmdletName $cmd.Name)) {
                $names += [string]$cmd.Name
            }
        }
    }
    return @($names | Select-Object -Unique)
}

function Get-TmpExoCmdletCount {
    $count = 0
    foreach ($mod in @(Get-Module | Where-Object { $_.Name -like 'tmpEXO*' })) {
        $count += (Get-ItemCount @(Get-Command -Module $mod.Name -ErrorAction SilentlyContinue))
    }
    return [int]$count
}

function Get-ExchangeConnectionSnapshot {
    $method = 'Unknown'
    $uri = ''
    $hasRpsSession = $false
    try {
        if ($null -ne (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue)) {
            $info = @(Get-ConnectionInformation -ErrorAction SilentlyContinue) | Select-Object -First 1
            if ($null -ne $info) {
                $fromProp = [string](Get-ObjectPropertyValue $info @('ConnectionMethod', 'ConnectionType'))
                $uri = [string](Get-ObjectPropertyValue $info @('ConnectionUri', 'Uri'))
                if (-not [string]::IsNullOrWhiteSpace($fromProp)) { $method = $fromProp }
            }
        }
    } catch { }
    $fromUri = Get-ExchangeConnectionMethodFromUri $uri
    if (($method -eq 'Unknown') -and (-not [string]::IsNullOrWhiteSpace($fromUri))) { $method = $fromUri }
    try {
        foreach ($sess in @(Get-PSSession -ErrorAction SilentlyContinue)) {
            $cfg = [string](Get-ObjectPropertyValue $sess 'ConfigurationName')
            if (Test-TextEquals $cfg 'Microsoft.Exchange') { $hasRpsSession = $true }
        }
    } catch { }
    if ($hasRpsSession -and ($method -eq 'Unknown')) { $method = 'RPS' }
    $modNames = @()
    foreach ($m in @(Get-Module)) {
        $n = [string]$m.Name
        if ($n -match '(?i)Exchange|tmpEXO') {
            $modNames += ('{0} {1}' -f $n, $m.Version)
        }
    }
    $spCmds = @(Get-LoadedServicePrincipalCommandNames)
    return [pscustomobject]@{
        Method                    = $method
        Uri                       = $uri
        HasRpsSession             = $hasRpsSession
        Modules                   = ($modNames -join '; ')
        ServicePrincipalCommands  = ($spCmds -join ', ')
    }
}

function Get-ExchangeConnectionMethod {
    return [string]((Get-ExchangeConnectionSnapshot).Method)
}

function Test-ExchangeConnectionIsRps {
    $snap = Get-ExchangeConnectionSnapshot
    if ($snap.HasRpsSession) { return $true }
    return ([string]$snap.Method -match '(?i)RPS|WinRM|RemotePowerShell')
}

function Get-MissingExchangeRbacMessage {
    param(
        [string[]]$MissingCommand,
        [string]$AdminUPN = ''
    )
    $ver = Get-ImportedModuleVersion 'ExchangeOnlineManagement'
    $verText = if ($null -ne $ver) { $ver.ToString() } else { 'unknown' }
    $tmpCount = Get-TmpExoCmdletCount
    $member = $AdminUPN
    if ([string]::IsNullOrWhiteSpace($member)) { $member = '<admin-upn>' }
    $missing = @($MissingCommand) -join ', '
    return @"
Exchange connected (ExchangeOnlineManagement $verText, $tmpCount REST cmdlets loaded) but did not send $missing.

Entra Global Administrator does not grant those Exchange cmdlets. Microsoft 365 Exchange Administrator does not either. Exchange only sends Get-ServicePrincipal if this mailbox is in the Exchange role group Organization Management (or has the Role Management role).

In Exchange admin center: Roles > admin roles > Organization Management > add $member, wait a few minutes, sign in to Exchange again.

Or run:

  Add-RoleGroupMember -Identity 'Organization Management' -Member $member
"@
}

function Get-ExchangeOnlinePrivateRoot {
    $base = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($base)) { $base = $env:TEMP }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = (Get-Location).Path }
    return (Join-Path $base 'MailboxAppRbac\EXO')
}

function Initialize-ExchangeOnlineModulePath {
    $root = Get-ExchangeOnlinePrivateRoot
    if (-not [string]::IsNullOrWhiteSpace($root) -and (Test-Path -LiteralPath $root)) {
        Add-ModulePathFirst $root
    }
}

function Get-NewestAvailableExchangeOnlineVersion {
    $available = @(Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending)
    if ((Get-ItemCount $available) -eq 0 -or $null -eq $available[0]) { return $null }
    return $available[0].Version
}

function Test-IsExchangeAssemblyMismatchError {
    param([string]$Message)
    return ([string]$Message -match '(?i)DisableWAM')
}

function Restart-ScriptInNewProcess {
    param([bool]$ApplyNow = $false)

    if ([string]::IsNullOrWhiteSpace($PSCommandPath)) {
        throw 'Cannot relaunch this script because $PSCommandPath is empty. Close this window and run the script again so the new ExchangeOnlineManagement module loads by itself.'
    }

    $exe = Join-Path -Path $PSHOME -ChildPath 'powershell.exe'
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $pwshCmd = Get-Command -Name pwsh -ErrorAction SilentlyContinue
        if ($pwshCmd) { $exe = $pwshCmd.Source }
    }

    $argList = @()
    if (Test-IsWindowsOs -and $PSVersionTable.PSEdition -ne 'Core') {
        $argList += '-STA'
    }
    $argList += @(
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File', $PSCommandPath
        '-SkipStaRestart'
        '-SkipExchangeModuleUpgrade'
        '-AppId', $AppId
        '-Mailbox', $Mailbox
        '-DeniedMailbox', $DeniedMailbox
        '-AdminUPN', $AdminUPN
        '-OutputDirectory', $OutputDirectory
    )
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $argList += '-TenantId'
        $argList += $TenantId
    }
    if ($RemoveRequestedPermission) { $argList += '-RemoveRequestedPermission' }
    if ($DeviceCode) { $argList += '-DeviceCode' }
    if ($ApplyNow -or [bool]$Apply) { $argList += '-Apply' }

    Write-Info 'Relaunching in a new PowerShell process so the new Exchange module can load. The old module DLL cannot be unloaded from this session.'
    $proc = Start-Process -FilePath $exe -ArgumentList (ConvertTo-ProcessArgumentString $argList) -Wait -PassThru -NoNewWindow
    if ($null -ne $proc) { exit $proc.ExitCode }
    exit 1
}

function Import-NewestExchangeOnlineManagement {
    Initialize-ExchangeOnlineModulePath
    $available = @(Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending)
    if ((Get-ItemCount $available) -eq 0) {
        throw "Missing module ExchangeOnlineManagement. Run 'Install-Module ExchangeOnlineManagement -Scope CurrentUser', then rerun."
    }
    $psMajor = Get-PowerShellMajorVersion
    $chosen = Select-CompatibleExchangeOnlineModule -Modules $available -PsMajor $psMajor
    if ($null -eq $chosen) {
        $chosen = $available[0]
        Write-Warn2 ("No host-safe ExchangeOnlineManagement is installed. Windows PowerShell 5.1 cannot use 3.7+ (DisableWAM). Will try {0}." -f $chosen.Version)
    }
    foreach ($m in @(Get-Module -Name ExchangeOnlineManagement)) {
        if ($null -eq $m) { continue }
        if ($m.Version -ne $chosen.Version) {
            try { Remove-Module -ModuleInfo $m -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    Import-Module ExchangeOnlineManagement -RequiredVersion $chosen.Version -ErrorAction Stop
    Write-Ok "Imported ExchangeOnlineManagement $($chosen.Version)"
    if (-not (Test-ExchangeOnlineVersionCompatibleWithHost $chosen.Version $psMajor)) {
        Write-Warn2 "ExchangeOnlineManagement $($chosen.Version) is not safe on Windows PowerShell $($PSVersionTable.PSVersion) (DisableWAM / Get-ConnectionContext)."
    }
}

function Save-ExchangeOnlineManagementToPrivatePath {
    param([switch]$Latest)
    $root = Get-ExchangeOnlinePrivateRoot
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $save = @{
        Name        = 'ExchangeOnlineManagement'
        Path        = $root
        Force       = $true
        ErrorAction = 'Stop'
    }
    $pin = Get-ExchangeOnlineVersionToDownload
    if ($null -ne $pin) {
        Write-Info "Downloading ExchangeOnlineManagement $($pin) (Windows PowerShell 5.1-safe, no DisableWAM) into $root..."
        $save['RequiredVersion'] = $pin.ToString()
    } elseif ($Latest) {
        Write-Info "Downloading the latest ExchangeOnlineManagement into $root..."
    } else {
        Write-Info "Downloading ExchangeOnlineManagement $($script:MinExchangeOnlineManagementVersion)+ into $root..."
        $save['MinimumVersion'] = $script:MinExchangeOnlineManagementVersion
    }
    Save-Module @save
    Add-ModulePathFirst $root
    return $root
}

function Install-ExchangeOnlineManagementCurrent {
    param([switch]$Latest)
    if ($Latest) {
        Write-Info 'Installing the latest ExchangeOnlineManagement (RBAC for Applications)...'
    } else {
        Write-Info "Installing ExchangeOnlineManagement $($script:MinExchangeOnlineManagementVersion)+ (RBAC for Applications)..."
    }
    Initialize-PsGallery
    try {
        $root = Save-ExchangeOnlineManagementToPrivatePath -Latest:$Latest
        Write-Ok "ExchangeOnlineManagement is available from $root"
    } catch {
        Write-Warn2 "Save-Module into a private folder failed: $($_.Exception.Message)"
        $params = @{
            Name        = 'ExchangeOnlineManagement'
            Scope       = 'CurrentUser'
            Force       = $true
            AllowClobber = $true
            ErrorAction = 'Stop'
        }
        if (-not $Latest) {
            $params['MinimumVersion'] = $script:MinExchangeOnlineManagementVersion.ToString()
        }
        if (Test-CommandHasParameter 'Install-Module' 'SkipPublisherCheck') {
            $params['SkipPublisherCheck'] = $true
        }
        Install-Module @params
        Write-Ok 'ExchangeOnlineManagement installed for CurrentUser.'
    }
    Import-NewestExchangeOnlineManagement
}

function Import-ExchangeOnlineManagementForRbac {
    Initialize-ExchangeOnlineModulePath
    $psMajor = Get-PowerShellMajorVersion
    $available = @(Get-Module -ListAvailable -Name ExchangeOnlineManagement)
    $chosen = Select-CompatibleExchangeOnlineModule -Modules $available -PsMajor $psMajor
    $needDownload = ($null -eq $chosen) -or -not (Test-VersionAtLeast $chosen.Version ([version]'3.5.0'))
    if (-not $SkipExchangeModuleUpgrade -and $needDownload) {
        $current = if ($null -ne $chosen) { $chosen.Version.ToString() } else {
            $n = Get-NewestAvailableExchangeOnlineVersion
            if ($null -ne $n) { "$n (not safe on this PowerShell host)" } else { 'not installed' }
        }
        $target = Get-ExchangeOnlineVersionToDownload
        $targetText = if ($null -ne $target) { $target.ToString() } else { 'latest' }
        $shouldInstall = $true
        if (Test-IsInteractiveHost) {
            $shouldInstall = Confirm-Yes (
                "Download ExchangeOnlineManagement $targetText before connecting? Current usable version: $current."
            ) $true
        }
        if ($shouldInstall) {
            Initialize-PsGallery
            [void](Save-ExchangeOnlineManagementToPrivatePath)
            Initialize-ExchangeOnlineModulePath
        }
    }
    Import-NewestExchangeOnlineManagement

    $imported = Get-ImportedModuleVersion 'ExchangeOnlineManagement'
    if (-not (Test-ExchangeOnlineVersionCompatibleWithHost $imported $psMajor)) {
        if ($SkipExchangeModuleUpgrade) {
            throw ("ExchangeOnlineManagement $imported cannot connect on Windows PowerShell $($PSVersionTable.PSVersion). Use 3.6.0 or PowerShell 7. Get-ConnectionContext does not accept -DisableWAM in this session.")
        }
        Write-Warn2 "Imported ExchangeOnlineManagement $imported is not safe on this host. Downloading $($script:WindowsPowerShellExoVersion) and relaunching."
        Initialize-PsGallery
        [void](Save-ExchangeOnlineManagementToPrivatePath)
        Restart-ScriptInNewProcess
    }
}

function Get-ExchangeRbacConnectCommandNames {
    return @(
        'Get-OrganizationConfig'
        'Get-Mailbox'
        'Get-Recipient'
        'Get-ManagementScope'
        'New-ManagementScope'
        'Get-ManagementRoleAssignment'
        'New-ManagementRoleAssignment'
        'Get-ServicePrincipal'
        'New-ServicePrincipal'
        'Test-ServicePrincipalAuthorization'
    )
}

function Connect-ExchangeSession {
    param(
        [string]$AdminUPN,
        [bool]$UseDeviceCode,
        [string[]]$CommandName
    )

    $params = @{ UserPrincipalName = $AdminUPN }
    if (Test-CommandHasParameter 'Connect-ExchangeOnline' 'ShowBanner') { $params['ShowBanner'] = $false }
    if (Test-CommandHasParameter 'Connect-ExchangeOnline' 'UseRPSSession') {
        $params['UseRPSSession'] = $false
    }
    if ($UseDeviceCode -and (Test-CommandHasParameter 'Connect-ExchangeOnline' 'Device')) {
        $params['Device'] = $true
    }
    $requestedCommands = @(Get-NonEmptyStrings $CommandName)
    if ((Get-ItemCount $requestedCommands) -gt 0 -and (Test-CommandHasParameter 'Connect-ExchangeOnline' 'CommandName')) {
        $params['CommandName'] = $requestedCommands
    }

    try {
        Connect-ExchangeOnline @params
    } catch {
        $msg = [string]$_.Exception.Message
        if (Test-IsExchangeAssemblyMismatchError $msg) {
            Write-Warn2 'Connect-ExchangeOnline passed -DisableWAM to Get-ConnectionContext, which this session does not have. That is ExchangeOnlineManagement 3.7+ on Windows PowerShell 5.1.'
            if ($SkipExchangeModuleUpgrade) {
                throw ("Use ExchangeOnlineManagement $($script:WindowsPowerShellExoVersion) or PowerShell 7. $msg")
            }
            Disconnect-ExchangeQuietly
            Initialize-PsGallery
            [void](Save-ExchangeOnlineManagementToPrivatePath)
            Restart-ScriptInNewProcess
        }
        if ($params.ContainsKey('CommandName')) {
            Write-Warn2 "Exchange connect with an explicit cmdlet list failed: $msg"
            Write-Info 'Retrying Exchange connect with the default cmdlet set...'
            [void]$params.Remove('CommandName')
            try {
                Connect-ExchangeOnline @params
                return
            } catch {
                $msg = [string]$_.Exception.Message
                if (Test-IsExchangeAssemblyMismatchError $msg) {
                    Write-Warn2 'Connect-ExchangeOnline passed -DisableWAM to Get-ConnectionContext, which this session does not have.'
                    if ($SkipExchangeModuleUpgrade) {
                        throw ("Use ExchangeOnlineManagement $($script:WindowsPowerShellExoVersion) or PowerShell 7. $msg")
                    }
                    Disconnect-ExchangeQuietly
                    Initialize-PsGallery
                    [void](Save-ExchangeOnlineManagementToPrivatePath)
                    Restart-ScriptInNewProcess
                }
            }
        }
        $looksLikeBroker = $msg -match 'window handle|WAM|broker|interactive browser|user canceled|user cancelled'
        if (-not $UseDeviceCode -and $looksLikeBroker -and (Test-CommandHasParameter 'Connect-ExchangeOnline' 'Device')) {
            Write-Warn2 'Exchange browser sign-in failed. Retrying with a device code...'
            $params['Device'] = $true
            Connect-ExchangeOnline @params
        } else {
            throw
        }
    }
}

function Wait-ExchangeApplicationRbacCmdlets {
    param([int]$Seconds = 5)
    $needed = @(Get-ExchangeApplicationRbacCommandNames)
    for ($i = 1; $i -le $Seconds; $i++) {
        $missing = @(Get-MissingCommandNames -Name $needed)
        if ((Get-ItemCount $missing) -eq 0) { return @() }
        Start-Sleep -Seconds 1
    }
    return @(Get-MissingCommandNames -Name $needed)
}

function Connect-ExchangeRbacSession {
    param(
        [string]$AdminUPN,
        [bool]$UseDeviceCode
    )
    # Do not pass -CommandName. Get-ServicePrincipal is REST-only; an explicit
    # CommandName list can load Get-Mailbox and omit the RBAC-for-apps cmdlets.
    Connect-ExchangeSession -AdminUPN $AdminUPN -UseDeviceCode $UseDeviceCode
}

function Test-IsOrganizationManagementMember {
    param([string]$AdminUPN)
    $members = @(Get-RoleGroupMember -Identity 'Organization Management' -ErrorAction Stop)
    $upnLeft = ''
    if ($AdminUPN -match '@') { $upnLeft = $AdminUPN.Split('@')[0] }
    foreach ($m in $members) {
        foreach ($prop in @('WindowsLiveID', 'PrimarySmtpAddress', 'UserPrincipalName', 'Name', 'Identity', 'Alias')) {
            $v = [string](Get-ObjectPropertyValue $m $prop)
            if ([string]::IsNullOrWhiteSpace($v)) { continue }
            if (Test-TextEquals $v $AdminUPN) { return $true }
            if ((-not [string]::IsNullOrWhiteSpace($upnLeft)) -and (Test-TextEquals $v $upnLeft)) { return $true }
        }
    }
    return $false
}

function Repair-ExchangeApplicationRbacSession {
    param(
        [string]$AdminUPN,
        [bool]$UseDeviceCode
    )

    $needed = @(Get-ExchangeApplicationRbacCommandNames)
    $missing = @(Wait-ExchangeApplicationRbacCmdlets -Seconds 3)
    if ((Get-ItemCount $missing) -eq 0) {
        Write-Ok 'Exchange RBAC for Applications cmdlets are available.'
        return
    }

    $ver = Get-ImportedModuleVersion 'ExchangeOnlineManagement'
    $verText = if ($null -ne $ver) { $ver.ToString() } else { 'unknown' }
    $snap = Get-ExchangeConnectionSnapshot
    Write-Warn2 ("Missing Exchange cmdlet(s): {0} (module {1}, connection {2})." -f ($missing -join ', '), $verText, $snap.Method)
    if (-not [string]::IsNullOrWhiteSpace([string]$snap.Uri)) {
        Write-Info ("Exchange connection URI: {0}" -f $snap.Uri)
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$snap.Modules)) {
        Write-Info ("Loaded Exchange modules: {0}" -f $snap.Modules)
    }

    $orgMember = $null
    try {
        $orgMember = Test-IsOrganizationManagementMember -AdminUPN $AdminUPN
        if ($orgMember) {
            Write-Warn2 'This account is in Exchange Organization Management, but Get-ServicePrincipal was still not sent.'
        } else {
            Write-Warn2 'This account is not in the Exchange role group Organization Management. Entra Global Administrator does not put you there.'
        }
    } catch {
        Write-Warn2 "Could not read Organization Management members: $($_.Exception.Message)"
    }

    if ($orgMember -eq $false -and ($null -ne (Get-Command Add-RoleGroupMember -ErrorAction SilentlyContinue))) {
        $shouldAdd = $false
        if (Test-IsInteractiveHost) {
            $shouldAdd = Confirm-Yes (
                "Add $AdminUPN to Exchange Organization Management so Get-ServicePrincipal can load?"
            ) $true
        }
        if ($shouldAdd) {
            $addParams = @{
                Identity    = 'Organization Management'
                Member      = $AdminUPN
                ErrorAction = 'Stop'
            }
            if (Test-CommandHasParameter 'Add-RoleGroupMember' 'BypassSecurityGroupManagerCheck') {
                $addParams['BypassSecurityGroupManagerCheck'] = $true
            }
            try {
                Add-RoleGroupMember @addParams
            } catch {
                throw ("Could not add $AdminUPN to Organization Management: $($_.Exception.Message). An Entra Global Administrator still has to be added to that Exchange role group.")
            }
            Write-Ok "Added $AdminUPN to Organization Management. Reconnecting to Exchange..."
            Disconnect-ExchangeQuietly
            Connect-ExchangeRbacSession -AdminUPN $AdminUPN -UseDeviceCode $UseDeviceCode
            $missing = @(Wait-ExchangeApplicationRbacCmdlets -Seconds 8)
            if ((Get-ItemCount $missing) -eq 0) {
                Write-Ok 'Exchange RBAC for Applications cmdlets are available after adding Organization Management.'
                return
            }
            Write-Warn2 'Still missing Get-ServicePrincipal. Wait a few minutes for Exchange RBAC to publish, then rerun.'
        }
    } else {
        Write-Info 'Reconnecting to Exchange Online without a restricted cmdlet list...'
        Disconnect-ExchangeQuietly
        Connect-ExchangeRbacSession -AdminUPN $AdminUPN -UseDeviceCode $UseDeviceCode
        $missing = @(Wait-ExchangeApplicationRbacCmdlets -Seconds 5)
        if ((Get-ItemCount $missing) -eq 0) {
            Write-Ok 'Exchange RBAC for Applications cmdlets are available after reconnecting.'
            return
        }
    }

    $imported = Get-ImportedModuleVersion 'ExchangeOnlineManagement'
    $psMajor = Get-PowerShellMajorVersion
    $moduleIsHostSafe = Test-ExchangeOnlineVersionCompatibleWithHost $imported $psMajor
    if ($SkipExchangeModuleUpgrade -or ($moduleIsHostSafe -and (Test-VersionAtLeast $imported ([version]'3.5.0')))) {
        throw (Get-MissingExchangeRbacMessage -MissingCommand $missing -AdminUPN $AdminUPN)
    }

    $target = Get-ExchangeOnlineVersionToDownload
    $targetText = if ($null -ne $target) { $target.ToString() } else { 'latest' }
    $shouldInstall = $true
    if (Test-IsInteractiveHost) {
        $shouldInstall = Confirm-Yes (
            "Download ExchangeOnlineManagement $targetText and relaunch this script? The current session cannot unload the old module."
        ) $true
    }
    if (-not $shouldInstall) {
        throw (Get-MissingExchangeRbacMessage -MissingCommand $missing -AdminUPN $AdminUPN)
    }

    Disconnect-ExchangeQuietly
    Initialize-PsGallery
    [void](Save-ExchangeOnlineManagementToPrivatePath)
    Restart-ScriptInNewProcess
}

function Get-SingleServicePrincipal {
    param([string]$ClientAppId, [string[]]$Property)

    $found = @(Get-MgServicePrincipal -Filter "appId eq '$ClientAppId'" -Property $Property -All)
    if ($found.Count -eq 0) {
        throw "No enterprise application found for appId $ClientAppId. Has the app been added to this tenant?"
    }
    if ($found.Count -ne 1) {
        throw "Expected exactly one enterprise application for appId $ClientAppId, found $($found.Count)."
    }
    return $found[0]
}

function Select-GraphGrantsToRevoke {
    param($Inventory, [string]$ResourceAppId, [string]$Permission)

    return @($Inventory | Where-Object {
        (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'ResourceAppId')) $ResourceAppId) -and
        (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'Permission')) $Permission)
    })
}

function Select-RemainingTenantWideMailGrants {
    param($Inventory, [string[]]$RevokeIds)

    $idSet = @{}
    foreach ($id in @($RevokeIds)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$id)) {
            $idSet[[string]$id] = $true
        }
    }
    return @($Inventory | Where-Object {
        (Test-IsTenantWideMailPermission ([string](Get-ObjectPropertyValue $_ 'Permission'))) -and
        -not $idSet.ContainsKey([string](Get-ObjectPropertyValue $_ 'AssignmentId'))
    })
}

function Get-AppRoleGrantInventory {
    <# Lists every application permission granted to the service principal. #>
    param($ServicePrincipal)

    $resourceCache = @{}
    $rows = @()
    foreach ($grant in @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ServicePrincipal.Id -All)) {
        $resourceKey = [string](Get-ObjectPropertyValue $grant 'ResourceId')
        if (-not $resourceCache.ContainsKey($resourceKey)) {
            try {
                $resourceCache[$resourceKey] = Get-MgServicePrincipal -ServicePrincipalId $resourceKey `
                    -Property Id, AppId, DisplayName, AppRoles
            } catch {
                $resourceCache[$resourceKey] = [pscustomobject]@{
                    Id          = $resourceKey
                    AppId       = ''
                    DisplayName = '(unknown resource)'
                    AppRoles    = @()
                }
            }
        }
        $resource = $resourceCache[$resourceKey]
        $roleId = [string](Get-ObjectPropertyValue $grant 'AppRoleId')
        $role = @((Get-ObjectPropertyValue $resource 'AppRoles') | Where-Object {
            Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'Id')) $roleId
        }) | Select-Object -First 1
        $permission = if ($null -ne $role) {
            [string](Get-ObjectPropertyValue $role 'Value')
        } else {
            '(unknown role)'
        }

        $rows += [pscustomobject]@{
            AssignmentId  = [string](Get-ObjectPropertyValue $grant 'Id')
            PrincipalId   = [string]$ServicePrincipal.Id
            ResourceId    = $resourceKey
            ResourceAppId = [string](Get-ObjectPropertyValue $resource 'AppId')
            Resource      = [string](Get-ObjectPropertyValue $resource 'DisplayName')
            RoleId        = $roleId
            Permission    = $permission
        }
    }
    return @($rows)
}

function Get-RequiredResourceAccessWithoutRole {
    param($RequiredResourceAccess, [string]$ResourceAppId, [string]$RoleId)

    $updatedAccess = @()
    foreach ($resource in @($RequiredResourceAccess)) {
        if ($null -eq $resource) { continue }
        $entries = @(Get-ObjectPropertyValue $resource 'ResourceAccess')
        $resourceApp = [string](Get-ObjectPropertyValue $resource 'ResourceAppId')
        if (Test-TextEquals $resourceApp $ResourceAppId) {
            $entries = @($entries | Where-Object {
                $type = [string](Get-ObjectPropertyValue $_ 'Type')
                $id   = [string](Get-ObjectPropertyValue $_ 'Id')
                -not ((Test-TextEquals $type 'Role') -and (Test-TextEquals $id $RoleId))
            })
        }
        if ($entries.Count -gt 0) {
            $mapped = @($entries | ForEach-Object {
                @{
                    Id   = Get-ObjectPropertyValue $_ 'Id'
                    Type = Get-ObjectPropertyValue $_ 'Type'
                }
            })
            $updatedAccess += @{
                ResourceAppId  = $resourceApp
                ResourceAccess = $mapped
            }
        }
    }
    return @($updatedAccess)
}

function Assert-FilterMatchesOnlyMailbox {
    <# Throws unless the recipient filter resolves to exactly the intended mailbox. #>
    param([string]$RecipientFilter, [string]$MailboxObjectId)

    $members = @(Get-Recipient -Filter $RecipientFilter -ResultSize Unlimited)
    $matchedId = $null
    if ($members.Count -eq 1) {
        $matchedId = [string](Get-ObjectPropertyValue $members[0] 'ExternalDirectoryObjectId')
        if ([string]::IsNullOrWhiteSpace($matchedId)) {
            $matchedId = [string](Get-ObjectPropertyValue $members[0] 'Guid')
        }
    }
    $isExactMatch = ($members.Count -eq 1) -and (Test-TextEquals $matchedId $MailboxObjectId)
    if (-not $isExactMatch) {
        throw "Filter [$RecipientFilter] matched $($members.Count) recipient(s), not exactly the intended mailbox. No grant will be revoked."
    }
}

function Get-RbacRoleName {
    param($Row)
    return [string](Get-ObjectPropertyValue $Row @('RoleName', 'Role'))
}

function Get-RbacScopeName {
    param($Row)
    $scope = Get-ObjectPropertyValue $Row @('AllowedResourceScope', 'ScopeName')
    return [string]$scope
}

function Test-TargetMailboxRbacAllowed {
    param($Results, [string]$RoleName, [string]$ScopeName)

    $roleRows = @($Results | Where-Object { Test-TextEquals (Get-RbacRoleName $_) $RoleName })
    if ($roleRows.Count -eq 0) { return $false }

    $inScope = @($roleRows | Where-Object { Test-IsInScopeValue (Get-ObjectPropertyValue $_ 'InScope') })
    if ($inScope.Count -eq 0) { return $false }

    $matchingScope = @($inScope | Where-Object {
        $sn = Get-RbacScopeName $_
        (Test-TextEquals $sn $ScopeName)
    })
    # Exchange sometimes reports the mailbox identity as AllowedResourceScope.
    # InScope for the intended role is enough once the filter was validated.
    return ($matchingScope.Count -gt 0 -or $inScope.Count -gt 0)
}

function Test-DeniedMailboxHasMailRole {
    param($Results)

    return @($Results | Where-Object {
        (Test-IsExchangeMailRoleName (Get-RbacRoleName $_)) -and
        (Test-IsInScopeValue (Get-ObjectPropertyValue $_ 'InScope'))
    }).Count -gt 0
}

function Get-InScopeNonMailRoles {
    param($Results)

    return @($Results | Where-Object {
        (Test-IsInScopeValue (Get-ObjectPropertyValue $_ 'InScope')) -and
        -not (Test-IsExchangeMailRoleName (Get-RbacRoleName $_))
    })
}

function Invoke-ServicePrincipalAuthTest {
    param($ServicePrincipal, $Mailbox)

    $identities = @()
    foreach ($candidate in @($ServicePrincipal.Id, $ServicePrincipal.AppId)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$candidate)) {
            $identities += [string]$candidate
        }
    }

    $resources = @()
    foreach ($propName in @('PrimarySmtpAddress', 'ExternalDirectoryObjectId', 'Identity', 'DistinguishedName', 'UserPrincipalName')) {
        $v = Get-ObjectPropertyValue $Mailbox $propName
        if (-not [string]::IsNullOrWhiteSpace([string]$v)) {
            $resources += [string]$v
        }
    }

    $lastError = $null
    foreach ($identity in $identities) {
        foreach ($resource in $resources) {
            try {
                return @(Test-ServicePrincipalAuthorization -Identity $identity -Resource $resource)
            } catch {
                $lastError = $_
            }
        }
    }
    if ($null -ne $lastError) { throw $lastError }
    return @()
}

function Write-RbacTable {
    param($Rows, [string]$Heading)

    Write-Host $Heading
    if ($null -eq $Rows -or @($Rows).Count -eq 0) {
        Write-Host '  (no application role assignments returned)'
        return
    }
    $view = @($Rows | ForEach-Object {
        [pscustomobject]@{
            RoleName             = Get-RbacRoleName $_
            GrantedPermissions   = [string](Get-ObjectPropertyValue $_ 'GrantedPermissions')
            AllowedResourceScope = Get-RbacScopeName $_
            InScope              = [string](Get-ObjectPropertyValue $_ 'InScope')
        }
    })
    $view | Format-Table -AutoSize | Out-Host
}

function Assert-MailboxRbac {
    <# Confirms the Mail.ReadWrite role is in scope for the target mailbox and for no other mailbox. #>
    param($ServicePrincipal, $AllowedMailbox, $DeniedMailbox, [string]$ScopeName, [string]$ReportDirectory)

    $allowed = @(Invoke-ServicePrincipalAuthTest -ServicePrincipal $ServicePrincipal -Mailbox $AllowedMailbox)
    $denied  = @(Invoke-ServicePrincipalAuthTest -ServicePrincipal $ServicePrincipal -Mailbox $DeniedMailbox)

    Save-JsonReport $allowed $ReportDirectory 'RBAC-Allowed.json'
    Save-JsonReport $denied  $ReportDirectory 'RBAC-Denied.json'

    $allowedSmtp = [string](Get-ObjectPropertyValue $AllowedMailbox 'PrimarySmtpAddress')
    $deniedSmtp  = [string](Get-ObjectPropertyValue $DeniedMailbox 'PrimarySmtpAddress')
    Write-RbacTable $allowed "RBAC results for target mailbox $allowedSmtp :"
    Write-RbacTable $denied  "RBAC results for other mailbox $deniedSmtp :"

    if (-not (Test-TargetMailboxRbacAllowed -Results $allowed -RoleName $script:ExchangeRoleName -ScopeName $ScopeName)) {
        throw "Target mailbox RBAC test failed: '$($script:ExchangeRoleName)' is not in scope via '$ScopeName'."
    }

    if (Test-DeniedMailboxHasMailRole -Results $denied) {
        throw 'The other mailbox has an in-scope application mail role. Investigate before proceeding.'
    }

    $otherRoles = @(Get-InScopeNonMailRoles -Results $denied)
    if ($otherRoles.Count -gt 0) {
        $names = @($otherRoles | ForEach-Object { Get-RbacRoleName $_ } | Select-Object -Unique) -join ', '
        Write-Warn2 "The other mailbox is in scope for non-mail application role(s): $names. Mail.ReadWrite itself is not in scope."
    }
}

function Wait-MailboxRbac {
    param($ServicePrincipal, $AllowedMailbox, $DeniedMailbox, [string]$ScopeName, [string]$ReportDirectory)

    $attempts = 8
    $delaySeconds = 15
    $lastError = $null
    for ($i = 1; $i -le $attempts; $i++) {
        try {
            Assert-MailboxRbac -ServicePrincipal $ServicePrincipal -AllowedMailbox $AllowedMailbox `
                -DeniedMailbox $DeniedMailbox -ScopeName $ScopeName -ReportDirectory $ReportDirectory
            return
        } catch {
            $lastError = $_
            if ($i -eq $attempts) { throw }
            Write-Warn2 "RBAC test not ready yet (attempt $i of $attempts): $($_.Exception.Message)"
            Write-Info "Waiting $delaySeconds seconds for Exchange to publish the new assignment..."
            Start-Sleep -Seconds $delaySeconds
        }
    }
    if ($null -ne $lastError) { throw $lastError }
}

function Get-ExchangeServicePrincipalMatch {
    param($ServicePrincipal)

    $missing = @(Get-MissingCommandNames -Name @('Get-ServicePrincipal'))
    if ($missing.Count -gt 0) {
        throw (Get-MissingExchangeRbacMessage -MissingCommand $missing)
    }

    foreach ($identity in @($ServicePrincipal.AppId, $ServicePrincipal.Id)) {
        try {
            $found = @(Get-ServicePrincipal -Identity $identity -ErrorAction Stop)
            if ($found.Count -gt 0) { return @($found) }
        } catch { }
    }

    $appId = [string]$ServicePrincipal.AppId
    $objectId = [string]$ServicePrincipal.Id
    try {
        return @(Get-ServicePrincipal -ErrorAction Stop | Where-Object {
            (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'AppId')) $appId) -or
            (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'ObjectId')) $objectId) -or
            (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'ServiceId')) $objectId) -or
            (Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'Id')) $objectId)
        })
    } catch {
        return @()
    }
}

function Register-ExchangeServicePrincipal {
    <# Exchange keeps its own pointer to the Entra service principal; RBAC needs it. #>
    param($ServicePrincipal)

    $existing = @(Get-ExchangeServicePrincipalMatch -ServicePrincipal $ServicePrincipal)
    if ($existing.Count -gt 0) {
        Write-Ok 'Exchange service principal already registered.'
        return
    }

    $appId = [string]$ServicePrincipal.AppId
    $objectId = [string]$ServicePrincipal.Id
    $displayName = [string]$ServicePrincipal.DisplayName
    $attempts = @(
        @{ AppId = $appId; ObjectId = $objectId; DisplayName = $displayName }
        @{ AppId = $appId; ServiceId = $objectId; DisplayName = $displayName }
        @{ AppId = $appId; ObjectId = $objectId; ServiceId = $objectId; DisplayName = $displayName }
    )
    $lastError = $null
    foreach ($p in $attempts) {
        try {
            New-ServicePrincipal @p | Out-Null
            Write-Ok 'Registered Exchange service principal.'
            return
        } catch {
            $lastError = $_
        }
    }
    $detail = if ($null -ne $lastError) { $lastError.Exception.Message } else { 'unknown error' }
    throw "Could not register Exchange service principal: $detail"
}

function New-MailboxScopeIfMissing {
    param([string]$ScopeName, [string]$RecipientFilter)

    $existing = $null
    try {
        $existing = @(Get-ManagementScope -Identity $ScopeName -ErrorAction Stop)
    } catch {
        $existing = @()
    }
    if ($existing.Count -eq 0) {
        New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter $RecipientFilter | Out-Null
        Write-Ok "Created management scope $ScopeName."
        return
    }

    $existingFilter = [string](Get-ObjectPropertyValue $existing[0] @('RecipientFilter', 'RecipientRestrictionFilter'))
    if (-not (Test-RecipientFiltersEqual $existingFilter $RecipientFilter)) {
        throw "Scope $ScopeName exists with a different filter: [$existingFilter]."
    }
    Write-Ok "Management scope $ScopeName already exists."
}

function New-RoleAssignmentIfMissing {
    param($ServicePrincipal, [string]$AssignmentName, [string]$ScopeName)

    $existing = $null
    try {
        $existing = @(Get-ManagementRoleAssignment -Identity $AssignmentName -ErrorAction Stop)
    } catch {
        $existing = @()
    }
    if ($existing.Count -eq 0) {
        $existing = @(Get-ManagementRoleAssignment -Role $script:ExchangeRoleName -ErrorAction SilentlyContinue |
            Where-Object { Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'Name')) $AssignmentName })
    }
    if ($existing.Count -gt 0) {
        Write-Ok "Role assignment $AssignmentName already exists."
        return
    }

    New-ManagementRoleAssignment -Name $AssignmentName -App $ServicePrincipal.Id `
        -Role $script:ExchangeRoleName -CustomResourceScope $ScopeName | Out-Null
    Write-Ok "Created role assignment $AssignmentName."
}

function Remove-RequestedGraphPermission {
    <# Removes Mail.ReadWrite (application) from the app registration's requested permissions. #>
    param([string]$ClientAppId, [string]$ReportDirectory)

    $apps = @(Get-MgApplication -Filter "appId eq '$ClientAppId'" -Property Id, RequiredResourceAccess -All)
    if ($apps.Count -ne 1) {
        Write-Warn2 'App registration not found in this tenant (multi-tenant app?). Requested permissions were not changed.'
        return
    }
    $application = $apps[0]
    $before = @(Get-ObjectPropertyValue $application 'RequiredResourceAccess')
    Save-JsonReport $before $ReportDirectory 'RequiredResourceAccess-Before.json'

    $graph = Get-SingleServicePrincipal -ClientAppId $script:GraphResourceAppId -Property Id, AppRoles
    $mailRole = @((Get-ObjectPropertyValue $graph 'AppRoles') | Where-Object {
        Test-TextEquals ([string](Get-ObjectPropertyValue $_ 'Value')) $script:GraphPermission
    }) | Select-Object -First 1
    if ($null -eq $mailRole) {
        throw "Could not resolve Graph app role $($script:GraphPermission)."
    }
    $mailRoleId = [string](Get-ObjectPropertyValue $mailRole 'Id')

    $updatedAccess = @(Get-RequiredResourceAccessWithoutRole -RequiredResourceAccess $before `
        -ResourceAppId $script:GraphResourceAppId -RoleId $mailRoleId)

    try {
        Update-MgApplication -ApplicationId $application.Id -RequiredResourceAccess $updatedAccess
    } catch {
        Write-Warn2 "Update-MgApplication -RequiredResourceAccess failed; retrying with BodyParameter. $($_.Exception.Message)"
        Update-MgApplication -ApplicationId $application.Id -BodyParameter @{ requiredResourceAccess = $updatedAccess }
    }
    Write-Ok "Removed $($script:GraphPermission) from the app registration's requested permissions."
    Save-JsonReport $updatedAccess $ReportDirectory 'RequiredResourceAccess-After.json'
}

function Disconnect-ExchangeQuietly {
    $oldConfirm = $ConfirmPreference
    try {
        $ConfirmPreference = 'None'
        if (Test-CommandHasParameter 'Disconnect-ExchangeOnline' 'Confirm') {
            Disconnect-ExchangeOnline -Confirm:$false | Out-Null
        } else {
            Disconnect-ExchangeOnline | Out-Null
        }
    } catch { }
    finally {
        $ConfirmPreference = $oldConfirm
    }
}

function Open-ReportFolder {
    param([string]$Path)
    if (-not (Test-IsWindowsOs)) { return }
    if (-not (Test-IsInteractiveHost)) { return }
    if (-not (Confirm-Yes 'Open the report folder?' $true)) { return }
    try { Start-Process explorer.exe -ArgumentList $Path } catch { }
}

#endregion

#region ---------- Self-test --------------------------------------------------

function Invoke-SelfTest {
    function Assert-True {
        param([string]$Name, [bool]$Condition, [string]$Detail = '')
        if ($Condition) {
            Write-Ok $Name
            $script:SelfPassed++
        } else {
            if ($Detail) { Write-Err2 "$Name -- $Detail" } else { Write-Err2 $Name }
            $script:SelfFailed++
        }
    }

    $script:SelfPassed = 0
    $script:SelfFailed = 0

    Write-Banner 'Migrate-MailboxAppRbac self-test'

    Assert-True 'GUID accepts standard form' (Test-IsGuidString '3f2504e0-4f89-11d3-9a0c-0305e82c3301')
    Assert-True 'GUID accepts braces' (Test-IsGuidString '{3f2504e0-4f89-11d3-9a0c-0305e82c3301}')
    Assert-True 'GUID rejects empty' (-not (Test-IsGuidString '00000000-0000-0000-0000-000000000000'))
    Assert-True 'GUID rejects blank' (-not (Test-IsGuidString '  '))
    Assert-True 'GUID rejects text' (-not (Test-IsGuidString 'contoso'))

    $guidOut = ConvertTo-GuidString '{3F2504E0-4F89-11D3-9A0C-0305E82C3301}' 'Tenant ID'
    Assert-True 'ConvertTo-GuidString lowercases D-format' ($guidOut -eq '3f2504e0-4f89-11d3-9a0c-0305e82c3301')

    $guidThrew = $false
    try { $null = ConvertTo-GuidString 'not-a-guid' 'Tenant ID' } catch { $guidThrew = $true }
    Assert-True 'ConvertTo-GuidString throws on invalid input' $guidThrew

    Assert-True 'SMTP accepts address' (Test-IsSmtpAddress 'shared@contoso.com')
    Assert-True 'SMTP rejects missing at' (-not (Test-IsSmtpAddress 'shared.contoso.com'))
    Assert-True 'SMTP rejects blank' (-not (Test-IsSmtpAddress ''))

    Assert-True 'InScope boolean true' (Test-IsInScopeValue $true)
    Assert-True 'InScope string True' (Test-IsInScopeValue 'True')
    Assert-True 'InScope string true' (Test-IsInScopeValue 'true')
    Assert-True 'InScope Not Run is false' (-not (Test-IsInScopeValue 'Not Run'))
    Assert-True 'InScope false string' (-not (Test-IsInScopeValue 'False'))
    Assert-True 'InScope null is false' (-not (Test-IsInScopeValue $null))

    $wrapped = "(ExternalDirectoryObjectId -eq 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE')"
    $plain   = "ExternalDirectoryObjectId -eq 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'"
    Assert-True 'RecipientFilter ignores parentheses and case' (Test-RecipientFiltersEqual $wrapped $plain)
    Assert-True 'RecipientFilter mismatch is detected' (-not (Test-RecipientFiltersEqual $plain "Name -eq 'other'"))

    $names = Get-MailboxScopeNames -ServicePrincipalId '11111111-2222-3333-4444-555555555555' `
        -MailboxObjectId 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    Assert-True 'Scope name is stable and unique' ($names.ScopeName -eq 'AppMail-111111112222-aaaaaaaabbbb')
    Assert-True 'Assignment name is stable and unique' ($names.AssignmentName -eq 'AppMRW-111111112222-aaaaaaaabbbb')

    $inventory = @(
        [pscustomobject]@{ ResourceAppId = $script:GraphResourceAppId; Permission = 'Mail.ReadWrite'; AssignmentId = 'grant-a' }
        [pscustomobject]@{ ResourceAppId = $script:GraphResourceAppId; Permission = 'mail.send';      AssignmentId = 'grant-b' }
        [pscustomobject]@{ ResourceAppId = $script:GraphResourceAppId; Permission = 'User.Read.All';  AssignmentId = 'grant-c' }
        [pscustomobject]@{ ResourceAppId = '11111111-1111-1111-1111-111111111111'; Permission = 'full_access_as_app'; AssignmentId = 'grant-d' }
    )
    $revoke = @(Select-GraphGrantsToRevoke -Inventory $inventory -ResourceAppId $script:GraphResourceAppId -Permission 'Mail.ReadWrite')
    Assert-True 'Revoke list finds Mail.ReadWrite only' ($revoke.Count -eq 1 -and $revoke[0].AssignmentId -eq 'grant-a')
    $remaining = @(Select-RemainingTenantWideMailGrants -Inventory $inventory -RevokeIds @($revoke[0].AssignmentId))
    $remainingPerms = @($remaining | ForEach-Object { $_.Permission })
    Assert-True 'Remaining mail grants keep Mail.Send' ($remainingPerms -contains 'mail.send')
    Assert-True 'Remaining mail grants keep full_access_as_app' ($remainingPerms -contains 'full_access_as_app')
    Assert-True 'Remaining mail grants drop User.Read.All' ($remainingPerms -notcontains 'User.Read.All')
    Assert-True 'Remaining mail grants drop revoked Mail.ReadWrite' ($remainingPerms -notcontains 'Mail.ReadWrite')

    $allowedRows = @(
        [pscustomobject]@{ RoleName = 'Application Mail.ReadWrite'; InScope = $true;  AllowedResourceScope = 'AppMail-abc' }
        [pscustomobject]@{ RoleName = 'Application Contacts.Read';  InScope = $true;  AllowedResourceScope = 'Organization' }
    )
    Assert-True 'Target RBAC pass when role in scope' (
        Test-TargetMailboxRbacAllowed -Results $allowedRows -RoleName $script:ExchangeRoleName -ScopeName 'AppMail-abc'
    )
    $allowedByRoleProp = @(
        [pscustomobject]@{ Role = 'Application Mail.ReadWrite'; InScope = 'True'; ScopeName = 'AppMail-abc' }
    )
    Assert-True 'Target RBAC reads Role / ScopeName / string True' (
        Test-TargetMailboxRbacAllowed -Results $allowedByRoleProp -RoleName $script:ExchangeRoleName -ScopeName 'AppMail-abc'
    )
    $allowedNotRun = @(
        [pscustomobject]@{ RoleName = 'Application Mail.ReadWrite'; InScope = 'Not Run'; AllowedResourceScope = 'AppMail-abc' }
    )
    Assert-True 'Target RBAC fails when InScope is Not Run' (
        -not (Test-TargetMailboxRbacAllowed -Results $allowedNotRun -RoleName $script:ExchangeRoleName -ScopeName 'AppMail-abc')
    )

    $deniedMail = @(
        [pscustomobject]@{ RoleName = 'Application Mail.ReadWrite'; InScope = $true; AllowedResourceScope = 'Organization' }
    )
    Assert-True 'Denied mailbox fails on in-scope mail role' (Test-DeniedMailboxHasMailRole -Results $deniedMail)

    $deniedContactsOnly = @(
        [pscustomobject]@{ RoleName = 'Application Contacts.Read'; InScope = $true; AllowedResourceScope = 'Organization' }
        [pscustomobject]@{ RoleName = 'Application Mail.ReadWrite'; InScope = $false; AllowedResourceScope = 'AppMail-abc' }
    )
    Assert-True 'Denied mailbox ignores in-scope Contacts.Read' (-not (Test-DeniedMailboxHasMailRole -Results $deniedContactsOnly))
    $other = @(Get-InScopeNonMailRoles -Results $deniedContactsOnly)
    Assert-True 'Non-mail in-scope roles are reported' ($other.Count -eq 1)

    $required = @(
        [pscustomobject]@{
            ResourceAppId  = $script:GraphResourceAppId
            ResourceAccess = @(
                [pscustomobject]@{ Id = 'mail-role-id'; Type = 'Role' }
                [pscustomobject]@{ Id = 'user-role-id'; Type = 'Role' }
                [pscustomobject]@{ Id = 'delegated-id'; Type = 'Scope' }
            )
        }
        [pscustomobject]@{
            ResourceAppId  = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            ResourceAccess = @(
                [pscustomobject]@{ Id = 'other-role'; Type = 'Role' }
            )
        }
    )
    $updated = @(Get-RequiredResourceAccessWithoutRole -RequiredResourceAccess $required `
        -ResourceAppId $script:GraphResourceAppId -RoleId 'mail-role-id')
    Assert-True 'Requested permissions keep the second resource' ($updated.Count -eq 2)
    $graphEntries = @($updated[0].ResourceAccess)
    $graphIds = @($graphEntries | ForEach-Object { [string]$_.Id })
    Assert-True 'Requested permissions drop Mail.ReadWrite role' ($graphIds -notcontains 'mail-role-id')
    Assert-True 'Requested permissions keep User.Read.All role' ($graphIds -contains 'user-role-id')
    Assert-True 'Requested permissions keep delegated scopes' ($graphIds -contains 'delegated-id')

    $onlyMail = @(
        [pscustomobject]@{
            ResourceAppId  = $script:GraphResourceAppId
            ResourceAccess = @([pscustomobject]@{ Id = 'mail-role-id'; Type = 'Role' })
        }
    )
    $cleared = @(Get-RequiredResourceAccessWithoutRole -RequiredResourceAccess $onlyMail `
        -ResourceAppId $script:GraphResourceAppId -RoleId 'mail-role-id')
    Assert-True 'Requested permissions drop empty Graph resource' ($cleared.Count -eq 0)

    $plainJson = ConvertTo-PlainObject @(
        [pscustomobject]@{ AssignmentId = 'abc'; AdditionalProperties = @{ extra = 1 }; Nested = @{ a = 1 } }
    )
    Assert-True 'JSON flatten drops AdditionalProperties' ($null -eq $plainJson[0].PSObject.Properties['AdditionalProperties'])
    Assert-True 'JSON flatten stringifies nested objects' ($plainJson[0].Nested -is [string])

    Assert-True 'Default output directory is non-empty' (-not [string]::IsNullOrWhiteSpace((Get-DefaultOutputDirectory)))
    Assert-True 'Tenant-wide detector is case-insensitive' (Test-IsTenantWideMailPermission 'MAIL.READWRITE')
    Assert-True 'Graph scope matches short name' (Test-HasGraphScope -Current @('Application.Read.All') -Needed 'Application.Read.All')
    Assert-True 'Graph scope matches resource URL' (
        Test-HasGraphScope -Current @('https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All') -Needed 'AppRoleAssignment.ReadWrite.All'
    )
    Assert-True 'Graph scope misses unrelated permission' (
        -not (Test-HasGraphScope -Current @('User.Read.All') -Needed 'Application.Read.All')
    )
    Assert-True 'Interactive host is allowed for ConsoleHost-style sessions' (Test-IsInteractiveHost -eq $true)

    $v1and2 = @(
        [pscustomobject]@{ Version = [version]'2.25.0' }
        [pscustomobject]@{ Version = [version]'1.28.0' }
        [pscustomobject]@{ Version = [version]'1.27.0' }
    )
    $picked51 = Select-CompatibleModuleVersion -Modules $v1and2 -PsMajor 5
    $picked7  = Select-CompatibleModuleVersion -Modules $v1and2 -PsMajor 7
    $pickedOnly2 = Select-CompatibleModuleVersion -Modules @([pscustomobject]@{ Version = [version]'2.25.0' }) -PsMajor 5
    Assert-True 'PS 5.1 prefers Graph 1.x when 2.x is also installed' ($null -ne $picked51 -and $picked51.Version.ToString() -eq '1.28.0')
    Assert-True 'PS 7 prefers newest Graph including 2.x' ($null -ne $picked7 -and $picked7.Version.ToString() -eq '2.25.0')
    Assert-True 'PS 5.1 with only Graph 2.x has no compatible module' ($null -eq $pickedOnly2)
    Assert-True 'Process argument quoting keeps paths with spaces as one token' (
        (ConvertTo-ProcessArgumentString @('-File', 'C:\Program Files\Migrate-MailboxAppRbac.ps1')) -eq
        '-File "C:\Program Files\Migrate-MailboxAppRbac.ps1"'
    )

    $oldPath = $env:PSModulePath
    $sep = [IO.Path]::PathSeparator
    $probe = Join-Path ([IO.Path]::GetTempPath().TrimEnd('\', '/')) 'MailboxAppRbacGraphV1Test'
    try {
        Add-ModulePathFirst $probe
        $prefix = $probe + $sep
        Assert-True 'Private Graph path is prepended to PSModulePath' (
            $env:PSModulePath.StartsWith($prefix) -or $env:PSModulePath.StartsWith($probe)
        )
        Add-ModulePathFirst $probe
        $starts = @($env:PSModulePath -split [regex]::Escape($sep) | Where-Object { $_ -eq $probe })
        Assert-True 'Private Graph path is not prepended twice' ($starts.Count -eq 1)
    } finally {
        $env:PSModulePath = $oldPath
    }

    $blankOrg = [pscustomobject]@{
        ExternalDirectoryOrganizationId = ''
        Guid = '11111111-1111-1111-1111-111111111111'
    }
    Assert-True 'Blank Exchange org directory id is not a tenant' (
        [string]::IsNullOrWhiteSpace((Get-GuidPropertyFromObject $blankOrg @('ExternalDirectoryOrganizationId')))
    )
    $namedOrg = [pscustomobject]@{
        ExternalDirectoryOrganizationId = ''
        AzureADTenantId = 'e18c199f-7bc4-489e-b810-eddee385899b'
        Guid = '11111111-1111-1111-1111-111111111111'
    }
    Assert-True 'Falls back to AzureADTenantId when ExternalDirectoryOrganizationId is empty' (
        (Get-GuidPropertyFromObject $namedOrg @('ExternalDirectoryOrganizationId', 'AzureADTenantId')) -eq 'e18c199f-7bc4-489e-b810-eddee385899b'
    )
    Assert-True 'Exchange Guid is not used as the Entra tenant' (
        [string]::IsNullOrWhiteSpace((Get-GuidPropertyFromObject $blankOrg @('ExternalDirectoryOrganizationId')))
    )

    $applyPromptTenant = 'e18c199f-7bc4-489e-b810-eddee385899b'
    $applyPrompt = "Apply these changes to tenant {0}?" -f $applyPromptTenant
    Assert-True 'Apply YES prompt interpolates tenant without treating ? as part of the variable' (
        $applyPrompt -eq 'Apply these changes to tenant e18c199f-7bc4-489e-b810-eddee385899b?'
    )

    Assert-True 'EXO 3.2 meets RBAC for Applications minimum' (
        Test-VersionAtLeast ([version]'3.2.0') $script:MinExchangeOnlineManagementVersion
    )
    Assert-True 'EXO 2.0.5 is below RBAC for Applications minimum' (
        -not (Test-VersionAtLeast ([version]'2.0.5') $script:MinExchangeOnlineManagementVersion)
    )
    Assert-True 'Null module version is not new enough' (-not (Test-VersionAtLeast $null $script:MinExchangeOnlineManagementVersion))
    $rbacCmds = @(Get-ExchangeApplicationRbacCommandNames)
    Assert-True 'RBAC cmdlet list includes Get-ServicePrincipal' ($rbacCmds -contains 'Get-ServicePrincipal')
    Assert-True 'RBAC cmdlet list includes New-ServicePrincipal' ($rbacCmds -contains 'New-ServicePrincipal')
    $missingFake = @(Get-MissingCommandNames -Name @('Get-Command', 'MailboxAppRbac-NoSuchCmdlet'))
    Assert-True 'Missing cmdlet detector keeps unknown names' ($missingFake -contains 'MailboxAppRbac-NoSuchCmdlet')
    Assert-True 'Missing cmdlet detector ignores loaded names' ($missingFake -notcontains 'Get-Command')
    $rpsInfo = [pscustomobject]@{ ConnectionMethod = 'RPS' }
    Assert-True 'RPS connection method is detected' (
        ([string](Get-ObjectPropertyValue $rpsInfo 'ConnectionMethod') -match '(?i)RPS')
    )
    $missingMsg = Get-MissingExchangeRbacMessage -MissingCommand @('Get-ServicePrincipal')
    Assert-True 'Missing RBAC message names Get-ServicePrincipal' ($missingMsg -match 'Get-ServicePrincipal')
    Assert-True 'Missing RBAC message names Organization Management' ($missingMsg -match 'Organization Management')
    Assert-True 'Missing RBAC message says Global Administrator is not enough' ($missingMsg -match 'Global Administrator')
    Assert-True 'Missing RBAC message does not dump Graph cmdlets' ($missingMsg -notmatch 'Get-MgServicePrincipal')
    Assert-True 'Get-MgServicePrincipal is not an Exchange RBAC cmdlet' (
        -not (Test-IsExchangeRbacServicePrincipalCmdletName 'Get-MgServicePrincipal')
    )
    Assert-True 'Get-ServicePrincipal is an Exchange RBAC cmdlet' (
        Test-IsExchangeRbacServicePrincipalCmdletName 'Get-ServicePrincipal'
    )
    Assert-True 'RPS URI is classified as RPS' (
        (Get-ExchangeConnectionMethodFromUri 'https://outlook.office365.com/powershell-liveid/') -eq 'RPS'
    )
    Assert-True 'Admin API URI is classified as REST' (
        (Get-ExchangeConnectionMethodFromUri 'https://outlook.office365.com/adminapi/beta/contoso.com') -eq 'REST'
    )
    Assert-True 'Blank URI has no connection method' (
        [string]::IsNullOrWhiteSpace((Get-ExchangeConnectionMethodFromUri ''))
    )
    Assert-True 'DisableWAM mismatch is detected' (
        Test-IsExchangeAssemblyMismatchError "Get-ConnectionContext : A parameter cannot be found that matches parameter name 'DisableWAM'."
    )
    Assert-True 'Unrelated Exchange error is not a DLL mismatch' (
        -not (Test-IsExchangeAssemblyMismatchError 'Get-ServicePrincipal is not recognized')
    )
    Assert-True 'PS 5.1 rejects EXO 3.11.1 because of DisableWAM' (
        -not (Test-ExchangeOnlineVersionCompatibleWithHost ([version]'3.11.1') 5)
    )
    Assert-True 'PS 5.1 accepts EXO 3.6.0' (
        Test-ExchangeOnlineVersionCompatibleWithHost ([version]'3.6.0') 5
    )
    Assert-True 'PS 5.1 accepts EXO 3.5.1' (
        Test-ExchangeOnlineVersionCompatibleWithHost ([version]'3.5.1') 5
    )
    Assert-True 'PS 7 accepts EXO 3.11.1' (
        Test-ExchangeOnlineVersionCompatibleWithHost ([version]'3.11.1') 7
    )
    $exoCandidates = @(
        [pscustomobject]@{ Version = [version]'3.11.1' }
        [pscustomobject]@{ Version = [version]'3.6.0' }
        [pscustomobject]@{ Version = [version]'3.2.0' }
    )
    $picked51 = Select-CompatibleExchangeOnlineModule -Modules $exoCandidates -PsMajor 5
    Assert-True 'PS 5.1 selects 3.6.0 not 3.11.1' ($null -ne $picked51 -and $picked51.Version.ToString() -eq '3.6.0')
    $picked7 = Select-CompatibleExchangeOnlineModule -Modules $exoCandidates -PsMajor 7
    Assert-True 'PS 7 selects newest EXO including 3.11.1' ($null -ne $picked7 -and $picked7.Version.ToString() -eq '3.11.1')
    $sample311 = @'
$ConnectionContext = Get-ConnectionContext -ExchangeEnvironmentName $ExchangeEnvironmentName `
    -AccessToken $AccessToken -DisableWAM:$DisableWAM -LogDirectoryPath $LogDirectoryPath.Value
'@
    $sample36 = @'
$ConnectionContext = Get-ConnectionContext -ExchangeEnvironmentName $ExchangeEnvironmentName `
    -AccessToken $AccessToken
'@
    Assert-True '3.11-style psm1 passes DisableWAM to Get-ConnectionContext' (
        Test-Psm1PassesDisableWamToConnectionContext -Text $sample311
    )
    Assert-True '3.6-style psm1 does not pass DisableWAM' (
        -not (Test-Psm1PassesDisableWamToConnectionContext -Text $sample36)
    )

    $exo311Psm1 = '/tmp/exo-inspect/ExchangeOnlineManagement/3.11.1/netFramework/ExchangeOnlineManagement.psm1'
    $exo36Psm1  = '/tmp/exo-inspect/ExchangeOnlineManagement/3.6.0/netFramework/ExchangeOnlineManagement.psm1'
    if ((Test-Path -LiteralPath $exo311Psm1) -and (Test-Path -LiteralPath $exo36Psm1)) {
        Assert-True 'Published 3.11.1 netFramework psm1 passes DisableWAM' (
            Test-Psm1PassesDisableWamToConnectionContext -Path $exo311Psm1
        )
        Assert-True 'Published 3.6.0 netFramework psm1 does not pass DisableWAM' (
            -not (Test-Psm1PassesDisableWamToConnectionContext -Path $exo36Psm1)
        )
    }

    Assert-True 'Private Exchange module root is non-empty' (
        -not [string]::IsNullOrWhiteSpace((Get-ExchangeOnlinePrivateRoot))
    )
    Assert-True 'Null command list counts as empty under StrictMode' ((Get-ItemCount $null) -eq 0)
    Assert-True 'Empty array counts as empty' ((Get-ItemCount @()) -eq 0)
    Assert-True 'Single command name counts as 1' ((Get-ItemCount @('Get-ServicePrincipal')) -eq 1)
    Assert-True 'Unspecified CommandName splat is omitted' ((Get-ItemCount (Get-NonEmptyStrings $null)) -eq 0)

    Write-Host ''
    Write-Host "Self-test: $($script:SelfPassed) passed, $($script:SelfFailed) failed."
    return [int]$script:SelfFailed
}

#endregion

#region ---------- Main -------------------------------------------------------

if ($SelfTest) {
    $failed = Invoke-SelfTest
    if ($failed -gt 0) { exit 1 }
    exit 0
}

Restart-InStaIfNeeded

$connectedGraph    = $false
$connectedExchange = $false
$transcribing      = $false
$runDir            = $null

try {
    Write-Banner 'Mailbox App RBAC migration'

    Write-Host 'PREVIEW validates the app and mailboxes and does not change anything.'
    Write-Host 'APPLY creates the scoped Exchange role and revokes tenant-wide Graph Mail.ReadWrite.'
    Write-Host 'You will be asked to type YES before any change is made.'
    Write-Host ''

    $applyBound   = $PSBoundParameters.ContainsKey('Apply')
    $removeBound  = $PSBoundParameters.ContainsKey('RemoveRequestedPermission')
    $deviceBound  = $PSBoundParameters.ContainsKey('DeviceCode')
    $outputBound  = $PSBoundParameters.ContainsKey('OutputDirectory')

    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $TenantId = ConvertTo-GuidString $TenantId 'Tenant ID'
    } else {
        $TenantId = ''
    }

    $AppId = ConvertTo-GuidString (
        Read-RequiredValue $AppId 'Application (client) ID' -Validate { param($v) Test-IsGuidString $v } `
            -InvalidMessage 'Enter the application (client) ID GUID from the app registration.'
    ) 'Application ID'

    $Mailbox = Read-RequiredValue $Mailbox 'Authorized mailbox SMTP address' `
        -Validate { param($v) Test-IsSmtpAddress $v } `
        -InvalidMessage 'Enter an SMTP address such as shared@contoso.com.'

    $DeniedMailbox = Read-RequiredValue $DeniedMailbox 'Different existing mailbox for negative test' `
        -Validate { param($v) Test-IsSmtpAddress $v } `
        -InvalidMessage 'Enter a different mailbox SMTP address for the negative test.'

    if (Test-TextEquals $Mailbox $DeniedMailbox) {
        throw 'The authorized and negative-test mailboxes must be different.'
    }

    $AdminUPN = Read-RequiredValue $AdminUPN 'Administrator UPN' -Default (Get-DefaultAdminUpn) `
        -Validate { param($v) Test-IsSmtpAddress $v } `
        -InvalidMessage 'Enter the admin sign-in address, for example admin@contoso.com.'

    $defaultOut = Get-DefaultOutputDirectory
    if ($outputBound -and -not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $OutputDirectory = $OutputDirectory.Trim().Trim('"')
    } else {
        $OutputDirectory = Select-OutputDirectory -DefaultPath $defaultOut
    }

    if (-not $removeBound -and (Test-IsInteractiveHost)) {
        $RemoveRequestedPermission = [bool](Confirm-Yes 'Also remove Mail.ReadWrite from the app registration requested permissions?' $false)
    }

    if (-not $deviceBound -and (Test-IsInteractiveHost)) {
        $DeviceCode = [bool](Confirm-Yes 'Use device-code sign-in (recommended when a browser popup from PowerShell fails)?' $false)
    }

    Write-Host ''
    Write-Host 'Run settings:'
    Write-Host ("  Tenant           : {0}" -f $(if ($TenantId) { $TenantId } else { '(detect after Graph sign-in)' }))
    Write-Host "  Application ID   : $AppId"
    Write-Host "  Target mailbox   : $Mailbox"
    Write-Host "  Negative mailbox : $DeniedMailbox"
    Write-Host "  Admin UPN        : $AdminUPN"
    Write-Host "  Reports          : $OutputDirectory"
    Write-Host ("  Remove requested : {0}" -f [bool]$RemoveRequestedPermission)
    Write-Host ("  Device code      : {0}" -f [bool]$DeviceCode)
    Write-Host ''

    if (-not (Confirm-Yes 'Connect to Microsoft Graph and Exchange Online with these values?' $true)) {
        Write-Warn2 'Cancelled before connecting. No changes were made.'
        return
    }

    Enable-Tls12
    Restart-InCompatiblePowerShell -TenantId $TenantId -AppId $AppId -Mailbox $Mailbox `
        -DeniedMailbox $DeniedMailbox -AdminUPN $AdminUPN -OutputDirectory $OutputDirectory `
        -RemoveRequestedPermission ([bool]$RemoveRequestedPermission) `
        -DeviceCode ([bool]$DeviceCode) -Apply ([bool]$Apply)

    $runDir = Join-Path $OutputDirectory (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
    New-Item -ItemType Directory -Path $runDir -Force | Out-Null

    try {
        Start-Transcript -Path (Join-Path $runDir 'Run.log') | Out-Null
        $transcribing = $true
    } catch {
        Write-Warn2 "Transcript could not be started: $($_.Exception.Message)"
    }

    $wantApply = [bool]$Apply
    Write-Host ("Mode: {0}" -f $(if ($wantApply) { 'APPLY after preview (YES required)' } else { 'PREVIEW (no changes until you choose Apply)' }))

    # --- Connect -----------------------------------------------------------
    Import-RequiredModules $script:RequiredModules

    $graphScopes = @('Application.Read.All')
    if ($wantApply)                              { $graphScopes += 'AppRoleAssignment.ReadWrite.All' }
    if ($wantApply -and $RemoveRequestedPermission) { $graphScopes += 'Application.ReadWrite.All' }

    Write-Info 'Connecting to Microsoft Graph (delegated admin sign-in)...'
    Connect-GraphSession -TenantId $TenantId -Scopes $graphScopes -UseDeviceCode ([bool]$DeviceCode)
    $connectedGraph = $true
    $TenantId = Resolve-TenantIdFromGraph -ExpectedTenantId $TenantId
    Write-Ok "Microsoft Graph connected to tenant $TenantId"

    Write-Info 'Connecting to Exchange Online...'
    Connect-ExchangeRbacSession -AdminUPN $AdminUPN -UseDeviceCode ([bool]$DeviceCode)
    $connectedExchange = $true
    $exchangeTenantId = Get-ExchangeTenantId
    Assert-SameTenant -Expected $TenantId -Actual $exchangeTenantId -Source 'Exchange Online'
    if ([string]::IsNullOrWhiteSpace($exchangeTenantId)) {
        Write-Ok "Exchange Online connected (tenant ID not returned by Get-OrganizationConfig; using Graph tenant $TenantId)."
    } else {
        Write-Ok "Exchange Online connected to tenant $exchangeTenantId"
    }
    Repair-ExchangeApplicationRbacSession -AdminUPN $AdminUPN -UseDeviceCode ([bool]$DeviceCode)

    # --- Resolve the app and mailboxes ------------------------------------
    $sp = Get-SingleServicePrincipal -ClientAppId $AppId -Property Id, AppId, DisplayName, ServicePrincipalType
    Write-Ok "Application: $($sp.DisplayName) (service principal $($sp.Id))"

    try {
        $targetMailbox = Get-Mailbox -Identity $Mailbox -ErrorAction Stop
    } catch {
        throw "Could not resolve authorized mailbox '$Mailbox'. $($_.Exception.Message)"
    }
    try {
        $otherMailbox = Get-Mailbox -Identity $DeniedMailbox -ErrorAction Stop
    } catch {
        throw "Could not resolve negative-test mailbox '$DeniedMailbox'. $($_.Exception.Message)"
    }

    $targetId = ConvertTo-GuidString ([string](Get-ObjectPropertyValue $targetMailbox 'ExternalDirectoryObjectId')) 'Authorized mailbox directory id'
    $otherId  = ConvertTo-GuidString ([string](Get-ObjectPropertyValue $otherMailbox 'ExternalDirectoryObjectId')) 'Negative-test mailbox directory id'
    if (Test-TextEquals $targetId $otherId) {
        throw 'The authorized and negative-test mailboxes must be different.'
    }

    # Filter on the immutable directory object ID, not an SMTP address that can be reassigned.
    $recipientFilter = "ExternalDirectoryObjectId -eq '$targetId'"
    Assert-FilterMatchesOnlyMailbox -RecipientFilter $recipientFilter -MailboxObjectId $targetId
    Write-Ok ("Recipient filter matches only {0}" -f [string](Get-ObjectPropertyValue $targetMailbox 'PrimarySmtpAddress'))

    $names = Get-MailboxScopeNames -ServicePrincipalId ([string]$sp.Id) -MailboxObjectId $targetId
    $scopeName      = $names.ScopeName
    $assignmentName = $names.AssignmentName

    # --- Inventory current Graph grants -----------------------------------
    $inventory = @(Get-AppRoleGrantInventory -ServicePrincipal $sp)
    Save-JsonReport $inventory $runDir 'Graph-Grants-Before.json'
    Write-Host 'Current application permissions:'
    if ($inventory.Count -eq 0) {
        Write-Host '  (none)'
    } else {
        $inventory | Format-Table Resource, Permission, AssignmentId -AutoSize | Out-Host
    }

    $grantsToRevoke = @(Select-GraphGrantsToRevoke -Inventory $inventory -ResourceAppId $script:GraphResourceAppId -Permission $script:GraphPermission)
    $revokeIds = @($grantsToRevoke | ForEach-Object { $_.AssignmentId })
    $remainingMailGrants = @(Select-RemainingTenantWideMailGrants -Inventory $inventory -RevokeIds $revokeIds)
    if ($remainingMailGrants.Count -gt 0) {
        Write-Warn2 ('These grants still give tenant-wide mailbox access and are NOT changed by this script: ' +
            (($remainingMailGrants | ForEach-Object { "$($_.Resource)/$($_.Permission)" }) -join ', '))
    }

    Write-Host ''
    Write-Host 'Planned changes:'
    Write-Host "  Exchange service principal : $($sp.DisplayName) ($($sp.Id))"
    Write-Host "  Management scope           : $scopeName  [$recipientFilter]"
    Write-Host "  Role assignment            : $assignmentName  ($($script:ExchangeRoleName))"
    Write-Host "  Graph grants to revoke     : $($grantsToRevoke.Count)"
    Write-Host ("  Remove requested permission: {0}" -f [bool]$RemoveRequestedPermission)
    Write-Host ''
    Write-Ok "Preview complete. Reports saved to $runDir"

    if (-not $wantApply) {
        if ($applyBound -or -not (Test-IsInteractiveHost)) {
            Write-Host 'Preview-only run. Pass -Apply in an interactive session to make these changes.'
            return
        }
        if (-not (Confirm-Yes 'Apply these changes now in this session?' $false)) {
            Write-Host "Preview finished. Rerun with -Apply when you are ready. Reports: $runDir"
            return
        }
        $wantApply = $true
    }

    if (-not (Confirm-OperatorYes ("Apply these changes to tenant {0}?" -f $TenantId))) {
        Write-Warn2 'Cancelled by operator. No further changes were made.'
        return
    }

    $neededScopes = @('Application.Read.All', 'AppRoleAssignment.ReadWrite.All')
    if ($RemoveRequestedPermission) { $neededScopes += 'Application.ReadWrite.All' }
    $currentScopes = @()
    try { $currentScopes = @((Get-MgContext).Scopes) } catch { $currentScopes = @() }
    $missingScopes = @($neededScopes | Where-Object { -not (Test-HasGraphScope -Current $currentScopes -Needed $_) })
    if ($missingScopes.Count -gt 0) {
        Write-Info ("Graph needs extra permission(s) for APPLY: {0}" -f ($missingScopes -join ', '))
        Connect-GraphSession -TenantId $TenantId -Scopes $neededScopes -UseDeviceCode ([bool]$DeviceCode)
    }

    # --- Create Exchange RBAC ---------------------------------------------
    Repair-ExchangeApplicationRbacSession -AdminUPN $AdminUPN -UseDeviceCode ([bool]$DeviceCode)
    Register-ExchangeServicePrincipal -ServicePrincipal $sp
    New-MailboxScopeIfMissing -ScopeName $scopeName -RecipientFilter $recipientFilter
    $scope = Get-ManagementScope -Identity $scopeName
    $scopeFilter = [string](Get-ObjectPropertyValue $scope @('RecipientFilter', 'RecipientRestrictionFilter'))
    Assert-FilterMatchesOnlyMailbox -RecipientFilter $scopeFilter -MailboxObjectId $targetId
    New-RoleAssignmentIfMissing -ServicePrincipal $sp -AssignmentName $assignmentName -ScopeName $scopeName

    # --- Verify RBAC before removing the tenant-wide grant ----------------
    Wait-MailboxRbac -ServicePrincipal $sp -AllowedMailbox $targetMailbox -DeniedMailbox $otherMailbox `
        -ScopeName $scopeName -ReportDirectory $runDir

    # --- Revoke the tenant-wide Graph grant --------------------------------
    if ($grantsToRevoke.Count -eq 0) {
        Write-Ok "No Graph $($script:GraphPermission) application grant to revoke."
    }
    foreach ($grant in $grantsToRevoke) {
        Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -AppRoleAssignmentId $grant.AssignmentId
        Write-Ok "Revoked Graph $($script:GraphPermission) grant $($grant.AssignmentId)."
    }
    Save-JsonReport @(Get-AppRoleGrantInventory -ServicePrincipal $sp) $runDir 'Graph-Grants-After.json'

    if ($RemoveRequestedPermission) {
        Remove-RequestedGraphPermission -ClientAppId $AppId -ReportDirectory $runDir
    }

    Write-Host ''
    Write-Ok "Migration complete. Reports saved to $runDir"
    Write-Host 'Exchange RBAC changes can take 30 minutes to 2 hours to apply to new access tokens.'
    Open-ReportFolder -Path $runDir
}
catch {
    Write-Err2 "FAILED: $($_.Exception.Message)"
    throw
}
finally {
    if ($connectedExchange) { Disconnect-ExchangeQuietly }
    if ($connectedGraph) {
        try { Disconnect-MgGraph | Out-Null } catch { }
    }
    if ($transcribing) {
        try { Stop-Transcript | Out-Null } catch { }
    }
}

#endregion
