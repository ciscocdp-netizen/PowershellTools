#Requires -Version 5.1
<#
.SYNOPSIS
    Interactive tool to view, grant, update, and remove SharePoint Online
    Sites.Selected access for Microsoft Entra service principals (apps).

.DESCRIPTION
    Menu-driven Microsoft Graph helper for a single SharePoint site:

      1. View service principal access on a site
      2. Grant Sites.Selected access
      3. Update an existing assignment
      4. Remove an assignment

    Connects once with delegated Sites.FullControl.All, then keeps the
    session until you exit. Site URLs are remembered for the session.

    Fixes versus a linear grant-only script:
      - PowerShell 5.1 ConvertTo-Json unwraps single-item arrays, which
        makes Graph reject roles / grantedToIdentities. Bodies are built
        as JSON text that always uses arrays.
      - Y/n confirmation is case-insensitive.
      - Existing assignments no longer abort the run; you can view,
        update, or replace them.
      - Site URLs with extra library/page path segments are reduced to
        the site collection path Graph expects.
      - Application IDs are matched case-insensitively across both
        grantedToIdentities and grantedToIdentitiesV2.
      - Permission pages are fully followed (@odata.nextLink).
      - Graph error bodies are surfaced instead of a generic HTTP status.

.EXAMPLE
    .\SharePoint-ServicePrincipalAccess.ps1
    Opens the menu. Choose 1, paste a site URL, then pick a row to
    inspect that service principal's assignment.

.NOTES
    Requires: Windows PowerShell 5.1, Microsoft.Graph.Authentication
    Sign-in:  SharePoint Administrator (or higher) with membership or
              admin rights on the target site.
    Target app must already have Sites.Selected with admin consent.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------
# Session state
# ------------------------------------------------------------
$script:LastSiteUrl    = $null
$script:GraphConnected = $false
$script:GraphBase     = 'https://graph.microsoft.com/v1.0'

# ------------------------------------------------------------
# Console helpers
# ------------------------------------------------------------
function Write-Banner {
    param([string]$Title, [string]$Color = 'Cyan')
    Write-Host ''
    Write-Host '=============================================' -ForegroundColor $Color
    Write-Host " $Title" -ForegroundColor $Color
    Write-Host '=============================================' -ForegroundColor $Color
}

function Write-Info {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Green
}

function Write-WarnLine {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Yellow
}

function Write-ErrorLine {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Red
}

function Wait-ForEnter {
    param([string]$Message = 'Press Enter to return to the menu')
    Write-Host ''
    Read-Host $Message | Out-Null
}

function Read-Input {
    param(
        [Parameter(Mandatory)]
        [string]$Prompt,

        [string]$Default,

        [switch]$Required
    )

    $suffix = ''
    if (-not [string]::IsNullOrWhiteSpace($Default)) {
        $suffix = " [$Default]"
    }

    while ($true) {
        $value = Read-Host ($Prompt + $suffix)
        if ([string]::IsNullOrWhiteSpace($value)) {
            if (-not [string]::IsNullOrWhiteSpace($Default)) {
                return $Default.Trim()
            }
            if (-not $Required) {
                return ''
            }
            Write-WarnLine 'A value is required.'
            continue
        }
        return $value.Trim().Trim('"').Trim("'")
    }
}

function Confirm-Yes {
    param(
        [string]$Prompt,
        [bool]$DefaultYes = $false
    )
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    $answer = Read-Host "$Prompt [$hint]"
    if ([string]::IsNullOrWhiteSpace($answer)) {
        return $DefaultYes
    }
    return [bool]($answer -match '^(?i:y(es)?)$')
}

function Get-Truncated {
    param(
        [string]$Text,
        [int]$Length
    )
    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    if ($Text.Length -le $Length) {
        return $Text
    }
    if ($Length -le 3) {
        return $Text.Substring(0, $Length)
    }
    return $Text.Substring(0, $Length - 3) + '...'
}

# ------------------------------------------------------------
# Graph / JSON helpers
# ------------------------------------------------------------
function Get-GraphProperty {
    param(
        $Object,
        [string]$Name
    )
    if ($null -eq $Object) {
        return $null
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            if ([string]$key -eq $Name) {
                return $Object[$key]
            }
        }
        return $null
    }

    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) {
        return $prop.Value
    }
    return $null
}

function Get-FriendlyGraphError {
    param($ErrorRecord)

    $candidates = New-Object System.Collections.ArrayList

    if ($ErrorRecord -and $ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        [void]$candidates.Add([string]$ErrorRecord.ErrorDetails.Message)
    }
    if ($ErrorRecord -and $ErrorRecord.Exception) {
        [void]$candidates.Add([string]$ErrorRecord.Exception.Message)
        if ($ErrorRecord.Exception.InnerException) {
            [void]$candidates.Add([string]$ErrorRecord.Exception.InnerException.Message)
        }
    }

    foreach ($text in $candidates) {
        if ([string]::IsNullOrWhiteSpace($text)) {
            continue
        }
        try {
            $obj = $text | ConvertFrom-Json
            $err = $obj.error
            if ($err) {
                $code = [string]$err.code
                $msg  = [string]$err.message
                if ($code -and $msg) {
                    return "${code}: $msg"
                }
                if ($msg) {
                    return $msg
                }
            }
        }
        catch { }
    }

    if ($ErrorRecord -and $ErrorRecord.Exception) {
        return $ErrorRecord.Exception.Message
    }
    return 'An unknown Microsoft Graph error occurred.'
}

function ConvertTo-JsonEscapedString {
    param([string]$Value)

    if ($null -eq $Value) {
        return ''
    }

    # ConvertTo-Json already knows the escape rules; strip the surrounding quotes
    # so the value can be embedded inside a hand-built JSON document.
    $json = ConvertTo-Json -InputObject $Value -Compress
    if ($json.Length -ge 2 -and $json.StartsWith('"') -and $json.EndsWith('"')) {
        return $json.Substring(1, $json.Length - 2)
    }
    return $json
}

function Get-ItemCount {
    param($InputObject)
    if ($null -eq $InputObject) {
        return 0
    }
    if ($InputObject -is [System.Collections.ICollection]) {
        return [int]$InputObject.Count
    }
    return 1
}

function ConvertTo-ObjectArray {
    param($Value)

    # Return ArrayList with a leading comma so the pipeline does not enumerate
    # (and unwrap) a single hashtable into its keys.
    $items = New-Object System.Collections.ArrayList
    if ($null -eq $Value) {
        return ,$items
    }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary]) {
        [void]$items.Add($Value)
        return ,$items
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) {
            [void]$items.Add($item)
        }
        return ,$items
    }
    [void]$items.Add($Value)
    return ,$items
}

function New-SitePermissionGrantJson {
    param(
        [string]$AppId,
        [string]$AppName,
        [string]$Role
    )
    $id   = ConvertTo-JsonEscapedString $AppId
    $name = ConvertTo-JsonEscapedString $AppName
    $role = ConvertTo-JsonEscapedString $Role
    # Hand-built JSON so PowerShell 5.1 cannot unwrap single-item arrays.
    return @"
{
  "roles": ["$role"],
  "grantedToIdentities": [
    {
      "application": {
        "id": "$id",
        "displayName": "$name"
      }
    }
  ]
}
"@
}

function New-SitePermissionRoleJson {
    param([string]$Role)
    $role = ConvertTo-JsonEscapedString $Role
    return "{`"roles`": [`"$role`"]}"
}

function Invoke-Graph {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST', 'PATCH', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Uri,

        [string]$Body
    )

    $params = @{
        Method = $Method
        Uri    = $Uri
    }
    if ($PSBoundParameters.ContainsKey('Body') -and -not [string]::IsNullOrEmpty($Body)) {
        $params.Body        = $Body
        $params.ContentType = 'application/json'
    }

    try {
        return Invoke-MgGraphRequest @params
    }
    catch {
        throw (Get-FriendlyGraphError $_)
    }
}

# ------------------------------------------------------------
# Module + connection
# ------------------------------------------------------------
function Test-GraphModule {
    if (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication) {
        return $true
    }
    return $false
}

function Install-GraphModuleInteractive {
    Write-WarnLine 'Microsoft.Graph.Authentication is not installed.'
    if (-not (Confirm-Yes -Prompt 'Install it from the PowerShell Gallery for the current user?' -DefaultYes $true)) {
        throw 'Microsoft.Graph.Authentication module is not installed.'
    }

    Write-Info 'Installing Microsoft.Graph.Authentication...'
    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
        }
        $repo = Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue
        if ($repo -and $repo.InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
        }
        Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber
    }
    finally {
        $ProgressPreference = $prevProgress
    }

    if (-not (Test-GraphModule)) {
        throw 'Microsoft.Graph.Authentication failed to install.'
    }
    Write-Success 'Module installed.'
}

function Connect-SharePointGraph {
    if ($script:GraphConnected) {
        $ctx = Get-MgContext
        if ($ctx) {
            return
        }
        $script:GraphConnected = $false
    }

    Write-Info 'Connecting to Microsoft Graph (Sites.FullControl.All)...'
    Write-Host 'Sign in with a SharePoint Administrator account that can manage the target site.' -ForegroundColor DarkGray

    $connectParams = @{
        Scopes = 'Sites.FullControl.All'
    }
    $cmd = Get-Command Connect-MgGraph -ErrorAction Stop
    if ($cmd.Parameters.ContainsKey('NoWelcome')) {
        $connectParams.NoWelcome = $true
    }
    if ($cmd.Parameters.ContainsKey('ContextScope')) {
        $connectParams.ContextScope = 'Process'
    }

    Connect-MgGraph @connectParams | Out-Null

    $ctx = Get-MgContext
    if (-not $ctx) {
        throw 'Microsoft Graph sign-in did not complete.'
    }

    $script:GraphConnected = $true
    $account = $ctx.Account
    if (-not $account) {
        $account = 'signed in'
    }
    Write-Success "Connected as $account"
}

function Disconnect-SharePointGraph {
    if (-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue)) {
        return
    }
    $ctx = $null
    try {
        $ctx = Get-MgContext
    }
    catch { }
    if (-not $ctx) {
        return
    }
    try {
        Disconnect-MgGraph | Out-Null
    }
    catch { }
    $script:GraphConnected = $false
}

# ------------------------------------------------------------
# Site resolution
# ------------------------------------------------------------
function ConvertTo-SharePointSiteLocator {
    param([Parameter(Mandatory)][string]$SiteUrl)

    $raw = $SiteUrl.Trim().Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw 'A SharePoint site URL is required.'
    }

    # Site ID pasted directly: hostname,siteGuid,webGuid
    if ($raw -match '^[^:/\\]+,[0-9a-fA-F-]{36},[0-9a-fA-F-]{36}$') {
        return [pscustomobject]@{
            Kind = 'Id'
            Host = $raw.Split(',')[0]
            Path = $null
            SiteId = $raw
            DisplayInput = $raw
        }
    }

    if ($raw -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*:') {
        $raw = "https://$raw"
    }

    $uri = $null
    if (-not [Uri]::TryCreate($raw, [UriKind]::Absolute, [ref]$uri)) {
        throw 'The SharePoint site URL is not valid.'
    }

    if ($uri.Scheme -ne 'https') {
        throw 'An HTTPS SharePoint site URL is required.'
    }
    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        throw 'The SharePoint site URL must include a host name.'
    }

    $hostName = $uri.Host
    if ($hostName -match '(?i)-admin\.sharepoint\.') {
        throw 'Enter a site URL, not the SharePoint admin center URL.'
    }

    $path = $uri.AbsolutePath
    try {
        $path = [Uri]::UnescapeDataString($path)
    }
    catch { }
    $path = $path -replace '/(_layouts|_api|_vti_bin|_catalogs)(/.*)?$', ''
    $path = $path -replace '/(SitePages|SiteAssets|Shared Documents|Documents|Lists|Forms|Pages)(/.*)?$', ''
    $path = $path.TrimEnd('/')

    if ($path -match '^(/(?:sites|teams)/[^/]+)') {
        $path = $Matches[1]
    }

    if ($path -eq '/') {
        $path = ''
    }

    return [pscustomobject]@{
        Kind         = 'Url'
        Host         = $hostName
        Path         = $path
        SiteId       = $null
        DisplayInput = ('https://{0}{1}' -f $hostName, $path)
    }
}

function ConvertTo-GraphSiteUri {
    param($Locator)

    if ($Locator.Kind -eq 'Id' -and $Locator.SiteId) {
        return "$($script:GraphBase)/sites/$($Locator.SiteId)"
    }

    $hostName = $Locator.Host
    $path = [string]$Locator.Path
    if ([string]::IsNullOrEmpty($path)) {
        return "$($script:GraphBase)/sites/$hostName"
    }

    $segments = $path.TrimStart('/') -split '/'
    $encoded  = ($segments | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
    return "$($script:GraphBase)/sites/${hostName}:/${encoded}"
}

function Get-SharePointSite {
    param([Parameter(Mandatory)][string]$SiteUrl)

    $locator = ConvertTo-SharePointSiteLocator -SiteUrl $SiteUrl
    $graphUri = ConvertTo-GraphSiteUri -Locator $locator

    Write-Info "Retrieving SharePoint site ($($locator.DisplayInput))..."

    $urisToTry = New-Object System.Collections.ArrayList
    [void]$urisToTry.Add($graphUri)
    if ($locator.Kind -eq 'Url' -and -not [string]::IsNullOrEmpty([string]$locator.Path)) {
        $colonUri = $graphUri.TrimEnd(':') + ':'
        if ($colonUri -ne $graphUri) {
            [void]$urisToTry.Add($colonUri)
        }
    }

    $site = $null
    $lastError = $null
    foreach ($tryUri in $urisToTry) {
        try {
            $site = Invoke-Graph -Method GET -Uri $tryUri
            $lastError = $null
            break
        }
        catch {
            $lastError = $_
        }
    }
    if ($null -eq $site) {
        if ($lastError) {
            throw $lastError
        }
        throw 'Unable to retrieve the SharePoint site.'
    }

    $siteId = [string](Get-GraphProperty $site 'id')
    if ([string]::IsNullOrWhiteSpace($siteId)) {
        throw 'Unable to retrieve the SharePoint Site ID.'
    }

    $displayName = [string](Get-GraphProperty $site 'displayName')
    $webUrl      = [string](Get-GraphProperty $site 'webUrl')
    if ([string]::IsNullOrWhiteSpace($webUrl)) {
        $webUrl = $locator.DisplayInput
    }
    if ([string]::IsNullOrWhiteSpace($displayName)) {
        $displayName = $webUrl
    }

    $resolved = [pscustomobject]@{
        Id          = $siteId
        DisplayName = $displayName
        WebUrl      = $webUrl
        InputUrl    = $locator.DisplayInput
        Raw         = $site
    }

    $script:LastSiteUrl = $webUrl
    return $resolved
}

function Read-SiteFromUser {
    $default = $script:LastSiteUrl
    $url = Read-Input -Prompt 'Enter the SharePoint site URL' -Default $default -Required
    return Get-SharePointSite -SiteUrl $url
}

function Write-SiteSummary {
    param($Site)
    Write-Host ("Site Name : {0}" -f $Site.DisplayName)
    Write-Host ("Site URL  : {0}" -f $Site.WebUrl)
    Write-Host ("Site ID   : {0}" -f $Site.Id)
}

# ------------------------------------------------------------
# Permission model
# ------------------------------------------------------------
function Get-PermissionRoleChoices {
    return @(
        [pscustomobject]@{ Key = '1'; Role = 'read';        Label = 'Read';         Help = 'Read metadata and content' }
        [pscustomobject]@{ Key = '2'; Role = 'write';       Label = 'Write';        Help = 'Read and modify metadata and content' }
        [pscustomobject]@{ Key = '3'; Role = 'owner';       Label = 'Owner';        Help = 'Owner role for Sites.Selected' }
        [pscustomobject]@{ Key = '4'; Role = 'fullcontrol'; Label = 'Full Control'; Help = 'Full control of the site' }
    )
}

function Read-PermissionRole {
    $choices = Get-PermissionRoleChoices
    Write-Host ''
    Write-Host 'Select Permission Level:' -ForegroundColor Cyan
    foreach ($c in $choices) {
        Write-Host ('  {0}. {1,-13} {2}' -f $c.Key, $c.Label, $c.Help)
    }

    $selection = Read-Input -Prompt 'Enter selection' -Required
    $choice = $choices | Where-Object {
        $_.Key -eq $selection -or
        $_.Role -eq $selection.ToLowerInvariant() -or
        $_.Label -eq $selection -or
        ([string]$_.Label).ToLowerInvariant() -eq $selection.ToLowerInvariant()
    } | Select-Object -First 1
    if (-not $choice) {
        throw 'Invalid permission selection. Enter 1, 2, 3, or 4.'
    }
    return [string]$choice.Role
}

function Read-ApplicationId {
    param([switch]$Optional)
    $raw = Read-Input -Prompt 'Enter the Application (Client) ID' -Required:(-not $Optional)
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }
    $raw = $raw.Trim().Trim('{}')
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($raw, [ref]$parsed)) {
        throw 'Invalid Application (Client) ID. Enter a GUID.'
    }
    return $parsed.ToString()
}

function Get-PermissionApplications {
    param($Permission)

    $apps = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($name in @('grantedToIdentitiesV2', 'grantedToIdentities', 'grantedTo')) {
        $value = Get-GraphProperty $Permission $name
        if ($null -eq $value) {
            continue
        }
        foreach ($identity in (ConvertTo-ObjectArray $value)) {
            if ($null -eq $identity) {
                continue
            }
            $app = Get-GraphProperty $identity 'application'
            if ($null -eq $app) {
                continue
            }
            $id = [string](Get-GraphProperty $app 'id')
            $key = if (-not [string]::IsNullOrWhiteSpace($id)) { $id.ToLowerInvariant() } else { [guid]::NewGuid().ToString() }
            if ($seen.ContainsKey($key)) {
                continue
            }
            $seen[$key] = $true
            [void]$apps.Add($app)
        }
    }
    return ,$apps
}

function ConvertTo-SitePermissionRow {
    param(
        $Permission,
        [int]$Index
    )

    $apps = Get-PermissionApplications -Permission $Permission
    if ((Get-ItemCount $apps) -eq 0) {
        return $null
    }

    $first = $apps[0]
    $appId = [string](Get-GraphProperty $first 'id')
    $name  = [string](Get-GraphProperty $first 'displayName')
    if ([string]::IsNullOrWhiteSpace($name)) {
        $name = '(no display name)'
    }

    $roles = New-Object System.Collections.ArrayList
    foreach ($role in (ConvertTo-ObjectArray (Get-GraphProperty $Permission 'roles'))) {
        if ($role) {
            [void]$roles.Add([string]$role)
        }
    }

    return [pscustomobject]@{
        Index            = $Index
        DisplayName      = $name
        AppId            = $appId
        Roles            = ($roles -join ', ')
        RoleList         = $roles
        PermissionId     = [string](Get-GraphProperty $Permission 'id')
        ApplicationCount = (Get-ItemCount $apps)
        Raw              = $Permission
    }
}

function Get-SiteApplicationPermissions {
    param(
        [Parameter(Mandatory)][string]$SiteId,
        [string]$AppId
    )

    $uri = "$($script:GraphBase)/sites/$SiteId/permissions"
    $all = New-Object System.Collections.ArrayList
    $skipped = 0

    do {
        $response = Invoke-Graph -Method GET -Uri $uri
        $page = Get-GraphProperty $response 'value'
        if ($null -ne $page) {
            foreach ($item in (ConvertTo-ObjectArray $page)) {
                $row = ConvertTo-SitePermissionRow -Permission $item -Index 0
                if ($null -eq $row) {
                    $skipped++
                    continue
                }
                [void]$all.Add($row)
            }
        }
        $uri = [string](Get-GraphProperty $response '@odata.nextLink')
    } while (-not [string]::IsNullOrWhiteSpace($uri))

    $rows = $all
    if ($AppId) {
        $target = $AppId.ToLowerInvariant()
        $filtered = New-Object System.Collections.ArrayList
        foreach ($row in $all) {
            if (([string]$row.AppId).ToLowerInvariant() -eq $target) {
                [void]$filtered.Add($row)
            }
        }
        $rows = $filtered
    }

    $index = 1
    foreach ($row in $rows) {
        $row.Index = $index
        $index++
    }

    return [pscustomobject]@{
        Rows    = $rows
        Skipped = $skipped
    }
}

function Write-PermissionTable {
    param($Rows)

    $list = ConvertTo-ObjectArray $Rows
    if ((Get-ItemCount $list) -eq 0) {
        Write-WarnLine 'No service principal (application) permissions are assigned on this site.'
        return
    }

    Write-Host ''
    Write-Host ('{0,-4} {1,-32} {2,-38} {3,-16} {4}' -f '#', 'Application', 'Client ID', 'Roles', 'Permission ID') -ForegroundColor Cyan
    Write-Host ('{0,-4} {1,-32} {2,-38} {3,-16} {4}' -f '---', '-----------', '---------', '-----', '-------------')

    foreach ($row in $list) {
        Write-Host ('{0,-4} {1,-32} {2,-38} {3,-16} {4}' -f `
            $row.Index, `
            (Get-Truncated -Text $row.DisplayName -Length 32), `
            $row.AppId, `
            (Get-Truncated -Text $row.Roles -Length 16), `
            $row.PermissionId)
    }
}

function Write-PermissionDetails {
    param($Row, $Site)

    Write-Banner -Title 'Service Principal Assignment' -Color Green
    if ($Site) {
        Write-SiteSummary -Site $Site
        Write-Host ''
    }
    Write-Host ("Application   : {0}" -f $Row.DisplayName)
    Write-Host ("Client ID     : {0}" -f $Row.AppId)
    Write-Host ("Roles         : {0}" -f $Row.Roles)
    Write-Host ("Permission ID : {0}" -f $Row.PermissionId)

    $json = $null
    try {
        $json = $Row.Raw | ConvertTo-Json -Depth 10
    }
    catch { }
    if ($json) {
        Write-Host ''
        Write-Host 'Raw Graph payload:' -ForegroundColor DarkGray
        Write-Host $json
    }
}

function Read-PermissionSelection {
    param(
        $Rows,
        [string]$Prompt = 'Enter a row number for details (Enter to continue)'
    )

    $list = ConvertTo-ObjectArray $Rows
    if ((Get-ItemCount $list) -eq 0) {
        return $null
    }

    $raw = Read-Input -Prompt $Prompt
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }

    $n = 0
    if (-not [int]::TryParse($raw, [ref]$n)) {
        throw 'Enter a listed row number.'
    }
    foreach ($row in $list) {
        if ($row.Index -eq $n) {
            return $row
        }
    }
    throw "There is no assignment numbered $n."
}

# ------------------------------------------------------------
# Menu actions
# ------------------------------------------------------------
function Invoke-ViewSiteAccess {
    $site = Read-SiteFromUser
    Write-Host ''
    Write-SiteSummary -Site $site

    $filter = $null
    if (Confirm-Yes -Prompt 'Filter by a specific Application (Client) ID?' -DefaultYes $false) {
        $filter = Read-ApplicationId
    }

    Write-Info 'Loading service principal assignments...'
    $result = Get-SiteApplicationPermissions -SiteId $site.Id -AppId $filter

    Write-Host ''
    Write-Success ("Found {0} service principal assignment(s)." -f (Get-ItemCount $result.Rows))
    if ($result.Skipped -gt 0) {
        Write-Host ("Omitted {0} non-application permission(s) such as sharing links." -f $result.Skipped) -ForegroundColor DarkGray
    }

    Write-PermissionTable -Rows $result.Rows

    if ((Get-ItemCount $result.Rows) -eq 0) {
        return
    }

    Write-Host ''
    Write-Host 'Select a row number to view that service principal, or press Enter to go back.' -ForegroundColor Cyan
    $selected = Read-PermissionSelection -Rows $result.Rows -Prompt 'Selection'
    if ($selected) {
        Write-PermissionDetails -Row $selected -Site $site
    }
}

function Invoke-GrantSiteAccess {
    $site = Read-SiteFromUser
    $appId = Read-ApplicationId
    $appName = Read-Input -Prompt 'Enter the Application Display Name' -Required
    $permission = Read-PermissionRole

    Write-Info 'Checking existing permission assignments...'
    $existingSet = Get-SiteApplicationPermissions -SiteId $site.Id -AppId $appId
    $existing = ConvertTo-ObjectArray $existingSet.Rows

    if ((Get-ItemCount $existing) -gt 0) {
        Write-WarnLine 'This application already has a site permission assignment.'
        Write-PermissionTable -Rows $existing

        $sameRole = $null
        foreach ($row in $existing) {
            $roleNames = ConvertTo-ObjectArray $row.RoleList
            $hasRole = $false
            foreach ($roleName in $roleNames) {
                if (([string]$roleName).ToLowerInvariant() -eq $permission) {
                    $hasRole = $true
                    break
                }
            }
            if ($hasRole) {
                $sameRole = $row
                break
            }
        }
        if ($sameRole) {
            Write-Host ''
            Write-WarnLine "The '$permission' role is already assigned. No changes were made."
            Write-PermissionDetails -Row $sameRole -Site $site
            return
        }

        Write-Host ''
        Write-Host '1. Update the existing assignment to the new role'
        Write-Host '2. Cancel'
        $choice = Read-Input -Prompt 'Enter selection' -Default '2'
        if ($choice -ne '1') {
            Write-WarnLine 'Operation cancelled.'
            return
        }
        Invoke-PatchSitePermission -Site $site -Row $existing[0] -Role $permission
        return
    }

    Write-Banner -Title 'Permission Assignment Preview'
    Write-SiteSummary -Site $site
    Write-Host ("Application : {0}" -f $appName)
    Write-Host ("Client ID   : {0}" -f $appId)
    Write-Host ("Permission  : {0}" -f $permission)

    if (-not (Confirm-Yes -Prompt 'Apply these permissions?' -DefaultYes $false)) {
        Write-WarnLine 'Operation cancelled.'
        return
    }

    $body = New-SitePermissionGrantJson -AppId $appId -AppName $appName -Role $permission
    Write-Info 'Assigning permissions...'
    $created = Invoke-Graph -Method POST -Uri "$($script:GraphBase)/sites/$($site.Id)/permissions" -Body $body
    $permissionId = [string](Get-GraphProperty $created 'id')
    if ([string]::IsNullOrWhiteSpace($permissionId)) {
        throw 'Graph did not return a permission ID after the grant.'
    }

    Write-Success 'Permission successfully assigned.'
    Write-Info 'Verifying permission assignment...'
    $verified = Invoke-Graph -Method GET -Uri "$($script:GraphBase)/sites/$($site.Id)/permissions/$permissionId"
    $row = ConvertTo-SitePermissionRow -Permission $verified -Index 1
    if ($row) {
        Write-PermissionDetails -Row $row -Site $site
    }
    else {
        Write-PermissionDetails -Row ([pscustomobject]@{
            DisplayName  = $appName
            AppId        = $appId
            Roles        = $permission
            PermissionId = $permissionId
            Raw          = $verified
        }) -Site $site
    }
}

function Invoke-PatchSitePermission {
    param(
        $Site,
        $Row,
        [string]$Role
    )

    Write-Banner -Title 'Update Preview'
    Write-SiteSummary -Site $Site
    Write-Host ("Application : {0}" -f $Row.DisplayName)
    Write-Host ("Client ID   : {0}" -f $Row.AppId)
    Write-Host ("Current     : {0}" -f $Row.Roles)
    Write-Host ("New role    : {0}" -f $Role)

    if (-not (Confirm-Yes -Prompt 'Update this assignment?' -DefaultYes $false)) {
        Write-WarnLine 'Operation cancelled.'
        return
    }

    $body = New-SitePermissionRoleJson -Role $Role
    Write-Info 'Updating permission...'
    try {
        Invoke-Graph -Method PATCH -Uri "$($script:GraphBase)/sites/$($Site.Id)/permissions/$($Row.PermissionId)" -Body $body | Out-Null
    }
    catch {
        Write-WarnLine "PATCH failed ($($_)). Trying delete and recreate..."
        Invoke-Graph -Method DELETE -Uri "$($script:GraphBase)/sites/$($Site.Id)/permissions/$($Row.PermissionId)" | Out-Null
        $recreate = New-SitePermissionGrantJson -AppId $Row.AppId -AppName $Row.DisplayName -Role $Role
        $created = Invoke-Graph -Method POST -Uri "$($script:GraphBase)/sites/$($Site.Id)/permissions" -Body $recreate
        $newId = [string](Get-GraphProperty $created 'id')
        Write-Success 'Permission replaced.'
        $verified = Invoke-Graph -Method GET -Uri "$($script:GraphBase)/sites/$($Site.Id)/permissions/$newId"
        $row = ConvertTo-SitePermissionRow -Permission $verified -Index 1
        if ($row) {
            Write-PermissionDetails -Row $row -Site $Site
        }
        return
    }

    Write-Success 'Permission updated.'
    $verified = Invoke-Graph -Method GET -Uri "$($script:GraphBase)/sites/$($Site.Id)/permissions/$($Row.PermissionId)"
    $updated = ConvertTo-SitePermissionRow -Permission $verified -Index 1
    if ($updated) {
        Write-PermissionDetails -Row $updated -Site $Site
    }
}

function Invoke-UpdateSiteAccess {
    $site = Read-SiteFromUser
    Write-SiteSummary -Site $site
    Write-Info 'Loading service principal assignments...'
    $result = Get-SiteApplicationPermissions -SiteId $site.Id
    Write-PermissionTable -Rows $result.Rows
    if ((Get-ItemCount $result.Rows) -eq 0) {
        return
    }

    $row = Read-PermissionSelection -Rows $result.Rows -Prompt 'Enter the row number to update'
    if (-not $row) {
        Write-WarnLine 'Operation cancelled.'
        return
    }
    $role = Read-PermissionRole
    Invoke-PatchSitePermission -Site $site -Row $row -Role $role
}

function Invoke-RemoveSiteAccess {
    $site = Read-SiteFromUser
    Write-SiteSummary -Site $site
    Write-Info 'Loading service principal assignments...'
    $result = Get-SiteApplicationPermissions -SiteId $site.Id
    Write-PermissionTable -Rows $result.Rows
    if ((Get-ItemCount $result.Rows) -eq 0) {
        return
    }

    $row = Read-PermissionSelection -Rows $result.Rows -Prompt 'Enter the row number to remove'
    if (-not $row) {
        Write-WarnLine 'Operation cancelled.'
        return
    }

    Write-Banner -Title 'Remove Preview' -Color Yellow
    Write-SiteSummary -Site $site
    Write-Host ("Application : {0}" -f $row.DisplayName)
    Write-Host ("Client ID   : {0}" -f $row.AppId)
    Write-Host ("Roles       : {0}" -f $row.Roles)

    if (-not (Confirm-Yes -Prompt 'Remove this assignment?' -DefaultYes $false)) {
        Write-WarnLine 'Operation cancelled.'
        return
    }

    Write-Info 'Removing permission...'
    Invoke-Graph -Method DELETE -Uri "$($script:GraphBase)/sites/$($site.Id)/permissions/$($row.PermissionId)" | Out-Null
    Write-Success 'Permission removed.'
}

function Show-MainMenu {
    Write-Banner -Title 'SharePoint Service Principal Access Tool'
    Write-Host '  1. View service principal access on a site'
    Write-Host '  2. Grant service principal access'
    Write-Host '  3. Update an existing assignment'
    Write-Host '  4. Remove service principal access'
    Write-Host '  5. Exit'
    Write-Host ''
    return Read-Input -Prompt 'Enter selection' -Required
}

# ------------------------------------------------------------
# Entry point
# ------------------------------------------------------------
function Start-SharePointServicePrincipalAccess {
    Clear-Host
    Write-Banner -Title 'SharePoint Service Principal Access Tool'

    try {
        if (-not (Test-GraphModule)) {
            Install-GraphModuleInteractive
        }
        Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

        $running = $true
        while ($running) {
            try {
                $choice = Show-MainMenu
                switch ($choice) {
                    '1' {
                        Connect-SharePointGraph
                        Invoke-ViewSiteAccess
                        Wait-ForEnter
                    }
                    '2' {
                        Connect-SharePointGraph
                        Invoke-GrantSiteAccess
                        Wait-ForEnter
                    }
                    '3' {
                        Connect-SharePointGraph
                        Invoke-UpdateSiteAccess
                        Wait-ForEnter
                    }
                    '4' {
                        Connect-SharePointGraph
                        Invoke-RemoveSiteAccess
                        Wait-ForEnter
                    }
                    '5' {
                        $running = $false
                    }
                    default {
                        Write-WarnLine 'Enter 1, 2, 3, 4, or 5.'
                    }
                }
            }
            catch {
                Write-Host ''
                Write-ErrorLine "ERROR: $($_.Exception.Message)"
                Wait-ForEnter
            }
        }
    }
    catch {
        Write-Host ''
        Write-ErrorLine "ERROR: $($_.Exception.Message)"
    }
    finally {
        Disconnect-SharePointGraph
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Start-SharePointServicePrincipalAccess
}
