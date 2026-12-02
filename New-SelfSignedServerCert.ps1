#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates a self-signed certificate on a Windows server.

.DESCRIPTION
    Generates a self-signed SSL/TLS certificate in the LocalMachine\My store,
    optionally trusts it (adds to Trusted Root), and exports it to .pfx and .cer files.

    Run with no parameters for simple prompts. After the certificate is created,
    a file picker opens so you can save the .pfx wherever you want (Desktop, USB,
    network share, etc.). The public .cer is saved next to it. You can drop copies
    into more folders, or pick another path for the public .cer.

    Passing parameters still works for unattended / scripted runs.

.EXAMPLE
    .\New-SelfSignedServerCert.ps1

.EXAMPLE
    .\New-SelfSignedServerCert.ps1 -DnsName "server01.contoso.local","server01"

.EXAMPLE
    .\New-SelfSignedServerCert.ps1 -DnsName "web.contoso.local" -ValidYears 5 -TrustCert -ExportPath "C:\Certs"

.NOTES
    Must be run from an elevated (Administrator) PowerShell session.
    Requires Windows Server 2016 / Windows 10 or later.
    If a picker cannot open (Server Core, no GUI), the script asks for a path instead.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string[]]$DnsName,

    [Parameter()]
    [ValidateRange(1, 20)]
    [int]$ValidYears = 2,

    [Parameter()]
    [string]$FriendlyName,

    [Parameter()]
    [string]$ExportPath,

    [Parameter()]
    [switch]$TrustCert,

    [Parameter()]
    [securestring]$PfxPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:CanPrompt = $false
try {
    $script:CanPrompt = [Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost'
}
catch { }

function Read-Prompt {
    param(
        [string]$Message,
        [string]$Default
    )
    if (-not $script:CanPrompt) {
        if ($Default) { return $Default }
        throw "A value is required for: $Message"
    }
    if ($Default) {
        $answer = Read-Host "$Message [$Default]"
        if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
        return $answer.Trim()
    }
    return (Read-Host $Message).Trim()
}

function Read-YesNo {
    param(
        [string]$Message,
        [bool]$DefaultYes = $false
    )
    if (-not $script:CanPrompt) { return $DefaultYes }
    $hint = if ($DefaultYes) { 'Y/n' } else { 'y/N' }
    $answer = Read-Host "$Message [$hint]"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $DefaultYes }
    return $answer -match '^(y|yes)$'
}

function Get-StartFolder {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ($desktop -and (Test-Path -LiteralPath $desktop)) { return $desktop }
    return $env:SystemDrive + '\'
}

function Select-Folder {
    param(
        [string]$Description,
        [string]$StartPath
    )

    Write-Host $Description -ForegroundColor Cyan
    $picked = $null

    if (-not $script:CanPrompt) {
        if ($StartPath) { return $StartPath }
        return Get-StartFolder
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [void][System.Windows.Forms.Application]::EnableVisualStyles()
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = $Description
        $dialog.ShowNewFolderButton = $true
        if ($StartPath -and (Test-Path -LiteralPath $StartPath)) {
            $dialog.SelectedPath = (Resolve-Path -LiteralPath $StartPath).Path
        }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $picked = $dialog.SelectedPath
        }
    }
    catch {
        Write-Host "  Folder picker not available. $($_.Exception.Message)" -ForegroundColor Yellow
    }

    if (-not $picked) {
        $fallback = if ($StartPath) { $StartPath } else { Get-StartFolder }
        $typed = Read-Host "Folder path [$fallback]"
        if ([string]::IsNullOrWhiteSpace($typed)) { $picked = $fallback } else { $picked = $typed.Trim() }
    }

    return $picked
}

function Select-SaveFile {
    param(
        [string]$Title,
        [string]$Filter,
        [string]$FileName,
        [string]$StartPath
    )

    Write-Host $Title -ForegroundColor Cyan
    $picked = $null

    if (-not $script:CanPrompt) {
        $dir = if ($StartPath) { $StartPath } else { Get-StartFolder }
        return (Join-Path $dir $FileName)
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [void][System.Windows.Forms.Application]::EnableVisualStyles()
        $dialog = New-Object System.Windows.Forms.SaveFileDialog
        $dialog.Title            = $Title
        $dialog.Filter           = $Filter
        $dialog.FileName         = $FileName
        $dialog.DefaultExt       = [IO.Path]::GetExtension($FileName).TrimStart('.')
        $dialog.AddExtension     = $true
        $dialog.OverwritePrompt  = $true
        $dialog.CheckPathExists  = $true
        if ($StartPath -and (Test-Path -LiteralPath $StartPath)) {
            $dialog.InitialDirectory = (Resolve-Path -LiteralPath $StartPath).Path
        }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $picked = $dialog.FileName
        }
    }
    catch {
        Write-Host "  File picker not available. $($_.Exception.Message)" -ForegroundColor Yellow
    }

    if (-not $picked) {
        $typed = Read-Host 'Full file path (or Enter to skip)'
        if (-not [string]::IsNullOrWhiteSpace($typed)) { $picked = $typed.Trim() }
    }

    return $picked
}

function Read-ConfirmedPassword {
    param([securestring]$Existing)

    if ($Existing) { return $Existing }
    if (-not $script:CanPrompt) {
        throw 'PfxPassword is required when not running interactively.'
    }

    for ($i = 1; $i -le 3; $i++) {
        $first  = Read-Host -Prompt 'Password to protect the .pfx file' -AsSecureString
        $second = Read-Host -Prompt 'Confirm password' -AsSecureString
        $a = [System.Net.NetworkCredential]::new('', $first).Password
        $b = [System.Net.NetworkCredential]::new('', $second).Password
        if ($a -ne $b) {
            Write-Host 'Passwords do not match. Try again.' -ForegroundColor Yellow
            continue
        }
        if ([string]::IsNullOrEmpty($a)) {
            if (-not (Read-YesNo 'Use an empty password? (not recommended)' $false)) { continue }
        }
        return $first
    }

    throw 'Password confirmation failed after 3 attempts.'
}

function Get-DefaultDnsNames {
    $names = @($env:COMPUTERNAME)
    if ($env:USERDNSDOMAIN) {
        $names += "$($env:COMPUTERNAME).$($env:USERDNSDOMAIN)"
    }
    else {
        try {
            $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
            if ($fqdn) { $names += $fqdn }
        }
        catch { }
    }
    return @($names | Where-Object { $_ } | Select-Object -Unique)
}

function Get-SafeFileBaseName {
    param([string]$Name)
    $safe = $Name -replace '[^\w\.-]', '_'
    if ([string]::IsNullOrWhiteSpace($safe)) { $safe = $env:COMPUTERNAME }
    if ($safe.Length -gt 80) { $safe = $safe.Substring(0, 80) }
    return $safe
}

function Export-CertPair {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$PfxFile,
        [string]$CerFile,
        [securestring]$Password
    )

    $folder = Split-Path -Parent $PfxFile
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        New-Item -Path $folder -ItemType Directory -Force | Out-Null
    }

    if ((Test-Path -LiteralPath $PfxFile) -or (Test-Path -LiteralPath $CerFile)) {
        if (-not (Read-YesNo "Overwrite existing file(s) in $folder ?" $true)) {
            Write-Host "  Skipped existing files in $folder" -ForegroundColor Yellow
            return $false
        }
    }

    Export-PfxCertificate -Cert $Cert -FilePath $PfxFile -Password $Password | Out-Null
    Export-Certificate    -Cert $Cert -FilePath $CerFile | Out-Null
    Write-Host "  PFX (private key): $PfxFile" -ForegroundColor Green
    Write-Host "  CER (public key):  $CerFile" -ForegroundColor Green
    return $true
}

# --- gather inputs ---

Write-Host ''
Write-Host ('-' * 62) -ForegroundColor DarkCyan
Write-Host '  Self-Signed Server Certificate' -ForegroundColor Cyan
Write-Host ('-' * 62) -ForegroundColor DarkCyan
Write-Host '  Press Enter to accept a default. Ctrl+C to cancel.' -ForegroundColor DarkGray
Write-Host ''

if (-not (Get-Command New-SelfSignedCertificate -ErrorAction SilentlyContinue)) {
    throw 'New-SelfSignedCertificate was not found. Use Windows 10 / Server 2016 or later.'
}

if (-not $PSBoundParameters.ContainsKey('DnsName') -or -not $DnsName) {
    $defaultNames = Get-DefaultDnsNames
    $typed = Read-Prompt 'DNS names (comma-separated)' ($defaultNames -join ', ')
    $DnsName = @($typed -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

$DnsName = @($DnsName | Where-Object { $_ } | Select-Object -Unique)
if ($DnsName.Count -eq 0) {
    throw 'At least one DNS name is required.'
}

if (-not $PSBoundParameters.ContainsKey('ValidYears')) {
    do {
        $yearsText = Read-Prompt 'Valid years (1-20)' '2'
        $parsed = 0
        $yearsOk = [int]::TryParse($yearsText, [ref]$parsed) -and $parsed -ge 1 -and $parsed -le 20
        if (-not $yearsOk) { Write-Host 'Enter a number from 1 to 20.' -ForegroundColor Yellow }
    } while (-not $yearsOk)
    $ValidYears = $parsed
}

if (-not $PSBoundParameters.ContainsKey('FriendlyName') -or [string]::IsNullOrWhiteSpace($FriendlyName)) {
    $FriendlyName = Read-Prompt 'Friendly name' "Self-Signed Cert - $env:COMPUTERNAME"
}

$addTrust = [bool]$TrustCert
if (-not $PSBoundParameters.ContainsKey('TrustCert')) {
    $addTrust = Read-YesNo 'Add this certificate to Trusted Root on this computer?' $false
}

Write-Host ''
Write-Host "  DNS names:     $($DnsName -join ', ')" -ForegroundColor Gray
Write-Host "  Valid years:   $ValidYears" -ForegroundColor Gray
Write-Host "  Friendly name: $FriendlyName" -ForegroundColor Gray
Write-Host "  Trust cert:    $addTrust" -ForegroundColor Gray
Write-Host ''
if ($script:CanPrompt) {
    [void](Read-Host 'Press Enter to create the certificate')
}

# --- create ---

Write-Host ''
Write-Host "Creating self-signed certificate for: $($DnsName -join ', ')" -ForegroundColor Cyan

$cert = New-SelfSignedCertificate `
    -DnsName $DnsName `
    -CertStoreLocation 'Cert:\LocalMachine\My' `
    -FriendlyName $FriendlyName `
    -NotAfter (Get-Date).AddYears($ValidYears) `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1')

Write-Host "Certificate created. Thumbprint: $($cert.Thumbprint)" -ForegroundColor Green

if ($addTrust) {
    $tempCer = Join-Path ([IO.Path]::GetTempPath()) "$($cert.Thumbprint).cer"
    try {
        Export-Certificate -Cert $cert -FilePath $tempCer | Out-Null
        Import-Certificate -FilePath $tempCer -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Write-Host 'Certificate added to Trusted Root Certification Authorities.' -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $tempCer) { Remove-Item -LiteralPath $tempCer -Force }
    }
}

# --- export / drop files ---

$baseName = Get-SafeFileBaseName -Name $DnsName[0]
$password = $null
$pfxFile  = $null
$cerFile  = $null
$startDir = Get-StartFolder

Write-Host ''
if ($PSBoundParameters.ContainsKey('ExportPath') -and -not [string]::IsNullOrWhiteSpace($ExportPath)) {
    $exportFolder = $ExportPath
    $pfxFile = Join-Path $exportFolder "$baseName.pfx"
    $cerFile = Join-Path $exportFolder "$baseName.cer"
}
else {
    $pfxPick = Select-SaveFile `
        -Title 'Save the certificate (.pfx). The public .cer will be saved next to it.' `
        -Filter 'PFX certificate (*.pfx)|*.pfx|All files (*.*)|*.*' `
        -FileName "$baseName.pfx" `
        -StartPath $startDir
    if ($pfxPick) {
        $exportFolder = Split-Path -Parent $pfxPick
        $baseName     = [IO.Path]::GetFileNameWithoutExtension($pfxPick)
        $pfxFile      = $pfxPick
        $cerFile      = Join-Path $exportFolder "$baseName.cer"
    }
}

if (-not $pfxFile) {
    Write-Host 'No export path selected. Certificate is in the store only.' -ForegroundColor Yellow
}
else {
    $password = Read-ConfirmedPassword -Existing $PfxPassword
    Write-Host ''
    Write-Host 'Exported:' -ForegroundColor Cyan
    [void](Export-CertPair -Cert $cert -PfxFile $pfxFile -CerFile $cerFile -Password $password)

    $copyStart = Split-Path -Parent $pfxFile
    if (-not $copyStart) { $copyStart = $startDir }
    while (Read-YesNo 'Drop a copy of the .pfx and .cer into another folder?' $false) {
        $copyFolder = Select-Folder -Description 'Choose another folder to drop the certificate files.' -StartPath $copyStart
        if ([string]::IsNullOrWhiteSpace($copyFolder)) { continue }
        $copyPfx = Join-Path $copyFolder "$baseName.pfx"
        $copyCer = Join-Path $copyFolder "$baseName.cer"
        [void](Export-CertPair -Cert $cert -PfxFile $copyPfx -CerFile $copyCer -Password $password)
        $copyStart = $copyFolder
    }

    if (Read-YesNo 'Save the public .cer to a specific file path (file picker)?' $false) {
        $cerPick = Select-SaveFile `
            -Title 'Save public certificate (.cer)' `
            -Filter 'Certificate (*.cer)|*.cer|All files (*.*)|*.*' `
            -FileName "$baseName.cer" `
            -StartPath $copyStart
        if ($cerPick) {
            $cerDir = Split-Path -Parent $cerPick
            if ($cerDir -and -not (Test-Path -LiteralPath $cerDir)) {
                New-Item -Path $cerDir -ItemType Directory -Force | Out-Null
            }
            Export-Certificate -Cert $cert -FilePath $cerPick | Out-Null
            Write-Host "  CER (public key):  $cerPick" -ForegroundColor Green
        }
    }

    $exportDir = Split-Path -Parent $pfxFile
    if ($script:CanPrompt -and $exportDir -and (Test-Path -LiteralPath $exportDir) -and (Read-YesNo 'Open the export folder?' $true)) {
        try { Invoke-Item -LiteralPath $exportDir } catch { }
    }
}

Write-Host ''
Write-Host 'Summary' -ForegroundColor Cyan
Write-Host "  Subject:    $($cert.Subject)"
Write-Host "  DNS Names:  $($DnsName -join ', ')"
Write-Host "  Thumbprint: $($cert.Thumbprint)"
Write-Host "  Expires:    $($cert.NotAfter)"
Write-Host '  Store:      Cert:\LocalMachine\My'
if ($pfxFile) { Write-Host "  PFX:        $pfxFile" }
if ($cerFile) { Write-Host "  CER:        $cerFile" }
Write-Host ''
