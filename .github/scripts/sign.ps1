# SPDX-License-Identifier: GPL-3.0-or-later
# Sign on a disposable trusted Actions runner, or use an existing private key
# in CurrentUser\My (including hardware-backed keys) with -UseWindowsStore.
# No private key material is passed on a command line.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$Description = 'AURA Split TR',
    [switch]$UseWindowsStore
)
$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $Path
if ($file.PSIsContainer -or $file.Extension -notin '.exe', '.msi') { throw 'Expected an EXE or MSI.' }
$pin = $env:SIGN_CERT_SHA256
if ($pin -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing or invalid SIGN_CERT_SHA256.' }
$timestamp = $env:SIGN_TIMESTAMP_URL
if ($timestamp -notmatch '^https?://[^\s]+$') { throw 'Missing or invalid SIGN_TIMESTAMP_URL.' }
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object { [version]($_.Directory.Parent.Name) } -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'signtool.exe not found (Windows SDK).' }
if ($UseWindowsStore) {
    $matchesInStore = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {
        $_.HasPrivateKey -and $_.GetCertHashString('SHA256') -eq $pin
    })
    if ($matchesInStore.Count -ne 1) { throw 'No unique matching Windows code signing key.' }
    $cert = $matchesInStore[0]
} else {
    if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
        $env:GITHUB_REPOSITORY -ne 'umut720s/aura-split-tr' -or $env:GITHUB_REF -ne 'refs/heads/main') {
        throw 'PFX signing requires a trusted hosted release run from main.'
    }
    if (-not $env:SIGN_CERT_PFX_BASE64 -or -not $env:SIGN_CERT_PASSWORD) { throw 'Missing signing credentials.' }
    try {
        $bytes = [Convert]::FromBase64String($env:SIGN_CERT_PFX_BASE64)
        $cert = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12(
            $bytes, $env:SIGN_CERT_PASSWORD, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
    } finally {
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        $env:SIGN_CERT_PFX_BASE64 = $null
        $env:SIGN_CERT_PASSWORD = $null
    }
}
$store = $null
$added = $false
try {
    if (-not $cert.HasPrivateKey -or $cert.Subject -eq $cert.Issuer -or
        $cert.GetCertHashString('SHA256') -ne $pin -or $cert.NotBefore -gt (Get-Date) -or
        $cert.NotAfter -le (Get-Date) -or -not $cert.Verify() -or
        $cert.Extensions['2.5.29.37'].EnhancedKeyUsages.Value -notcontains '1.3.6.1.5.5.7.3.3') {
        throw 'Untrusted, ineligible or unexpected code signing certificate.'
    }
    if (-not $UseWindowsStore) {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new('My','CurrentUser')
        $store.Open('ReadWrite')
        if ($store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false).Count -gt 0) {
            throw 'Refusing to overwrite a certificate already present on the runner.'
        }
        $store.Add($cert)
        $added = $true
    }
    # /sha1 selects the existing certificate by its Windows thumbprint.
    # Both the file and the RFC 3161 timestamp use SHA-256.
    & $signtool sign /s My /sha1 $cert.Thumbprint /fd SHA256 /tr $timestamp /td SHA256 /d $Description $file.FullName
    if ($LASTEXITCODE -ne 0) { throw "SignTool signing failed ($LASTEXITCODE)." }
} finally {
    if ($added) { $store.Remove($cert) }
    if ($store) { $store.Dispose() }
    $cert.Dispose()
}
& $signtool verify /pa /all /tw $file.FullName
if ($LASTEXITCODE -ne 0) { throw "SignTool verification failed ($LASTEXITCODE)." }
& "$PSScriptRoot\verify-signature.ps1" -Path $file.FullName -CertificateSHA256 $pin
