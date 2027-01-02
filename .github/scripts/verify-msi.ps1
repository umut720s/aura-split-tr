# SPDX-License-Identifier: GPL-3.0-or-later
# Inspect with the pinned WiX tool. Never install the package to verify it.
param(
    [Parameter(Mandatory)][string]$Msi,
    [switch]$FinalizeSigned
)
$ErrorActionPreference = 'Stop'
$path = (Get-Item -LiteralPath $Msi).FullName
$dist = Split-Path -Parent $path
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('aura-inspect-' + [guid]::NewGuid().ToString('N')))
try {
    & wix msi decompile -x $temp.FullName -o (Join-Path $temp.FullName 'package.wxs') $path
    if ($LASTEXITCODE -ne 0) { throw "WiX package extraction failed ($LASTEXITCODE)." }
    $payloads = @{
        'File\AuraSplitExe' = 'aurasplit.exe'
        'Binary\AuraCleanupExe' = 'auraclean.exe'
    }
    foreach ($key in $payloads.Keys) {
        $expected = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dist $payloads[$key])
        $actual = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $temp.FullName $key)
        if ($actual.Hash -ne $expected.Hash) { throw "MSI payload mismatch for $key." }
        Write-Host "MSI payload verified: $key"
    }
    $docs = @{
        'File\LicenseTxt' = 'LICENSE'
        'File\NoticeTxt' = 'NOTICE'
        'File\ThirdPartyLicenses' = 'THIRD_PARTY_LICENSES.md'
    }
    foreach ($key in $docs.Keys) {
        $expected = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path "$PSScriptRoot\..\.." $docs[$key])
        $actual = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $temp.FullName $key)
        if ($actual.Hash -ne $expected.Hash) { throw "MSI license or notice mismatch for $key." }
    }
    Write-Host 'MSI license and notice hashes verified.'
    $util = Get-AuthenticodeSignature -LiteralPath (Join-Path $temp.FullName 'Binary\Wix4UtilCA_X64')
    if ($util.Status -ne 'Valid' -or $util.SignatureType -ne 'Authenticode' -or
        -not $util.TimeStamperCertificate -or
        $util.SignerCertificate.GetNameInfo('SimpleName', $false) -ne 'WiX Toolset (.NET Foundation)') {
        throw 'Unexpected or unsigned WiX custom action.'
    }
    Write-Host 'Verified the WiX custom action signature.'
    if ($FinalizeSigned) {
        $app = Join-Path $dist 'aurasplit.exe'
        foreach ($file in @($app, (Join-Path $dist 'auraclean.exe'), $path)) {
            & "$PSScriptRoot\verify-signature.ps1" -Path $file -CertificateSHA256 $env:SIGN_CERT_SHA256
        }
        # build.ps1 -MsiOnly wrote checksums before the MSI was signed.
        # Only after verifying the signed inputs do we replace this list.
        $lines = @($app, $path) | ForEach-Object {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_).Hash.ToLowerInvariant()
            "$hash  $([IO.Path]::GetFileName($_))"
        }
        [IO.File]::WriteAllText((Join-Path $dist 'SHA256SUMS.txt'), (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
    }
} finally {
    $expectedParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    if ($temp.Parent.FullName.TrimEnd('\') -eq $expectedParent -and
        $temp.Name -match '^aura-inspect-[a-f0-9]{32}$' -and -not $temp.LinkType) {
        Remove-Item -LiteralPath $temp.FullName -Recurse -Force
    }
}
