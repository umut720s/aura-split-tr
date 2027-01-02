# SPDX-License-Identifier: GPL-3.0-or-later
# Negative controls only. This script never signs, installs or starts a file.
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
$scripts = Join-Path $PSScriptRoot '..\..\.github\scripts'
foreach ($name in 'sign.ps1','verify-msi.ps1','verify-signature.ps1') {
    $errors = $null
    $tokens = $null
    [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $scripts $name), [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors) { throw $errors[0] }
}
& "$scripts\verify-msi.ps1" -Msi $Msi
$dist = Split-Path -Parent (Get-Item -LiteralPath $Msi).FullName
foreach ($path in @($Msi, (Join-Path $dist 'aurasplit.exe'), (Join-Path $dist 'auraclean.exe'))) {
    if ((Get-AuthenticodeSignature -LiteralPath $path).Status -ne 'NotSigned') {
        throw "CI expects an unsigned test artifact: $path"
    }
    try {
        & "$scripts\verify-signature.ps1" -Path $path -CertificateSHA256 ('0' * 64)
        throw "Unsigned input accepted: $path"
    } catch {
        if ($_.Exception.Message -notlike 'Invalid, absent or untimestamped*') { throw }
    }
}
Write-Host 'Signature verifier rejected all three unsigned test inputs.'
