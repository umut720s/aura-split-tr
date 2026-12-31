# SPDX-License-Identifier: GPL-3.0-or-later
# Works on a single Windows executable or MSI. Pin the DER certificate,
# independently of the file's hash and the Windows trust result.
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CertificateSHA256
)
$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $Path
$sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or
    -not $sig.TimeStamperCertificate -or -not $sig.SignerCertificate) {
    throw "Invalid, absent or untimestamped Authenticode signature on $($file.Name)."
}
$cert = $sig.SignerCertificate
if ($cert.Subject -eq $cert.Issuer -or $cert.GetCertHashString('SHA256') -ne $CertificateSHA256) {
    throw "Unexpected signing certificate on $($file.Name)."
}
Write-Host "Verified timestamp and expected Authenticode signer for $($file.Name)."
