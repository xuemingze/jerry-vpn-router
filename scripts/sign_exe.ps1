param(
    [string]$TargetExe = (Join-Path $PSScriptRoot "..\dist\Jerry分流\Jerry分流.exe"),
    [string]$Subject = "CN=JerryRouter Dev"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $TargetExe)) {
    Write-Error "Target executable not found: $TargetExe"
    exit 1
}

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $Subject } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    Write-Host "Creating self-signed code signing certificate ($Subject)..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -FriendlyName "JerryRouter Local Code Signing" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(5)

    $cerPath = Join-Path $PSScriptRoot "JerryRouterDev.cer"
    Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\CurrentUser\Root" | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\CurrentUser\TrustedPublisher" | Out-Null
}

Write-Host "Signing $TargetExe ..."
$sig = Set-AuthenticodeSignature -FilePath $TargetExe -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
if ($sig.Status -ne "Valid") {
    $sig = Set-AuthenticodeSignature -FilePath $TargetExe -Certificate $cert -HashAlgorithm SHA256
}

$verify = Get-AuthenticodeSignature $TargetExe
Write-Host "Signature Status: $($verify.Status) - $($verify.StatusMessage)"
if ($verify.Status -ne "Valid") {
    exit 1
}
