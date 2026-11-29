# Build-Exe.ps1
# Mengompilasi Monitor-Proses.ps1 menjadi BorneoMonitorProses.exe lalu menandatanganinya.
# Jalankan lewat Build-Exe.bat (klik dua kali).

$ErrorActionPreference = 'Stop'
$dir     = $PSScriptRoot
$src     = Join-Path $dir 'Monitor-Proses.ps1'
$exe     = Join-Path $dir 'BorneoMonitorProses.exe'
$ico     = Join-Path $dir 'monitor.ico'
$subject = 'CN=Nanda Diaz Arizona'
$version = '5.14.0.0'
$tsUrl   = 'http://timestamp.digicert.com'

Write-Host '== 1. Menyiapkan modul ps2exe ==' -ForegroundColor Cyan
if (-not (Get-Command Invoke-ps2exe -ErrorAction SilentlyContinue)) {
    Write-Host 'Modul ps2exe belum terpasang, memasang sekarang...'
    Install-Module ps2exe -Scope CurrentUser -Force
    Import-Module ps2exe -Force
}

Write-Host '== 2. Kompilasi ==' -ForegroundColor Cyan
$opt = @{
    inputFile    = $src
    outputFile   = $exe
    requireAdmin = $true
    noConsole    = $true
    STA          = $true
    title        = 'Borneo Monitor Proses'
    product      = 'Borneo Monitor Proses'
    description  = 'Monitor proses, koneksi, dan bandwidth'
    company      = 'Nanda Diaz Arizona'
    copyright    = '(c) 2026 Nanda Diaz Arizona'
    version      = $version
}
if (Test-Path $ico) { $opt.iconFile = $ico } else { Write-Warning 'monitor.ico tidak ditemukan, exe dibuat tanpa ikon.' }
Invoke-ps2exe @opt
if (-not (Test-Path $exe)) { throw 'Kompilasi gagal: exe tidak terbentuk.' }
Write-Host ('Exe dibuat: ' + $exe)

Write-Host '== 3. Tanda tangan ==' -ForegroundColor Cyan
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $subject } | Select-Object -First 1
if (-not $cert) { throw ('Sertifikat ' + $subject + ' tidak ditemukan di Cert:\CurrentUser\My.') }
if (-not $cert.HasPrivateKey) {
    throw 'Sertifikat ditemukan tetapi tidak punya private key. Gunakan sertifikat yang dibuat di komputer ini, atau impor file .pfx yang lengkap.'
}
$codeSign = @($cert.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.3' })
if ($codeSign.Count -eq 0) { throw 'Sertifikat tidak memiliki EKU Code Signing, tanda tangan tidak bisa dibuat.' }

$res = Set-AuthenticodeSignature $exe -Certificate $cert -TimestampServer $tsUrl
$sig = Get-AuthenticodeSignature $exe
if (-not $sig.SignerCertificate) {
    Write-Warning ('Penandatanganan dengan timestamp gagal: ' + $res.StatusMessage + '. Mencoba tanpa timestamp.')
    $res = Set-AuthenticodeSignature $exe -Certificate $cert
    $sig = Get-AuthenticodeSignature $exe
}
if (-not $sig.SignerCertificate) { throw ('Penandatanganan gagal: ' + $res.StatusMessage) }

Write-Host '== 4. Hasil ==' -ForegroundColor Cyan
Write-Host ('Status    : ' + $sig.Status)
Write-Host ('Penerbit  : ' + $sig.SignerCertificate.Subject)
if ($sig.Status -eq 'Valid') {
    Write-Host 'Selesai. Exe siap dipakai.' -ForegroundColor Green
} else {
    Write-Warning ('Exe sudah ditandatangani, tetapi statusnya belum Valid: ' + $sig.StatusMessage)
    Write-Host 'Untuk sertifikat buatan sendiri, pasang file .cer ke "Trusted Root Certification Authorities" dan "Trusted Publishers" di komputer ini.'
}
