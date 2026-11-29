# Borneo Monitor Proses

Monitor proses, koneksi jaringan, dan bandwidth untuk Windows 7 sampai Windows 11 (32-bit dan 64-bit), ditulis dengan PowerShell dan Windows Forms. Aplikasi ini ringan, tidak perlu instalasi, dan bisa dijalankan langsung atau dibuild menjadi file `.exe` portable.

Dibuat oleh **Nanda Diaz Arizona**.

## Fitur

- **Visual interaktif**: setiap proses tampil sebagai bubble yang bisa diklik, digeser, di-zoom, dan digeser area pandangnya.
- **Arah trafik**: partikel hijau untuk download, oranye untuk upload, dan label DOWNLOAD, UPLOAD, atau DUA ARAH per proses (membutuhkan hak Administrator).
- **Warna koneksi**: cyan untuk publik, ungu untuk lokal, dan merah untuk port yang sering dipakai backdoor.
- **Daftar proses**: detail proses, aplikasi desktop, koneksi, IP remote dengan nama host (reverse DNS), dan info jaringan.
- **Total data**: total download dan upload TCP per proses sejak aplikasi mulai memantau.
- **Situs yang diakses**: nama domain DNS per proses dari log DNS-Client Windows (membutuhkan hak Administrator).
- **Skor risiko**: menandai proses yang menyamar sebagai proses sistem, berjalan dari folder Temp atau Downloads, memakai argumen perintah tersembunyi, dijalankan dari aplikasi Office, atau tanpa tanda tangan digital.
- **Deteksi beacon**: menandai koneksi berulang ke tujuan yang sama dengan jeda hampir tetap.
- **Autorun**: daftar program yang berjalan otomatis dari Registry Run, folder Startup, dan Scheduled Task non-Microsoft.
- **Lacak rute**: klik kanan proses, lalu pilih *Lacak rute ke server* untuk melihat hop jaringan.
- **Cek VirusTotal**: klik kanan proses untuk membuka hash SHA-256 file di VirusTotal. File tidak diunggah.
- **Ekspor CSV**: data proses dan koneksi bisa disimpan sebagai CSV.
- **Salin cepat**: double klik sel di tabel untuk menyalin isinya.

## Cara menjalankan

1. Pastikan Windows 7 sampai 11 dan PowerShell tersedia (Windows 8 atau lebih baru untuk Scheduled Task dan log DNS).
2. Jalankan `Jalankan-Monitor.bat`. Launcher ini meminta hak Administrator dan menyembunyikan jendela PowerShell.

Atau jalankan langsung dengan PowerShell sebagai Administrator:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\Monitor-Proses.ps1
```

## Membuat file .exe

1. Jalankan `Build-Exe.bat`. Skrip ini memasang modul **ps2exe** jika belum ada, lalu membuat `BorneoMonitorProses.exe`.
2. Jika ada sertifikat code signing dengan nama `CN=Nanda Diaz Arizona` di `Cert:\CurrentUser\My`, file `.exe` akan ditandatangani otomatis.
3. Ikon aplikasi diambil dari `monitor.ico`. Ikon dibuat oleh `make_icon.py` (memakai Pillow).

## Catatan keamanan

- Aplikasi memakai heuristik, bukan database virus. Proses yang ditandai belum tentu malware, dan sebaliknya.
- Hasil di tab Autorun dan skor risiko perlu dicek manual.
- Aplikasi ini membaca informasi sistem dan koneksi jaringan. Gunakan hanya di perangkat yang Anda miliki atau yang Anda berwenang untuk memantaunya.
- Sertifikat dan file `.exe` hasil build tidak disertakan di repositori ini.

## Keterbatasan

- Trafik **UDP** (misalnya sebagian game dan YouTube lewat QUIC) belum dihitung bandwidth-nya per koneksi.
- Nama situs dari DNS tidak muncul jika hasilnya dari cache DNS atau browser memakai DNS over HTTPS.
- Beberapa fitur butuh hak Administrator.

## Struktur file

| File | Keterangan |
|------|------------|
| `Monitor-Proses.ps1` | Aplikasi utama |
| `Jalankan-Monitor.bat` | Launcher, meminta hak Administrator |
| `Build-Exe.bat` dan `Build-Exe.ps1` | Membuat file `.exe` dengan ps2exe |
| `make_icon.py` | Membuat `monitor.ico` dan pratinjau ikon |
| `monitor.ico`, `monitor-preview.png` | Ikon aplikasi |

## Lisensi

Belum ditentukan.
