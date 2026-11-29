# Borneo Monitor Proses

[![Platform](https://img.shields.io/badge/platform-Windows%207--11-0078D6)](#requirements)
[![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE)](#requirements)
[![Version](https://img.shields.io/badge/version-5.x-brightgreen)](#changelog)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A lightweight Windows monitor for processes, network connections, and bandwidth, written in PowerShell and Windows Forms. No installation needed. Run it directly, or build it into a portable `.exe`.

Created by **Nanda Diaz Arizona**.

> 🇮🇩 Versi Bahasa Indonesia ada di bagian bawah dokumen ini. / Bahasa Indonesia version is below.

---

## Table of contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Requirements](#requirements)
- [Installation and running](#installation-and-running)
- [Usage](#usage)
- [Building the .exe](#building-the-exe)
- [Reading the results](#reading-the-results)
- [Security and privacy](#security-and-privacy)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Repository structure](#repository-structure)
- [Contributing](#contributing)
- [License](#license)

---

## Screenshots

Main view: each bubble is one process. Its size follows memory use, and its color shows the risk level.

![Main view](docs/screenshots/utama.png)

Detail tab: name, PID, file path, active connections, total data, and visited sites:

![Process detail](docs/screenshots/detail.png)

Domains accessed by a process (from DNS):

![Accessed sites](docs/screenshots/situs.png)

Suspicious tab: processes with a risk score of 2 or higher, with the reasons:

![Suspicious processes](docs/screenshots/mencurigakan.png)

Route tab, from the *Trace route to server* action:

![Route tab](docs/screenshots/rute.png)

Right-click menu on a process:

![Context menu](docs/screenshots/menu.png)

---

## Features

**Interactive visualization**
- Bubbles can be clicked and dragged. Positions stay until you press *Rearrange*.
- Active processes move to the front, near the INTERNET hub, and stay there while they have traffic. They return to the grid only after 2 minutes without activity. Idle processes stay still.
- The canvas shows up to 20 bubbles. Suspicious processes come first, then WinBox sessions, then the most active processes.
- Zoom with the mouse wheel, or with the `-`, percentage, and `+` buttons in the filter bar.
- Pan the view by dragging an empty area.
- Filters: *All*, *Network*, *Suspicious*, and *Rearrange*.

**Traffic direction**
- Green particles for download, orange particles for upload.
- Active bubbles pulse in neon blue for download and neon orange for upload. Darker colors mean faster traffic. If both directions are busy, the pulse alternates between blue and orange.
- Per-process labels: DOWNLOAD, UPLOAD, BIDIRECTIONAL, or IDLE.
- Requires Administrator rights to read per-connection data.

**Connection colors**
- Cyan for public addresses.
- Purple for local addresses.
- Red for ports often used by backdoors.

**Bottom strip**
- Each dot is a process with no network connection. Amber means a risk score of 2 or higher, and red means 4 or higher. Other dots are normal processes.

**Lists and details**
- Tabs: Process detail, Desktop apps, Connections, Remote IP, Suspicious, All processes, Network info, Route, and Autorun.
- Total TCP download and upload per process, counted since the app started monitoring.
- Domain names per process, taken from the Windows DNS-Client log.
- Double-click a cell to copy its value to the clipboard.

**Risk detection (heuristics)**
- A name that imitates a system process, but runs from an unusual location.
- Running from Temp, Downloads, or Public folders.
- Hidden command-line arguments such as `-enc`, `iex`, `DownloadString`, or `FromBase64`.
- Started by an Office application to run a script.
- Programs outside `Windows` and `Program Files` with no valid digital signature.
- Beacon pattern: repeated connections to the same destination at almost regular intervals.

**Autorun**
- Reads Registry Run keys (HKLM, HKCU, and 32-bit), Startup folders, and non-Microsoft Scheduled Tasks.
- Each entry gets a status: SAFE, CHECK, or HIGH.

**Extra tools**
- *Trace route to server*: runs `Test-NetConnection -TraceRoute` to a public connection of a process.
- *Check hash on VirusTotal*: computes the SHA-256 hash of the program file and opens its VirusTotal page in your browser. The file is not uploaded.
- *Stop this process*: stops a process after confirmation.
- *Export CSV*: saves process and connection data.

---

## Requirements

| Component | Details |
|-----------|---------|
| Operating system | Windows 7 to Windows 11, 32-bit or 64-bit |
| PowerShell | 3.0 or newer |
| Permissions | Administrator, for traffic direction, DNS log, and Autorun |
| Some features | Scheduled Tasks and the DNS-Client log need Windows 8 or newer |
| Building the exe | Internet connection to install the ps2exe module the first time |

Tested on Windows 10 Pro 64-bit.

---

## Installation and running

### Option 1: launcher (recommended)

1. Download this repository and extract it to a folder of your choice, for example `D:\Monitor`.
2. Double-click `Jalankan-Monitor.bat`.
3. If prompted, choose **Yes** on the UAC prompt so the app runs as Administrator.

The launcher hides the PowerShell window and shows only the app window.

### Option 2: PowerShell

Open PowerShell as Administrator, go to the app folder, then run:

```powershell
cd D:\Monitor
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\Monitor-Proses.ps1
```

### If Windows blocks the file

After downloading from the internet, Windows may mark the file as blocked. Open PowerShell in the app folder and run:

```powershell
Unblock-File .\Monitor-Proses.ps1
```

---

## Usage

1. **Select a process**: click a bubble or a table row. Details appear in the *Process detail* tab.
2. **Move a bubble**: drag it. Press *Rearrange* to return to the automatic layout.
3. **Zoom**: scroll the mouse over the visual area, or use the `-`, `+`, and percentage buttons. Click the percentage to return to 100%.
4. **Pan**: drag an empty area of the visual.
5. **Right-click a process**:
   - *Open file location*: opens the program folder in Explorer.
   - *Show details*: opens the detail tab.
   - *Copy details to clipboard*: copies the full details.
   - *Trace route to server*: starts a route trace in the *Route* tab.
   - *Check hash on VirusTotal*: opens the file hash on VirusTotal.
   - *Stop this process*: stops the process after confirmation.
6. **Quick copy**: double-click a table cell. Its text appears in a white box and is selected. Press `Ctrl+C`. Press `Esc` to close the box.
7. **Export**: the *Export* button saves `proses-*.csv` and `koneksi-*.csv` in the app folder.

---

## Building the .exe

1. Run `Build-Exe.bat`. This script will:
   - install the **ps2exe** module if it is missing,
   - build `BorneoMonitorProses.exe` from `Monitor-Proses.ps1`,
   - use `monitor.ico` as the icon if the file exists.
2. If a code signing certificate named `CN=Nanda Diaz Arizona` exists in `Cert:\CurrentUser\My`, the `.exe` is signed automatically. If the timestamp server is unreachable, it signs without a timestamp.
3. The result runs as a portable app, with no installation.
4. The output file is `BorneoMonitorProses.exe`. If signing fails with "being used by another process", close the running app and build again.

To create a self-signed certificate for testing:

```powershell
New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Your Name" -CertStoreLocation Cert:\CurrentUser\My
```

Windows does not trust self-signed certificates by default. For distribution, use a certificate from a Certificate Authority.

The app icon is created by `make_icon.py` (requires Pillow). Run `python make_icon.py` to regenerate `monitor.ico`.

---

## Reading the results

| Color or label | Meaning |
|----------------|---------|
| Red (*HIGH*) | Strong signs: unusual location, suspicious arguments, or a backdoor port |
| Orange (*CHECK*) | Weak signs: no valid digital signature, or a repeated connection pattern |
| Green (*SAFE*) | No suspicious signs found |
| Cyan | Connection to a public address |
| Purple | Connection to a local (private) address |

The risk score is the sum of several rules. The *Suspicious* tab lists processes with a score of 2 or higher, along with the reasons.

**Important:** these results come from heuristics. A flagged process is not necessarily malware, and an unflagged process is not necessarily safe. Check manually before taking action.

---

## Security and privacy

- The app only reads system and network information on the computer where it runs. No data is sent to third-party servers.
- **Check hash on VirusTotal** only opens the SHA-256 hash page in your browser. The file contents are not uploaded.
- Reverse DNS lookups use the system's DNS resolver, so the destination IP addresses can be seen by that resolver.
- Use the app only on devices you own or where you have permission to monitor.
- This repository does not include certificate files (`.pfx`, `.cer`), built executables (`.exe`), logs, or CSV exports. See `.gitignore`.

---

## Limitations

- **UDP** traffic (for example, some games and YouTube over QUIC) is not measured per connection.
- Total data counts TCP connections only, and only from the time the app started monitoring.
- Domain names from DNS do not appear if the result is already cached, or if the browser uses DNS over HTTPS.
- Detection is heuristic and can produce false positives, for example with remote access tools such as AnyDesk or TeamViewer.
- Traceroute depends on router responses, so many hops may show as `*`.

---

## Troubleshooting

**The Process detail tab shows "empty" for accessed sites**
Run the app as Administrator. To test, disable DNS over HTTPS in your browser. Results from the DNS cache will not appear.

**Traffic direction (DL/UL) does not appear**
Make sure the app runs as Administrator. UDP connections are not counted.

**The Autorun or Scheduled Task list is empty**
Scheduled Tasks need Windows 8 or newer. The tab refreshes about once per minute.

**Building the exe fails to install ps2exe**
Make sure the computer is online and PowerShell Gallery is reachable. Run `Install-Module ps2exe -Scope CurrentUser` manually to see the error.

**Build fails with "being used by another process"**
Close `BorneoMonitorProses.exe` (check Task Manager), then run `Build-Exe.bat` again.

**Errors are logged**
Check `monitor-error.log` in the app folder. Every error is recorded there.

**Antivirus blocks the .exe**
This can happen because the file was built from PowerShell. Add the app folder to your antivirus exclusions, or report the false positive to the antivirus vendor.

---

## Repository structure

| File | Description |
|------|-------------|
| `Monitor-Proses.ps1` | Main application |
| `Jalankan-Monitor.bat` | Launcher. Requests Administrator rights and hides the PowerShell window |
| `Build-Exe.bat` | Runs `Build-Exe.ps1`, then waits for a key press |
| `Build-Exe.ps1` | Builds the `.exe` with ps2exe and signs it if a certificate is available |
| `make_icon.py` | Creates `monitor.ico` and an icon preview |
| `monitor.ico` | App icon |
| `docs/screenshots/` | Screenshots used in this README |
| `.gitignore` | Files that are not uploaded |
| `LICENSE` | MIT License |
| `CONTRIBUTING.md` | Guide for contributors |

---

## Contributing

Open an issue to report a bug or suggest a feature. For code changes, open a pull request with a short description of what changed and why. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

---

## Changelog

| Version | Main changes |
|---------|--------------|
| 5.14 | Active bubbles move to the front and hold their place while busy; idle bubbles stay still with names and status; neon pulse colors by traffic direction; suspicious and WinBox processes always shown (up to 20 bubbles); build output is `BorneoMonitorProses.exe` |
| 5.x | Interactive visualization with traffic direction, risk detection, Route tab, Autorun tab, total data, DNS domain names, beacon detection, zoom, and VirusTotal hash lookup |

---

## License

MIT License. See [LICENSE](LICENSE).

---

## Author

**Nanda Diaz Arizona**
Digital forensics practitioner and lecturer at Universitas Bina Sarana Informatika (UBSI), Pontianak Campus.
Website: [arizona.my.id](https://arizona.my.id)

---
---

# Borneo Monitor Proses (Bahasa Indonesia)

Monitor proses, koneksi jaringan, dan bandwidth yang ringan untuk Windows, ditulis dengan PowerShell dan Windows Forms. Tidak perlu instalasi. Jalankan langsung, atau build menjadi file `.exe` portable.

Dibuat oleh **Nanda Diaz Arizona**.

---

## Daftar isi

- [Tampilan](#tampilan)
- [Fitur](#fitur-1)
- [Persyaratan](#persyaratan)
- [Instalasi dan menjalankan](#instalasi-dan-menjalankan-1)
- [Cara penggunaan](#cara-penggunaan)
- [Membuat file .exe](#membuat-file-exe)
- [Cara membaca hasil](#cara-membaca-hasil)
- [Keamanan dan privasi](#keamanan-dan-privasi-1)
- [Keterbatasan](#keterbatasan-1)
- [Pemecahan masalah](#pemecahan-masalah)
- [Struktur repositori](#struktur-repositori-1)
- [Kontribusi](#kontribusi)
- [Lisensi](#lisensi-1)

---

## Tampilan

Tampilan utama: setiap bubble mewakili satu proses. Ukurannya mengikuti pemakaian memori, dan warnanya menunjukkan tingkat risiko.

![Tampilan utama](docs/screenshots/utama.png)

Tab Detail proses, berisi nama, PID, jalur file, koneksi aktif, total data, dan situs yang diakses:

![Detail proses](docs/screenshots/detail.png)

Daftar situs yang diakses proses tersebut lewat DNS:

![Situs yang diakses](docs/screenshots/situs.png)

Tab Mencurigakan, berisi proses dengan skor risiko 2 atau lebih beserta alasannya:

![Mencurigakan](docs/screenshots/mencurigakan.png)

Tab Rute jaringan, hasil dari menu *Lacak rute ke server*:

![Rute jaringan](docs/screenshots/rute.png)

Menu klik kanan proses:

![Menu klik kanan](docs/screenshots/menu.png)

---

## Fitur

**Visual interaktif**
- Bubble bisa diklik dan digeser. Posisinya tetap sampai tombol *Susun ulang* ditekan.
- Proses yang aktif maju ke depan, dekat bola INTERNET, dan tetap di sana selama ada trafik. Proses kembali ke susunan biasa hanya setelah 2 menit tanpa aktivitas. Proses yang idle tetap diam.
- Kanvas menampilkan maksimal 20 bubble. Proses mencurigakan didahulukan, lalu sesi WinBox, lalu proses paling aktif.
- Zoom dengan scroll mouse, atau dengan tombol `-`, persen, dan `+` di bilah filter.
- Geser area pandangan dengan menyeret bagian kosong.
- Filter: *Semua*, *Jaringan*, *Mencurigakan*, dan *Susun ulang*.

**Arah trafik**
- Partikel hijau untuk download dan oranye untuk upload.
- Bubble aktif berdenyut biru neon untuk download dan oranye neon untuk upload. Warna makin gelap berarti trafik makin cepat. Jika kedua arah sama-sama sibuk, denyutnya bergantian biru dan oranye.
- Label per proses: DOWNLOAD, UPLOAD, DUA ARAH, atau IDLE.
- Membutuhkan hak Administrator agar data per koneksi bisa dibaca.

**Warna koneksi**
- Cyan untuk alamat publik.
- Ungu untuk alamat lokal.
- Merah untuk port yang sering dipakai backdoor.

**Strip bawah**
- Setiap titik adalah proses tanpa koneksi jaringan. Oranye berarti skor risiko 2 atau lebih, merah berarti 4 atau lebih. Titik lainnya adalah proses biasa.

**Daftar dan detail**
- Tab Detail proses, Aplikasi desktop, Koneksi, IP remote, Mencurigakan, Semua proses, Info jaringan, Rute jaringan, dan Autorun.
- Total download dan upload TCP per proses, sejak aplikasi mulai memantau.
- Nama situs (domain DNS) per proses dari log DNS-Client Windows.
- Double klik sel untuk menyalin isinya ke clipboard.

**Deteksi risiko (heuristik)**
- Nama meniru proses sistem tapi lokasinya tidak wajar.
- Berjalan dari folder Temp, Downloads, atau Public.
- Argumen perintah tersembunyi, misalnya `-enc`, `iex`, `DownloadString`, atau `FromBase64`.
- Dijalankan dari aplikasi Office untuk menjalankan script.
- Program di luar `Windows` dan `Program Files` yang tidak punya tanda tangan digital valid.
- Pola beacon: koneksi berulang ke tujuan yang sama dengan jeda hampir tetap.

**Autorun**
- Membaca Registry Run (HKLM, HKCU, dan 32-bit), folder Startup, dan Scheduled Task non-Microsoft.
- Setiap entri diberi status AMAN, PERLU DICEK, atau TINGGI.

**Alat tambahan**
- *Lacak rute ke server*: menjalankan `Test-NetConnection -TraceRoute` ke koneksi publik sebuah proses.
- *Cek hash di VirusTotal*: menghitung SHA-256 file program dan membuka halaman VirusTotal-nya di browser. File tidak diunggah.
- *Hentikan proses ini*: menghentikan proses setelah konfirmasi.
- *Ekspor CSV*: menyimpan data proses dan koneksi.

---

## Persyaratan

| Komponen | Keterangan |
|----------|------------|
| Sistem operasi | Windows 7 sampai Windows 11, 32-bit atau 64-bit |
| PowerShell | 3.0 atau lebih baru |
| Hak akses | Administrator, untuk arah trafik, log DNS, dan Autorun |
| Fitur tertentu | Scheduled Task dan log DNS-Client membutuhkan Windows 8 atau lebih baru |
| Build exe | Koneksi internet untuk memasang modul ps2exe pertama kali |

Diuji di Windows 10 Pro 64-bit.

---

## Instalasi dan menjalankan

### Cara 1: lewat launcher (disarankan)

1. Unduh repositori ini, lalu ekstrak ke folder yang Anda pilih, misalnya `D:\Monitor`.
2. Klik dua kali `Jalankan-Monitor.bat`.
3. Jika diminta, pilih **Yes** pada prompt UAC agar aplikasi berjalan sebagai Administrator.

Launcher ini menyembunyikan jendela PowerShell dan hanya menampilkan jendela aplikasi.

### Cara 2: lewat PowerShell

Buka PowerShell sebagai Administrator, masuk ke folder aplikasi, lalu jalankan:

```powershell
cd D:\Monitor
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\Monitor-Proses.ps1
```

### Jika file diblokir Windows

Setelah diunduh dari internet, Windows bisa menandai file sebagai diblokir. Buka PowerShell di folder aplikasi, lalu jalankan:

```powershell
Unblock-File .\Monitor-Proses.ps1
```

---

## Cara penggunaan

1. **Memilih proses**: klik bubble atau baris di tabel. Detailnya tampil di tab *Detail proses*.
2. **Memindahkan bubble**: seret bubble. Tekan *Susun ulang* untuk kembali ke tata letak otomatis.
3. **Zoom**: scroll mouse di area visual, atau gunakan tombol `-`, `+`, dan persen di bilah filter. Klik persen untuk kembali ke 100%.
4. **Menggeser pandangan**: seret area kosong di visual.
5. **Menu klik kanan proses**:
   - *Buka lokasi file*: membuka folder program di Explorer.
   - *Tampilkan detail*: membuka tab detail.
   - *Salin detail ke clipboard*: menyalin detail lengkap.
   - *Lacak rute ke server*: memulai pelacakan rute di tab *Rute jaringan*.
   - *Cek hash di VirusTotal*: membuka hash file di VirusTotal.
   - *Hentikan proses ini*: menghentikan proses setelah konfirmasi.
6. **Menyalin cepat**: double klik sel di tabel. Teksnya muncul di kotak putih dan langsung terpilih. Tekan `Ctrl+C`, lalu `Esc` untuk menutup kotak.
7. **Ekspor**: tombol *Ekspor* menyimpan `proses-*.csv` dan `koneksi-*.csv` di folder aplikasi.

---

## Membuat file .exe

1. Jalankan `Build-Exe.bat`. Skrip ini akan:
   - memasang modul **ps2exe** jika belum ada,
   - membuat `BorneoMonitorProses.exe` dari `Monitor-Proses.ps1`,
   - memakai `monitor.ico` sebagai ikon jika file itu ada.
2. Jika ada sertifikat code signing bernama `CN=Nanda Diaz Arizona` di `Cert:\CurrentUser\My`, file `.exe` akan ditandatangani otomatis. Jika server timestamp tidak bisa dihubungi, file ditandatangani tanpa timestamp.
3. Hasilnya bisa dijalankan langsung sebagai portable, tanpa instalasi.
4. File hasil build bernama `BorneoMonitorProses.exe`. Jika penandatanganan gagal dengan pesan "being used by another process", tutup aplikasi yang sedang berjalan lalu build ulang.

Membuat sertifikat sendiri untuk uji coba:

```powershell
New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Nama Anda" -CertStoreLocation Cert:\CurrentUser\My
```

Windows tidak mempercayai sertifikat self-signed secara default. Untuk distribusi, gunakan sertifikat dari Certificate Authority.

Ikon aplikasi dibuat oleh `make_icon.py` (memakai Pillow). Jalankan `python make_icon.py` jika ingin membuat ulang `monitor.ico`.

---

## Cara membaca hasil

| Warna atau label | Arti |
|------------------|------|
| Merah (*TINGGI*) | Tanda kuat: lokasi tidak wajar, argumen mencurigakan, atau port backdoor |
| Oranye (*PERLU DICEK*) | Tanda lemah: tanpa tanda tangan digital, atau pola koneksi berulang |
| Hijau (*AMAN*) | Tidak ditemukan tanda mencurigakan |
| Cyan | Koneksi ke alamat publik |
| Ungu | Koneksi ke alamat lokal (jaringan privat) |

Skor risiko adalah jumlah dari beberapa aturan. Tab *Mencurigakan* menampilkan proses dengan skor 2 atau lebih, beserta alasannya.

**Penting**: hasil ini berasal dari heuristik. Proses yang ditandai belum tentu malware, dan proses yang tidak ditandai belum tentu aman. Periksa manual sebelum mengambil tindakan.

---

## Keamanan dan privasi

- Aplikasi hanya membaca informasi sistem dan jaringan di komputer tempat ia dijalankan. Tidak ada data yang dikirim ke server pihak ketiga.
- **Cek hash di VirusTotal** hanya membuka halaman hash SHA-256 di browser. Isi file tidak diunggah.
- Pencarian nama host (reverse DNS) memakai resolver DNS sistem, sehingga alamat IP tujuan bisa terlihat oleh resolver tersebut.
- Gunakan aplikasi ini hanya di perangkat yang Anda miliki, atau yang Anda punya izin untuk memantaunya.
- Repositori ini tidak menyertakan file sertifikat (`.pfx`, `.cer`), file `.exe` hasil build, log, atau hasil ekspor CSV. Lihat `.gitignore`.

---

## Keterbatasan

- Trafik **UDP** (misalnya sebagian game dan YouTube lewat QUIC) belum dihitung bandwidth-nya per koneksi.
- Total data hanya menghitung koneksi TCP, dan hanya sejak aplikasi mulai memantau.
- Nama situs dari DNS tidak muncul jika hasilnya sudah ada di cache, atau jika browser memakai DNS over HTTPS.
- Deteksi berbasis heuristik dan bisa menghasilkan false positive, misalnya untuk aplikasi akses jarak jauh seperti AnyDesk atau TeamViewer.
- Traceroute bergantung pada respons router, sehingga banyak hop bisa tampil sebagai `*`.

---

## Pemecahan masalah

**Tab Detail proses menampilkan "kosong" untuk situs yang diakses**
Jalankan aplikasi sebagai Administrator. Untuk mengetes, matikan DNS over HTTPS di browser. Hasil dari cache DNS tidak akan muncul.

**Arah trafik (DL/UL) tidak muncul**
Pastikan aplikasi dijalankan sebagai Administrator. Koneksi UDP tidak dihitung.

**Tab Autorun atau Scheduled Task kosong**
Scheduled Task membutuhkan Windows 8 atau lebih baru. Tab ini diperbarui sekitar setiap 1 menit.

**Build exe gagal memasang ps2exe**
Pastikan komputer terhubung ke internet dan PowerShell Gallery bisa diakses. Jalankan `Install-Module ps2exe -Scope CurrentUser` secara manual untuk melihat errornya.

**Build gagal dengan "being used by another process"**
Tutup `BorneoMonitorProses.exe` (cek di Task Manager), lalu jalankan `Build-Exe.bat` lagi.

**Ada error yang tercatat**
Lihat file `monitor-error.log` di folder aplikasi. Setiap error dicatat di sana.

**Antivirus memblokir file .exe**
Ini bisa terjadi karena file dibuat dari PowerShell. Tambahkan folder aplikasi ke pengecualian antivirus, atau laporkan false positive ke vendor antivirus.

---

## Struktur repositori

| File | Keterangan |
|------|------------|
| `Monitor-Proses.ps1` | Aplikasi utama |
| `Jalankan-Monitor.bat` | Launcher. Meminta hak Administrator dan menyembunyikan jendela PowerShell |
| `Build-Exe.bat` | Menjalankan `Build-Exe.ps1`, lalu menunggu tombol apa pun |
| `Build-Exe.ps1` | Membuat `.exe` dengan ps2exe dan menandatanganinya jika sertifikat tersedia |
| `make_icon.py` | Membuat `monitor.ico` dan pratinjau ikon |
| `monitor.ico` | Ikon aplikasi |
| `docs/screenshots/` | Screenshot yang dipakai di README ini |
| `.gitignore` | Daftar file yang tidak ikut diunggah |
| `LICENSE` | Lisensi MIT |
| `CONTRIBUTING.md` | Panduan untuk kontributor |

---

## Kontribusi

Buka *issue* untuk melaporkan bug atau mengusulkan fitur. Untuk perubahan kode, buat *pull request* dengan deskripsi singkat tentang apa yang berubah dan alasannya. Lihat [CONTRIBUTING.md](CONTRIBUTING.md) untuk detailnya.

---

## Riwayat versi

| Versi | Perubahan utama |
|-------|-----------------|
| 5.14 | Bubble aktif maju ke depan dan bertahan selama ada trafik; bubble idle diam dengan nama dan status; warna denyut neon sesuai arah trafik; proses mencurigakan dan sesi WinBox selalu tampil (maksimal 20 bubble); file build bernama `BorneoMonitorProses.exe` |
| 5.x | Visual interaktif dengan arah trafik, deteksi risiko, tab Rute jaringan, tab Autorun, total data, nama situs DNS, deteksi beacon, zoom, dan pencarian hash VirusTotal |

---

## Lisensi

MIT License. Lihat [LICENSE](LICENSE).

---

## Penulis

**Nanda Diaz Arizona**
Praktisi digital forensik dan dosen di Universitas Bina Sarana Informatika (UBSI) Kampus Pontianak.
Website: [arizona.my.id](https://arizona.my.id)
