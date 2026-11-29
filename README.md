# Borneo Monitor Proses

[![Platform](https://img.shields.io/badge/platform-Windows%207--11-0078D6)](#persyaratan)
[![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE)](#persyaratan)
[![Version](https://img.shields.io/badge/version-5.x-brightgreen)](#riwayat-versi)

Monitor proses, koneksi jaringan, dan bandwidth untuk Windows, ditulis dengan PowerShell dan Windows Forms. Aplikasi ini ringan, tidak perlu instalasi, dan bisa dibuild menjadi file `.exe` portable.

Dibuat oleh **Nanda Diaz Arizona**.

---

## Daftar isi

- [Tampilan](#tampilan)
- [Fitur](#fitur)
- [Persyaratan](#persyaratan)
- [Instalasi dan menjalankan](#instalasi-dan-menjalankan)
- [Cara penggunaan](#cara-penggunaan)
- [Membuat file .exe](#membuat-file-exe)
- [Cara membaca hasil](#cara-membaca-hasil)
- [Keamanan dan privasi](#keamanan-dan-privasi)
- [Keterbatasan](#keterbatasan)
- [Pemecahan masalah](#pemecahan-masalah)
- [Struktur repositori](#struktur-repositori)
- [Kontribusi](#kontribusi)
- [Lisensi](#lisensi)

---

## Tampilan

Tampilan utama: setiap bubble mewakili satu proses. Ukurannya mengikuti pemakaian memori, dan warnanya menunjukkan tingkat risiko.

![Tampilan utama](docs/screenshots/utama.png)

Tab Detail proses, berisi nama, PID, jalur file, koneksi aktif, total data, dan situs yang diakses:

![Detail proses](docs/screenshots/detail.png)

Bagian bawah tab Detail proses, berisi nama situs yang diakses proses tersebut lewat DNS:

![Situs yang diakses](docs/screenshots/situs.png)

Tab Mencurigakan, berisi proses dengan skor risiko 2 atau lebih beserta alasannya:

![Mencurigakan](docs/screenshots/mencurigakan.png)

Tab Autorun, berisi program yang berjalan otomatis saat Windows menyala:

![Autorun](docs/screenshots/autorun.png)

Tab Rute jaringan, hasil dari menu *Lacak rute ke server*:

![Rute jaringan](docs/screenshots/rute.png)

Menu klik kanan proses:

![Menu klik kanan](docs/screenshots/menu.png)

---

## Fitur

**Visual interaktif**
- Bubble bisa diklik, digeser, dan dipindahkan. Posisi yang sudah diatur tetap dipakai sampai tombol *Susun ulang* ditekan.
- Zoom dengan scroll mouse, atau dengan tombol `-`, persen, dan `+` di bilah filter.
- Geser area pandangan dengan menyeret bagian kosong.
- Filter *Semua*, *Jaringan*, *Mencurigakan*, dan *Susun ulang*.

**Arah trafik**
- Partikel hijau untuk download dan oranye untuk upload.
- Label per proses: DOWNLOAD, UPLOAD, DUA ARAH, atau IDLE.
- Membutuhkan hak Administrator agar data per koneksi bisa dibaca.

**Warna koneksi**
- Cyan untuk alamat publik.
- Ungu untuk alamat lokal.
- Merah untuk port yang sering dipakai backdoor.

**Daftar dan detail**
- Tab Detail proses, Aplikasi desktop, Koneksi, IP remote, Mencurigakan, Semua proses, Info jaringan, Rute jaringan, dan Autorun.
- Total download dan upload TCP per proses sejak aplikasi mulai memantau.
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
- Status AMAN, PERLU DICEK, atau TINGGI untuk setiap entri.

**Alat tambahan**
- *Lacak rute ke server*: menjalankan `Test-NetConnection -TraceRoute` ke koneksi publik sebuah proses.
- *Cek hash di VirusTotal*: menghitung SHA-256 file program dan membuka halaman VirusTotal-nya di browser. File tidak diunggah.
- *Hentikan proses ini*: menghentikan proses dengan konfirmasi.
- *Ekspor CSV*: menyimpan data proses dan koneksi.

---

## Persyaratan

| Komponen | Keterangan |
|----------|------------|
| Sistem operasi | Windows 7 sampai Windows 11, 32-bit atau 64-bit |
| PowerShell | 3.0 atau lebih baru |
| Hak akses | Administrator, untuk data arah trafik, log DNS, dan Autorun |
| Fitur tertentu | Scheduled Task dan log DNS-Client membutuhkan Windows 8 atau lebih baru |
| Build exe | Koneksi internet untuk memasang modul ps2exe pertama kali |

Diuji di Windows 10 Pro 64-bit.

---

## Instalasi dan menjalankan

### Cara 1: lewat launcher (disarankan)

1. Unduh repositori ini, lalu ekstrak ke folder yang kamu pilih, misalnya `D:\Monitor`.
2. Klik dua kali `Jalankan-Monitor.bat`.
3. Jika diminta, pilih **Yes** pada prompt UAC agar aplikasi berjalan sebagai Administrator.

Launcher ini menyembunyikan jendela PowerShell dan hanya menampilkan jendela aplikasi.

### Cara 2: lewat PowerShell

Buka PowerShell sebagai Administrator, lalu masuk ke folder aplikasi:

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

1. **Memilih proses**: klik bubble, atau baris di tabel. Detailnya tampil di tab *Detail proses*.
2. **Memindahkan bubble**: seret bubble. Tekan *Susun ulang* untuk mengembalikan posisi otomatis.
3. **Zoom**: scroll mouse di area visual, atau gunakan tombol `-`, `+`, dan persen di bilah atas. Klik persen untuk kembali ke 100%.
4. **Menggeser pandangan**: seret area kosong di visual.
5. **Menu klik kanan proses**:
   - *Buka lokasi file*: membuka folder program di Explorer.
   - *Tampilkan detail*: membuka tab detail.
   - *Salin detail ke clipboard*: menyalin detail lengkap.
   - *Lacak rute ke server*: memulai pelacakan rute di tab *Rute jaringan*.
   - *Cek hash di VirusTotal*: membuka halaman hash file di VirusTotal.
   - *Hentikan proses ini*: menghentikan proses setelah konfirmasi.
6. **Menyalin cepat**: double klik sel di tabel. Teks sel akan tampil di kotak putih dan langsung terpilih, lalu tekan `Ctrl+C`. Tekan `Esc` untuk menutup kotak.
7. **Ekspor**: tombol *Export* menyimpan `proses-*.csv` dan `koneksi-*.csv` di folder aplikasi.

---

## Membuat file .exe

1. Jalankan `Build-Exe.bat`. Skrip ini akan:
   - memasang modul **ps2exe** jika belum ada,
   - membuat `BorneoMonitorProses.exe` dari `Monitor-Proses.ps1`,
   - memakai `monitor.ico` sebagai ikon jika file itu ada.
2. Jika ada sertifikat code signing bernama `CN=Nanda Diaz Arizona` di `Cert:\CurrentUser\My`, file `.exe` akan ditandatangani otomatis.
3. Hasilnya bisa dijalankan langsung sebagai portable tanpa instalasi.

Membuat sertifikat sendiri untuk uji coba:

```powershell
New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Nama Anda" -CertStoreLocation Cert:\CurrentUser\My
```

Sertifikat self-signed tidak dipercaya oleh Windows secara default. Untuk distribusi, gunakan sertifikat dari Certificate Authority.

Ikon aplikasi dibuat oleh `make_icon.py` (memakai Pillow). Jalankan `python make_icon.py` jika ingin membuat ulang `monitor.ico`.

---

## Cara membaca hasil

| Warna atau label | Arti |
|------------------|------|
| Merah (*TINGGI*) | Ada tanda kuat: lokasi tidak wajar, argumen mencurigakan, atau port backdoor |
| Oranye (*PERLU DICEK*) | Ada tanda lemah, misalnya tanpa tanda tangan digital atau pola koneksi berulang |
| Hijau (*AMAN*) | Tidak ditemukan tanda mencurigakan |
| Cyan | Koneksi ke alamat publik |
| Ungu | Koneksi ke alamat lokal (jaringan privat) |

Skor risiko adalah jumlah dari beberapa aturan. Tab *Mencurigakan* menampilkan proses dengan skor 2 atau lebih, beserta alasannya.

**Penting**: hasil ini adalah heuristik. Proses yang ditandai belum tentu malware, dan proses yang tidak ditandai belum tentu aman. Periksa manual sebelum mengambil tindakan.

---

## Keamanan dan privasi

- Aplikasi ini hanya membaca informasi sistem dan koneksi jaringan di komputer tempat ia dijalankan. Tidak ada data yang dikirim ke server pihak ketiga.
- **Cek hash di VirusTotal** hanya membuka halaman hash SHA-256 di browser. Isi file tidak diunggah.
- Pengecekan nama host (reverse DNS) memakai resolver DNS sistem, sehingga alamat IP tujuan koneksi bisa terlihat oleh DNS tersebut.
- Gunakan aplikasi ini hanya di perangkat yang kamu miliki atau yang kamu punya izin untuk memantaunya.
- Repositori ini tidak menyertakan file sertifikat (`.pfx`, `.cer`), file hasil build (`.exe`), log, atau hasil ekspor CSV. Lihat `.gitignore`.

---

## Keterbatasan

- Trafik **UDP** (misalnya sebagian game dan YouTube lewat QUIC) belum dihitung bandwidth-nya per koneksi.
- Total data hanya menghitung koneksi TCP, dan hanya sejak aplikasi mulai memantau.
- Nama situs dari DNS tidak muncul jika hasilnya sudah ada di cache DNS, atau jika browser memakai DNS over HTTPS.
- Deteksi berbasis heuristik dan dapat menghasilkan false positive, misalnya untuk aplikasi akses jarak jauh seperti AnyDesk atau TeamViewer.
- Traceroute bergantung pada respons router, sehingga banyak hop bisa tampil sebagai `*`.

---

## Pemecahan masalah

**Tab Detail proses menampilkan "kosong" untuk situs yang diakses**
Jalankan aplikasi sebagai Administrator. Matikan DNS over HTTPS di browser untuk mengetes. Hasil dari cache DNS tidak akan muncul.

**Arah trafik (DL/UL) tidak muncul**
Pastikan aplikasi dijalankan sebagai Administrator. Koneksi UDP tidak dihitung.

**Tab Autorun atau Scheduled Task kosong**
Scheduled Task membutuhkan Windows 8 atau lebih baru. Tab ini diperbarui sekitar setiap 1 menit.

**Build exe gagal memasang ps2exe**
Pastikan komputer terhubung ke internet dan PowerShell Gallery bisa diakses. Jalankan `Install-Module ps2exe -Scope CurrentUser` secara manual untuk melihat errornya.

**Error tertulis di log**
Lihat file `monitor-error.log` di folder aplikasi. Setiap error dicatat di sana.

**Antivirus memblokir file .exe**
Ini bisa terjadi karena file dibuat dari PowerShell. Tambahkan folder aplikasi ke pengecualian antivirus, atau laporkan false positive ke vendor antivirus.

---

## Struktur repositori

| File | Keterangan |
|------|------------|
| `Monitor-Proses.ps1` | Aplikasi utama |
| `Jalankan-Monitor.bat` | Launcher, meminta hak Administrator dan menyembunyikan jendela PowerShell |
| `Build-Exe.bat` | Menjalankan `Build-Exe.ps1` lalu menunggu tombol apa pun |
| `Build-Exe.ps1` | Membuat file `.exe` dengan ps2exe dan menandatanganinya jika sertifikat tersedia |
| `make_icon.py` | Membuat `monitor.ico` dan pratinjau ikon |
| `monitor.ico` | Ikon aplikasi |
| `docs/screenshots/` | Tangkapan layar untuk README |
| `.gitignore` | Daftar file yang tidak ikut diunggah |

---

## Kontribusi

Silakan buka *issue* untuk melaporkan bug atau mengusulkan fitur. Untuk perubahan kode, buat *pull request* dengan deskripsi singkat tentang apa yang diubah dan alasannya.

---

## Riwayat versi

| Versi | Perubahan utama |
|-------|-----------------|
| 5.x | Visual interaktif dengan arah trafik, deteksi risiko, tab Rute jaringan, tab Autorun, total data, nama situs DNS, deteksi beacon, zoom, dan pencarian hash VirusTotal |

---

## Lisensi

Belum ditentukan. Tambahkan file `LICENSE` jika ingin menetapkan lisensi.

---

## Penulis

**Nanda Diaz Arizona**
Digital forensics practitioner dan dosen Universitas Bina Sarana Informatika (UBSI) Kampus Pontianak.
Website: [arizona.my.id](https://arizona.my.id)
