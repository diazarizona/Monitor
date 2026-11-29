# Contributing / Berkontribusi

Thank you for helping improve Borneo Monitor Proses.
Terima kasih sudah membantu mengembangkan Borneo Monitor Proses.

## English

1. Open an issue first for bigger changes, so we can agree on the direction.
2. Fork the repository and create a branch from `main`, for example `feature/short-name`.
3. Keep the code compatible with **PowerShell 3.0+** and **Windows 7 to 11**. The main script is `Monitor-Proses.ps1`.
4. Put every user-facing text in the bilingual `I18n` table, with both English and Indonesian.
5. Test on Windows, both by running `Jalankan-Monitor.bat` and by building with `Build-Exe.bat`.
6. Do not commit certificates (`.pfx`, `.cer`), built executables (`.exe`), logs, or CSV exports. `.gitignore` already covers them.
7. Update `README.md` when a feature or behavior changes.
8. Open a pull request with a short description of what changed and why, and mention how you tested it.

By contributing, you agree that your contribution is licensed under the MIT License.

## Bahasa Indonesia

1. Untuk perubahan besar, buka *issue* dulu agar arahnya disepakati.
2. Fork repositori, lalu buat branch dari `main`, misalnya `feature/nama-singkat`.
3. Jaga kode tetap kompatibel dengan **PowerShell 3.0+** dan **Windows 7 sampai 11**. Skrip utama adalah `Monitor-Proses.ps1`.
4. Semua teks yang tampil ke pengguna masuk ke tabel `I18n` yang dwibahasa (Inggris dan Indonesia).
5. Uji di Windows, baik dengan menjalankan `Jalankan-Monitor.bat` maupun dengan build lewat `Build-Exe.bat`.
6. Jangan commit sertifikat (`.pfx`, `.cer`), file `.exe` hasil build, log, atau ekspor CSV. `.gitignore` sudah mengaturnya.
7. Perbarui `README.md` jika ada fitur atau perilaku yang berubah.
8. Buat *pull request* dengan deskripsi singkat tentang apa yang berubah dan alasannya, serta cara Anda mengujinya.

Dengan berkontribusi, Anda setuju bahwa kontribusi Anda dilisensikan di bawah MIT License.
