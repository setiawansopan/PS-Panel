# Rencana ke depan (ROADMAP)

Catatan ide yang sudah dibahas tetapi **belum dikerjakan**. Tidak ada yang di sini berlaku sampai diputuskan untuk dibangun.

## 1. Tipe situs "Aplikasi binary" (Laravel for Go / Laravel for Rust)

**Status:** ditunda sampai versi stabil (1.0) muncul dan ada aplikasi nyata yang akan dipasang. Keduanya masih beta; API dan konfigurasi bisa berubah sebelum 1.0.

**Dasar:** halaman Installation, Development, dan Deployment dari dokumentasi Laravel for Go (`laravel.com/go`) dan Deployment/Installation Laravel for Rust. Baca ulang halaman Deployment versi terbaru sebelum mulai, karena perintah dan variabel bisa sudah berubah.

### Rancangan

Satu tipe situs generik **"Aplikasi binary"** dengan preset Go dan Rust, bukan fitur khusus satu framework.

- **Proses:** binary berjalan sebagai unit systemd (user khusus, `WorkingDirectory` = folder aplikasi), Caddy meneruskan lewat `reverse_proxy 127.0.0.1:<port>`. Panel memberi port unik per situs lewat `SERVER_HOST`/`SERVER_PORT`.
- **Isi server:** binary + `public/` + `storage/` (+ `bootstrap/ssr/` bila SSR). Rust juga butuh `resources/views/`; di Go views sudah tertanam di binary. Alternatif: atur `APP_BASE_PATH`.
- **`.env` minimum:** `APP_ENV=production`, `APP_DEBUG=false`, `APP_KEY` (`./app key:generate --show`), `APP_URL`, `DATABASE_URL`. Nilai dari environment systemd menimpa `.env`. Opsional: `SERVER_SHUTDOWN_TIMEOUT` (default 20 dtk; `TimeoutStopSec` systemd harus lebih besar), `SERVER_MAX_CONNECTIONS` (default 8192).
- **Struktur rilis:** `releases/<waktu>` + symlink `current`; `storage/` dan `.env` dipakai bersama antar rilis. Rollback = kembalikan symlink dan restart.
- **Alur deploy aman** (pola sama dengan upgrade FrankenPHP): binary baru dijalankan di port sementara → cek `/up` → `./app migrate --force` (sebelum melayani request; Go memakai kunci DB, aman jika terjalankan dua kali) → tukar symlink → restart server dan worker → cek `/up` lagi → rollback otomatis bila gagal.
- **Queue worker:** unit `./app queue:work`. Go punya `./app queue:restart` (worker selesaikan job lalu keluar, systemd menjalankan ulang dengan binary baru). Rust: restart worker tiap deploy.
- **Scheduler:** file `/etc/cron.d/` `cd <app> && ./app schedule:run` tiap menit (pola sama dengan scheduler Laravel PHP). Bila ada tugas sub-menit, jalankan `./app schedule:interrupt` setelah binary diganti.
- **Peringatan di UI:** proxy tepercaya harus diatur di kode aplikasi (Go: `m.Proxies = []string{"127.0.0.1/32"}` di `bootstrap/app.go`; Rust: `middleware.trust_proxies([...])` di `src/app.rs`), kalau tidak `request.ip()` dan URL `https://` salah. `storage/` lokal harus dibagi antar rilis.

### Build

- **Go (disarankan dulu):** `npm run build` lalu `go build -o app .`; ringan dan bisa lintas-platform (`GOOS=linux GOARCH=amd64`). Butuh Go ≥ 1.27 (bukan dari apt; unduh dari go.dev).
- **Rust:** `cargo build --release` + `npm run build`; berat (RAM, CPU, waktu). Server kecil sebaiknya hanya menerima binary jadi. Butuh Rust ≥ 1.99 lewat `rustup`.
- Panel mendukung dua jalur: **unggah binary jadi** (aman untuk server kecil) atau **build di server** dengan pengecekan RAM/swap lebih dulu.

### Hal yang belum diketahui

- Apakah perintah dan variabel di atas masih sama di versi stabil.
- Cara menjalankan SSR (`node bootstrap/ssr/app.js`) berdampingan, jika dipakai.
- Cara terbaik menaruh binary jadi di server (unggah lewat panel, atau tarik dari rilis Git).

## 2. PgBouncer dengan saklar per situs

**Status:** ditunda sampai pengukuran menunjukkan koneksi PostgreSQL memang mendekati `max_connections` (target: ujian ±13.000 peserta). Ukur dulu lewat Uji Beban dan jumlah koneksi puncak.

- PgBouncer terpasang dan berjalan terus di port 6432; PostgreSQL tetap di 5432 (tanpa restart saat saklar berpindah).
- Saklar per situs mengubah `DB_PORT` di `.env` situs (cadangkan dulu, tes sambungan lewat 6432 sebelum pindah, rollback bila gagal), lalu `config:cache` bila perlu, reload PHP-FPM, `queue:restart`.
- Mode `transaction`: waspadai `SET` per sesi, advisory lock, `LISTEN/NOTIFY`, dan prepared statement (butuh PgBouncer ≥ 1.21 dengan `max_prepared_statements`). Migrasi dan perintah berat tetap lewat 5432.
- Pindahkan saklar saat tidak ada peserta aktif, dan uji mode ON jauh sebelum hari ujian.
- Ukuran pool diatur otomatis agar total tidak melebihi `max_connections`.

## 3. Mode worker per virtual host (FrankenPHP / Octane)

**Status:** ditunda. Mode klasik tetap default; worker mode hanya per situs.

- Perkiraan kenaikan throughput 1,5–2,5× untuk halaman umum Laravel (2–4× untuk halaman sangat ringan); bukan jaminan, ukur dengan Uji Beban sebelum dan sesudah.
- Risiko utama: state bocor antar request, memori yang menumpuk, deploy wajib reload worker, dan terikat pada PHP bawaan biner FrankenPHP.
- Hasil audit: **ayoujian.com** kandidat yang realistis (aman dengan catatan, PHP 8.5 kompatibel, Octane belum terpasang). **cbtteladan.com** belum siap (transaksi manual tidak menangkap `\Throwable`; phpspreadsheet 1.30.x membatasi PHP < 8.5).
- Prasyarat sebelum dicoba: baseline Uji Beban di mode klasik, optimasi Laravel (`optimize`, cache/session di Redis), cek `trustProxies`, audit ulang bila kode berubah.

## 4. Persiapan ujian besar (±13.000 peserta)

Bukan fitur panel, tetapi daftar persiapan: jadwal bertahap (gelombang/sesi), ukur baseline per jenis halaman (login, soal, simpan jawaban), optimasi aplikasi, tambah core atau pisahkan server database, kurangi beban per peserta (CDN untuk gambar, simpan jawaban dengan debounce), gladi resik beberapa minggu sebelumnya, dan rencana cadangan. PS Panel mengelola satu server, jadi skala ini mungkin butuh beberapa server.

## 5. Arsitektur hibrida: aplikasi ujian terpisah, database bersama (catatan)

**Status:** hanya catatan ide, belum diputuskan. Diskusi: bagian yang menanggung lalu lintas besar saat ujian (memuat soal, menyimpan jawaban) dipisah dari aplikasi admin/login. Admin dan login siswa tetap Laravel PHP; modul ujian bisa berupa aplikasi terpisah (Laravel for Go/Rust, atau PHP yang lebih ramping) di alamat masuk berbeda (mis. `ujian.<domain>`), mengakses **database PostgreSQL yang sama**.

### Mengapa alamat terpisah, bukan pemisahan per path
- Dua situs biasa di panel; tidak butuh aturan rute per path.
- Deploy, proses, dan skala terpisah; bila modul ujian bermasalah, alamat ujian bisa dikembalikan ke aplikasi lama.
- (Pemisahan per path di Caddy, `/ujian/*` ke binary dan sisanya ke PHP, juga mungkin, tetapi butuh serah-terima sesi yang lebih rumit.)

### Kontrak data (inti pendekatan ini; bisa ditulis lebih dulu, apa pun bahasanya)
- **Satu pemilik skema:** hanya aplikasi Laravel PHP yang menjalankan migrasi; aplikasi ujian memakai tabel yang sudah ada.
- **Siapa menulis apa:** admin menulis soal/ujian/peserta; aplikasi ujian menulis sesi ujian dan jawaban. Batasi dengan role PostgreSQL terpisah per aplikasi (hak minimum per tabel).
- **Format identik:** nilai status (enum), zona waktu, format JSON, nilai kosong, pembulatan, rumus skor, pengacakan soal, token perangkat. Kunci Redis/cache bersama pun perlu format yang disepakati.
- **Uji kontrak** otomatis terhadap kedua aplikasi (kasus yang sama harus menghasilkan skor/urutan yang sama), dan **mode bayangan** (aplikasi baru ikut menghitung dari data nyata tanpa memengaruhi hasil) sebelum dipakai ujian sungguhan.
- **Skema berversi:** perubahan kolom di aplikasi PHP wajib diumumkan dan diuji bersama.

### Login ke aplikasi ujian
- Paling sederhana: aplikasi ujian memeriksa login sendiri terhadap tabel `users` yang sama (hash bcrypt `$2y$` Laravel bisa diverifikasi di Go/Rust). Sesi tiap aplikasi terpisah.
- Alternatif: serah-terima token bertanda tangan berumur pendek dari aplikasi PHP (satu kali login).

### Susunan server (opsional)
- **Dua server:** server 1 = Laravel PHP + PostgreSQL; server 2 = aplikasi ujian Go/Rust yang mengakses PostgreSQL di server 1.
  - PostgreSQL mendengarkan di alamat jaringan privat (`listen_addresses`), `pg_hba.conf` hanya mengizinkan IP server 2 dengan user berhak terbatas, UFW membuka 5432 hanya untuk IP itu, lewat jaringan privat penyedia VPS dan TLS. Panel saat ini belum punya fitur untuk ini.
  - PgBouncer (lihat bagian 2) paling berguna di susunan ini.
  - Latensi antar server di pusat data yang sama biasanya 0,2–1 ms per query; hindari jaringan publik antar pusat data.
  - Waspadai: jam server harus sinkron (NTP), file gambar soal disajikan dari server 1/CDN, cache bersama perlu mekanisme lintas server, dan panel hanya mengelola satu server per instance.
  - Bila server 2 mati, alamat ujian bisa dialihkan kembali ke aplikasi PHP lama (rencana cadangan).
- **Bila PostgreSQL yang jadi penghambat** (bukan PHP): memisahkan database ke server sendiri sering lebih efektif daripada memisahkan aplikasi.
- **Ukur dulu** dengan `top` saat Uji Beban: CPU tinggi di `php-fpm` berarti penghambatnya PHP; di `postgres` berarti database.

### Alternatif murah sebelum memisahkan aplikasi
Soal disusun sekali menjadi satu berkas JSON (Redis atau berkas statis); jawaban dikirim berkelompok dan ditulis ke Redis lalu diteruskan lewat antrean; timer di sisi klien; worker mode untuk ayoujian (lihat bagian 3); endpoint PHP ringan untuk dua jalur panas saja.
