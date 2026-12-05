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
