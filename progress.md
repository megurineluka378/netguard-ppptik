# Progress NetGuard Audit

## Selesai

### Struktur Proyek
- Backend (FastAPI), Frontend (HTML/Tailwind), Docker test environment — semua sudah dibuat sesuai rencana.

### Backend API (`POST /api/scan`)
- **Port Scanner** (`scanner_port.py`)
  - Scan port: 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS), 3306 (MySQL), 8000, 8080, 8443.
  - Verifikasi 2 tahap: TCP connect → service verification (HTTP HEAD untuk web port, banner grab untuk non-HTTP). Mencegah false positive dari CDN/firewall yang accept TCP tapi tidak ada service.
  - Deteksi HTTP→HTTPS redirect di port 80/8080, dilaporkan sebagai `redirect → HTTPS`.
  - Deteksi CDN (Cloudflare, Akamai, Fastly, CloudFront) via response headers. Port yang dijawab CDN otomatis diturunkan ke risk **Info** dan ditandai `(via cloudflare)` dsb.
  - Risk level yang realistis: port 80/443 = Info (expected), SSH = Sedang, FTP/MySQL = Tinggi, alt-HTTP = Sedang (kecuali via CDN → Info).

- **HTTP Security Header & SSL Checker** (`scanner_web.py`)
  - Cek 5 header: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
  - SSL/TLS check dengan verifikasi sertifikat aktif — expiry date dan status (Valid/Expired) terbaca benar untuk public site.
  - Self-signed certificate tertangkap via `SSLCertVerificationError` dengan pesan yang sesuai.

- **API** (`main.py`)
  - Endpoint `POST /api/scan` menerima target publik maupun lokal (tidak ada restricsi IP).
  - Validasi input: target kosong atau tidak valid → 400.

### Frontend (`index.html`)
- Input target + tombol Pindai.
- Loading spinner saat proses.
- Tabel hasil: port/layanan, HTTP headers, info SSL.
- Warna risiko: Tinggi (merah), Sedang (kuning), Info (abu), Rendah (hijau).
- Error handling ditampilkan di UI.

### Docker Test Environment
- `docker-compose.yml` — Target A (aman, port 8080) & Target B (rentan, port 8081).
- `nginx-secure.conf` — Nginx dengan CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.

## Belum Dikerjakan
- Riwayat pemindaian (database SQLite/PostgreSQL).
- Ekspor laporan PDF.
- Verifikasi kepemilikan domain.
