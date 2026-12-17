# NetGuard Audit

**Pemindaian cepat, celah keamanan terlihat.**

Aplikasi pemindai keamanan jaringan sederhana untuk mendeteksi port terbuka, mengecek HTTP security headers, dan memverifikasi konfigurasi SSL/TLS pada target lokal.

## Prasyarat

- Python 3.11+
- Docker & Docker Compose
- Browser modern

## Instalasi & Menjalankan

### 1. Jalankan Target Uji (Docker)

```bash
cd docker-test-env
docker compose up -d
```

Ini akan menjalankan:
- **Target A (Aman):** `http://localhost:8080` — Nginx dengan security headers lengkap
- **Target B (Rentan):** `http://localhost:8081` — Nginx tanpa security headers

### 2. Jalankan Backend API

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

API berjalan di `http://localhost:8000`.

### 3. Buka Frontend

Buka file `frontend/index.html` di browser, atau gunakan:

```bash
python -m http.server 5500 --directory frontend
```

Lalu buka `http://localhost:5500`.

## Pengujian

1. **Uji Target Aman:** Masukkan `http://localhost:8080` — semua header terdeteksi, risiko rendah.
2. **Uji Target Rentan:** Masukkan `http://localhost:8081` — header hilang ditandai Missing, risiko lebih tinggi.

## Struktur Proyek

```
netguard-audit/
├── backend/
│   ├── main.py              # FastAPI endpoint /api/scan
│   ├── scanner_port.py      # Pemindaian port & deteksi layanan
│   ├── scanner_web.py       # Cek HTTP headers & SSL
│   └── requirements.txt
├── frontend/
│   └── index.html           # UI (Tailwind CSS)
├── docker-test-env/
│   ├── docker-compose.yml   # Target uji Docker
│   └── nginx-secure.conf    # Konfigurasi Nginx aman
└── README.md
```
