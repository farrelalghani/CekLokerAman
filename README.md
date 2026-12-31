# CekLokerAman

[![CekLokerAman CI](https://github.com/farrelalghani/CekLokerAman/actions/workflows/ci.yml/badge.svg)](https://github.com/farrelalghani/CekLokerAman/actions/workflows/ci.yml)

Verifikator risiko penipuan lowongan kerja gratis berbasis **Web (Next.js 15)** dan **Telegram Bot (`@CekLokerAmanBot`)** yang ditenagai oleh engine **pure Go 1.23 standard library** (0 dependensi eksternal!).

## Fitur Utama
- **Verifikasi DNS & Email:** Lookup `MX`, `SPF`, `DMARC` dengan `context.WithTimeout` (3 detik), cache TTL 15 menit, deteksi *free email provider*, dan deteksi *typosquatting* domain BUMN/perusahaan besar Indonesia (Levenshtein distance).
- **Red-Flag Heuristic Engine:** Deteksi permintaan biaya/transfer, modus agen travel fiktif, rekening pribadi, tautan `.apk`/shortener, tekanan urgensi, dan permintaan KTP/OTP dini.
- **Telegram Bot Webhook:** Validasi `X-Telegram-Bot-Api-Secret-Token` (*constant-time*), perintah `/cek <teks/email/URL>`, dan **token-bucket rate limiter 25 msg/s** (aman di bawah batas 30 msg/s Telegram).
- **Hash-Only Community Reports:** Laporan loker mencurigakan disimpan strictly sebagai **SHA-256 hash** (Zero PII).

## Menjalankan Secara Lokal
```bash
# Backend (Go 1.23)
cd backend
go vet ./...
go test -race -v -cover ./...
go run ./cmd/server

# Frontend (Next.js 15)
cd frontend
npm install
npm run lint
npm run typecheck
npm run build
npx playwright test
```

## Deployment Gratis (Rp 0/bulan)
- **Backend:** Render Free Docker (`render.yaml`, `rootDir: backend`).
- **Frontend:** Cloudflare Pages (`rootDir: frontend`, build `npm run build`, output `out`, env `NEXT_PUBLIC_API_BASE_URL`).
- **Database Opsional:** Neon PostgreSQL (`backend/migrations/001_initial_schema.sql`).
