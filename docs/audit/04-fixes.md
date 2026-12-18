# Fase 4 — Perbaikan Keamanan (Non-Protokol)

> Tanggal: 2026-10-23 | Branch: `audit/phase-0-baseline` | Scope disetujui: **non-protokol saja** (SEC-08 & SEC-10 = usulan protokol **v5**, ditunda dengan persetujuan eksplisit terpisah).

## 1. Ringkasan
Semua temuan non-protokol yang actionable dari Fase 1 diterapkan dengan pola **fix + regresi test (fail-before/pass-after) + entri CHANGELOG**. Suite: **641 test / 1720 asersi OK** (dari baseline 600/1607 — +38 test regresi baru), PHPStan bersih, parse-smoke 8.4 lolos.

## 2. Diperbaiki (commit → temuan)

| Commit | Temuan | Fix |
|---|---|---|
| `14428ff` | SEC-09 (Medium) | `ReplayGuard::checkReplay()` menolak **symlink** di file fallback (fail-closed → `SERVER_ERROR`) sebelum `file_exists`/`fopen` — mencegah serangan symlink di temp dir bersama |
| `3beb531` | SEC-12 (Low) | GC file nonce jadi konfigurabel: `gcProbability` int (default `500` = semantik lama; `0` = nonaktif; `<0` → `BAD_REQUEST`) |
| `aa9962e` | DOS-7 (Medium) | **Batas ukuran request sebelum decode/dekripsi** di `RequestVerifier::verifyOrThrow()`: `maxBodyBytes` (default 1 MiB), `maxHeaderBytes` (default 65536), `maxQueryParams` (default 100); `0` = nonaktif; negative → `BAD_REQUEST` saat konstruksi. Reject di TOP sebelum timestamp/replay/keyload/dekripsi (posture CVE-2026-109618/109619) |
| `aa9962e` | SEC-09/12 tests | Regresi test: `ReplayGuardSymlinkTest` (skip-guard bila OS tanpa hak symlink), `ReplayGuardGcProbabilityTest` (default 500 / 0-nonaktif / 1-pasti-GC / negative-rejected — observasi via efek filesystem) |
| `03b18d2` | SEC-11 (Low) | `#[\SensitiveParameter]` pada `SecurePayloadConfig::fromOptions(array $opts)` |
| `5487b65` | SEC-05 (Low) | Opsi `debugContext` (bool, **default true** untuk BC): `false` → kunci `debug` dihilangkan dari hasil `verify()`/`verifyResponse()` yang gagal. Test: `DebugContextTest` |
| `78d555d` | NET-1 (Low-Med) | **Header injection & override guard**: `HeaderGuard` (CRLF check nama+nilai, tanpa meng-echo nilai) dijalankan di `CurlTransport::validateHeaders()` & `Psr18Transport::validateHeaders()` (publik static untuk testability); **reserved security headers ditolak** bila disuntik via `$extraHeaders` di `SecurePayload::send()/sendFile()` (deny-list `HttpTransportInterface::RESERVED_HEADERS` — 10 header aktual dari `RequestBuilder`, nama draft yang tak ada di kodebase dibuang) + merge redundan rawan timpa dihapus; header sah tetap terkirim (test: X-Signature intact). Test: `CurlTransportSecurityTest` (10) |
| `09533ff` | NET-2 (Low) | `Psr18Transport`: guard skema (hanya http/https) + opsi ctor additive `requireHttps` (default false) — sejajar `CurlTransport`. Test: `Psr18TransportSchemeGuardTest` (6) |
| `84f763a` | KM-2 (Low; SEC-06 residual) | Validasi kunci **fail-closed di level provider**: `EnvKeyProvider::load()` & `DbKeyProvider::load()` — HMAC ≥32 byte; AEAD = tepat 32 byte (strict base64 + `SODIUM_*_KEYBYTES`); Ed25519 pub/secret 32/64. Secret tidak pernah ter-echo. Test: `EnvKeyProviderKeyValidationTest` (9), `DbKeyProviderKeyValidationTest` (6); fixture lama invalid kunci diperbarui ke material valid |

## 3. Ditunda / di-mitigasi-dan-dokumentasi (justifikasi)

| Item | Keputusan | Justifikasi |
|---|---|---|
| **SEC-08** (AAD tidak mengikat konteks) + **SEC-10** (normalisasi path `..`) | **Ditunda → protokol v5** | User memilih scope non-protokol; keduanya wire-impacting → butuh versi protokol baru + `allowLegacy v4` + test lintas-versi (usulan tersedia di Fase 1 §F; implementasi menunggu persetujuan) |
| **KM-1** (Psr16ReplayStore best-effort TOCTOU) | **Dokumentasi, bukan kode** | Totak API sudah ada (`requireAtomic ctor`, `isAtomic()`); men-emis `trigger_error(E_USER_DEPRECATED)` akan mem-fail suite consumer yang mengaktifkan `convertDeprecationsToExceptions` — mitigasi = dokumentasi tegas (README/UPGRADE) + rekomendasi wajib `requireAtomic=true` di produksi multi-server **(Fase 6: UPGRADE.md diluncurkan; klaim ini kini terealisasi.)** |
| **KM-3** (sodium_memzero) | **Tidak diimplementasi** | Penghapusan memori string PHP bersifat parsial (string immutable, salinan GC) — zeroization nyata butuh semantic audit deep (risiko meng-acak keamanan lebih besar dari manfaatnya); dicatat sebagai trade-off terdokumentasi |
| **SEC-04** sisa (file fallback TOCTOU) | **Mitigasi F1/14428ff lapis** | `flock` eksklusif + double-check + symlink guard — sisa celery window mikro `file_exists` pre-gate; fail-closed tetap |
| **FILE-01..06, NET-4/5, DOS-04** (klaim lane C masih ⚠️) | **Ditunda → verifikasi lanjutan (Fase 6/QA atau iterasi berikut)** | Belum lolos bukti file:line yang ketat; tidak boleh publish sebagai temuan tanpa bukti |
| **SEC-02** (order sign-then-encrypt) | **Ditunda → v5 atau dokumentasi trade-off** | Anti-downgrade sudah tersegel; evaluasi encrypt-then-sign = protokol change |
| **DOC-02** (`verifyFilePayload` $query) | ⏳ Status dari Fase 1: `⚠️` — bukti CHANGELOG repo menunjukkan fix historis ("passes server-derived query"); verifikasi final di Fase 6 |

## 4. Verifikasi
- `phpunit` (PHP 8.3.30): **641 tests / 1720 assertions OK**, Skipped 4 (2 brotli + 2 symlink), PHPUnit-internal deprecations non-blocking.
- `phpstan` (level 5, phpVersion 80300): **[OK] No errors**.
- Fail-before verification dicapai via `git stash` per fix (senb 2.2 — 6 fail db; NET-1 — 4 error + 5 fail; dst.).
- Regresi tidak ada: fingerprint `Deprecations: N` hanya internal PHPUnit (11), bukan app.

## 5. Catatan proses
Dua insiden proses di F1 diberantas: (1) resum lane pertama melaporkan "complete" padahal tidak meng-commit apa-apa dan tree merah — dipecahkan dengan fine-detail romss selesai + verifikasi langsung; (2) pola bug sama-diberi deklarasi `private` di config hilang saat assignment+getter ditambahkan → dynamic property (muncul sebagai `Deprecations` mistis di suite) + PHPStan `property.notFound` — diperbaiki penuh dan diskripsi polanya ditandakan untuk reviewer.
