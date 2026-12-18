# SecurePayload — Roadmap Pengembangan

Dokumen ini adalah **source of truth** untuk roadmap library. Skill agent merujuk ke file ini: `.claude/skills/securepayload/securepayload-roadmap/SKILL.md`.

**Versi library saat ini:** 4.0.0  
**Versi protokol default:** `5` (`SecurePayload::DEFAULT_VERSION`; rilis 4.0.0)

---

## Status Phase

| Phase | Fitur | Versi | Status |
|-------|-------|-------|--------|
| 1 | Core protocol (HMAC / AEAD / BOTH, anti-replay, KMS dasar) | 1.0.0 | ✅ Done |
| 1b | Ed25519 request signing (`signAlg`) | 2.0.0 | ✅ Done |
| 2 | Response two-way (`buildResponse`, `verifyResponse`) | 2.1.0 | ✅ Done |
| 3 | AAD binding (timestamp + `bindHeaders`) | 2.2.0 | ✅ Done |
| 4 | PSR-16 replay store adapter | 2.3.0 | ✅ Done |
| 5 | HKDF subkey derivation (`deriveKeys`) | 2.4.0 | ✅ Done |
| 6 | File streaming AEAD (secretstream) | 2.5.0 | ✅ Done |
| 7 | Cloud KMS (Vault, AWS) | 2.6.0 | ✅ Done |
| 8 | Observability hooks (`onSecurityEvent`) | 2.7.0 | ✅ Done |
| 9 | Ed25519 response signing (server keypair) | — | ✅ Done |
| 10 | Key rotation + grace period | — | ✅ Done |
| 11 | Spesifikasi protokol formal + test vectors | — | ✅ Done |
| 12 | Framework packages resmi (Laravel, Symfony, CI4, Slim) | — | ✅ Done |
| 13 | PSR-18 HTTP transport + CLI tooling | — | ✅ Done |
| 14 | SDK lintas bahasa (Node.js, Go) | — | ✅ Done |
| 15 | Enterprise ops (GCP/Azure KMS, metrics/Prometheus) | 2.8.0 | ✅ Done |
| 16 | Refactor core (`SecurePayload.php` → modul terpisah) | 2.9.0 | ✅ Done |
| 17 | Ekosistem & observability lanjutan | 2.10.0 | ✅ Done |
| 18 | Full backlog (Go MW, RFC 9421, wire v4, PQ) | 3.1.0 | ✅ Done |
| 18a | Go middleware (Gin / Echo / Fiber) | — | ✅ Done |
| 18b | RFC 9421 HTTP Message Signatures bridge | 2.11.0 | ✅ Done |
| 18c | Wire protocol v4 + multipart stream | 3.0.0 | ✅ Done |
| 18d | Post-quantum hybrid signing (ML-DSA44+Ed25519) | 3.1.0 | ✅ Done |
| M1 (plan §5.4) | Watermark forensik `retrieveStream()` | — | ✅ Done |
| M6 | Dashboard admin MVP (`JsonlSecurityEventExporter` + viewer read-only) | — | ✅ Done |
| 19 | Protokol v5 (SEC-08 AAD context binding, SEC-10 path canonicalization, `allowLegacyV4`) + hardening M1 (F-04..F-07) | 4.0.0 | ✅ Done |

---

## Phase 9 — Ed25519 Response Signing ✅ Done

**Tujuan:** Non-repudiation dua arah penuh. Response mengikuti `signAlg` (mirror request).

**Diimplementasikan:**
- `signAlg=ed25519`: server sign response dengan `ed25519SecretKeyServerB64`; client verify dengan `ed25519PublicKeyServerB64`
- `signAlg=hmac` (default): perilaku HMAC response tidak berubah
- KMS: `EnvKeyProvider`, `DbKeyProvider` (`useEd25519Server`), `KeyManager::generateEd25519ServerKeyPair()`
- Client tidak butuh `hmacSecretRaw` untuk verifikasi response saat `signAlg=ed25519`

---

## Phase 10 — Key Rotation + Grace Period ✅ Done

**Tujuan:** Rotasi kunci produksi tanpa downtime client–server.

**Diimplementasikan:**
- Multiple `key_id` per `client_id` dengan kolom `status` + `valid_until`
- `DbKeyProvider` + `useKeyLifecycle=true` (opt-in, backward compatible)
- `KeyManager::rotateKey()`, `revokeKey()`, `purgeExpiredRetiringKeys()`
- `KeyRotationResult` + SQL migrasi (`toSqlUpdateRetiring`, `toSqlInsertNew`)
- Dokumentasi: `docs/KEY_LIFECYCLE.md`, `docs/migrations/001_key_lifecycle.sql`
- Wire protocol tidak berubah; client tetap kirim `X-Key-Id` eksplisit

---

## Phase 11 — Spesifikasi Protokol + Test Vectors ✅ Done

**Tujuan:** Fondasi interoperabilitas lintas bahasa.

**Diimplementasikan:**
- `docs/PROTOCOL.md` — spesifikasi byte-exact v3 (canonicalization, HMAC, AEAD, AAD, response, HKDF)
- `docs/fixtures/v3/` — primitive, wire, dan negative JSON vectors + `schema.json`
- `tools/generate-protocol-fixtures.php` — regenerasi deterministik dari implementasi PHP
- `tests/Conformance/` — PHPUnit suite (portable ke Node/Go)
- Hook determinisme: `clock`, `nonceGenerator`, `respNonceGenerator` di `SecurePayload`

---

## Phase 12 — Framework Packages Resmi ✅ Done

**Tujuan:** Turunkan friction adopsi; `examples/` → package Composer terpisah.

**Diimplementasikan:**
- Monorepo `packages/`: `sk8dvlpr/securepayload-laravel`, `-symfony`, `-ci4`, `-slim`
- `SecurePayloadFactory` per framework (server/client, protocol v3 default)
- Server: Laravel middleware, Symfony subscriber, CI4 filter, Slim PSR-15 middleware
- Client: outgoing HTTP wrapper per framework
- Laravel: `securepayload:generate-keys`, `securepayload:rotate-key` Artisan commands
- Config publish / env template; CI matrix job untuk package tests

**Prasyarat:** Core library stabil (Phase 9–10 selesai atau frozen).

---

## Phase 13 — PSR-18 Transport + CLI ✅ Done

**Tujuan:** Lepas ketergantungan `send()` pada cURL; tooling operasional.

**Diimplementasikan:**
- `src/Http/`: `HttpTransportInterface`, `CurlTransport`, `Psr18Transport`
- Opsi konstruktor `httpTransport` (instance atau callable factory); fallback `CurlTransport`
- Package `sk8dvlpr/securepayload-cli`: `keys:generate`, `keys:rotate`, `debug:verify`, `test:roundtrip`
- CI matrix job untuk `packages/cli`

**Prasyarat:** Tidak blocking fitur keamanan.

---

## Phase 14 — SDK Lintas Bahasa ✅ Done

**Tujuan:** Partner non-PHP bisa implement protokol.

**Lingkup:**
- SDK Node.js/TypeScript (prioritas 1)
- SDK Go (prioritas 2)
- Conformance suite dari Phase 11

**Prasyarat:** **Wajib** Phase 11 (spesifikasi + test vectors).

**Status terkini:**
- Package `packages/node-sdk` (TypeScript): API `buildHeadersAndBody`, `verify`, `buildResponse`, `verifyResponse`; conformance v3 + interop PHP; CI job `node-sdk`
- Package `packages/go-sdk` (Go): API mirror Node/PHP; primitive + wire + negative conformance; smoke interop Go↔PHP; CI job `go-sdk`
- Phase 14 selesai — Node.js + Go SDK tersedia untuk partner non-PHP

---

## Phase 15 — Enterprise Operations ✅ Done

**Tujuan:** Adopsi enterprise / multi-cloud.

**Diimplementasikan:**
- `GcpKms` — GCP Cloud KMS (`additionalAuthenticatedData` = AAD context JSON ter-ksort)
- `AzureKeyVaultKms` — Azure Key Vault Cryptography (RSA-OAEP + `additionalAuthenticatedData`)
- `PrometheusSecurityExporter` — counter metrik dari `onSecurityEvent` (`securepayload_security_events_total`)
- Contoh: `examples/observability/prometheus.php`
- `google/cloud-kms` dan `azure/keyvault-keys` di `composer suggest` (opsional)

**Backlog:** OpenTelemetry spans (tidak masuk Phase 15).

**Prasyarat:** Interface `Kms` pluggable (Phase 7) ✅.

---

## Phase 16 — Refactor Core (Modularisasi Internal) ✅ Done

**Tujuan:** Pecah monolith `src/SecurePayload.php` (~2.200+ baris) menjadi modul internal yang terstruktur — tanpa mengubah wire protocol v3 dan tanpa breaking public API.

**Lingkup:**
- `SecurePayload` tetap **facade** publik (`buildHeadersAndBody`, `verify`, `buildResponse`, `verifyResponse`, file/streaming, dll.)
- Ekstraksi bertahap ke modul internal (mirror struktur Node/Go SDK):
  - `Protocol/` — canonicalization, digest, HKDF, pesan HMAC/response
  - `Client/` — pembangunan request
  - `Server/` — verifikasi request + anti-replay
  - `Response/` — build & verify response
  - `File/` — in-memory payload + secretstream streaming
- Static helpers publik (`normalizePath`, `hmacMessage`, `deriveKey`, …) tetap tersedia via facade atau delegasi eksplisit
- Tidak bump `DEFAULT_VERSION`; perubahan internal saja

**Prasyarat:** Phase 1–15 selesai ✅ (test vectors + conformance + SDK lintas bahasa sebagai safety net).

**Verifikasi wajib:** `composer test`, `composer stan`, `tests/Conformance/`, CI `node-sdk` + `go-sdk` (interop wire tidak boleh bergeser).

**Catatan:** Gunakan GitNexus `impact()` / `rename` — hindari find-replace buta pada simbol crypto.

---

## Phase 17 — Ekosistem & Observability Lanjutan ✅ Done

**Tujuan:** Fitur adopsi dan operasional di atas fondasi modular (Phase 16).

**Diimplementasikan:**
- `OpenTelemetrySecurityExporter` — span dari `onSecurityEvent` (tracer opsional, duck typing)
- `WebhookVerifier` — `verifyFromGlobals()` / `verifyFromRequest()` untuk pola webhook
- Node SDK: `verifySecurePayload` (Express), `fastifySecurePayloadPlugin` (Fastify + `fastify-plugin`)
- `docs/MTLS_DEPLOYMENT.md` — panduan mTLS + header forwarding + replay store
- Contoh: `examples/webhook/verify.php`, `examples/observability/opentelemetry.php`

**Backlog:** dipindah ke Phase 18 (selesai).

---

## Phase 18 — Full Backlog ✅ Done

**Tujuan:** Menjadwalkan seluruh backlog tersisa sebagai empat sub-deliverable.

| Sub | Item | Target versi | Status |
|-----|------|--------------|--------|
| 18a | Middleware Gin/Echo/Fiber di `packages/go-sdk` | (Go SDK) | ✅ Done |
| 18b | `Rfc9421Bridge` (hmac-sha256) | 2.11.0 | ✅ Done |
| 18c | Protokol v4 + multipart file stream; `DEFAULT_VERSION=4` | 3.0.0 | ✅ Done |
| 18d | `signAlg` hybrid ML-DSA-44 + Ed25519 | 3.1.0 | ✅ Done |

**Diimplementasikan:**
- **18a:** `packages/go-sdk/middleware` — `GinVerify`, `EchoVerify`, `FiberVerify` + tests
- **18b:** `src/Interop/Rfc9421Bridge.php`, `docs/RFC9421_BRIDGE.md`, `examples/interop/rfc9421.php`
- **18c:** `buildFileStreamMultipartRequest` / `verifyFileStreamMultipart`; `DEFAULT_VERSION=4`; Node/Go sync; `docs/PROTOCOL.md` appendix v4
- **18d:** `PqSignerInterface`, `signAlg=hybrid-mldsa44-ed25519`, `docs/POST_QUANTUM.md`

**Catatan 18c:** Dual-support v3 via `version => '3'` eksplisit; satu instance tidak auto-accept kedua versi.

---

## Milestone M1 — Watermark Forensik (plan §5.4) ✅ Done

**Tujuan:** Jejak forensik pada jalur distribusi dokumen — identitas pemegang disisipkan ke plaintext SEBELUM streaming, sehingga bocoran dari sisi berwenang tetap terlacak.

**Diimplementasikan:**
- `SecureFileStorage::retrieveStream($m, $sink, $opts)` — opsi `beforeStream` (hook watermark, kontrak `callable(string $plain, FileManifest $m, array $ctx): string`) dan `requester` (konteks peminta non-secret via `$ctx`)
- Fail-closed: hook jalan sebelum chunk pertama; gagal = NOL byte body terkirim (`SERVER_ERROR`, previous ter-chain + event)
- Event: `EVENT_FILE_WATERMARKED` / `EVENT_FILE_WATERMARK_FAILED` (dikenali exporter Prometheus & OTel)
- `composer suggest += mpdf/mpdf` (opsional); docs FILE_STORAGE/SECURE_DELIVERY + example endpoint
- Wire protocol tidak berubah (aditif); backward compatible — panggilan 2-argumen lama tetap valid

**Catatan:** `retrieve()` sengaja tidak di-hook pada v1 (restore/arsip internal, bukan jalur distribusi).

---

## Milestone M6 — Dashboard Admin MVP ✅ Done

**Tujuan:** Jalur persistensi resmi ringan untuk `onSecurityEvent` + viewer read-only — library tetap tidak menyimpan apa pun tanpa wiring eksplisit dari aplikasi.

**Diimplementasikan:**
- `src/Observability/JsonlSecurityEventExporter.php` — append JSONL atomik (`flock LOCK_EX`), rotasi by-size ke `<path>.N` (`maxSizeBytes`/`maxFiles`), clock injectable; gagal I/O tidak pernah throw (semantik EventEmitter) → `getLastError()`
- Viewer `examples/dashboard/index.php` — ringkasan per event/client_id, N event terakhir, panel umur KEK (nama saja via env); XSS-safe (`htmlspecialchars`), path log hanya env `SP_EVENT_LOG`, read-only total (405 non GET/HEAD)
- Docs: [`docs/DASHBOARD.md`](DASHBOARD.md) + placeholder auth snippet

**Catatan:** MVP single-file/tail 8 MiB; wire protocol tidak berubah.

---

## Fase Berikutnya — Kandidat (Belum Dijadwalkan)

Fitur lanjutan (rencana implementasi lanjutan yang telah tuntas seluruhnya) tersedia dan terdokumentasi: penyimpanan file aman ([`docs/FILE_STORAGE.md`](FILE_STORAGE.md)), secure delivery ([`docs/SECURE_DELIVERY.md`](SECURE_DELIVERY.md)), key lifecycle + dekripsi arsip ([`docs/KEY_LIFECYCLE.md`](KEY_LIFECYCLE.md)), serta idempotency/kompresi/schema ([`docs/IDEMPOTENCY.md`](IDEMPOTENCY.md)).

Kandidat fase terpisah berikutnya:

| Kandidat | Isi | Catatan |
|----------|-----|---------|
| SDK mobile & Python | Native binding React Native (`react-native-quick-crypto`) + SDK Python | Untuk sign/verify langsung di mobile dan konsumer backend data/ML |
| Gateway plugin | Lua module Kong/Nginx, filter Envoy | Verifikasi di layer gateway sebelum request sampai ke aplikasi |
| Dashboard admin | UI ringan di atas data `onSecurityEvent`/KMS: client aktif, umur kunci, riwayat event keamanan & akses file | ✅ MVP tuntas (bagian M6, [`docs/DASHBOARD.md`](DASHBOARD.md)); lanjutan filter/timeline/multi-host belum dijadwalkan |

---

## Di Luar Scope (Jangan Tambahkan ke Library)

- OAuth 2.0 / OIDC server
- API gateway penuh
- User session management
- Algoritma lemah (AES-CBC, HS256 JWT-style, MD5, SHA-1)

---

## Urutan Implementasi yang Disarankan

```
Phase 9 → … → Phase 17 → Phase 18 (18a → 18b → 18c → 18d) ✅
```

Phase 18 menyelesaikan backlog terjadwal.

---

## Post-Audit Backlog (2026-10)

### P0 - Segera (keamanan & blocker rilis)

| Item | Temuan | Owner | Effort | Kriteria selesai |
|---|---|---|---|---|
| Remediasi lockfile `packages/symfony` | CVE-2026-108082 (http-foundation), CVE-2026-109413 (yaml); lock di 6.4.42 | backend | S | ✅ Selesai 2026-12-17 — `symfony/*` 7.4.27; `composer audit --locked` bersih; lockfile di-commit |
| Refresh lockfile `packages/laravel` | 19 advisori dev-deps (framework/commonmark/flysystem) | backend | S | ✅ Selesai 2026-12-17 — Laravel 13.48, Testbench 11.4, PHPUnit 11.5.58; `composer audit --locked` bersih |
| SHA-pin 5 action tersisa | `deploy-guide.yml`, `sync-composer-lock.yml` | devops | S | ✅ Selesai 2026-12-17 — semua `uses:` di-pin ke commit SHA (checkout v4, setup-php v2, configure-pages v5, upload-pages-artifact v3, deploy-pages v4) |
| Ops: PHP runtime >= 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 | CVE-2026-109618/109619 (php-src, eksploitasi aktif) | ops | S | ✅ Requirement didokumentasikan (8.3.38+/8.4.29+/8.5.14+/8.6.1+); library tetap `php: ^8.3`, PHP 8.2.37 hanya sampai EOL 2026-12-31 dan tidak didukung; CI matrix 8.3/8.4/8.5/8.6 + nightly. ⚠️ Ops prod tetap wajib patch runtime |

### P1 - Rilis berikutnya (4.0.0, protokol v5)

- ✅ **DONE:** Protokol v5 — SEC-01/SEC-08 AAD context-binding (`v5`, `client=`, `key=`, `m=`, `p=`, `q=`, bound `h:`), SEC-10 path canonicalization (`rawurldecode`, resolve `.`/`..`, collapse slashes), nonce AEAD domain-separated, `DEFAULT_VERSION = '5'`, `allowLegacyV4` (default false) untuk masa transisi, conformance fixtures `docs/fixtures/v5/` (v3/v4 dipertahankan). SDK Node/Go/RN diperbarui ke v5; Python tetap wire-v3.
- ✅ **DONE:** Hardening M1 F-04..F-07 (gzip streaming bounded guard; `Psr16IdempotencyStore` fail-closed default; `Psr16ReplayStore` `requireAtomic=true` default; normalisasi/tabrakan header webhook + folded/duplicate header parser).
- Rilis mayor 4.0.0: minimum PHP 8.3, default fail-closed, entry `UPGRADE.md` lengkap (sudah ditulis). Rilis 4.0.0 disiapkan (2026-12-18; tag mengikuti workflow release).

### P2 - Peningkatan kualitas & DX

- PHPUnit 11 + hapus `convertDeprecationsToExceptions` (N4, paired change) — root masih PHPUnit 10.5; `packages/laravel` sudah 11.5.58.
- ✅ go-sdk: `fiber` 2.52.16, `echo` 4.16.6, `x/crypto` 0.62.0, transitive `brotli`/`fasthttp`/`compress` dipatch; go directive 1.26.12; `govulncheck` bersih.
- ✅ python-sdk: PyNaCl >= 1.6.2; lockfile (uv/pip-tools) belum ditambahkan.
- ✅ rn-sdk: vitest 5.1.2; node-sdk & rn-sdk: `engines.node >= 22.12`; CI `node-version: 24`.
- ✅ 5 paket PHP: `require.php ^8.3` + `config.platform.php` + refresh lock (test + PHPStan paket lulus).
- ✅ node-sdk: peer/dev fastify `^5.12.2` (resolved 5.12.10); `npm audit` 0.
- ✅ dependabot: tambah rn-sdk (npm) dan python-sdk (pip).
- ✅ Dockerfile `packages/envoy-authz`: digest-pin `golang:1.26.12-alpine` + `alpine:3.25` (build daemon tidak aktif saat verifikasi lokal).
- ⏳ Bersih-bersih artefak lokal: `.phase_snapshots/`, `audit/poc/` (di luar git).

### P3 - Fitur & ekosistem

- RedisReplayStore (contoh + resep `SET NX EX`), PSR-15 middleware, rotasi kunci otomatis KMS, observability ramah-cardinality, multi-DB `DbKeyProvider`, benchmark.

### Milestone Rilis

| Versi | Target | Isi | Risiko | Rollback |
|---|---|---|---|---|
| 4.0.0 | 2026-12-18 | Min PHP 8.3, protokol v5 (SEC-01/SEC-08, SEC-10), fail-closed default | breaking wire v4->v5 | `allowLegacyV4=true` + pin klien v4 |
| 4.1.0 | 2027-Q1 | remediasi dependensi + PHPUnit 11 | rendah | revert lockfile |
| 4.2.0 | 2027-Q2 | DX/tooling + middleware | rendah | tanpa perubahan wire |

### Quick Wins (< 1 jam) vs Investasi Besar

- Quick wins: SHA-pin actions ✅, scripts composer (`analyse`/`cs-check`/`audit:deps`) ✅, refresh lock paket PHP ✅, bump engines/CI Node ✅, pin PyNaCl ✅, bump Go deps + toolchain 1.26.12 ✅.
- Investasi besar: protokol v5 + fixtures lintas-versi, mutation testing, PSR-15 middleware, rotasi kunci KMS.

### Definition of Done per Milestone

- Suite hijau di PHP 8.3/8.4/8.5/8.6 tanpa deprecation.
- PHPStan level max lulus.
- Conformance v3/v4/v5 byte-exact.
- README/UPGRADE/SECURITY/CHANGELOG akurat dan contoh tervalidasi.
- `composer audit` bersih, atau sisa temuan terdokumentasi dengan mitigasi.
- Setiap fix punya test regresi + review kode.

---

## Changelog Protocol

Setiap phase selesai:
1. Update tabel status di file ini
2. Entri `CHANGELOG.md` dengan label phase
3. Update `CLAUDE.md` jika invariant/API berubah
4. Update skill `securepayload-architecture` jika ada entry point baru
5. Jalankan full test suite + `detect_changes()` sebelum commit
