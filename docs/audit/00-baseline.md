# Audit Fase 0 — Baseline SecurePayload

> Tanggal: 2026-10-22 | Branch: `audit/phase-0-baseline` (dari `main`) | Read-only, tanpa perubahan kode.

## 1. Ringkasan Eksekutif

Repositori jauh **lebih besar dari asumsi prompt audit**: saat ini `sk8dvlpr/securepayload` **v3.2.1, protokol v4**, 57 file `src/`, 600 test PHPUnit (bukan 134 seperti baseline lama), 11 paket lintas ekosistem (Composer ×5, Node ×2, Python, Go ×2, Lua/Kong). Test **hijau penuh** (600 test, 1607 asersi, 2 skipped karena brotli tidak tersedia) dan PHPStan level 5 **bersih**. `composer audit`: **tidak ada advisori**. Beberapa baseline temuan lama sudah hilang/berubah — lihat §6.

## 2. Versi & Constraint

| Item | Nilai |
|---|---|
| Library | `sk8dvlpr/securepayload` **v3.2.1** (field `version` di composer.json — memicu warning `composer validate --strict`) |
| Protokol | v4 (default), fixture v3/v4 di `docs/fixtures/` |
| Constraint PHP | `"php": ">=8.0"`; `config.platform.php = 8.0.28` |
| ext wajib | `ext-json`, `ext-hash` |
| ext **tidak** wajib | `ext-sodium` hanya di `suggest` 🔴 (AEAD mode bergantung padanya) — naik ke `require` saat migrasi 8.3 |
| PHP lokal | 8.1.32 (ext-sodium: ✅) | Composer 2.9.4, PHPUnit 9.6.36, PHPStan 2.2.16 |

## 3. Hasil Perintah Baseline (mentah)

```
php -v                        → PHP 8.1.32 (NTS, VC2019); composer 2.9.4
composer validate --strict    → valid; 1 warning: field "version" sebaiknya dihapus
composer audit                → "No security vulnerability advisories found."
composer outdated --direct    → phpstan 2.2.16 → 2.3.1 (!); phpunit 9.6.36 → 9.6.38 (!)  [hanya dev-dep]
composer install              → lock file konsisten, nothing to install
composer stan (level 5)       → [OK] No errors (57 file src)
vendor/bin/phpunit            → OK; Tests: 600, Assertions: 1607, Skipped: 2; Time 38s; Mem 58MB
  Skipped (2)                 → Unit\PayloadCompressorTest::testRoundTripBrotliJikaTersedia (ekstensi brotli tidak ada)
vendor/bin/phpunit --coverage-text → ❌ TIDAK TERUKUR LOKAL: driver pcov/xdebug tidak terinstal.
```

**Coverage**: baseline prompt menyebut "~93% line / 134 test" — **staleness**: angka itu jelas dari review lama. Saat ini 68 file test / 521 metode `public function test*` + data provider (600 test dieksekusi). Pencakupan aktual hanya didapat via `release.yml` (pcov → clover.xml); harus dijalankan di CI atau dengan pcov lokal di fase berikutnya.

## 4. Struktur Repo & Manifest Semua Ekosistem

| Dir | Isi | Catatan |
|---|---|---|
| `src/` | 57 file PHP, namespace `SecurePayload\*` | Facade + subdomain: Client, Server, Response, Protocol, Http, KMS, ReplayStore, Observability, Webhook, File, Storage, Compression, Delivery, Idempotency, Interop, Crypto, Exceptions, Internal |
| `tests/` | 68 file, 4 suite: Unit 43 / Integration 11 / Security 9 / Conformance 5 | Suite ditetapkan `phpunit.xml.dist`; coverage dikonfigurasi (include `src/`) |
| `examples/` | 32 file (ci4, laravel, lumen, slim, symfony, native, webhook, replay-store, observability, …) | |
| `docs/` | 11 MD (PROTOCOL, ROADMAP, FILE_STORAGE, KEY_LIFECYCLE, POST_QUANTUM, RFC9421_BRIDGE, …) + `fixtures/v3,v4` | |
| `packages/` | **11 paket**: composer ×5 (laravel, symfony, ci4, slim, cli), package.json ×2 (node-sdk, rn-sdk), pyproject.toml (python-sdk), go.mod ×2 (go-sdk, envoy-authz), kong-plugin (Lua, tanpa manifest) | masing-masing punya lockfile sendiri |
| `.github/` | 4 workflows (`ci.yml`, `release.yml`, `deploy-guide.yml`, `sync-composer-lock.yml`) + `dependabot.yml` | CI matriks PHP 8.0–8.5 + flag deprecation 8.5; packages job PHP 8.2; Node 20; Go 1.22 |
| Akar | README, CHANGELOG, SECURITY, LICENSE, AGENTS.md, CLAUDE.md, phpstan.neon, phpunit.xml.dist | `composer.lock` **ter-track** meski `.gitignore:4` menyatakan sebaliknya |

**Tidak ada** manifest Python di akar (hanya `packages/python-sdk/pyproject.toml`); not found: `requirements.txt`, `pnpm-lock.yaml`, `yarn.lock`, Dockerfile non-paket.

## 5. Inventaris Publik API (Kontrak Kompatibilitas)

- **58 class concret semua `final`**; 6 interface: `Kms`, `SecureKeyProvider`, `HttpTransportInterface`, `IdempotencyStoreInterface`, `StorageAdapterInterface`, `PqSignerInterface`. **Tidak ada enum.**
- **`SecurePayload` (facade)**: ctor `(array $opts)`; ~45 konstanta publik (header `HX_*`, alg HMAC-SHA256/ED25519/HYBRID `hybrid-mldsa44-ed25519`/XCHACHA20, `DEFAULT_VERSION='4'`, 13 `EVENT_*`, `STREAM_*`); sisi client: `buildHeadersAndBody`, `send`, `sendFile`, `buildFilePayload`, build/verify stream+multipart; sisi response: `buildResponse`, `verifyResponse|OrThrow`; sisi server: `verify|OrThrow|Simple`, `verifyFilePayload`; **14 static** protocol wrappers (`deriveKey`, `normalizePath`, `canonicalQuery`, `genNonceB64`, `bodyDigestB64`, AAD builders, `aeadNonceFrom`, `respAeadNonceFrom`, `hmacMessage(9 arg)`, `respMessage`).
- Pipa inti: `RequestBuilder` (client) → `RequestVerifier` + `ReplayGuard` (`checkReplay`, `cleanupNonceFiles`) → `ResponseBuilder`/`ResponseVerifier`; `Protocol\{Aead, Canonical, Digest, Hkdf, Messages, PayloadSchemaValidator(maxDepth=16)}`; `Http\{CurlTransport, Psr18Transport, HttpResponseParser}`.
- KMS: `LocalKms(+fromEnv)`, `AwsKms`, `GcpKms`, `AzureKeyVaultKms`, `VaultKms`; provider `EnvKeyProvider`, `DbKeyProvider(PDO)`; `KeyLifecycleManager`, `DoctorChecks`, `KeyManager` (+2 class lain **dalam file yang sama** — lihat §6), `KeyStatus` (kelas konstanta: ACTIVE/RETIRING/REVOKED/DESTROYED).
- Lainnya: `Psr16ReplayStore`, eksporter observability (Prometheus/OTel/JSONL), `WebhookVerifier`, `FilePayloadService`/`FileStreamService`/`FileValidation`, `Storage\{LocalStorageAdapter,S3StorageAdapter,GcsStorageAdapter,SecureFileStorage,FileManifest}`, `PayloadCompressor`, `SecureLinkIssuer|Verifier`, idempotency store (Array/Psr16), `Rfc9421Bridge`, untuk internal: `SecurePayloadConfig` (~40 getter), `EventEmitter`.
- Eksepsi: `RuntimeException → SecurePayloadException(HTTP codes 400/401/422/500, getContext()) → KeyDestroyedException(410)`.

## 6. Status Cepat Baseline Temuan Lama (VERIFIKASI AWAL — bukti grep; verifikasi final di Fase 1)

| Item | Status awal | Bukti |
|---|---|---|
| QUAL-01 `addslashes()` | ⚠️ **Sepertinya sudah diperbaiki** | tak ada pemanggilan; hanya komentar "escapes without addslashes" di `src/KMS/KeyManager.php:228` |
| QUAL-02 dua class satu file | ❌ **MASIH TERBUKA, justru bertambah**: **3 class** | `KeyManager.php`:20 `KeyManager`, :246 `GeneratedKeyResult`, :377 `KeyRotationResult` |
| QUAL-03 backtick MySQL | ❌ **Masih terbuka (di KeyManager, bukan DbKeyProvider)** | `` ` `` pada SQL literal `KeyManager.php:148,169,344,394`; DbKeyProvider bersih |
| QUAL-04 `and`/`or` | ⚠️ Tidak ditemukan di `src/` | grep |
| SEC-07 SSL explicit | ⚠️ **Sepertinya sudah diperbaiki** | `CURLOPT_SSL_VERIFYPEER` = true di `CurlTransport.php:58`, `VaultKms.php:154` |
| SEC-04/PERF-01 `@touch`, cleanup nonce | ⚠️ tak ada `@touch`; ada `ReplayGuard::cleanupNonceFiles()` — perlu verifikasi perilaku atomik & keandalan cleanup di Fase 1 | |
| SEC-01/02/03/05/06, DOC-01/02/03, QUAL-05/06/07 | ⏳ belum diverifikasi | jalur file/lokasi telah bergeser sejak baseline lama (kode sudah dibagi per subdomain); verifikasi baris demi baris di Fase 1 |

## 7. Observasi Penting untuk Fase Berikutnya

1. **`ext-sodium` hanya di `suggest`** — instalasi default `composer install` pada host tanpa sodium gagal hanya di runtime mode AEAD. Wajib diperbaiki saat migrasi 8.3.
2. **Proyek tumbuh jauh dari scope "3 mode"** — ada streaming file, storage adapter cloud, compression, delivery link, idempotency, webhook, PQ (ML-DSA-44), RFC 9421 bridge. Luas permukaan audit Fase 1 = semua 57 file.
3. Stale docs: baseline prompt lama (134 test, `verify()` 4-param) sudah usang; ukuran & API aktual adalah di atas.
4. Tidak ada tool lint phpcs/cs-fixer; hanya `php -l` di CI. Pertimbangkan Dan sarqa di roadmap: PHPStan level max (saat ini 5), phpcs, renyaan coverage.
5. `composer.lock` ter-track + auto-sync workflow; perhatikan saat update platform 8.3.0.
6. Field `version` di composer.json harus dihapus saat rilis via tag/Packagist.
