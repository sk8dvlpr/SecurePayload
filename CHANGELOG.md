# Changelog

## [Unreleased]
### Security
- **SEC-05 `debugContext` option:** hasil `verify()`/`verifyResponse()` yang gagal tidak lagi selalu membawa konteks internal — opsi `debugContext` (bool, **default `true`** demi backward compatibility) menghilangkan kunci `'debug'` pada respons fail bila diset `false`. Gunakan `debugContext: false` pada produksi agar konteks exception tidak diekspos; default `true` mempertahankan perilaku lama.
- **NET-1 guard header injection:** `CurlTransport`/`Psr18Transport` menolak nama/nilai header mengandung CRLF (`BAD_REQUEST`, pesan hanya menyebut nama — nilai tidak diekho) sebelum `curl_init`/`createRequest`; header keamanan reserved (besaran baru `HttpTransportInterface::RESERVED_HEADERS`, nilai dari konstanta `HX_*` facade, perbandingan case-insensitive) tidak boleh disuntik via `extraHeaders` pada `SecurePayload::send()`/`sendFile()`. Konsolidasi merge `array_merge($headers, $extraHeaders)` yang redundan dihapus — header keamanan legit tidak lagi bisa ditimpa di wire.
- **NET-2 skema URL guard `Psr18Transport`:** skema selain http/https selalu ditolak (`BAD_REQUEST`, sebelum client PSR-18 dipanggil) dan skema non-https ditolak bila opsi konstruktor tambahan `requireHttps=true` (BC-safe, default `false`) — semantik setara `CurlTransport` (`CurlTransport` tidak berubah).
- **KM-2 validasi kunci fail-closed di provider (SEC-06 residual):** `EnvKeyProvider::load()` kini menolak (BAD_REQUEST) secret HMAC <32 byte serta `AEAD key`/`Ed25519` base64 yang tidak didekode tepat sepanjang byte yang diharapkan (AEAD 32, public 32, server secret 64); `DbKeyProvider::load()` menambahkan pemeriksaan yang sama pasca-load (HMAC ≥32 + base64 AEAD 32 byte). Nilai tidak disediakan tetap `null`; material kunci tidak pernah ter-echo pada pesan/context.
- **FILE-02 masking pesan SDK storage:** `S3StorageAdapter`/`GcsStorageAdapter::wrap()` tidak lagi menyematkan pesan SDK mentah di top-level `getMessage()` (bisa membocorkan bucket/endpoint) — pesan top-level generik per operasi; detail SDK pindah ke `context['sdkMessage'/'sdkException']` dan chain `$previous` tetap utuh.
- **FILE-03 guard double-extension:** `FileValidation::fileExtensionError()` kini menerima parameter opsional `?string $name` — bila nama file lengkap dipass, segmen apa pun SEBELUM ekstensi terakhir yang termasuk daftar berbahaya ditolak (422), sehingga `evil.php.jpg` tidak lagi lolos sebagai `jpg`. `FilePayloadService::verifyFilePayload()` & `FileStreamService::verifyFileStream()` kini mempass nama; pemanggilan tanpa parameter `$name` → perilaku lama persis (BC-safe). Guard segmen tetap mengikuti opsi `block_dangerous` (termasuk custom block-list & `block_dangerous=false`).
- **NET-4/5 filter header webhook (opt-in):** `WebhookVerifier` tidak lagi butuh meneruskan SEMUA header `HTTP_*` unfiltered — opsi konfigurasi baru `webhookHeaderFilter` (bool, **default `false`** = pass-through penuh, BC-safe). Bila true, hanya header yang dipakai verifikasi yang diteruskan: semua header `HX_*` protokol + header terikat AAD (`bindHeaders`) + `Content-Type`/`Content-Length` (allowlist via `SecurePayload::webhookHeaderAllowlist()`, pencocokan nama case-insensitive). Nilai eksplisit pada param konstruktor opsional `?bool $headerFilter` selalu menang; tanpa param → fallback ke opsi config server. Filter tidak mengubah hasil verifikasi — hanya higiene daftar header yang diteruskan ke `verify()`.
- **DOS-04 cap cardinality label Prometheus:** `PrometheusSecurityExporter` kini memakai batas `maxLabelSeries` (opsi konstruktor, default konstanta baru `MAX_LABEL_SERIES = 10000`) — kombinasi label BARU di atas batas berhenti dicatat dan dihitung ke counter overflow; seri yang sudah ada tidak pernah di-reset, dan tanpa overflow output render persis seperti sebelumnya. Saat overflow terjadi, baris metrik tambahan `<namespace>_security_event_series_overflow_total` (HELP/TYPE/gauge counter) ditambahkan; getter `getOverflowCount()` tersedia. Nilai `maxLabelSeries` tidak valid (<1 / bukan int) tidak pernah melempar — fallback ke konstanta default. Normal volume (tanpa labels atau cardinality rendah) tidak mengubah perilaku apa pun.

### Dependencies & Toolchain (2026-12-17)
- **Security advisories remediated:** root + 5 integration packages `composer audit --locked` bersih (symfony 7.4.27, laravel 13.48/testbench 11.4/phpunit 11.5.58); `npm audit` 0 untuk node-sdk/rn-sdk (fastify 5.12.10, vitest 5.1.2, express 4.22.3); Go SDK `fiber` 2.52.16, `echo` 4.16.6, `x/crypto` 0.62.0 + transitive patched, `govulncheck` bersih dengan Go 1.26.12; Python `pynacl>=1.6.2`.
- **Runtime requirement:** PHP ≥8.3.36 / ≥8.4.27 / ≥8.5.12 (CVE-2026-109618/109619); Go directive 1.26.12; Node `engines >=22.12` (CI Node 24).
- **CI/supply chain:** semua GitHub Actions SHA-pinned; dependabot rn-sdk (npm) + python-sdk (pip); Dockerfile envoy-authz digest-pinned `golang:1.26.12-alpine` + `alpine:3.25`; `sync-composer-lock.yml` pindah ke PHP 8.3.
- **Tests:** 2 `setAccessible()` deprecation PHP 8.5 dihapus dari test; suite 671/2486 lulus di PHP 8.3.30 dan 8.5.12.

## [3.2.1] - 2026-10-01
### Security
- **Auth-then-commit replay:** `RequestVerifier` commits nonce only after successful AEAD/signature verification (prevents unauthenticated nonce burn / store pollution).
- **ReplayGuard fail-closed:** `fopen`/`flock` failures throw `SERVER_ERROR` instead of silently accepting; nonce files `chmod 0600`; symlink GC cleanup; GC batch cap.
- **Symlink rejection in file fallback:** `ReplayGuard::checkReplay()` now rejects `symlink()` in shared temp dir before `file_exists`/`fopen` (fail-closed; SEC-09).
- **GC probability configurable:** opsi `gcProbability` (int, default 500 = `random_int(1,500)===1`; `0` nonaktifkan GC total; nilai <0 invalid → BAD_REQUEST). ReplayGuard menggunakan `config->getGcProbability()` (fix SEC-12).
- **DOS-7 request size limits:** opsi `maxBodyBytes` (default 1 MiB), `maxHeaderBytes` (default 65536), `maxQueryParams` (default 100); masing-masing `0` nonaktifkan; nilai negatif → BAD_REQUEST di konstruktor. Penolakan terjadi di `RequestVerifier::verifyOrThrow()` sebelum timestamp/replay/key loading/decrypt (CVE-2026-109618/109619 memory-safety posture). SEC-07.
- **`requireReplayStore` option:** fail closed at construct when set without a `replayStore` (multi-server safe-by-default opt-in).
- **`verifyFilePayload($…, $constraints, $query)`:** passes server-derived query into `verify()` (fixes empty-query signature mismatch).
- **File `max_size`:** reject oversized base64 *before* decode; always enforce actual decoded length.
- **Filename sanitization:** `FileValidation::sanitizeFileName()` (NUL, reserved Windows names, RTL, path segments) on payload + stream paths.
- **EnvKeyProvider:** reject `clientId`/`keyId` outside `[A-Za-z0-9_]` (closes `a-b`/`a_b` env collision).
- **KeyManager SQL export:** replace `addslashes()` with charset-safe `KeyManager::sqlQuote()`.
- **CurlTransport:** timeouts, `CURLOPT_PROTOCOLS` http/https only, optional `requireHttps`; remove deprecated `curl_close` (also VaultKms / examples).
- **CLI `keys:generate` / `keys:rotate`:** secrets masked by default; `--output-file` (0600) or `--show-secrets`.
- **Prometheus `escapeLabel`:** strip CR/NUL to reduce label injection.
- **Psr16ReplayStore:** optional `$requireAtomic` constructor flag.
- **Node/Go SDK (WS-H follow-up):** `rawURLEncode` parity with PHP `rawurlencode` (`!*'()`); Node `timingSafeEqual` for nonce/digest/HMAC; auth-then-commit replay in Node+Go; fixture case for special query chars; Node package description → v4.
- `SECURITY.md`, Dependabot, CI PHP **8.4/8.5**, `.gitattributes` dist exclusions, AGENTS/CLAUDE → **3.2.1**.
- Security tests: `tests/Security/MegaAuditRemediationTest.php`.

### Notes
- Wire protocol v3/v4 **tidak berubah**.
- EnvKeyProvider kini menolak `clientId`/`keyId` di luar `[A-Za-z0-9_]` (mis. hyphen) — sengaja untuk menutup collision env; sesuaikan id jika masih memakai karakter lain.
- Opt-in baru (default tetap backward compatible): `requireReplayStore`, CurlTransport `requireHttps`, `Psr16ReplayStore` flag `$requireAtomic`.

## [3.2.0] - 2026-08-26
Milestone M1 watermark forensik, M5 compression/payloadSchema/idempotency, M6 dashboard admin, key lifecycle + destroy, secure file storage & delivery, observability JSONL, CLI doctor, SDK Python/RN/Kong/Envoy. Tidak ada perubahan wire protocol v4; sepenuhnya backward compatible terhadap 3.1.x.

## [3.1.0] - 2026-07-10
### Added
- **Post-quantum hybrid signing (Phase 18d)**:
  - `signAlg` = `hybrid-mldsa44-ed25519` (`SecurePayload::SIGN_ALG_HYBRID`)
  - Header algorithm `HYBRID-MLDSA44-ED25519` — wire: `base64(ed25519_sig ‖ mldsa_sig)`
  - `SecurePayload\Crypto\PqSignerInterface` + opsi konstruktor `pqSigner` (wajib untuk hybrid)
  - Field kunci: `mldsaSecretKeyB64`, `mldsaPublicKeyB64`, `mldsaSecretKeyServerB64`, `mldsaPublicKeyServerB64`
  - `docs/POST_QUANTUM.md`

### Notes
- Opt-in; tanpa `pqSigner` konstruktor gagal. Stub tes bukan kriptografi PQ nyata.

## [3.0.0] - 2026-07-10
### Changed
- **Wire protocol v4 (Phase 18c)** — `SecurePayload::DEFAULT_VERSION = '4'` (breaking default).
  - Non-file JSON sama seperti v3; label HKDF/AAD memakai string versi `"4"`.
  - Satu instance hanya menerima versi yang dikonfigurasi (tidak dual-accept).
  - Gunakan `version => '3'` untuk kompatibilitas eksplisit.

### Added
- Multipart file stream: `buildFileStreamMultipartRequest()` / `verifyFileStreamMultipart()`
  - Body HTTP: parts `payload` (body SP manifest) + `ciphertext`; header `X-SP-Multipart: 1`
- `docs/fixtures/v4/` (primitive minimal) + `V4PrimitiveVectorsTest`
- Node/Go SDK: `DEFAULT_VERSION` / `DefaultVersion` = `"4"`

## [2.11.0] - 2026-07-10
### Added
- **RFC 9421 bridge (Phase 18b)**: `SecurePayload\Interop\Rfc9421Bridge`
  - `exportFromSecureHeaders()` → `Signature-Input` / `Signature` / `Content-Digest`
  - `verifyMapped()` — validasi digest + komponen wajib, lalu `SecurePayload::verify()`
  - `docs/RFC9421_BRIDGE.md`, `examples/interop/rfc9421.php`

### Notes
- Aditif; tidak mengubah wire SP. Go middleware (Phase 18a) di `packages/go-sdk/middleware`.

## [2.10.0] - 2026-07-10
### Added
- **Ekosistem & Observability (Phase 17)**:
  - `SecurePayload\Webhook\WebhookVerifier` — helper verifikasi webhook (`verifyFromGlobals`, `verifyFromRequest`)
  - `SecurePayload\Observability\OpenTelemetrySecurityExporter` — span OpenTelemetry dari `onSecurityEvent` (opsional, duck typing tracer)
  - Node SDK: middleware Express (`verifySecurePayload`) dan plugin Fastify (`fastifySecurePayloadPlugin`)
  - `docs/MTLS_DEPLOYMENT.md` — panduan mTLS + SecurePayload (transport vs aplikasi)
  - Contoh: `examples/webhook/verify.php`, `examples/observability/opentelemetry.php`

### Notes
- Murni aditif: **tidak mengubah format wire** protokol v3. `open-telemetry/sdk`, `express`, `fastify` opsional.

## [2.9.0] - 2026-07-10
### Changed
- **Refactor Core (Phase 16)** — modularisasi internal `SecurePayload.php` tanpa mengubah wire protocol v3:
  - `src/Protocol/` — `Canonical`, `Digest`, `Messages`, `Aead`, `Hkdf` (static helpers; facade tetap delegasi via `SecurePayload::…`)
  - `src/Internal/SecurePayloadConfig.php` — state konstruktor + helper kriptografi bersama
  - `src/Client/RequestBuilder.php` — `buildHeadersAndBody`
  - `src/Server/RequestVerifier.php`, `ReplayGuard.php` — verifikasi request + anti-replay
  - `src/Response/ResponseBuilder.php`, `ResponseVerifier.php`
  - `src/File/` — `FilePayloadService`, `FileStreamService`, `FileValidation`
  - `src/SecurePayload.php` — facade tipis (~400 baris): konstanta publik + delegasi

### Notes
- **Tidak ada breaking change** pada API publik atau format wire v3. Framework packages tidak perlu diubah.

## [2.8.0] - 2026-07-09
### Added
- **Enterprise Operations (Phase 15)** — adapter KMS multi-cloud dan exporter Prometheus:
  - `SecurePayload\KMS\GcpKms` — GCP Cloud KMS (`additionalAuthenticatedData` binding AAD context). Dependency opsional: `google/cloud-kms`.
  - `SecurePayload\KMS\AzureKeyVaultKms` — Azure Key Vault Cryptography (`additionalAuthenticatedData`). Dependency opsional: `azure/keyvault-keys`.
  - `SecurePayload\Observability\PrometheusSecurityExporter` — counter `securepayload_security_events_total` dari hook `onSecurityEvent`; label `client_id`/`key_id` opt-in (cardinality).
  - Contoh: `examples/observability/prometheus.php`.

### Notes
- Murni aditif: **tidak mengubah format wire** protokol v3. OpenTelemetry ditunda ke backlog.

## [2.7.1] - 2026-07-09
### Added
- **Cross-Language SDKs (Phase 14)** — SDK Node.js/TypeScript dan Go untuk protokol v3 (byte-exact):
  - `packages/node-sdk` — API `buildHeadersAndBody`, `verify`, `buildResponse`, `verifyResponse`; conformance v3 + interop PHP; CI job `node-sdk`
  - `packages/go-sdk` — mirror Node/PHP; primitive + wire + negative conformance; smoke interop Go↔PHP; CI job `go-sdk`

### Notes
- Tidak mengubah wire format PHP core (`sk8dvlpr/securepayload` tetap v2.7.x). SDK terpisah di monorepo.

## [2.7.0] - 2026-06-23
### Added
- **Observability & Audit Hooks (Phase 8)** — opsi konstruktor `onSecurityEvent: fn(string $event, array $context): void` untuk meneruskan event keamanan ke SIEM / rate-limiter.
  - Event diemit pada: timestamp di luar batas (`timestamp_invalid`), replay terdeteksi (`replay_detected`), dekripsi gagal (`decrypt_failed`), signature invalid (`signature_invalid`), key tidak ditemukan (`key_not_found`), dan nonce mismatch (`nonce_mismatch`) — tersedia sebagai konstanta `SecurePayload::EVENT_*`.
  - Context event hanya memuat data non-rahasia (`clientId`/`keyId` + penanda ringan) — **tidak pernah** secret, plaintext, atau ciphertext.

### Notes
- Murni aditif & observasional: **tidak mengubah alur/keamanan verifikasi** maupun format wire. Exception dari callback ditelan agar observability tidak pernah memengaruhi verifikasi.

## [2.6.0] - 2026-06-22
### Added
- **Adapter Cloud KMS (Phase 7)** — implementasi `Kms` (`wrap()`/`unwrap()`) untuk penyedia terkelola:
  - `SecurePayload\KMS\VaultKms` — HashiCorp Vault **Transit** engine (token auth, transport HTTP injectable, default cURL). AAD context dipetakan ke parameter `context` Transit (memerlukan kunci `derived=true`).
  - `SecurePayload\KMS\AwsKms` — membungkus `Aws\Kms\KmsClient` (dependensi opsional). AAD context dipetakan ke **EncryptionContext** AWS KMS.
- Kedua adapter menjaga kontrak AAD context `['client_id','key_id','purpose']`, konsisten dengan `LocalKms`, dan langsung dapat di-inject ke `DbKeyProvider`/`KeyManager`.
- `aws/aws-sdk-php` ditambahkan ke `suggest` (opsional, tidak masuk core).

### Notes
- **Tidak mengubah format wire** — hanya mekanisme *wrap/unwrap* kunci AEAD di server. Aditif murni; tidak ada kenaikan `version`.

## [2.5.0] - 2026-06-22
### Added
- **Streaming AEAD untuk file besar (Phase 6)**: API baru `buildFileStream()` / `verifyFileStream()` yang memproses file **per-chunk** memakai XChaCha20-Poly1305 *secretstream* — tanpa memuat seluruh file ke memori (berbeda dari `buildFilePayload()` yang base64 in-memory).
  - `buildFileStream(src, dest, meta, chunkSize=64KiB)` menulis ciphertext ber-frame ke `dest` dan mengembalikan **manifest** kecil (nama, ukuran, MIME, header secretstream, digest ciphertext) untuk dikirim & ditandatangani lewat jalur request biasa.
  - `verifyFileStream(enc, manifest, dest, constraints)` mendekripsi per-chunk dengan validasi keamanan file yang sama (`max_size`, `allowed_exts`, `block_dangerous`, `strict_mime` magic-byte sniffing).
  - Kunci stream diturunkan dari AEAD key instance; mendukung opsi `deriveKeys` (purpose `sp-aead-stream`).
  - Contoh `examples/file-stream/` (sender + receiver).

### Security
- Proteksi **truncation & append**: penanda akhir `TAG_FINAL` wajib ada dan tunggal; data setelahnya ditolak.
- **Digest ciphertext** dicocokkan terhadap manifest yang sudah ditandatangani; tiap chunk diautentikasi tag Poly1305.
- **GAGAL-TERTUTUP**: bila verifikasi gagal di tahap mana pun, file plaintext parsial di `dest` otomatis dihapus.

### Changed
- Logika validasi ekstensi & MIME file diekstrak menjadi helper bersama (dipakai `verifyFilePayload` dan `verifyFileStream`) — perilaku & pesan error tidak berubah.

## [2.4.0] - 2026-06-22
### Added
- **Derivasi subkey via HKDF (Phase 5)**: opsi opt-in `deriveKeys: bool`. Bila aktif, kunci HMAC & AEAD yang disuplai diperlakukan sebagai **master key** dan subkey per-fungsi diturunkan via `hash_hkdf('sha256', ...)`. Pemisahan domain: enkripsi request, enkripsi response, signing request, dan signing response masing-masing memakai subkey berbeda (`sp-aead-req`, `sp-aead-resp`, `sp-sign-req`, `sp-sign-resp`), sehingga kompromi satu subkey tidak meruntuhkan fungsi lain.
  - Helper publik `SecurePayload::deriveKey(string $master, string $purpose, int $len = 32): string` untuk derivasi HKDF terdokumentasi.
  - Label `info` HKDF diikat ke versi protokol (`...|v{version}`), sehingga subkey otomatis berbeda antar versi.
  - **Tidak** berlaku untuk signing Ed25519 (sudah asimetris) — hanya HMAC & AEAD yang diturunkan.

### Security
- `deriveKeys` **WAJIB identik di client & server**. Konfigurasi yang tidak cocok GAGAL-TERTUTUP (signature/dekripsi invalid) — tidak ada jalur downgrade diam-diam.

### Notes
- Opt-in dan **backward-compatible**: default `deriveKeys = false` → kunci dipakai langsung, perilaku wire byte-identik dengan v2.3.0. Karena itu `DEFAULT_VERSION` tetap `'3'` (tidak ada kenaikan versi paksaan untuk fitur opsional). Saat diaktifkan, format efektif berubah; pastikan kedua sisi sinkron.

## [2.3.0] - 2026-06-19
### Added
- **Adapter replay-store PSR-16 (Phase 4)**: `SecurePayload\ReplayStore\Psr16ReplayStore` membungkus cache `Psr\SimpleCache\CacheInterface` apa pun menjadi callable `replayStore` (`fn(string $key, int $ttl): bool`). Bersifat *invokable* sehingga bisa langsung dipasang sebagai `replayStore`.
  - Memakai jalur **atomik** `add()` bila cache yang dibungkus menyediakannya; jatuh ke `has()+set()` (best-effort) untuk PSR-16 murni. Method `isAtomic()` untuk diagnostik.
- **Contoh replay-store siap pakai** di `examples/replay-store/`: `redis.php` (`SET NX`), `memcached.php` (`add()`), dan `psr16.php` (adapter bawaan), beserta dokumentasi jaminan atomicity.
- Dependensi opsional `psr/simple-cache` ditambahkan ke `suggest` (dan `require-dev` untuk pengujian) — **tidak** wajib bagi konsumen yang tidak memakai adapter ini.

### Notes
- Phase 4 bersifat **aditif murni** — tidak mengubah format wire maupun titik ekstensi `replayStore` yang sudah ada; tidak ada kenaikan `version` protokol.

## [2.2.0] - 2026-06-18
### Security
- **Binding timestamp ke AAD (Phase 3)**: `X-Timestamp` request kini selalu diikat ke AAD AEAD. Pada mode `aead` (yang tidak ditandatangani HMAC), manipulasi timestamp otomatis menggagalkan dekripsi — bukan hanya ditolak oleh validasi kesegaran.
- **Binding header kritikal ke AAD**: opsi konstruktor baru `bindHeaders: string[]` (mis. `['Content-Type']`). Nilai header yang terdaftar diikat ke AAD; perubahan **maupun penghapusan** nilainya menggagalkan dekripsi. Nama header diperlakukan case-insensitive dan diurutkan (`ksort`) agar AAD identik di client & server. Konfigurasi WAJIB sama di kedua sisi.
- **Binding timestamp response ke AAD**: `X-Resp-Timestamp` kini diikat ke AAD response, simetris dengan jalur request.

### Added
- Parameter opsional `$extraHeaders` pada `buildHeadersAndBody()` dan `buildFilePayload()` untuk memasok nilai header (termasuk yang diikat) di sisi client; juga ikut diteruskan oleh `send()`/`sendFile()`.

### Changed
- **Breaking Change (wire format)**: `DEFAULT_VERSION` dinaikkan dari `'2'` ke `'3'` karena format AAD berubah. Ciphertext lama (v2) tidak akan terdekripsi; client & server harus migrasi serempak. Binding timestamp/header ke AAD kini **tidak bersyarat** — menyetel `version` ke nilai lama hanya mengubah label versi, bukan mengembalikan perilaku AAD lama. Untuk tetap memakai protokol lama sepenuhnya, tahan pemutakhiran library.

## [2.1.0] - 2026-06-17
### Added
- **Pengamanan response dua arah** (Two-Way Integrity): `buildResponse()` (server) menghasilkan response tertanda tangan/terenkripsi, `verifyResponse()` / `verifyResponseOrThrow()` (client) memverifikasinya. Mengikuti mode instance (hmac/aead/both).
  - Response **diikat ke nonce request asal** (dimasukkan ke pesan kanonik & AAD, tidak ditransmisikan) sehingga tidak bisa dipindah (replay/relocation) ke konteks request lain.
  - Header response memakai namespace terpisah `X-Resp-*` agar tidak bentrok dengan header request.
  - Validasi kesegaran timestamp response dan anti-downgrade AEAD pada mode aead/both.
- **Catatan:** tanda tangan response memakai HMAC-SHA256 dengan secret bersama (bukan Ed25519), karena server tidak memegang private key client; pada mode aead/both autentisitas dijamin oleh AEAD tag. Tanda tangan response asimetris penuh (keypair server) menjadi kandidat phase berikutnya.

## [2.0.0] - 2026-06-17
### Added
- **Tanda tangan asimetris Ed25519** (`signAlg => 'ed25519'`): client menandatangani dengan secret key, server memverifikasi dengan public key (libsodium `crypto_sign`). Memberi *non-repudiation* dan memperkecil blast-radius bila kunci server bocor (server tidak lagi bisa memalsukan request client). HMAC (`signAlg => 'hmac'`) tetap default.
  - Opsi konstruktor baru: `signAlg`, `ed25519SecretKeyB64` (client).
  - `keyLoader`/provider kini dapat mengembalikan `ed25519PublicKeyB64` (server).
  - `KeyManager::generateEd25519KeyPair()` untuk membangkitkan pasangan kunci.
  - `EnvKeyProvider`: membaca `SECUREPAYLOAD_{CID}_{KID}_ED25519_PUBLIC_B64`.
  - `DbKeyProvider`: kolom opsional `ed25519_public_b64` (aktifkan via `opts['useEd25519'] = true`).

### Security
- Algoritma tanda tangan ditentukan oleh konfigurasi server (`signAlg`), **bukan** dari header `X-Signature-Algorithm`. Header yang tidak cocok ditolak — mencegah downgrade tanda tangan (Ed25519 ↔ HMAC).

### Changed
- **Breaking Change**: `DEFAULT_VERSION` dinaikkan dari `'1'` ke `'2'`. Client dan server harus memakai versi protokol yang sama; lakukan migrasi serempak. Pengguna yang ingin tetap di protokol lama dapat menyetel `version => '1'` secara eksplisit di kedua sisi.

## [1.3.0] - 2026-01-20
### Added
- **File Upload Support**: Added secure file transfer capabilities.
  - `buildFilePayload($url, $method, $filePath, [$data])`: Create payload with Base64 encoded file.
  - `sendFile(...)`: Wrapper to send file securely in one line.
  - `verifyFilePayload(...)`: Server-side verification including size limit, extension checking, and **Strict MIME-Type Sniffing** to prevent extension spoofing.
- **Enhanced Payload**: The library now supports encapsulating file attachments within the secure JSON payload.

## [1.2.0] - 2026-01-20
### Security
- **[CRITICAL]** Fixed signature spoofing vulnerability in `verifySimple()`. The method now REQUIRES `$method` and `$path` parameters to be passed explicitly from the server's context, instead of trusting the `X-Canonical-Request` header.
- Fixed race condition in default file-based replay protection using `flock`.

### Added
- **KeyManager**: New utility class in `src/KMS/KeyManager.php` to simplified key generation, wrapping (encryption), and SQL export for multi-client setups.
- **Native PHP Example**: Added `examples/native/` demonstrating usage without frameworks.
- **Detailed Examples**: Added companion "Sender" (Client) examples for all frameworks (CI4, Laravel, Lumen, Slim, Symfony).

### Changed
- Refactored codebase to comply with **PSR-12** standards.
- Updated all Code Documentation (PHPDoc) to **Indonesian** language for better clarity.
- **Breaking Change**: `verifySimple` signature changed from `verifySimple($headers, $body)` to `verifySimple($headers, $body, $method, $path)`.

## [1.1.1] - 2025-09-23
### Added
- Unit tests untuk API `verifySimple()`:
  - HMAC / AEAD / BOTH happy path
  - Missing `X-Canonical-Request`
  - Replay detection dengan custom `replayStore`
  - Timestamp out-of-range (HMAC; rekalkulasi signature agar isolasi error timing)
  - AEAD nonce mismatch (BOTH)
  - Body digest mismatch (HMAC)
  - Signature mismatch (HMAC)

### Notes
- Test AEAD/BOTH otomatis `markTestSkipped` jika `ext-sodium` tidak tersedia.
- Semua test menggunakan API simple (`verifySimple($headers, $rawBody)`).

## [1.1.0] - 2025-09-23
### Added
- API simple verification: `verifySimple()` dan `verifySimpleOrThrow()` (server cukup headers + body).
- Header `X-Canonical-Request` (METHOD\nPATH\nQUERY) ditambahkan oleh client.

## [1.0.0] - 2025-09-01
### Added
- Rilis awal: HMAC / AEAD / BOTH, anti-replay, key via ENV/DB, LocalKms, unit test & CI.
