# Panduan Upgrade SecurePayload

## [4.0.0] — 2026-12-18

### Strict canonical nonce (breaking, v5 + legacy header check)

- **Header `X-Nonce`/`X-Resp-Nonce`** wajib base64 standar kanonik dari tepat 16 byte (`base64_encode(16 bytes)`, 24 karakter berakhiran `==`). Whitespace, padding hilang/berubah, pad bits non-konik, atau hasil decode ≠ 16 byte ditolak `400 BAD_REQUEST` sebelum replay/dekripsi — fallback byte nol dihapus. Menutup replay bypass lewat variasi encoding nonce.
- **Primitif derivasi nonce** menolak input invalid/non-konik/panjang salah (`InvalidArgumentException` / error setara). Custom `nonceGenerator`/`respNonceGenerator` wajib mengembalikan format kanonik tersebut.
- **Replay key** memakai nonce kanonik (identik dengan raw untuk nonce valid); timestamp tidak termasuk di key.
- **Legacy v4 via `allowLegacyV4 => true`** menerima validasi header nonce strict yang sama — bukan pelonggaran.

### Opsi baru (opt-in, BC-safe)

- **`debugContext`** (bool, default `true`): hasil `verify()`/`verifyResponse()` yang gagal tidak lagi selalu membawa konteks internal — opsi `debugContext: false` menghilangkan kunci `'debug'` pada respons fail bila diset. Default `true` mempertahankan backward compatibility; matikan pada produksi agar konteks internal tidak diekspos.
- **`requireReplayStore`** (bool, default `false`): gagal-tertutup pada konstruktor bila diset `true` tanpa `replayStore` yang diinject. Opt-in untuk multi-server safe-by-default.
- **Batas ukuran request** (int, default `maxBodyBytes=1048576` / `maxHeaderBytes=65536` / `maxQueryParams=100`): request yang melebihi batas ditolak SEBELUM decode/dekripsi; `0` menonaktifkan masing-masing. Lihat `docs/audit/04-fixes.md` (DOS-7).
- **`gcProbability`** (int, default `500`): probabilitas GC file nonce `1/N` per request; `0` = GC nonaktif.
- **`WebhookVerifier::verifyFromRequest()` opsi `webhookHeaderFilter`** (bool, default `false` = pass-through penuh, ala lama): bila `true`, hanya header allowlist yang diteruskan ke `verify()`. Bisa diset via config atau param konstruktor `?bool $headerFilter` (nilai eksplisit menang atas config).
- **`Psr18Transport` opsi tambahan `requireHttps`** (bool, default `false`): menolak skema non-https bila true. BC-safe, default tidak berubah.
- **`FileValidation` menolak double extension** (perubahan perilaku kecil): file dengan segmen dot berbahaya di nama, mis. `evil.php.jpg`, kini ditolak — bukan hanya ekstensi akhir.
- **Pesan exception S3/GCS** kini generic: detail SDK pindah ke `context['sdkMessage'/'sdkException']` dan chain `$previous` tetap utuh — catatan bagi siapa pun yang matching pada teks pesan.
- **`PrometheusSecurityExporter`**: jumlah seri label kini dibatasi (`MAX_LABEL_SERIES`, default 10000, bisa diatur via constructor); kombinasi baru melewati batas masuk counter overflow `*_security_event_series_overflow_total`, seri lama tidak di-reset.
- **Laravel bool env fail-closed**: `packages/laravel/config/securepayload.php` (`$envBool`) dan `SecurePayloadFactory::parseBool()` kini memetakan `1/true/yes/on`→true, `0/false/no/off`→false, null/`''`→default, dan nilai tak dikenal (mis. `disabled`)→default `false`. Sebelumnya `(bool) env(...)` membuat `off` menjadi `true`. Diterapkan ke `SECUREPAYLOAD_ALLOW_LEGACY_V4`, `SECUREPAYLOAD_DERIVE_KEYS`, `SECUREPAYLOAD_USE_KEY_LIFECYCLE`, `SECUREPAYLOAD_USE_ED25519`, `SECUREPAYLOAD_USE_ED25519_SERVER`, `SECUREPAYLOAD_HMAC_SECRET_IS_HEX`.
- **Go/Node SDK replay store default**: tanpa `ReplayStore`/`replayStore` eksplisit, server memakai in-memory TTL store per-instance (replay kedua `401`; single-process). Produksi multi-proses wajib injeksi shared store.
- **Python SDK version strict**: `Options.version` hanya menerima string persis `"3"`; nilai lain (`"5"`, `"4"`, `""`, non-string) melempar `SecurePayloadError(BAD_REQUEST, ...)` fail-closed.

### Dependensi & runtime (2026-12-17)

- **PHP runtime wajib patch**: PHP ≥8.3.38 / ≥8.4.29 / ≥8.5.14 / ≥8.6.1 (CVE-2026-109618/109619 di php-src, eksploitasi aktif — perhatian lingkungan runtime, bukan perubahan kode library). Library tetap `php: ^8.3`; PHP 8.2.37 hanya sampai EOL 2026-12-31 dan tidak didukung. CI matrix saat ini menguji PHP 8.3, 8.4, 8.5, 8.6 (+ `nightly` non-blocking).
- **Paket integrasi PHP** (`laravel`, `symfony`, `ci4`, `slim`, `cli`): `require.php` diselaraskan ke `^8.3` + `config.platform.php=8.3.0`; lockfile di-refresh (audit bersih). `packages/laravel` kini memakai Laravel 13 / Testbench 11 / PHPUnit 11.5.
- **Node SDK**: peer `fastify` naik `^4` → `^5.12.2` (breaking peer, butuh Fastify 5); dev fastify 5.12.10, vitest 5.1.2; `engines.node >= 22.12` (CI Node 24).
- **React Native SDK**: vitest `^2.1.0` → `^5.1.2`; `engines.node >= 22.12`.
- **Go SDK / Envoy authz**: `fiber` 2.52.16, `echo` 4.16.6, `x/crypto` 0.62.0, transitive `brotli`/`fasthttp`/`compress` dipatch; `go` directive 1.26.12 (wajib toolchain Go ≥1.26.12; `govulncheck` bersih). `fiber` v2 sudah deprecated upstream — migrasi ke Fiber v3 dicatat backlog.
- **Python SDK**: `pynacl>=1.6.2` (libsodium build pasca-fix CVE-2025-69277).
- **Workflows**: semua `uses:` di-pin ke commit SHA; `deploy-guide.yml` + `sync-composer-lock.yml` ikut dipin; dependabot ditambah untuk rn-sdk (npm) dan python-sdk (pip).

### M1 hardening (F-04..F-07)

- **F-04 `PayloadCompressor`**: dekompresi gzip kini streaming per-chunk dengan guard `maxBytes` per-chunk (`zlib.inflate` / fallback `inflate_init`+`inflate_add`, `CHUNK_SIZE` 65536) — bom gzip dihentikan sebelum seluruh output dialokasikan. **Batas brotli:** `brotli_uncompress()` single-shot dengan pre-check ukuran input dan post-check ukuran output; output penuh sempat dialokasikan sebelum cek. Untuk payload tidak tepercaya, **tolak `br`** (atau pakai gzip) sampai ekstensi menyediakan API streaming.
- **F-05 `Psr16IdempotencyStore` (breaking default)**: `$failClosed` default kini `true` — error pada `get()`/`set()` cache (termasuk `set()` mengembalikan `false`) melempar `SecurePayloadException` (kode 500). Opt-out perilaku fail-open lama: `new Psr16IdempotencyStore($cache, failClosed: false)`. Nilai cache non-array tetap dianggap miss.
- **F-06 `Psr16ReplayStore` (breaking default)**: `$requireAtomic` default kini `true` — konstruktor melempar `InvalidArgumentException` bila cache yang dibungkus tidak mengekspos `add()` atomik yang callable. Opt-out best-effort legacy: `new Psr16ReplayStore($cache, false)` (tetap ada jendela balapan pada konkurensi tinggi; produksi multi-server gunakan Redis `SET NX` / Memcached `add`).
- **F-07 header parsing**:
  - `WebhookVerifier::readHeadersFromServer()` menormalisasi semua nama header `HTTP_*` / `getallheaders()` ke lowercase (`_` → `-`), menggabungkan `Content-Type`/`Content-Length`, dan melempar `SecurePayloadException` UNPROCESSABLE (HTTP 422) bila dua header berbeda bernormalisasi ke nama sama dengan nilai berbeda.
  - `HttpResponseParser` mendukung folded continuation lines (baris diawali spasi/tab digabung ke header terakhir dengan satu spasi) dan menggabungkan header duplikat case-insensitive dengan `, `, mempertahankan casing asli kemunculan pertama.

### Rekomendasi produksi

- **Replay store wajib atomic** di lingkungan multi-server: `Psr16ReplayStore` kini `requireAtomic=true` secara default (konstruksi gagal bila `add()` tidak tersedia), atau gunakan store Redis `SET NX`-backed. Ini realisasi mitigasi KM-1.
- **Defaults ukuran request sekarang membatasi**: body 1 MiB / header 64 KiB / 100 query params — sesuaikan opsi jika API legitim melebihi batas ini.

### Protokol v5 (breaking) — migrasi dari v4

**Ringkasan breaking:** `SecurePayload::DEFAULT_VERSION` naik dari `'4'` ke `'5'`. Wire v5 **tidak kompatibel** dengan v4: AAD request, derivasi nonce AEAD, dan normalisasi path berubah.

| Area | v4 / v3 (legacy) | v5 |
|------|------------------|----|
| AAD request | `v{ver}` + `ts=` + sorted `h:` lines | `v5`, `ts=`, `client=`, `key=`, `m=`, `p=`, `q=`, lalu sorted `h:` lines |
| Nonce AEAD request | `SHA-256(METHOD \n normalizePath \n q \n seed)` | domain-separated `SHA-256("v5" \n METHOD \n normalizePath_v5 \n q \n seed)` |
| `normalizePath` | leading `/`, ltrim `/`, rtrim `/` | `rawurldecode` dulu, split `/`, skip empty/`.`, resolve `..` (pop stack, clamp root), collapse slash, tanpa trailing slash kecuali `/` |
| Response AAD/message | `resp-v4` | `resp-v5` (bentuk sama) |
| `X-Payload-Encoding` | Tidak terikat | Terikat otomatis bila header ada: bound header AAD `h:x-payload-encoding=<value>` + baris `enc=<value>` setelah `bd=sha256:...` di pesan tanda tangan (wire tanpa header identik) |

**Urutan migrasi yang disarankan (tanpa downtime):**

1. **Upgrade server lebih dulu** ke versi library dengan protokol v5. Bila masih ada client v4, aktifkan sementara `allowLegacyV4 => true` pada server v5. Server v5 akan menerima request ber-`X-Signature-Version: 4` memakai AAD/nonce/path **v4** dan membalas response dengan versi `'4'` agar client v4 dapat memverifikasinya.
2. **Upgrade client** ke versi library baru (default v5). Client dengan konfigurasi eksplisit `version => '4'` tetap memakai wire v4 dan **tidak** otomatis menjadi v5; client v5 menolak response v4.
3. **Matikan `allowLegacyV4`** (`false`, default) setelah seluruh client v5. Server v5 tanpa flag ini menolak request v4 (`BAD_REQUEST`).

**Catatan:**

- Client v3 tetap memakai `version => '3'` (wire v3 lama dipertahankan).
- SDK Node.js, Go, dan React Native diperbarui ke protokol v5; SDK Python sengaja tetap wire-v3.
- Fixtures baru ada di `docs/fixtures/v5/`; fixtures v3/v4 tetap dipertahankan untuk conformance legacy.
- Rilis: mayor **4.0.0** (2026-12-18) (lihat [`docs/ROADMAP.md`](docs/ROADMAP.md)).
- **SEC-08 (AAD context binding)** + **SEC-10 (path canonicalization)** kini terwujud di protokol v5 — lihat [`docs/PROTOCOL.md`](docs/PROTOCOL.md).