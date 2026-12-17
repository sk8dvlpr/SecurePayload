# Panduan Upgrade SecurePayload

## [Unreleased] — Catatan perubahan belum dirilis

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

### Dependensi & runtime (2026-12-17)

- **PHP runtime wajib patch**: PHP ≥8.3.36 / ≥8.4.27 / ≥8.5.12 (CVE-2026-109618/109619 di php-src, eksploitasi aktif — perhatian lingkungan runtime, bukan perubahan kode library).
- **Paket integrasi PHP** (`laravel`, `symfony`, `ci4`, `slim`, `cli`): `require.php` diselaraskan ke `^8.3` + `config.platform.php=8.3.0`; lockfile di-refresh (audit bersih). `packages/laravel` kini memakai Laravel 13 / Testbench 11 / PHPUnit 11.5.
- **Node SDK**: peer `fastify` naik `^4` → `^5.12.2` (breaking peer, butuh Fastify 5); dev fastify 5.12.10, vitest 5.1.2; `engines.node >= 22.12` (CI Node 24).
- **React Native SDK**: vitest `^2.1.0` → `^5.1.2`; `engines.node >= 22.12`.
- **Go SDK / Envoy authz**: `fiber` 2.52.16, `echo` 4.16.6, `x/crypto` 0.62.0, transitive `brotli`/`fasthttp`/`compress` dipatch; `go` directive 1.26.12 (wajib toolchain Go ≥1.26.12; `govulncheck` bersih). `fiber` v2 sudah deprecated upstream — migrasi ke Fiber v3 dicatat backlog.
- **Python SDK**: `pynacl>=1.6.2` (libsodium build pasca-fix CVE-2025-69277).
- **Workflows**: semua `uses:` di-pin ke commit SHA; `deploy-guide.yml` + `sync-composer-lock.yml` ikut dipin; dependabot ditambah untuk rn-sdk (npm) dan python-sdk (pip).

### Rekomendasi produksi

- **Replay store wajib atomic** di lingkungan multi-server: gunakan `Psr16ReplayStore` dengan `requireAtomic=true` atau store Redis SETNX-backed. Ini realisasi mitigasi KM-1.
- **Defaults ukuran request sekarang membatasi**: body 1 MiB / header 64 KiB / 100 query params — sesuaikan opsi jika API legitim melebihi batas ini.

### Protokol v5 (usulan)

- **SEC-08 (AAD context binding)** + **SEC-10 (path canonicalization)** ditunda menunggu keputusan protokol v5 — lihat [`docs/audit/01-security-findings.md`](docs/audit/01-security-findings.md) dan [`docs/audit/04-fixes.md`](docs/audit/04-fixes.md) §3.