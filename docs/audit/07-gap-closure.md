# Fase 7b - Penutupan Gap Audit

> Tanggal: 2026-11-03 | Branch: `audit/phase-0-baseline` | Dokumen ini menutup gap yang teridentifikasi saat recheck terhadap `docs/securepayload-mega-audit-prompt.md`.

## 1. Status Temuan Lama (baseline prompt)

Diverifikasi ulang terhadap kode HEAD; klasifikasi: Sudah diperbaiki / Masih terbuka / Berubah.

| ID | Status | Bukti |
|---|---|---|
| SEC-01 | **Masih terbuka** (usulan protokol v5, setara SEC-08) | `src/Protocol/Aead.php:12-20` AAD default hanya `'v{ver}'` + `ts`; `boundHeaders` opt-in (`SecurePayloadConfig.php:516,729`). Mitigasi parsial: nonce terikat method/path/query (`Aead.php:34-40`) |
| SEC-02 | Sudah diperbaiki | Anti-downgrade dari config server: `SecurePayloadConfig.php:202,276-281`; header algoritma menyimpang ditolak `RequestVerifier.php:248-253` |
| SEC-03 | Sudah diperbaiki | `KMS/EnvKeyProvider.php:33-45` tanpa fallback global; absen = `null` (fail-closed) + `:51-61` |
| SEC-04 | Berubah (file lane aman; sisa PSR-16) | `ReplayGuard.php:64-128` (fail-closed, flock + double-check, symlink reject). Residual: `Psr16ReplayStore.php:47,78` default `requireAtomic=false` (mitigasi: dokumentasi UPGRADE.md) |
| SEC-05 | Sudah diperbaiki | `5487b65`; `SecurePayload.php:307-310,521-524` |
| SEC-06 | Sudah diperbaiki | `84f763a`; `SecurePayloadConfig.php:186,291-317`; `EnvKeyProvider.php:51-61` |
| SEC-07 | Sudah diperbaiki | `CurlTransport.php:57-58` VERIFYPEER=true, VERIFYHOST=2; protokol http/https `:62-66`; FOLLOWLOCATION=false `:67` |
| QUAL-01 | Sudah diperbaiki | 0 `addslashes`; `KeyManager.php:229-240` `sqlQuote()` |
| QUAL-02 | Sudah diperbaiki | `d5927c8`: `GeneratedKeyResult.php`, `KeyRotationResult.php` file terpisah |
| QUAL-03 | Berubah (portabilitas, bukan keamanan) | Backtick 2 baris (`KeyManager.php:149,170`) dengan whitelist identifier `:215` + `sqlQuote` `:232-240` |
| QUAL-04 | Sudah diperbaiki | Operator `and`/`or` boolean = 0 di `src/` |
| QUAL-05 | Sudah diperbaiki | `curl_init` tunggal untuk transport (`CurlTransport.php:51`) dipakai `send()/sendFile()`; sisa duplikasi kecil di `VaultKms.php:150` (konteks KMS privat) |
| QUAL-06 | Berubah (dipertahankan, bukan dead-code) | `self::upper` dipakai normalisasi header: `ResponseBuilder.php:45-47`, `RequestVerifier.php:87-91`, dll. |
| QUAL-07 | Sudah diperbaiki | `RequestVerifier.php:229` inisialisasi + guard `isset()` `:261,324` |
| PERF-01 | Sudah diperbaiki | GC nonce berjalan + configurable: `ReplayGuard.php:31-34,137-168`; `3beb531`, `aa9962e` |
| DOC-01 | Sudah diperbaiki | `verify(...)` 5 argumen di `SecurePayload.php:292`; README (4 lokasi) sudah 5 argumen |
| DOC-02 | Sudah diperbaiki | `SecurePayload.php:353`; `FilePayloadService.php:79` |
| DOC-03 | Berubah | `KeyManager::toArray()` pindah ke `GeneratedKeyResult.php:27`; komentar bersih `:33-34` |

## 2. Sweep 1G (kualitas kode berdampak keamanan)

| Pola | Temuan | Verdict |
|---|---|---|
| `eval(` / `extract(` / `unserialize(` / `serialize(` | 0 | aman |
| `@` suppression | 22, seluruhnya I/O best-effort (`ReplayGuard.php:124,160-165`, `JsonlSecurityEventExporter.php:174-219`, `PayloadSchemaValidator.php:124`) | aman; nihil di jalur kripto |
| `==` / `!=` longgar | 0 (hanya di docblock `SecureLinkVerifier.php:88,90`) | aman |
| `in_array(` | 11, semua strict (`true`) | aman |
| `md5(` / `sha1(` | 0 | aman |
| `rand(` / `mt_rand(` / `uniqid(` / `array_rand(` | 0 | aman (entropy: `random_int`/`random_bytes`) |
| `assert(` | 0 | aman |
| include/require dinamis | 0 | aman |
| `exec`/`shell_exec`/`system`/`passthru` | 0 | aman |
| Regex nested-quantifier | 0 | aman |
| Properti `static` | 0 | aman (tidak ada state lintas-request) |
| `global` | 0 | aman |

## 3. Gap closure (hasil eksekusi)

| Gap | Isi | Status |
|---|---|---|
| GAP 1 | Coverage terukur | **Selesai**: 86,30% line (3264/3782), 66,76% method (235/352) via Xdebug 3.5.1 PHP 8.4.12 — di bawah klaim basi ~93%; lihat §4 |
| GAP 2 | Sweep 1G | **Selesai** (§2) |
| GAP 3 | `composer analyse/cs-check/audit` + lint portabel | **Selesai**: `composer.json` scripts (`test`, `stan`, `analyse`, `lint`, `cs-check`, `audit:deps`, `unused`, `mutation`) + `tools/lint.php` (60 file, 0 gagal). Script `audit` diganti `audit:deps` karena menimpa command bawaan Composer |
| GAP 4 | Tabel Status Temuan Lama | **Selesai** (§1) |
| GAP 5 | Keputusan `roave/security-advisories` | **Selesai**: tidak ditambahkan; diganti `composer audit:deps` + dependabot composer/actions/npm. Alasan: roave menambah konflik resolusi dev dan tidak menambah cakupan dibanding `composer audit` di CI |
| GAP 6 | PHPStan level max | **Selesai**: level 9 (max), 0 error, tanpa baseline/`@phpstan-ignore`; lihat §4 |
| GAP 7 | Infection mutation testing | **Selesai (baseline)**: terpasang dev + config + script; hasil sampel §5 |
| GAP 8 | composer-unused / require-checker / lisensi | **Selesai**: 0 unused, 0 unknown symbol, lisensi MIT/BSD-3-Clause; lihat §5 |
| GAP 9 | Uji contoh README | **Selesai**: `tests/Unit/ReadmeExamplesTest.php`; lihat §6 |
| GAP 10 | Fuzz/property test kanonikalisasi + race-process replay | **Selesai**: `CanonicalPropertyTest` + `ReplayRaceProcessTest`; lihat §6 |
| GAP 11 | Template AUDIT_REPORT Fase 7 | **Selesai** (`docs/AUDIT_REPORT.md` direstrukturisasi) |
| GAP 12 | Template ROADMAP P0-P3 + milestone | **Selesai** (`docs/ROADMAP.md` §Post-Audit) |

## 4. Verifikasi kualitas

- **PHPStan level 9 (max)** — `phpstan.neon` level 9, path `src`, tanpa baseline dan tanpa `@phpstan-ignore`; `vendor/bin/phpstan analyse -c phpstan.neon` → `[OK] No errors` (exit 0). Perbaikan dilakukan per batch (narrowing tipe via `is_scalar`/`is_string` guard, docblock array shape, callable pair tersimpan); tidak ada perubahan perilaku, tidak ada perubahan signature public/protected, tidak ada perubahan wire.
- **PHPUnit** — `Tests: 671, Assertions: 2486, PHPUnit Deprecations: 10, Skipped: 4.` — 0 failure, 0 error (2 skipped brotli, 2 skipped symlink). Dijalankan dengan PHP 8.3.30 + `-d error_reporting=32767`.
- **Coverage** — diukur via `vendor/bin/phpunit --coverage-text` di PHP 8.4.12 + Xdebug 3.5.1 (`XDEBUG_MODE=coverage`):
  - `Lines: 86.30% (3264/3782)`, `Methods: 66.76% (235/352)`, `Classes: 18.87% (10/53)` (metrik class = semua method tertutup).
  - **Di bawah klaim basi ~93%** — angka 93% berasal dari review lama (134 test) dan tidak pernah terverifikasi lokal (`00-baseline.md` mencatat driver coverage absen). Selisih terutama dari adapter opsional dan jalur error: `PayloadCompressor` 58,7%, `ReplayGuard` 61,25%, `VaultKms` 63,5%, `GcsStorageAdapter` 71,4%, `EnvelopeCodec` 77,6%, `LocalStorageAdapter` 79,1%, `WebhookVerifier` 79,2%, `ResponseVerifier` 79,3%.
- **Lint** — `php tools/lint.php` → 60 file diperiksa, 0 gagal.
- **PHPUnit config** — `phpunit.xml.dist` dinaikkan ke schema PHPUnit 10.5 (`<source>`, `failOnDeprecation="true"`, `cacheDirectory`); constraint dev diturunkan ke `phpunit/phpunit: ^10.5` (PHPUnit 9.6 tidak lagi menerima schema ini).

## 5. Tool tambahan (dev-only)

- **Infection 0.35.16** — dev-dep + `infection.json5` (`source: src`, text log ke `build/infection.log`) + script `composer mutation`. Butuh driver coverage; dijalankan dengan PHP 8.4.12 + Xdebug 3.5.1.
  - Sampel `src/Protocol/Canonical.php`: 26 mutant → 24 killed, 2 escaped (keduanya equivalent: penghapusan early-return `return '/'` / `return ''` yang hasil akhirnya identik); Mutation Code Coverage 100%, Covered MSI **92%**.
  - Sampel `src/Server/ReplayGuard.php`: 88 mutant → 53 killed, 35 escaped; Coverage 100%, Covered MSI **60%** — mengonfirmasi jalur GC/fallback file belum teruji kuat (line coverage 61,25%). Belum dijadikan gerbang CI; follow-up: perkuat test ReplayGuard sebelum menetapkan `minMsi`.
- **composer-unused 0.9.9** — dev-dep + script `composer unused`. Hasil: `Found 4 used, 0 unused, 0 ignored and 0 zombie packages` (php, ext-json, ext-hash, ext-sodium; scope `require`).
- **composer-require-checker 4.17.0** — dipasang global (butuh PHP ~8.4+, tidak bisa jadi dev-dep dengan `config.platform.php = 8.3.0`), dijalankan dengan PHP 8.4.12. Config `composer-require-checker.json` (whitelist 34 simbol opsional yang sudah terdokumentasi di `suggest`/guarded `extension_loaded`/`function_exists`: ext-curl, ext-fileinfo, ext-zlib, ext-PDO, ext-brotli, `getallheaders`, PSR-7/18/16). Hasil: `There were no unknown symbols found.` (exit 0).
- **Lisensi** — `composer licenses --format=json`: MIT 34 paket, BSD-3-Clause 25 paket; tidak ada lisensi copyleft.
- **Advisori** — `composer audit --locked`: `No security vulnerability advisories found.`
- **Catatan dependensi** — `infection/infection`, `icanhazstring/composer-unused` adalah dev-only; tidak ada runtime dep baru. `allow-plugins.infection/extension-installer = false`.

## 6. Test tambahan

- **`tests/Unit/ReadmeExamplesTest.php`** (4 method): alur client→server dari contoh README (`buildHeadersAndBody` + `verify`), alur response two-way (`buildResponse` + `verifyResponse` terikat nonce), `WebhookVerifier::verifyFromGlobals`, dan cek permukaan API (`method_exists` untuk 10 method `SecurePayload` + 2 method `WebhookVerifier`).
- **`tests/Unit/CanonicalPropertyTest.php`** (1 method, 600 assertions): 200 kasus query acak deterministik (seed 42), oracle referensi independen, invarian urutan-key dan determinisme, termasuk elemen array non-skalar (array bersarang, `stdClass`, `null`, `bool`) untuk menguji konversi string kosong.
- **`tests/Security/ReplayRaceProcessTest.php`** (1 method): 4 proses PHP paralel via `proc_open` + barrier file, memverifikasi request dengan nonce sama ke replay store file-based yang sama; tepat satu harus `OK` (sisanya replay ditolak). Cache nonce di `sys_get_temp_dir()` dibersihkan di `tearDown()`.
- Total suite: 671 test / 2486 assertions (naik dari 665/1860).
