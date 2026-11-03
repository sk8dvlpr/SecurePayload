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
| GAP 1 | Coverage terukur | Lihat §4 (diukur via `phpdbg`) |
| GAP 2 | Sweep 1G | **Selesai** (§2) |
| GAP 3 | `composer analyse/cs-check/audit` + lint portabel | **Selesai**: `composer.json` scripts + `tools/lint.php` (60 file, 0 gagal) |
| GAP 4 | Tabel Status Temuan Lama | **Selesai** (§1) |
| GAP 5 | Keputusan `roave/security-advisories` | **Selesai**: tidak ditambahkan; diganti `composer audit` script + dependabot composer/actions/npm. Alasan: roave menambah konflik resolusi dev dan tidak menambah cakupan dibanding `composer audit` di CI |
| GAP 6 | PHPStan level max | Lihat §4 (hasil akhir lane) |
| GAP 7 | Infection mutation testing | Lihat §5 |
| GAP 8 | composer-unused / require-checker / lisensi | Lihat §5 |
| GAP 9 | Uji contoh README | Lihat §6 |
| GAP 10 | Fuzz/property test kanonikalisasi + race-process replay | Lihat §6 |
| GAP 11 | Template AUDIT_REPORT Fase 7 | **Selesai** (`docs/AUDIT_REPORT.md` direstrukturisasi) |
| GAP 12 | Template ROADMAP P0-P3 + milestone | **Selesai** (`docs/ROADMAP.md` §Post-Audit) |

## 4. Verifikasi kualitas

(placeholder: hasil PHPStan level max + coverage phpdbg + jumlah test final)

## 5. Tool tambahan (dev-only)

(placeholder: hasil Infection / composer-unused / require-checker / lisensi)

## 6. Test tambahan

(placeholder: fuzz/property kanonikalisasi, race-process replay store, uji permukaan API README)
