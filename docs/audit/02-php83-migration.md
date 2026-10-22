# Fase 2 — Migrasi Minimum PHP 8.3

> Tanggal: 2026-10-22 | Branch: `audit/phase-0-baseline` | Kode `src/` tidak diubah (tidak ada deprecated yang perlu direvisi).

## 1. Ringkasan
Minimum PHP naik dari `>=8.0` ke `^8.3` di composer.json + platform 8.3.0 + CI matriks 8.3/8.4/8.5 (+nightly non-blocking). Test tetap hijau (600 test / 1607 assertions), PHPStan bersih. Fakta resmi diverifikasi via php.net — termasuk **koreksi terhadap beberapa klaim prompt audit** (§4).

## 2. Perubahan (commit atomik)

| Commit | Isi |
|---|---|
| `5686678` | `composer.json`: `php:^8.3`, `ext-sodium` → require (sebelumnya hanya suggest — penting: AEAD gagal-konfigurasi tanpa ini), platform `8.3.0`, script `lint`; `composer.lock` refresh (solusi utama: PHPUnit **9.6.36 → 10.5.66** — PHPUnit 9.6 sudah EOL; PHPStan **2.2.16 → 2.3.1**) |
| `4048b10` | `ci.yml`: matrix **8.3/8.4/8.5** + nightly (`experimental:true`, `continue-on-error`), `permissions: contents: read` (workflow & job), deprecation gate (`error_reporting=32767` + `convertDeprecationsToExceptions="true"`), semua action **pin SHA penuh** (checkout v4 / setup-php v2 / setup-node v7.1.0 / setup-go v7.0.0 / setup-python v7.1.0 / upload-artifact v7.0.2 / gh-release v3 — SHA direolusasi via `git ls-remote`, bukan dikira); job interop packages/node/go/python **8.2 → 8.3**; `release.yml` pcov PHP 8.3 |
| `063947e` | README + SECURITY.md: minimum PHP 8.3 + link window dukungan resmi (tanpa tanggal karang keenam) |
| `136595e` | composer.json: hapus field `version` (warning `validate --strict` sejak Fase 0 resolved) + lock hash
| `01cbd3a` | `phpstan.neon`: `phpVersion: 80300` eksplisit — sebelumnya PHPStan otomatis membaca `config.platform.php` (dulu 8.0.28 — analisis senyap di level PHP 8.0!) |

`dependabot.yml`: sudah mencakup composer/github-actions/npm → **tidak diubah**.

## 3. Verifikasi
- `composer validate --strict`: **valid** (fitih warning hilang).
- `vendor/bin/phpunit` (PHPUnit 10.5.66): **600 tests, 1607 assertions, OK, 2 skipped (brotli)** — 11 deprecation internal PHPUnit non-blocking (via `PHPUNIT_DEPRECATIONS`).
- `composer stan`: **[OK] No errors** (57 file, level 5, phpVersion 80300).
- `php -l` seluruh `src/`: 0.
- **Batasan jujur**: runtime lokal = PHP 8.1.32 → `composer test` langsung terblokir `platform_check` (≥8.3.0) kecuali `--ignore-platform-req=php`; smoke-test PHPUnit 10.5 valid di 8.1, tapi **gate otoritatif = CI 8.3/8.4/8.5 setelah push** (push dinanti konfirmasi pemilik). Actions workflow belum pernah dijalankan lokal.

## 4. Fakta resmi hasil riset (sumber php.net / phpunit.de / packagist)

| Hal | Fakta terverifikasi | Koreksi terhadap prompt audit |
|---|---|---|
| Patch 21 Okt 2026 | 8.5.12 / 8.4.27 / **8.3.36** / 8.2.35; CVE-2026-109618 + CVE-2026-109619 (CVSS v4.0 9.2) ✅ | Cocok; terbaru per cabang: 8.3.x = **8.3.36** |
| Window dukungan | 8.3: active support berakhir **31 Des 2025**; security/EOL **31 Des 2027**. 8.4 security-only mulai 31 Des 2026 | Dokumentasikan: pengguna 8.3 hanya menerima patch keamanan |
| Implicit nullable param | Deprecated di **8.4** (`foo(T1 $a = null)` → `?T1`); jika diikuti argumen wajib → default null dihapus | ✅ prompt benar; **grep `src/`: 0 kasus** — bersih |
| unserialize | E_WARNING untuk input tidak-unserializable: sejak **8.3.0** (dari E_NOTICE) | Prompt menyebut 8.4 → **koreksi: 8.3** |
| strtolower/LC_CTYPE | Locale-independent sejak **8.2.0** | Prompt menyebut belum 8.4 / 8.5 → **koreksi: 8.2** |
| E_STRICT | Konstanta deprecated (8.4/8.5 era, gilir migrate84/85) | `src/` tidak memakai — bersih |
| `__sleep`/`__wakeup` | Soft-deprecated di 8.5 (pakai `__serialize`/`__unserialize`) | Keputusan prompt "unserialize-fatal"/friend class di 8.5: **tidak terbukti di php.net** |
| PHPUnit | 9.6 **EOL**; 10.5 life-support (PHP ≥8.1, jalan di 8.5); 12 min 8.3; 13 min 8.4 | Lock tetap di 10.5 → Fase 3/6 evaluasi naik ke 11/12 saat level max |
| PHPStan | 2.x jalan di host apa saja (`php ^7.4|^8.0`); target via `phpVersion` (min/max) | Set 80300 eksplisit; `#[\Override]` checks aktif pas   di peragasan `phpVersion` ≥ 80300 |

## 5. Larangan sintaks 8.4+ — status
- `src/` terverifikasi tidak memakai property hooks / asymmetric visibility / callable-sintaksis tanpa parens / fitur 8.4+ /
- Konfom deklarasi dep rencana Fase 3: `#[\Override]` (8.3, boleh), `#[\SensitiveParameter]` (8.2, boleh), typed constants (8.3, boleh).

## 6. Rencana yang ditinggal ke fase berikutnya
1. ROI `roave/security-advisories` sebagai dev-dep (dicek di Fase 5 bersama adependensi).
2. phpstan level dari 5 → max perlahan di Fasi 3/6.
3. CI dijalankan pertama setelah pemilik **push** branch (izin butuh).
