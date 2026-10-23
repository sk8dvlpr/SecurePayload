# Fase 3 — Log Modernisasi Kode

> Tanggal: 2026-10-23 | Branch: `audit/phase-0-baseline` | 43 file `src/` tersentuh | Perilaku identik, wire format utuh, suite hijau di setiap commit.

## 1. Ringkasan
Modernisasi dijalankan 3 lane sekuensial (shared working tree) + 1 review penutup. Semua perubahan terbatas pada kategori aman: atribut (`#[\SensitiveParameter]`, `#[\Override]`), `readonly`, constructor promotion (≤4 param, urutan utuh), typed class constants (8.3), strict_types sweep (sudah lengkap dari pabrik lama), komentar. **Tidak ada** perubahan pada: aliran kripto (AAD/nonce/HMAC/digest), signature publik, nilai literal konstanta, urutan parameter. Suite penjaga: 600 test/1607 asersi (inkl. **Conformance byte-exact v3/v4**) + PHPStan + smoke `php -l` 8.4.12 per commit.

## 2. Hasil per Lane

| Lane | Domain | Hasil utama | Commits |
|---|---|---|---|
| 1 (`fixer`) | KMS | **QUAL-02 tuntas**: `KeyManager.php` (3 class) split jadi 3 file verbatim; `KeyStatus` typed const; SensitiveParameter di qValue/sqlQuote + wrap/unwrap ×5 adapter; readonly di provider/VO; Override di impl | `d5927c8`,`1c55f38`,`f8876f3`,`1c0a7fb`,`74a4529`,`2c221ff` |
| 2a (`coder-backend`) | Facade + Config | `#[\SensitiveParameter]` pada ctor `$opts` keduanya; readonly 7+22 properti | `3711a4c` |
| 2b (`coder-backend`) | Protocol/Server/Client/Response | SensitiveParameter ×5 situs (payload/rawBody/master KDF) | `a60b3ca`,`7bb76dc`,`be2acab`,`9fcfe28`,`cce09c8` |
| 2c (orchestrator) | Regresi lane 2b | Lane 2b mengganti 4 baris `use` lama dengan `use SensitiveParameter;` → 22 error; **direstore**; commit fix khusus; disiplin "jangan hapus `use` lama" ditandai permanen | `b1e5d05` |
| 3 (`fixer`) | Http/File/Storage/Compression/Delivery/Idempotency/ReplayStore/Observability/Webhook | Override (HttpTransport ×2, Idempotency ×4, StorageAdapter ×12), typed consts (MIN_SIZE/DEFAULT_MAX_BYTES/STORAGE_FORMAT_VERSION/…), EnvelopeCodec+LinkCodec+Storage SensitiveParameter, readonly VO/webhook | `1a079fd`…`968b965` (11) |
| Review (`reviewer`) | seluruh diff | **LULUS** — 0 blocking; 4 minor (§4) | — |

## 3. Verifikasi
- PHPUnit (PHP 8.3.30): `Tests: 600, Assertions: 1607, PHPUnit Deprecations: 11, Skipped: 2` ✅
- PHPStan: `[OK] No errors` (level 5, phpVersion 80300) ✅
- Parse-smoke 8.4.12 (`php -l` per file + full-suite load) ✅
- Scan `git diff main..HEAD`: **0** baris `-use…` terhapus (post-`b1e5d05`), 0 nilai konstanta berubah, 0 signature publik berubah.
- Bahasa mini-FPRT: 32 commit `main..HEAD`, 43 file `src/`, tree bersih.

## 4. Catatan reviewer (non-blocking)
- **N1** `LocalKms` ctor privat: param di-rename `$keksRawBytes`→`$keks` saat promotion — private, tanpa dampak API.
- **N2** `f8876f3` membawa 1 polish komentar di luar scope readonly (jejak audit; di masa depan pisah ke commit `docs:`).
- **N3** `3711a4c` memakai prefix `modernization:` alih-alih `refactor:` — konsisten konten, hanya tipe pesan.
- **N4** `phpunit.xml.dist convertDeprecationsToExceptions="true"` dihapus fungsinya saat naik PHPUnit 11 (fitur dihapus PHPUnit 11) — item Fase 5/6: naik PHPUnit di paired level-max gate.

## 5. Keputusan Omisi (terdokumentasi, bukan kegagalan)
| Idiom | Keputusan | Alasan |
|---|---|---|
| **Enum** `hmac/aead/both` & kode HTTP | ❌ tidak dilakukan di Fase 3 | Breaking change API publik → item `UPGRADE.md` rilis 2.0.0 (Fase 6/7) dengan jalur kompatibilitas |
| `#[\SensitiveParameter]` di `SecurePayload::send()` & `SecurePayloadConfig::fromOptions($opts)` | ⏳ lanjut di Fase 4/6 polish (under-tagging, tidak blocking) | Kontrak reviewer: under-OK, over-tidak |
| Promotion mbHosting di `SecurePayloadConfig`, `DbKeyProvider` (opts-array kompleks), mutable accumulators (`counters`, `$items`) | ditiadakan | Bukan kategori trivial; `readonly` tanpa type = fatal 8.3; penugasan array di konstruktor saat hazard |
| `match` replaces | 0 dilakukan | Tidak ada situs dead-obvious; situs lain riskan |
| `#[\Override]` pada `VaultKms` SDK-adapter internals | aditif saja | Restrukturisasi SDK di luar kategori aman |

## 6. Ancaman keselamatan yang HINGGA FASE INI belum diperbaiki
Fase 3 memang bukan fase remediasi — semua temuan Fase 1 (SEC-08/09/10/12, DOS-7, KM-1/2/3, NET-1/2, SEC-11 sisa, FILE-*) tetap terbuka dan menunggu **Fase 4** (perbaikan keamanan setujui prioritas) sesuai alur prompt.
