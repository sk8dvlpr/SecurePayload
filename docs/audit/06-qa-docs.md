# Fase 6 — QA, Verifikasi Temuan & Dokumentasi

> Tanggal: 2026-10-23 | Branch: `audit/phase-0-baseline` | Suite: **665 test / 1860 asersi OK**, PHPStan bersih, tree bersih.

## 1. Verifikasi temuan yang ditunda dari Fase 1/4 (reviewer, semua dengan bukti file:line)

| Verdict | Item | Catatan |
|---|---|---|
| **VERIFIED-OPEN → diperbaiki Fase ini** | FILE-03 (Low-Med), FILE-02 (Low), NET-4/5 (Low), DOS-04 (Low) | 4 fix kode (§2) |
| **VERIFIED-OPEN → docs-only** | FILE-01 (atomicity store `?callable` tidak dapat ditegakkan kode) | dicatat sebagai kontrak dokumentasi: store nonce harus atomik → UPGRADE.md "Replay store wajib atomic" |
| **FIXED-ALREADY** | FILE-05, DOC-02, DOS-02, SEC-04 sisa + SEC-09/SEC-12 | bukti: `SecurePayload.php:353-361`, `PayloadCompressor.php:97-233`, `ReplayGuard.php:68-118` |
| **NOT-A-BUG** | FILE-04 (full-decrypt-first + unlink on fail), FILE-06 (tmp+rename atomic), DOS-01/03, QA-* | trade-off ter-dokumentasi |

**Tidak ada item UNVERIFIABLE.** Seluruh klaim ⚠️ dari lane C Fase 1 kini tertutup bukti.

## 2. Fix kode baru (semua additive/non-protocol, regresi fail-before→pass-after)

| Commit | Fix | Isi |
|---|---|---|
| `8260e52` | FILE-02 | Pesan exception S3/GCS digeneric-kan; detail SDK pindah ke `context` + chain `$previous` — metadata bucket/endpoint tidak lagi bocor ke top-level message |
| `ab39767` | FILE-03 | Guard double-extension: segmen dot berbahaya di nama file (`evil.php.jpg`) kini ditolak di `FileValidation::fileExtensionError()` |
| `6f8def7` | NET-4/5 | Opsi `webhookHeaderFilter` (default `false` = perilaku lama): bila `true`, WebhookVerifier meneruskan hanya header allowlist ke `verify()`; +9 test/51 asersi |
| `75d7f49` | DOS-04 | Cap cardinality seri label Prometheus (`MAX_LABEL_SERIES` default 10000, setable via ctor); overflow masuk counter terpisah, seri lama tak di-reset |

## 3. Dokumentasi (koreksi + realisasi)

- **README.md**: "PHP 8.0" (L84) → 8.3; tabel opsi +7 baris (`maxBodyBytes/maxHeaderBytes/maxQueryParams`, `gcProbability`, `debugContext`, `webhookHeaderFilter`, `requireReplayStore`); klaim conformance v3 → v4+v3 legacy; sebut rn-sdk/python-sdk/envoy/kong.
- **UPGRADE.md (baru)**: catatan [Unreleased] semua opsi baru + perubahan pesan exception S3/GCS + FILE-03 tightening; rekomendasi produksi: replay store atomic (KM-1 — realisasi), PHP ≥8.3.36 (CVE-2026-109618/109619, eksploitasi aktif), default limit request; usulan protokol v5 (SEC-08/SEC-10).
- **SECURITY.md**: KM-3 (`sodium_memzero` trade-off) di Known design notes; checklist produksi + atomic store & PHP patch.
- **AGENTS.md/CLAUDE.md**: hitungan stale "48 test files" → 74.
- **docs/audit/04-fixes.md §3**: klaim KM-1 kini terealisasi (UPGRADE.md diluncurkan).

Commit: `2e25ae1 docs(qa): ...` (+ perbaikan copy lanjutan UPGRADE.md oleh orchestrator).

## 4. Recon "debug scripts"

Tidak ada stray script ter-track di repo — `tools/` hanya tooling resmi `generate-protocol-fixtures.php`. PoC di `audit/poc/*` sifatnya lokal-untracked (`.git/info/exclude`) dan perilakunya sudah tercover test suite (EnvKeyProvider, ReplayGuard, Response*, Conformance, FileStream) — **tidak perlu konversi**; dievaluasi untuk daftar bersih-bersih opsional bersama `.phase_snapshots/` (murni artefak disk, gitignored; dilaporkan, tidak dihapus tanpa mandat).

## 5. Sisa item Fase 6 yang dipindah ke Fase 7 / roadmap

- **N4**: `convertDeprecationsToExceptions="true"` dihapus fungsinya saat naik PHPUnit 11 → item ROADMAP (upgrade PHPUnit dilakukan paired dengan keputusan config) + `UPGRADE.md`.
- Remediasi dependensi Fase 5 (P1 refresh lockfile symfony/laravel, P2 bump go/python/npm dev, P3 fastify peer major) → menunggu lane terpisah.
- Protokol v5 (SEC-08/SEC-10) → usulan formal di AUDIT_REPORT/ROADMAP.
