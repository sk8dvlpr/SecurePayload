# Fase 5 — Audit Dependensi & Supply Chain

> Tanggal: 2026-10-23 | Branch: `audit/phase-0-baseline` | Scope disetujui: **read-only** (temuan + rencana remediasi; perubahan dependensi/dengan impact butuh persetujuan lane terpisah).
> Metode: inventor & konsistensi manifest (explorer, 2026-10-23) + `composer audit` lokal per paket + riset advisori resmi (librarian: registry.npmjs.org bulk API — divalidasi dengan `lodash@4.17.20`, vuln.go.dev, PyPI JSON, nodejs.org/endoflife.date, GHSA php-src).

## 1. Tabel temuan lintas ekosistem (paket | versi | CVE/advisori | severity | action)

### 1.1 PHP — paket integrasi (`packages/{laravel,symfony,ci4,slim,cli}`)

| Paket | Versi (lock) | CVE/advisori | Severity | Action |
|---|---|---|---|---|
| `symfony/http-foundation` (packages/symfony, lock 6.4.42) | 6.4.42 | **CVE-2026-108082** ReDoS `HeaderUtils::split()` via header `Cache-Control` (PKSA-xmwy-rmx5-m7h4) | (belum diberi label) | `composer update symfony/*` dalam paket → ≥6.4.46; refresh lockfile |
| `symfony/yaml` (packages/symfony, lock 6.4.42) | 6.4.42 | **CVE-2026-109413** (PKSA-xz3r-9gp4-4m1z) | (belum diberi label) | sama → ≥6.4.45 |
| `laravel/framework` (packages/laravel — via testbench, dev) | (lock) | PKSA-3r5d-mb8f-1qw9 (**high**, 2026-06-17), PKSA-m5cs-t1y6-qpcs (medium), PKSA-d5tc-s1qs-h781 (low, XSS debug page), +2 | high | Refresh lockfile paket; dampak dev-only (bundel test), bukan runtimeasi konsumen bundel — prioritas menengah |
| `league/commonmark` (packages/laravel, dev) | (lock) | 9× HIGH + 3× medium (Mei–Sep 2026) | high | idem — ikut refresh lockfile |
| `league/flysystem` (packages/laravel, dev) | (lock) | PKSA-w9tt-7782-78jx (low) | low | idem |
| `ci4`, `slim`, `cli` | — | `composer audit`: bersih | — | tetap lakukan refresh drift jadwal例行 (§2) |
| root `composer.json`/`lock` | php ^8.3 | audit: bersih | — | tetap |

### 1.2 Node.js SDK (`packages/node-sdk`, `packages/rn-sdk`)

| Paket | Versi (pinned) | CVE/advisori | Severity | Action |
|---|---|---|---|---|
| **Runtime Node di CI (ci.yml)** | node 20 | Node 20 LTS **EOL 2026-04-30** (>5 bulan lewat); rilis terakhir v20.20.2 (2026-03-24) | EOL | Pindahkan `node-version` CI + `engines` node-sdk/rn-sdk ke **Node 24 "Krypton"** (LTS aktif→maintenance, EOL 2028-04-30); minimal 22 (EOL 2027-04-30). Catatan: sejak Node 27 siklus jadi tahunan |
| `vitest` (rn-sdk) | ^2.1.0 (2.1.9) | **GHSA-5xrq-8626-4rwp** UI-server LFI/RCE (critical, <3.2.6); GHSA-82fw-gwwq-j7x9 path traversal via @vitest/mocker (moderate, <4.1.11) | **critical** (dev-server) | Bump ke ≥5.0.5 (atau ≥4.1.12); hanyaicious saat dev-server UI dinyalakan, tetap wajib |
| `fastify` (peer, node-sdk) | ^4.29.0 | ≥8 advisori: GHSA-mg2h-6x62-wpwc content-type validation bypass (high, =4.29.0), GHSA-p68q-wchp-6fh7 auth bypass (high, <5.12.2), +3 high, +1 moderate — fix di lini 5.12.2+ | high | Naikkan peer range → `^5.12.2` (4.x sudah akhir masa dukungan); breaking peer = major semver bundel |
| `express` (peer, node-sdk) | ^4.21.2 | bersih (per 2026-10-23) | — | — |
| `tweetnacl`, `@stablelib/xchacha20poly1305`, `@noble/hashes`, `fastify-plugin` | ^1.0.3 / ^2.0.1 / ^1.7.1 / ^4.5.1 | bersih per 2026-10-23 | — | — |
| `typescript` | ^7.0.2 (node-sdk), ^5.6.3 (rn-sdk) | bersih; tidak ada "7.3.x" (latest = 7.0.2) | — | — |
| `vitest` (node-sdk) | ^5.0.2 | 5.x tidak dicakup kedua GHSA di atas | — | — |

### 1.3 Go (`packages/go-sdk`, `packages/envoy-authz`)

| Paket | Versi | CVE/advisori | Severity | Action |
|---|---|---|---|---|
| `gofiber/fiber/v2` (go-sdk) | v2.52.5 | 5 advisori: GO-2025-3706/CVE-2025-48075, GO-2025-3845/CVE-2025-54801, GO-2026-4471/CVE-2025-66630, GO-2026-4543/CVE-2026-25882, **GO-2026-5585/CVE-2026-42554** | Moderate–High | Bump → **2.52.13** |
| `labstack/echo/v4` (go-sdk) | v4.12.0 | GO-2026-6293/CVE-2026-55677 — `%2F` bypass route-level → file statis terekspos | Moderate | Bump → **4.15.3** |
| `golang.org/x/crypto` (go-sdk + envoy-authz) | v0.31.0 | Batch besar: GO-2025-3487 (ssh DoS, fix 0.35.0), GO-2025-4116/4134/4135 (ssh/agent DoS, fix 0.45.0), 13 advisori batch 0.52.0 (CVE-2026-3982x/3983x/4659x/42508 traversal/bypass/DoS) dan GO-2026-6303/6354 (**fix 0.55.0 / 0.56.0**) | High | Bump → **≥0.56.0**; tak ada advisori di jalur `ed25519`/`nacl` constant-time yang dipakai protokol v4 (terkonsentrasi di ssh/openpgp) |
| `gin-gonic/gin` | v1.10.0 | bersih per 2026-10-23 (riwayat fix ≤1.9.1) | — | — |
| `x/crypto/openpgp` | — | GO-2026-5932 unmaintained (no fix) | info | Tidak dipakai protokol; jangan pernah mulai |

### 1.4 Python (`packages/python-sdk`)

| Paket | Versi | CVE/advisori | Severity | Action |
|---|---|---|---|---|
| PyNaCl | `>=1.5.0` | **CVE-2025-69277 / GHSA-mrfv-m5wm-5w6w** (libsodium `crypto_core_ed25519_is_valid_point` menerima titik non-principal) — wheel ≤1.6.1 bundle libsodium pra-fix (1.5.0 → libsodium 1.0.18) | Medium 4.5 | Pin → **`>=1.6.2`** (bundle libsodium build 2025-12-31 = berisi fix); buka masa pakai wheel saat update |
| toolchain python-sdk | tanpa lockfile | — | — | pertimbangkan `uv.lock`/`requirements.lock` untuk determinisme CI (Fase 6/7, lightweight) |

### 1.5 GitHub Actions & infra

| Item | Versi/State | Temuan | Severity | Action |
|---|---|---|---|---|
| `ci.yml`, `release.yml` | — | Semua actions SHA-pinned ✅ (Fase 2) | — | — |
| `deploy-guide.yml`, `sync-composer-lock.yml` | refs floating: `actions/checkout@v4`, `actions/setup-php@v2`, `actions/configure-pages@v5`, `actions/upload-pages-artifact@v3`, `actions/deploy-pages@v4` | Inkonsisten dengan standar SHA-pin Fase 2 | medium | SHA-pin kelima actions (commit hash pola Fase 2) |
| Dockerfile `packages/envoy-authz` | base image bertag (belum digest) | Floating base tag | low | digest-pin saat ada perubahan infra (opsional) |
| `.github/dependabot.yml` | ada | cek coverage ekanal per ecosystem (composer/npm/gpr) | — | verifikasi di Fase 6 |
| `packages/kong-plugin` | tanpa manifest/rockspec | Tidak ada penunjuk versi yang dapat diaudit | low | catat; tetap "manual" sampai ada rilis luar |

## 2. Drift konsistensi ekosistem (bukan CVE, tapi debt supply-chain)

1. **5 paket PHP** (`laravel/symfony/ci4/slim/cli`): `require.php >=8.0` — selaras root `^8.3`; tanpa `config.platform.php`; tanpa refresh lockfile sejak sebelum migrasi提高. Propos: samakan `^8.3` + `config.platform.php=8.3.0` + refresh lock.
2. **node-sdk & rn-sdk**: field `engines` tidak ada (kombinasi dengan EOL Node 20 CI → paket bisa dipakai di runtime EOL tanpa peringatan). Propos: `engines.node >=24`.
3. **rn-sdk vitest 2.x vs node-sdk vitest 5.x** — lompatan besar versi dev-tool antar SDK; samakan sekalian saat bump.
4. **python-sdk**: `requires-python >=3.9` tanpa lockfile.
5. **Kong plugin**: `.busted` tanpa manifest — tidak dapat diaudit otomatis (catat saja).

## 3. Verifikasi klaim penting (anti-hallusinasi)

- **CVE-2026-109618/109619** (dieksploroit aktif, disclosed 2026-10-21, fix PHP 8.2.35/8.3.36/8.4.27/8.5.12): **termasuk php-src** (GHSA-w8hw-w9fx-j79w & GHSA-6wmf-4rv5-p3rp; OOM/stale-state engine). **Bukan otomatis jadi masalah Node.js** — pipeline V8 berbeda; sumber resmi tidak menyebut Node. Relevansi bagi repo ini: **runtime PHP** — runtime dev lokal di Laragon adalah PHP 8.3.30 (**sudah ≥8.3.36? TIDAK — 8.3.30 < 8.3.36**). Tindakan: upgrade PHP 8.3 lokal/dev/CI-minimal ke **≥8.3.36**; platform-check composer tidak menghalangi versi patch lama — ini risiko lingkungan, bukan dari kode library.
- Angka/versi didapat hari 2026-10-23; **re-verify saat eksekusi remediasi** (advisori baru bisa tambah). Sumber utama telah dikutip per baris tabel.

## 4. Rencana remediasi berurutan (menunggu persetujuan — TIDAK dieksekusi di Fase 5)

| Prioritas | Lane | Isi |
|---|---|---|
| P1 (in尽早 implement) | `fixer` | packages/symfony: `composer update symfony/*` → ≥6.4.46 (http-foundation) & ≥6.4.45 (yaml), commit lockfile; packages/laravel: refresh lockfile (dev deps — 19 advisori); SHA-pin 5 actions di deploy-guide.yml + sync-composer-lock.yml |
| P2 | `coder-backend`/`coder-web` (per ekosistem, bisa 2 lane) | go-sdk: bump fiber ^2.52.13, echo ^4.15.3, x/crypto ^0.56.0 + `go test`; python-sdk: pin PyNaCl >=1.6.2; rn-sdk: vitest → ^5.0.5; node+rn-sdk: `engines.node">=22"` (+ CI node-version 24) |
| P3 (breaking, butuh pertimbangan semver) | coder ekosistem | node-sdk: peer fastify `^4` → `^5.12.2` (major bundel); samakan `require.php ^8.3` 5 paket PHP + refresh lock semuanya |
| OPS | devops/user | upgrade PHP runtime lokal/prod ke ≥8.3.36 (CVE-2026-109618/109619); dokumentasikan di SECURITY.md/UPGRADE |

Tabel anomali lengkap dari explorer (15 item) terkonsolidasi ke §1–§2 di atas (tidak duplikat).

## 5. Bottom line

- **Clean runtime crypto**: semua dep kripto inti (tweetnacl, @stablelib, @noble/hashes, fastify-plugin, gin) — tak ada advisori.
- **Risiko nyata paling tinggi**: lockfile packages/symfony (2 CVE termasuk ReDoS), x/crypto 0.31.0 di Go SDK (batch 20+ advisori, walau bukan di jalur ed25519), vitest 2.x rn-sdk (critical dev-server), Node 20 EOL, dan **PHP runtime lokal/prod < 8.3.36 (PHP2Shell aktif di alam liar)**.
- Semua remediasi yang tersurat bersifat bump versi/refresh lock — tidak mengubah wire format maupun API library.

## 6. Status remediasi (dieksekusi 2026-12-17)

> Verifikasi ulang advisori per 2026-12-17 — beberapa advisory baru muncul setelah audit 2026-10-23 (Laravel framework 12.77/13.46, Go stdlib go1.26.12 + module advisori brotli/fasthttp/compress, npm transitive express). Semua di bawah sudah diremediasi.

| Ekosistem | Perubahan | Verifikasi |
|---|---|---|
| Root composer | `composer audit:deps` (`composer audit --locked`) | bersih |
| `packages/symfony` | lock refresh → `symfony/*` 7.4.27 | `composer audit --locked`: bersih; 3 test + PHPStan lulus |
| `packages/laravel` | require-dev diperluas ke Testbench 10/11 + PHPUnit 11; resolved Laravel 13.48.0, Testbench 11.4.0, PHPUnit 11.5.58, commonmark/flysystem terbaru | `composer audit --locked`: bersih; 4 test + PHPStan lulus |
| `packages/ci4`, `slim`, `cli` | `require.php ^8.3` + `config.platform.php=8.3.0` + refresh lock | audit bersih; test + PHPStan lulus |
| `packages/node-sdk` | peer+dev `fastify ^5.12.2` (5.12.10), vitest 5.1.2, `engines.node >=22.12`; lock refresh termasuk express 4.22.3 / body-parser 1.20.9 / qs 6.16.3 / semver 7.8.6 | `npm audit`: 0; lint + 26 test lulus |
| `packages/rn-sdk` | vitest `^5.1.2`, `engines.node >=22.12`, lock regenerate (vitest 5.1.2, vite 8.4.4) | `npm audit`: 0; lint + 65 test lulus |
| `packages/go-sdk` | fiber 2.52.16, echo 4.16.6, x/crypto 0.62.0; `go get` transitive brotli/fasthttp/compress ke versi fixed; `go` directive 1.26.12 | `go test`/`go vet` lulus; `govulncheck` (go1.26.12): **No vulnerabilities found** |
| `packages/envoy-authz` | go directive 1.26.12 + tidy (x/crypto 0.62.0); Dockerfile digest-pin `golang:1.26.12-alpine@sha256:d3438925…` + `alpine:3.25@sha256:deacde40…` | `go test`/`go vet`/`govulncheck` bersih; `docker build` tidak dijalankan (daemon lokal tidak aktif) |
| `packages/python-sdk` | `pynacl>=1.6.2` | venv install PyNaCl 1.6.2; pytest 25 passed |
| CI / Actions | `deploy-guide.yml` + `sync-composer-lock.yml` 5 action di-pin commit SHA; CI Node 20→24, Go 1.22→1.26.12, sync PHP 8.2→8.3 | grep 0 floating `uses: ...@vN` |
| Dependabot | tambah `packages/rn-sdk` (npm) + `packages/python-sdk` (pip) | file valid YAML (UTF-8) |
| Runtime PHP | requirement `≥8.3.36 / ≥8.4.27 / ≥8.5.12` didokumentasikan (README/SECURITY/UPGRADE); lokal default 8.5.12 patched | root suite lulus di PHP 8.5.12 & 8.3.30; prod = ops |

**Catatan drift yang belum dieksekusi (non-CVE):** lockfile deterministik Python (uv/pip-tools), migrasi Fiber v2→v3 (v2 deprecated upstream), hapus artefak lokal `.phase_snapshots/`/`audit/poc/`.
