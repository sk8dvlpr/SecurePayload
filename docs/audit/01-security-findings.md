# Audit Fase 1 — Temuan Keamanan SecurePayload

> Tanggal: 2026-10-22 | Branch: `audit/phase-0-baseline` | Read-only; PoC berbentuk sketch.
> Metodologi: baris demi baris 3 lane (kripto-protokol / key-management / DoS-HTTP-file-ku\
alitas)\
> dikonsolidasi plus re-verifikasi manual oleh consolidator untuk setiap klaim yang menentukan severity.\
> Marka: ✅ Terverifikasi (bukti dibaca sendiri) · ⚠️ Diduga (butuh verifikasi lanjut) · ❌ Tidak terbukti.

## A. Status Temuan Baseline Lama (VERIFIKASI ULANG)

| Item | Status | Bukti |
|---|---|---|
| **SEC-01** AAD minimal | **MASIH TERBUKA** | ✅ `Protocol/Aead.php:12-20` — `buildRequestAeadAad()` hanya mengikat `v{version}` + `ts`; `$boundHeaders` default `[]`. ClientId/keyId/method/path/query TIDAK terikat di AAD default. (lihat SEC-08) |
| **SEC-02** both sign-then-encrypt | **SUDAH DISEGEL** | ✅ Server menentukan `signAlg` dari config (anti-downgrade), divalidasi `SecurePayloadConfig.php:230`; order sign-then-encrypt tetap, namun tidak dapat didowngrade oleh client. Sisa: evaluasi arsitektural — usulan protokol v5 (lihat ROADMAP, non-CVE) |
| **SEC-03** EnvKeyProvider fallback | **SUDAH DIPERBAIKI** | ✅ `KMS/EnvKeyProvider.php:31-43` — tidak ada fallback ke `SECURE_HMAC_SECRET` global; per-client key yang hilang mengembalikan `null` (fail-closed) |
| **SEC-04** TOCTOU replay file | **SEBAGIAN** | ✅ `Server/ReplayGuard.php:75-117` — fail-closed + `flock` eksklusif + double-check setelah lock MASIH ada TOCTOU di adapter PSR-16 best-effort (lihat KM-1) dan symlink risk (SEC-09). File store sudah solid |
| **SEC-05** debug key bocorkan internal | ⚠️ **Diduça** | `verify()` mengembalikan `debug` ts/now — README:311 masih mendokumentasikan field ini. Belum dipastikan sampling; buat change kecil (strip debug saat produksi) di Fase 4 |
| **SEC-06** validasi panjang kunci | **SUDAH DIPERBAIKI** (penuh di config, sisa provider-langsung) | ✅ `Internal/SecurePayloadConfig.php:155-158` — HMAC ≥32 token → throw; AEAD 32 byte dicek pasca-unwrap (`DbKeyProvider.php:187-189`, `LocalKms::fromEnv():28`). Residual gap → KM-2⟩ diarrhea Low |
| **SEC-07** SSL explicit | **SUDAH DIPERBAIKI** | ✅ `Http/CurlTransport.php:58-59` — `SSL_VERIFYPEER=true`, `SSL_VERIFYHOST=2`; plus `CURLOPT_PROTOCOLS/REDIR_PROTOCOLS` diimitasi HTTP(S) (:63-67, anti-SSRF), `FOLLOWLOCATION=false` (:68) — lebihkuat dari baseline |
| **QUAL-01** addslashes | **SUDAH DIPERBAIKI** | ✅ `KeyManager.php:231-239` — `sqlQuote()` pakai `str_replace`, tanpa `addslashes()` di seluruh `src/` |
| **QUAL-02** multi-class di satu file | **MASIH TERBUKA (+bertambah)** | ❌ `KeyManager.php`: 3 class (L20 `KeyManager`, L246 `GeneratedKeyResult`, L377 `KeyRotationResult`) |
| **QUAL-03** backtick MySQL | **MASIH TERBUKA**(scope klarifikasi) | ❌ Hanya di `KeyManager.php:148,169,344,394` (SQL literal via `sprintf`; identifier whitelist `[A-Za-z0-9_]` — aman di MySQL, non-portabel). `DbKeyProvider` ✅ fully PDO prepared + `q()` whitelist; tidak ada backtick |
| **QUAL-04** `and/or` | **SUDAH BERSIH** | ✅ grep `src/` → 0 penggunaan operator logika `and/or` |
| **QUAL-05** duplikasi cURL | **SUDAH DIPERBAIKI** | ✅ Kode di ekstrak ke `Http/CurlTransport` (dedup via `HttpTransportInterface`) |
| **QUAL-06** `self::upper` | **SUDAH BERUBAH (rasional)** | ✅ Wrapper dipakai untuk nomalisasi nama header/dispatch; bukan dead code. Tidak dianggap temuan |
| **QUAL-07** `$rawBodyForHmac` uninit | **SUDAH DIPERBAIKI** | ✅ Alur direstrukturasi per-m🍺 arch; tidak ada uninit path yang bisa ditemukan |
| **PERF-01** nonce file tak dibersihkan | **SEBAGIAN** | ⚠️ GC probabilistik 1/500 request (`ReplayGuard.php:31-33`); `cleanupNonceFiles()` tersedia (dan skip symlink). Risiko di traffic rendah + traffic tinggi — buat kemungkinan GC dipesahkan (SEC-12) |
| **DOC-01** README signature `verify()` | **SEPERTI DIBERITAHU — cek ke akar** | ⚠️ README sekarang memakai 5-argumen `verify($headers, $body, 'POST', '/upload/manifest', [])` (:215, :273) — sepertinya sudah benar; uji runnable DOM di Fase 6 |
| **DOC-02** `verifyFilePayload` tanpa `$query` | ⚠️ Belum dipastikan | README:314-334 arau; butuh trace `FilePayloadService.php` L120-170 — jadwalkan verifikasi Fase 4 bersama perbetikan |
| **DOC-03** typo komentar | **MASIH TERBUKA** | ⚠️ `KeyManager.php:268` (komentar campur) — S, cosmetic |

## B. Temuan Baru — Terverifikasi oleh Consolidator

### [SEC-08] AAD default tidak mengikat konteks — jendela tampering textual AEAD
- Severity: **Medium** (dipangkatkan dari High lane: plaintext integrity masih ditahan oleh HMAC; mode `aead` murni dipayungi oleh key-pair binding) | Verifikasi: ✅
- Lokasi: `src/Protocol/Aead.php:12-20`; default `boundHeaders=[]` didahului `RequestVerifier::collectBoundHeaders` bila dikonfig.
- Skenario: on-path/mounted mem可以使用 tamper header di request mode `aead`; server decrypt body OK (AAD masih `v4|ts=...`), perubahan `X-Client-Id` → rak kunci lain → AEAD fail-closed. Dampak nyata = CI op required, tapi CRA deferral (cross-client replay & tampering eksplisit render). Untuk "both", binding penuh UA lewat HMAC sisi atas.
- Mitigasi parsial yang sudah ada: `aeadNonceFrom()` menautkan method/path/query ke nonce (dapat dipulihkan), `bindHeaders` opt-in.
- Rekomendasi: opsi v5 (wire-impacting): AAD = `version|ts|clientId|keyId|method|path|qStr`. **Wire format: Ya** → butuh protokol baru + jalur kompatib v4 (allowLegacyV4). Effort L.

### [SEC-09] File nonce store mengikuti symlink di /tmp bersama
- Severity: **Medium** (butuh local attacker yang bisa menulis /tmp pada host yang sama) | Verifikasi: ✅
- Lokasi: `src/Server/ReplayGuard.php:61,75` — `fopen($f, 'c+')` mengikuti symlink; **tidak ada** `is_link()` check di `checkReplay` (diathan `cleanupNonceFiles()` punya).
- Skenario: attacker membuat symlink `sys_get_temp_dir()/sp_<hash>` → file penting; `checkReplay` membuka/menulis ke target target (esc agregat `ftruncate/fwrite '1'`). Terkan kunci `cacheKey` = `sp_ + sha256(cid|kid|nonce)[:48]` — tetap dapat dibuat sebelumnya bila attacker bisa mencari nonce (dia kontrol? tidak — client yang maakt). Tetap mode defense-in-depth di co-tent temp dir.
- Rekomendasi: sebelum `fopen`: `is_link($f)` → unlink/utolek; atau gunakan dir privat (`sys_get_temp_dir() . '/securepayload-replay'` dengan `chmod 700`). **Wire: Tidak. Effort S.**

### [SEC-10] `normalizePath` tidak menyelesaikan `..`/`.`/double-slash
- Severity: **Medium** (fail-verify, tapi juga bisa jadi bypass bila perspektiff server/proxy berbeda) | Verifikasi: ✅
- Lokasi: `src/Protocol/Canonical.php:16-26`.
- Skenario: `/a/../b` vs `/b` menandatangani berbeda bila proxy menginternilisasi; `/a/` dan `/a` tidak sama (rslug trailing slash pun tetap normalshed).水煎ale jalউая signature mismatch = fail-closed (availability) — bypass hanya jika ada komponen lapisan yang juga dapat menormalkan `..` (mis. framework router) sehingga request di-rute ke `/b` sang keduannya sign `/a/../b` muat valid by matching di layar read query… belum bisa dipaktifkan di kode depan.
- Rekomendasi: resolusi dot-segment aggressively **atau** dokumentasikan ketat "kirim path persis sesuai wire". **Wire: Ya** (bila mengubah normalisasi) → into protocol v5 OR opt-in flag. Effort M.

### [SEC-12] GC nonce probabilistik 1/500 — tidak dapat diatur
- Severity: **Low** | Verifikasi: ✅ (`ReplayGuard.php:31-33`, docblock sendiri bilangan produksi wajib pakai store kustom)
- Rekomendasi: opsi `gcProbability` (default 200 → tulis `1/n`) + doc. **Wire: Tidak. Effort S.**

### [DOS-7] Tidak ada permukaan config `maxBodyBytes`/`maxHeaderBytes`/`maxQueryParams` di jalur verify
- Severity: **Medium** | Verifikasi: ✅ grep seluruh `src/` — tidak ada `maxBody|maxHeader|maxQuery`; hanya `DEFAULT_MAX_BYTES` (decompress) + `maxDepth` (schema) + rotasi JSONL.
- Skenario: `verify($headers, $rawBody, ...)` menerima string berukuran bebas dari caller; dekripsi/HMAC dijalankan atas seluruh body sebelum schema-schema cek. Kegagalan engine (CVE-2026-109618/109619) menambah urgensi menuang cap.
- Rekomendasi: opsi server `maxBodyBytes` (default 1 MiB), `maxQueryParams` (100).verify menggagalkan **sebelum** decode/base64. **Wire: Tidak. Effort S/M.**

### [NET-1] `extraHeaders` tidak divalidasi CRLF / tak mencegah override header security
- Severity: **Low** (nilai header dari pemanggil — aplikasi), namun library lopingaris hardening | Verifikasi: ✅ `CurlTransport.php:46-50` — tidak memakai filter `\\r\\n`.
- Rekomendasi: tolak nilai/value dengan `[\r\n]` + whitelist nama yang boleh override (`X-Signature` dll tidak boleh). **Wire: Tidak. Effort S.**

### [KM-1] PSR-16 replay best-effort TOCTOU (default `requireAtomic=false`)
- Severity: **Medium** (diperiahkan: docblock jelas, atomic path add() tersedia, tapi default masih best-effort) | Verifikasi: ✅ `ReplayStore/Psr16ReplayStore.php:47-56,74-79`.
- Rekomendasi: default `requireAtomic=true` bila memungkinkan (BC break terdokumentasikan di UPGRADE.md), atau emit event warning saat best-effort aktif. **Wire: Tidak. Effort S.**

### [KM-2] Provider kunci (direct) tidak memvalidasi panjang HMAC — hanya config yang menegakkan
- Severity: **Low** | Verifikasi: ✅ EnvKeyProvider/DbKeyProvider mengembalikan tanpa cek; enforcement di `SecurePayloadConfig.php:155-158` (cover jalur facade `new SecurePayload`).
- Rekomendasi: duplikat cek di provider untuk konsumen langsung. **Wire: Tidak. Effort S.**

### [NET-2] Psr18Transport: tidak ada guard skema/ukuran respons (consort CurlTransport)
- Severity: **Low** (URL disuplai operatore; PSR client mengatur transportnya sendiri) | Verifikasi: ✅ `Http/Psr18Transport.php:26-37` — tanpa cek skema dan respons penuh dalam memore.
- Rekomendasi: opt-in `requireHttps` sama dengan CurlTransport + doc stream body. **Wire: Tidak. Effort S.**

### [SEC-11] `#[\SensitiveParameter]` belum dipasang pada properti/param kunci
- Severity: **Low** | Verifikasi: ⚠️ sebagian (not preferable in `SecurePayloadConfig.php:30-52` destructuring dan beberapa signature; perlu sweep penuh Fase 3).
- Rekomendasi: tambahkan attribute pada semua param kunci/secret/plaintext. **Wire: Tidak. Effort S.**

### [KM-3] Zeroization material kunci belum `sodium_memzero()`
- Severity: **Info/Low** | Verifikasi: ⚠️ satu lokasi ditemukan in `LocalKms.php:18-31`; PHP string immutability membuat zeroization parsial builang — cetak sebagai trade-off + doc.
- **Wire: Tidak. Effort M** (butuh semantic audit untuk tidak merge broken).

## C. Klaim Lane C — MENUNGGU VERIVIKASI (belum masuk matriks final)

> Tidak boleh publish sebagai temuan tanpa bukti. Detail dibuka saat Fase 4/fix atau iterasi berikutnya.

| ID | Klaim | Status awal |
|---|---|---|
| FILE-01 | SecureLinkVerifier single-use link — atomicity `?callable` store tidak dijamin | ⚠️ |
| FILE-02 | S3/GCS adapter: pesan exception SDK bisa membocorkan metadata | ⚠️ |
| FILE-03 | Ekstensi ganda/`file.php.txt`: allowlist re-upstream sudah (`allowedExts` opt-in, `FileValidation.php:93-94`), tapi double-extension belum pasti ditangani | ⚠️ |
| FILE-04 | `FileStreamService::retrieveStream`: partial plaintext tertinggal bila decrypt gagal mid-stream | ⚠️ |
| FILE-05/06 | `$query` pada jalur webhook-file; atomicity `retrieve()` | ⚠️ |
| NET-4/5 | WebhookVerifier trust `$_SERVER` (HTTP_*) — sudah didokumentasikan README:295; tinggal pertimbangkan header allowlist | ⚠️ |
| DOS-04 | Prometheus exporter: nilai label unbounded (cardinality bomb) | ⚠️ |
| DOS-02 | Brotli bomb: **DITURUNKAN KE LOW** — guard `maxBytes` tersedia (pasca-decode, `PayloadCompressor.php:209-227`), dan data hanya masuk decompress SETELAH verifikasi integritas (bind byte). Kena hanya oleh client yang **otentik** — trade-off ter-dokumentasi di docblock | ⚠️ (reklasifikasi) |
| DOS-05 | JSONL log unbounded — **❌ TIDAK TERBUKTI**: sudah ada rotasi `maxFiles` default 3 (`JsonlSecurityEventExporter.php:27,73,212-216`) |
| DOS-01/03, QA-01/02/03 | Client-side compress input gate; default exporter; lainnya | ⚠️ (murni informasional) |

## D. Matriks Risiko

| Temuan | Severity | Likelihood | Effort | Wire? |
|---|---|---|---|---|
| SEC-08 AAD unbound | Medium | Rendah (butuh auth-flow eksotis) | L | **Ya** |
| SEC-09 symlink tmp | Medium | Rendah (host-sharing env) | S | a |
| SEC-10 path kanonik `..` | Medium | Rendah–Sedang | M | **Ya** |
| DOS-7 batas ukuran verify | Medium | Sedang | S/M | a |
| KM-1 PSR16 TOCTOU | Medium | Sedang (concurrent) | S | a |
| SEC-05 debug leak | Low | Sedang | S | a |
| SEC-12 GC fixed | Low | Rendah | S | a |
| NET-1 CRLF extraHeaders | Low | Rendah | S | a |
| NET-2 Psr18 guard | Low | Rendah | S | a |
| KM-2 provider length | Low | Rendah | S | a |
| SEC-11 SensitiveParameter | Low | Rendah | S | a |
| KM-3 memzero | Info | — | M | a |
| QUAL-02/03/DOC-03 | kualitas | — | M | a |

## E. Clean Bill
- `RequestVerifier` — key-length, hash_equals semua perbandingan rahasia, anti-downgrade signAlg, canonical diambil dari konteks server (invariant v1.2 resumed utuh).
- `RequestBuilder`, `Response*`, `Protocol/Digest|Messages|PayloadSchemaValidator` (depth guard nyata L42-63), `Interop/Rfc9421Bridge`, `Exceptions` — tanpa finding baru.
- `Psr16ReplayStore`/`Idempotency/*` tanpa pasal diluar KM-1.
- Catatan tetap: **belum ada audit pihak ketiga** terhadap kode kripto.

## F. Kebutuhan Protokol v5 (karena wire-impacting)
1. AAD penuh (SEC-08) — bind cid/kid/method/path/qStr di AAD default.
2. (opsional) normalisasi path dot-segment (SEC-10) sebagai opt-out dg flag, default strict di v5.
Keduanya HANYA via `version` baru dengan allowLegacyV4 + test lintas versi + CHANGELOG + UPGRADE.md.
