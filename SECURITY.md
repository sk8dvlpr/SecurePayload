# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 4.0.x   | Yes (current: 4.0.0) |
| < 4.0   | Best-effort fixes for critical issues only |

**Minimum PHP: 8.3** — PHP 8.3 minimal supported; check <https://www.php.net/supported-versions.php>. PHP 8.2.37 is only until EOL 2026-12-31 and is **not supported**. Security fixes only target PHP versions that are actively maintained upstream; CI tested 8.3/8.4/8.5/8.6. **Patched runtime required**: PHP ≥8.3.38 / ≥8.4.29 / ≥8.5.14 / ≥8.6.1 (CVE-2026-109618/109619 in php-src).

## Reporting a vulnerability

Please report security issues privately — do **not** open a public GitHub issue for vulnerabilities.

Email or contact the maintainer via the Packagist package page for `sk8dvlpr/securepayload`. Include:

- Affected version / commit
- Description and impact
- Reproduction steps or PoC (private)

We aim to acknowledge within 72 hours and ship a fix or mitigation advisory as soon as practical.

## Security guarantees (library scope)

**Guaranteed (when configured correctly):**

- Request authentication / integrity (HMAC-SHA256, Ed25519, or hybrid PQ)
- Confidentiality in `aead` / `both` modes (XChaCha20-Poly1305)
- Anti-replay when a correct `replayStore` is used (or single-host file store)
- Response binding to the request nonce
- Streaming file transfer fail-closed on tag/digest failure

**Not guaranteed (integrator responsibility):**

- Full TLS / transport hardening beyond `CurlTransport` defaults
- Binding of HTTP status / Content-Type on responses (not in wire AAD/signature today)
- Business authorization / RBAC
- Cross-server replay without injecting `replayStore` (set `requireReplayStore => true` in multi-server)
- Filesystem path safety when writing verified filenames — always sanitize + use a dedicated storage root

## Production checklist

1. Prefer `mode => 'both'` or at least AEAD for sensitive bodies
2. Inject Redis/Memcached (or PSR-16 with atomic `add()`) as `replayStore`; set `requireReplayStore => true`
   - *Catatan:* Store nonce secara atomic di multi-server mencegah replay cross-server (realisasi mitigasi KM-1).
3. Never trust `X-Canonical-Request`; pass server-derived method/path/query
4. Keep `signAlg` identical on client and server (anti-downgrade)
5. Use `CurlTransport` with HTTPS; set `requireHttps: true` for production clients
6. Rotate keys via `KeyManager::rotateKey()`; revoke promptly
7. Do not log `onSecurityEvent` contexts as if they were audit-complete — they omit secrets by design but may include digests/ids

## Known design notes

- Replay nonce is committed **after** successful authentication (auth-then-commit) and **before** decompression and `payloadSchema` validation: an authenticated request that fails decompression/schema (`422`) still consumes its nonce (a replay returns `401`). Unauthenticated requests never consume nonces.
- Default file replay store is single-host only and fail-closed on I/O errors
- Protocol v5 is the default; legacy v4 requests are only accepted when `allowLegacyV4 => true` is enabled on a v5 server, and v4 uses the old AAD/nonce/path formulas. Disable the flag after client migration.
- **`X-Payload-Encoding` authenticated on v5 only:** when the header is present on a v5 request, it is automatically bound into the AEAD AAD (`h:x-payload-encoding=<value>`) and the signed canonical message (`enc=<value>` after `bd=sha256:...`), failing verification (`401`) on tamper/removal/addition. Without the header the wire is unchanged. Legacy v3/v4 leaves the encoding header unauthenticated (deprecated residual); migrate to v5 to close it.
- **Go/Node SDK default replay store:** a missing `ReplayStore`/`replayStore` now defaults to a per-instance in-memory TTL store (second replay → `401`), single-process only. Production multi-process deployments must inject a shared store (Redis/Memcached).
- **Laravel integration bool env parsing is fail-closed:** `$envBool` / `parseBool()` map `1/true/yes/on` → true, `0/false/no/off` → false, null/`''` → default, unknown values (e.g. `disabled`) → default `false` (previously `(bool) env(...)` turned `off` into true). Applied to `SECUREPAYLOAD_ALLOW_LEGACY_V4`, `SECUREPAYLOAD_DERIVE_KEYS`, `SECUREPAYLOAD_USE_KEY_LIFECYCLE`, `SECUREPAYLOAD_USE_ED25519`, `SECUREPAYLOAD_USE_ED25519_SERVER`, `SECUREPAYLOAD_HMAC_SECRET_IS_HEX`.
- **Strict canonical nonce headers:** `X-Nonce`/`X-Resp-Nonce` must be canonical standard base64 of exactly 16 bytes (`base64_encode(16 bytes)`, 24 chars ending `==`); whitespace, missing/altered padding, non-canonical pad bits, or decoded length ≠ 16 bytes are rejected `400 BAD_REQUEST` before replay/decrypt (no zero-byte fallback). Replay keys use the canonical nonce and exclude timestamp. Custom `nonceGenerator`/`respNonceGenerator` must return this format. Legacy v4 requests accepted via `allowLegacyV4` receive the same strict header validation (not relaxed).
- **KM-3: `sodium_memzero` intentionally NOT used** — PHP strings are immutable/interned copies; partial zeroization creates a false sense of security; documented trade-off.
- `EnvKeyProvider` accepts only `[A-Za-z0-9_]` client/key ids (no `-` / `.` collision)
- **Gzip decompression streaming** is bounded per chunk (`maxBytes` default 8 MiB); **brotli** decompression is single-shot (input pre-check + output post-check) and **can** allocate the full decompressed output before the `maxBytes` post-check rejects it — including on modern extensions that expose an incremental API (`brotli_uncompress_init()`/`brotli_uncompress_add()`), because the library does not use it yet. Since the payload has already passed integrity verification, this is an authenticated memory-exhaustion/DoS risk: reject `br` / prefer gzip for untrusted payloads, keep `maxBytes` bounded, and accept only trusted clients. Upgrade path: adopt `brotli_uncompress_init/add` or reject `br`.
- `Psr16IdempotencyStore` defaults to fail-closed (`$failClosed = true`); `failClosed: false` is explicit legacy opt-out.
- **Header parsing (F-07):** `WebhookVerifier::readHeadersFromServer()` normalizes all `HTTP_*`/`getallheaders()` names to lowercase (`_` → `-`), merges `Content-Type`/`Content-Length`, and throws `SecurePayloadException` (422) when distinct headers normalize to the same name with differing values. `HttpResponseParser` unfolds continuation lines and joins case-insensitive duplicate headers with `, ` (first-occurrence casing kept).
- `Psr16ReplayStore` defaults to `requireAtomic = true` (throws `InvalidArgumentException` without callable `add()`); explicit `false` is best-effort only.