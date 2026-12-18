# SecurePayload Protocol Specification (Version 3 / 4 / 5)

Normative reference for interoperable implementations. The PHP reference library is `sk8dvlpr/securepayload` (current 4.0.0 line; default protocol `'5'`; fixtures for the current protocol live in `docs/fixtures/v5/`, with legacy `docs/fixtures/v3/` and `docs/fixtures/v4/` preserved).

**Conformance:** JSON test vectors in `docs/fixtures/v5/` (current), `docs/fixtures/v4/`, and `docs/fixtures/v3/`; validated by `tests/Conformance/`.

> **SDK status:** Node.js, Go, and React Native SDKs target protocol v5. The Python SDK intentionally remains wire-v3: `Options.version` accepts only the exact string `"3"` — any other value (`"5"`, `"4"`, `""`, non-string, etc.) raises `SecurePayloadError(BAD_REQUEST, ...)` fail-closed in `Options.__post_init__` and on public client/server paths (`validate_version`).

---

## 1. Overview

SecurePayload secures HTTP request/response bodies between a **client** and **server** using:

| Layer | Algorithms |
|-------|------------|
| Signing (request) | HMAC-SHA256 or Ed25519 |
| Signing (response) | HMAC-SHA256 or Ed25519 (server keypair when Ed25519) |
| Encryption | XChaCha20-Poly1305 IETF (`sodium_crypto_aead_xchacha20poly1305_ietf_*`) |
| Key derivation (opt-in) | HKDF-SHA256 |
| Anti-replay | Single-use nonce + timestamp window |

### 1.1 Security Modes

| Mode | Encrypt body | Sign body |
|------|--------------|-----------|
| `hmac` | No | Yes (plaintext JSON) |
| `aead` | Yes | No (AEAD tag only) |
| `both` | Yes | Yes (**plaintext** JSON, not ciphertext) |

### 1.2 Signing Algorithm (`signAlg`)

Configured on **server**; client must match for requests. Server **must not** accept a weaker algorithm than configured (anti-downgrade).

| `signAlg` | Request signer | Response signer | Header value |
|-----------|----------------|-----------------|--------------|
| `hmac` (default) | HMAC-SHA256 with shared secret | HMAC-SHA256 with shared secret | `HMAC-SHA256` |
| `ed25519` | Client Ed25519 secret key | Server Ed25519 secret key | `ED25519` |
| `hybrid-mldsa44-ed25519` | Client Ed25519 + ML-DSA-44 (`pqSigner`) | Server Ed25519 + ML-DSA-44 (`pqSigner`) | `HYBRID-MLDSA44-ED25519` |

Signatures are **base64-encoded** (standard alphabet, no padding required in transit but implementations accept padded forms).

---

## 2. HTTP Headers

### 2.1 Request Headers

| Header | Required | Description |
|--------|----------|-------------|
| `X-Client-Id` | Always | Client identifier |
| `X-Key-Id` | Always | Key identifier (supports rotation) |
| `X-Timestamp` | Always | Unix seconds (decimal string) |
| `X-Nonce` | Always | Canonical standard base64 of exactly 16 bytes (`base64_encode(16 bytes)`, 24 chars ending `==`); anything else rejected `400 BAD_REQUEST` before replay/decrypt (§2.3) |
| `X-Signature-Version` | Always | Protocol version (`5` default; `4` legacy accepted only when server `allowLegacyV4`; `3` legacy) |
| `X-Canonical-Request` | Always | Debug hint only (see §3.4) |
| `X-Signature-Algorithm` | `hmac` / `both` | `HMAC-SHA256`, `ED25519`, or `HYBRID-MLDSA44-ED25519` |
| `X-Body-Digest` | `hmac` / `both` | `sha256=` + base64(SHA-256(body)) |
| `X-Signature` | `hmac` / `both` | Signature over canonical message (§5) |
| `X-AEAD-Algorithm` | `aead` / `both` | Must be `XCHACHA20-POLY1305-IETF` |
| `X-AEAD-Nonce` | `aead` / `both` | base64(24-byte derived nonce, §6) |
| `X-Payload-Encoding` | Optional (`compress`) | Body encoding (`identity` / `gzip` / `br`). On protocol **v5 only**, when present this header is automatically authenticated: it is added to the AEAD bound-header set (§6.4) and to the canonical HMAC/Ed25519 message as `enc={value}` (§5.1). Tampering, removing, or adding it fails verification (`401`). Legacy v3/v4 does not bind this header (deprecated residual). |

Header names are case-insensitive on the wire; implementations normalize to uppercase for lookup.

### 2.2 Response Headers

| Header | Required | Description |
|--------|----------|-------------|
| `X-Resp-Timestamp` | Always | Unix seconds |
| `X-Resp-Nonce` | Always | Canonical standard base64 of exactly 16 bytes (`base64_encode(16 bytes)`, 24 chars ending `==`); same strict rule as `X-Nonce` |
| `X-Resp-Signature-Version` | Always | Protocol version (`5`, or `4` when responding to a legacy v4 request accepted via `allowLegacyV4`) |
| `X-Resp-Signature-Algorithm` | Signed modes | `HMAC-SHA256` or `ED25519` |
| `X-Resp-Body-Digest` | Signed modes | Digest of **plaintext** response JSON |
| `X-Resp-Signature` | Signed modes | Over response canonical message (§8) |
| `X-Resp-AEAD-Algorithm` | Encrypted responses | `XCHACHA20-POLY1305-IETF` |
| `X-Resp-AEAD-Nonce` | Encrypted responses | base64(24-byte derived nonce, §6.2) |

### 2.3 Strict Nonce Header Validation

`X-Nonce` and `X-Resp-Nonce` **must** be the canonical standard base64 encoding of exactly 16 bytes: `base64_encode(16 bytes)`, always 24 characters ending in `==`, no whitespace, no missing or altered padding, and canonical pad bits. A value with whitespace, non-standard/URL-safe alphabet, missing/changed padding, non-canonical pad bits, or decoded length ≠ 16 bytes is rejected with `400 BAD_REQUEST` before replay/decrypt as applicable. There is **no** zero-byte fallback. `X-Nonce` is validated on request verification; `X-Resp-Nonce` is validated on response verification.

Custom nonce generators (`nonceGenerator` / `respNonceGenerator`) must return this canonical 16-byte base64 format. Legacy v4 requests accepted via server `allowLegacyV4 => true` use the same strict header validation — enabling legacy v4 does not relax nonce validation.

---

## 3. Canonicalization

All string operations use **UTF-8**. Line endings in canonical messages are **LF** (`\n`).

### 3.1 Path Normalization (`normalizePath`)

**v5 (default):**

```
decoded = rawurldecode(path)
if decoded == "": return "/"
stack = []
for segment in decoded.split("/"):
    if segment == "" or segment == ".": continue
    if segment == "..": pop stack if non-empty (clamp at root)
    else: append segment
if stack is empty: return "/"
return "/" + join(stack, "/")
```

Examples (from `docs/fixtures/v5/primitive/normalize-path.json`):

| Input | Output |
|-------|--------|
| `/api/v1/resource` | `/api/v1/resource` |
| `/api/v1/` | `/api/v1` |
| `/api//v1` | `/api/v1` |
| `/a/./b/../c` | `/a/c` |
| `/../a` | `/a` |
| `/a/b/..` | `/a` |
| `/api/user%2Fname` | `/api/user/name` |
| `/a/%2e%2e/b` | `/b` |

**Legacy v4/v3 (preserved):**

```
if path == "": return "/"
path = "/" + ltrim(path, "/")
if length(path) > 1: path = rtrim(path, "/")
return path
```

Examples: `"" → "/"`, `"v1/pay" → "/v1/pay"`, `"/v1/pay/" → "/v1/pay"`.

**Raw path contract (middleware, v5):** `normalizePath` expects the raw request path as received on the wire, before percent-decoding or framework normalization. Framework middleware **must** pass the raw path into `verify()` — not a path already decoded/normalized by the router — and must avoid double-decoding (e.g., do not pass a value that already went through `rawurldecode` and then let `normalizePath` decode it again). Go Gin/Echo middleware uses `URL.EscapedPath()` and Fiber uses `URI().PathOriginal()`. Applications should reject control characters (e.g., NUL/CR/LF) in path/query before verification; path canonicalization is not input validation.

### 3.2 Query Canonicalization (`canonicalQuery`)

Given a map of query parameters:

1. Sort keys ascending (`ksort`, string order).
2. For each key `k`, value `v`:
   - If `v` is array: `v = implode(",", map(strval, v))`
   - Else: `v = (string) v`
   - Emit `rawurlencode(k) + "=" + rawurlencode(v)`
3. Join pairs with `&`. Empty map → `""`.

### 3.3 Method

HTTP method uppercased: `POST`, `GET`, etc.

### 3.4 `X-Canonical-Request` (non-authoritative)

```
base64( METHOD + "\n" + normalizePath(path) + "\n" + canonicalQuery(query) )
```

**Security rule:** The server **must** derive `method`, `path`, and `query` from the actual HTTP request (or explicit caller arguments). It **must not** trust `X-Canonical-Request` for verification. That header exists for debugging only.

---

## 4. Body Encoding

### 4.1 Plaintext JSON (`hmac` mode)

```json
{"field":"value"}
```

Encoding: `json_encode` with `JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES` (no extra whitespace).

### 4.2 AEAD wrapper (`aead` / `both` modes)

Wire body is JSON:

```json
{"__aead_b64":"<base64(ciphertext+tag)>"}
```

Outer JSON uses `JSON_UNESCAPED_SLASHES` only (no `JSON_UNESCAPED_UNICODE` on the wrapper).

Plaintext inside AEAD (before encryption):

- `aead` mode: payload JSON as in §4.1
- `both` mode: payload JSON as in §4.1 (signed **before** encryption)

### 4.3 Body Digest

For signing modes, digest covers the **plaintext JSON string** (not the AEAD wrapper):

```
bodyDigestB64 = base64( SHA-256( plaintext_utf8 ) )
X-Body-Digest = "sha256=" + bodyDigestB64
```

---

## 5. Request Signature (HMAC / Ed25519)

### 5.1 Canonical Message (`hmacMessage`)

Lines joined by `\n`; **final line is empty** (trailing newline):

```
v{version}
client={clientId}
key={keyId}
ts={timestamp}
nonce={nonce_b64}
m={METHOD}
p={normalizePath(path)}
q={canonicalQuery}
bd=sha256:{bodyDigestB64}

```

(`{bodyDigestB64}` is raw base64 digest bytes, without the `sha256=` prefix.)

**v5 `X-Payload-Encoding` binding:** for requests with `X-Signature-Version: 5` that include the `X-Payload-Encoding` header, the canonical message gains one line `enc={value}` inserted immediately after the `bd=sha256:...` line and before the trailing empty line:

```
...
bd=sha256:{bodyDigestB64}
enc={X-Payload-Encoding value}

```

When the header is absent (e.g., `compress => false`), the v5 message is byte-identical to the shape above. Legacy v3/v4 never include `enc=`. Consequently, on v5/4/3-agnostic wire checks, flipping `gzip` → `identity`, removing, or adding `X-Payload-Encoding` changes the signed message and fails verification (`401`). `{version}` is `5` for v5 requests and `p` uses the matching `normalizePath` version (§3.1). v5's additional request-context binding lives in the AEAD AAD (§6.3) and nonce derivation (§6.1).

### 5.2 HMAC-SHA256

When `deriveKeys` is enabled (§7), signing key:

```
signKey = HKDF-SHA256(hmacSecretRaw, info="sp-sign-req|v{version}", len=32)
```

Otherwise `signKey = hmacSecretRaw` (UTF-8 bytes of the secret string).

```
signature = base64( HMAC-SHA256(signKey, canonicalMessage) )
```

Minimum secret length: **32 characters**.

### 5.3 Ed25519 (request)

When `deriveKeys` is enabled, the 64-byte expanded secret key is derived via HKDF from the seed material (library-internal); fixtures use direct Ed25519 keys.

```
signature = base64( Ed25519_sign(clientSecretKey, canonicalMessage) )
```

Server verifies with client's public key. `X-Signature-Algorithm` must be `ED25519`.

---

## 6. AEAD (XChaCha20-Poly1305)

Algorithm identifier: `XCHACHA20-POLY1305-IETF`  
Nonce length: **24 bytes**  
Key length: **32 bytes**

### 6.1 Request Nonce Derivation (`aeadNonceFrom`)

**v5:**

```
seed = base64_decode_canonical_16(nonce_b64)  // canonical standard base64 of exactly 16 bytes; invalid/non-canonical/wrong length → reject (400 at header validation / InvalidArgumentException in derivation); no zero-byte fallback
msg = "v5" + "\n" + strtoupper(METHOD) + "\n" + normalizePath_v5(path) + "\n" + canonicalQuery(query) + "\n" + seed
nonce24 = substr( SHA-256(msg), 0, 24 )
```

Fixture (`aead-nonce-request.json`): nonce seed `AQEBAQEBAQEBAQEBAQEBAQ==`, `POST`, `/v1/pay`, `a=1&b=2` → `X-AEAD-Nonce` hex `f1d9d3f5b8b72b436847f91b061764a8df27aa5f0fe20173`.

**Legacy v4/v3 (preserved):**

```
seed = base64_decode_canonical_16(nonce_b64)  // canonical standard base64 of exactly 16 bytes; invalid/non-canonical/wrong length → reject (400 at header validation / InvalidArgumentException in derivation); no zero-byte fallback
msg = strtoupper(METHOD) + "\n" + normalizePath_legacy(path) + "\n" + canonicalQuery(query) + "\n" + seed
nonce24 = substr( SHA-256(msg), 0, 24 )
```

`X-AEAD-Nonce` = `base64(nonce24)`.

Server **must** recompute nonce and compare with `constant-time equals` to header value.

### 6.2 Response Nonce Derivation (`respAeadNonceFrom`)

```
seed = base64_decode_canonical_16(resp_nonce_b64)  // canonical standard base64 of exactly 16 bytes; invalid/non-canonical/wrong length → reject (400 at header validation / InvalidArgumentException in derivation); no zero-byte fallback
msg = "response" + "\n" + req_nonce_b64 + "\n" + seed
nonce24 = substr( SHA-256(msg), 0, 24 )
```

### 6.3 Request AAD (`buildRequestAeadAad`)

**v5 (default)** — lines joined by `\n`:

```
v5
ts={timestamp}
client={clientId}
key={keyId}
m={METHOD uppercase}
p={normalizePath_v5(path)}
q={canonicalQuery}
```

For each bound header (§6.4), append in **sorted lowercase name** order:

```
h:{lowercase_name}={value}
```

Example (`clientId=conf-client`, `keyId=conf-key-v1`, `method=POST`, `path=/v1/pay`, `q=a=1&b=2`, `X-Request-Id=trace-abc-123`):

```
v5
ts=1700000000
client=conf-client
key=conf-key-v1
m=POST
p=/v1/pay
q=a=1&b=2
h:x-request-id=trace-abc-123
```

**Legacy v4/v3 (preserved)** — lines joined by `\n`:

```
v{version}
ts={timestamp}
```

then sorted bound-header lines `h:{lowercase_name}={value}` as above. Example with `bindHeaders: ["X-Request-Id"]` and value `abc`:

```
v4
ts=1700000000
h:x-request-id=abc
```

PHP reference: `SecurePayload::buildRequestAeadAad()`.

Both nonce headers (`X-Nonce` for requests, `X-Resp-Nonce` for responses) must pass strict canonical 16-byte validation (§2.3) before nonce derivation, AAD verification, or decryption; invalid values are rejected rather than substituted.

### 6.4 Header Binding (`bindHeaders`)

Optional list of header names configured identically on client and server. For AAD:

1. Normalize configured names to lowercase.
2. Read values from extra/request headers (missing → empty string).
3. Sort map by key ascending.

Client collects from `$extraHeaders` before merge; server from incoming request headers.

**Protocol v5 automatic encoding binding:** on v5 only, when `X-Payload-Encoding` is present on the request, both client and server also add `x-payload-encoding={value}` to the bound-header map before sorting, so the AAD contains the sorted line `h:x-payload-encoding={value}` (§6.3). This requires no `bindHeaders` entry; when the header is absent the AAD is unchanged. Legacy v3/v4 does not bind `X-Payload-Encoding` (deprecated residual: the header is unauthenticated there).

### 6.5 Response AAD (`buildResponseAeadAad`)

Shape is unchanged across versions (`{version}` is the negotiated response version):

```
resp-v{version}|req={req_nonce_b64}|ts={resp_timestamp}
```

### 6.6 Encryption

```
ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext_utf8,
    aad_string,
    nonce24,
    aeadKey32
)
```

When `deriveKeys` is enabled:

```
aeadKey32 = HKDF-SHA256(aeadMasterRaw, info="sp-aead-req|v{version}", len=32)   // request
aeadKey32 = HKDF-SHA256(aeadMasterRaw, info="sp-aead-resp|v{version}", len=32)  // response
```

Master AEAD key: 32 bytes from base64 decode of configured key.

---

## 7. HKDF Subkey Derivation (`deriveKeys`)

Opt-in on both peers. Purposes (info string for `hash_hkdf('sha256', ...)`):

| Purpose constant | Info string |
|------------------|---------------|
| Request AEAD | `sp-aead-req\|v{version}` |
| Request sign | `sp-sign-req\|v{version}` |
| Response AEAD | `sp-aead-resp\|v{version}` |
| Response sign | `sp-sign-resp\|v{version}` |
| File stream | `sp-aead-stream\|v{version}` |

```
deriveKey(master, purpose, len=32) = HKDF-SHA256(master, length=len, info=purpose)
```

Mismatching `deriveKeys` or `version` causes verification/decryption failure (fail-closed).

---

## 8. Response Signature

### 8.1 Canonical Message (`respMessage`)

Trailing empty line required:

```
resp-v{version}
req-nonce={req_nonce_b64}
resp-ts={resp_timestamp}
resp-nonce={resp_nonce_b64}
bd=sha256:{bodyDigestB64}

```

Digest is over **plaintext response JSON** (before AEAD wrapper if encrypted). `{version}` is the response protocol version: `5` normally, or `4` when a v5 server answers a legacy v4 request accepted via `allowLegacyV4`.

### 8.2 HMAC / Ed25519

Same rules as request (§5), using response purposes when `deriveKeys` is on:

- HMAC: `sp-sign-resp|v{version}`
- Ed25519: server secret key signs; client verifies with `ed25519PublicKeyServerB64`

Response signing mirrors request `signAlg`.

---

## 9. Verification Order (Server Request)

1. Required headers present and nonce headers valid. `X-Nonce` must be canonical standard base64 of exactly 16 bytes; whitespace, missing/changed padding, non-canonical pad bits, or decoded length ≠ 16 bytes is rejected (`400 BAD_REQUEST`) before replay check or decryption (no zero-byte fallback). Response verification applies the same rule to `X-Resp-Nonce` on the client side. Version check:
   - Accept `X-Signature-Version ==` server configured version; or
   - For a **v5 server with `allowLegacyV4 => true`**, also accept `X-Signature-Version: 4` (legacy v4 request). Legacy v4 requests use v4 AAD, v4 nonce derivation, and v4 `normalizePath` — all formulas are selected by the request's version — but the same strict nonce header validation applies (not relaxed).
   - Any other mismatch is rejected (`BAD_REQUEST`).
2. Timestamp within window: `[now - (replayTtl + clockSkew), now + clockSkew]` (defaults: 120s + 60s).
3. Load keys for `(clientId, keyId)`.
4. If mode requires AEAD: assert `X-AEAD-Algorithm`; decrypt using version-appropriate AEAD nonce/AAD; verify nonce binding.
5. If mode requires signature: rebuild canonical message (with version-appropriate normalized path); verify signature (`hash_equals` / Ed25519 / hybrid verify).
6. For `both`: signature is over **decrypted plaintext**, not wire body.
7. **Commit replay nonce** (single-use per `(clientId, keyId)`; key **excludes timestamp** and uses the canonical nonce) **immediately after successful authentication** (successful AEAD decrypt, or successful HMAC/Ed25519/hybrid signature — both when mode is `both`) and **before** decompression (`finalizeBody`) and `payloadSchema` validation. A request that authenticates but then fails decompression/schema (`422`) still consumes its nonce, so replaying it yields `401`. Failed authentication never commits/ burns a nonce (once per success path; never before auth).

**Response version negotiation:** a v5 server responds with `X-Resp-Signature-Version: 4` to an accepted legacy v4 request (only when `allowLegacyV4 => true`), otherwise with its configured version (`5`). A v4 client verifies the v4 response normally; a v5 client requires version `5` and rejects v4 responses.

**Anti-downgrade:** If server `signAlg=ed25519`, reject requests with `X-Signature-Algorithm: HMAC-SHA256` (same for hybrid).

---

## 10. Replay Protection

Default: file-based nonce store (single host). Production multi-server: shared store (Redis, etc.).

Cache key:

```
hash("clientId|keyId|nonce_b64")
```

`nonce_b64` is the canonical nonce value used in replay check (byte-identical to the wire header for valid canonical nonces). Timestamp is **not** part of the key. Non-canonical encodings are rejected before this check, so encoding variants cannot produce distinct replay keys for the same nonce.

Retention: **`replayTtl + clockSkew`** (not `replayTtl` alone).

---

## 11. Key Material

| Material | Format | Constraint |
|----------|--------|------------|
| HMAC secret | string | ≥ 32 chars |
| AEAD key | base64 | decodes to exactly 32 bytes |
| Ed25519 client | 64-byte secret / 32-byte public, base64 | Request sign/verify |
| Ed25519 server | 64-byte secret / 32-byte public, base64 | Response sign/verify |

Client sends `X-Client-Id` + `X-Key-Id`; server resolves secrets via key store.

---

## 12. Version History (Appendix)

### Version 5 (current default)

- Default `SecurePayload::DEFAULT_VERSION = '5'` (**breaking wire change vs v4**).
- Request AEAD AAD binds full context: `v5`, `ts`, `client`, `key`, `m`, `p`, `q`, then sorted bound headers `h:`.
- Request AEAD nonce derivation is domain-separated with a `v5` prefix line.
- `normalizePath` v5: `rawurldecode`, skip empty/`.`, stack-based `..` resolution clamped at root, collapse slashes, no trailing slash except root. Legacy v4/v3 normalization preserved for legacy requests.
- Response AAD shape unchanged (`resp-v{ver}|req=...|ts=...`) and response message prefix `resp-v{ver}`; response version is negotiated (`4` when server v5 answers an accepted v4 request with `allowLegacyV4=true`, else configured version).
- `allowLegacyV4` (server, bool, default `false`): accepts `X-Signature-Version: 4` requests using v4 AAD/nonce/path formulas. A client configured with `version => '4'` remains on v4; a v5 client rejects v4 responses.
- Strict canonical nonce headers: `X-Nonce`/`X-Resp-Nonce` must be canonical standard base64 of exactly 16 bytes; invalid/non-canonical/wrong-length values are rejected `400 BAD_REQUEST` before replay/decrypt (no zero-byte fallback). This validation also applies to legacy v4 requests accepted via `allowLegacyV4` (not relaxed). Replay key uses the canonical nonce and excludes timestamp.
- `X-Payload-Encoding` is automatically authenticated on v5 only: bound into AEAD AAD (`h:x-payload-encoding=<value>`, sorted with other bound headers) and into the signed canonical message as `enc=<value>` after `bd=sha256:...` (before the trailing newline). Header absent → wire byte-identical to before; legacy v3/v4 does not bind the encoding header (deprecated residual).
- Replay nonce commit happens after successful authentication (decrypt or signature, including both steps in `both` mode) and before decompression and `payloadSchema` checks; an authenticated request rejected `422` at decompression/schema still consumes its nonce (a replay gets `401`).
- Fixtures: `docs/fixtures/v5/` (primitive, wire including legacy v4 request/response negotiation, negative).
- `docs/fixtures/v3/` and `docs/fixtures/v4/` preserved.

### Version 4 (legacy)

- Protocol v4 memakai `version => '4'` (default global saat ini `'5'`).
- Non-file JSON request/response wire identical to v3 (canonicalization, HMAC, AEAD AAD, HKDF labels bind to version string `"4"`).
- **Multipart file stream** (optional): HTTP body is `multipart/form-data` with parts:
  - `payload` — SecurePayload-secured body of the **manifest** (same as `buildHeadersAndBody` output for the manifest array)
  - `ciphertext` — secretstream ciphertext bytes (`application/octet-stream`)
- Marker header: `X-SP-Multipart: 1`
- Signature / body digest / AEAD cover the **payload part** (manifest), not the full multipart body. Server extracts `payload` then calls `verify()`, then `verifyFileStream()` on `ciphertext`.
- One instance accepts **only** its configured version (no dual-accept of protocol versions on the same object, except explicitly enabled legacy v4 on a v5 server). Use `version => '3'` for legacy.

### Version 3 (legacy)

- AEAD AAD binds `timestamp` + optional `bindHeaders` (breaking vs v2).
- HKDF `deriveKeys` opt-in.
- Ed25519 request + response signing.
- Response encryption + two-way binding via `req-nonce`.

### Version 2 (legacy)

- Introduced response signing/encryption (`buildResponse` / `verifyResponse`).
- AAD did not include bound custom headers or timestamp in all paths.

### Version 1 (legacy)

- Initial HMAC / AEAD / BOTH request-only protocol.
- No response layer; no Ed25519; no HKDF.

Implementations **must** reject mismatched `X-Signature-Version` / `X-Resp-Signature-Version`.

---

## 13. References

| Resource | Path |
|----------|------|
| Test vectors (v5, current) | `docs/fixtures/v5/` |
| Test vectors (v3 legacy) | `docs/fixtures/v3/` |
| Test vectors (v4 legacy primitives) | `docs/fixtures/v4/` |
| Generator | `tools/generate-protocol-fixtures.php` (`[v3\|v5]`) |
| PHP implementation | `src/SecurePayload.php` (facade); primitives in `src/Protocol/` |
| Conformance tests | `tests/Conformance/` |
| Post-quantum hybrid | `docs/POST_QUANTUM.md` |
| RFC 9421 bridge | `docs/RFC9421_BRIDGE.md` |

Static helpers exposed for cross-language ports:

- `normalizePath`, `canonicalQuery`, `bodyDigestB64`
- `hmacMessage`, `respMessage`
- `aeadNonceFrom`, `respAeadNonceFrom`
- `buildRequestAeadAad`, `buildResponseAeadAad`
- `deriveKey`
