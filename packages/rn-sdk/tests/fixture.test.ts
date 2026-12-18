/**
 * Conformance terhadap fixture protokol v3/v5 (sumber kebenaran lintas SDK).
 *
 * CATATAN: file test ini berjalan di Node (vitest) sehingga boleh memakai
 * node:fs untuk MEMBACA fixture. Runtime src/ tetap bebas node:* ??"
 * dibuktikan terpisah oleh guard.test.ts.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';

import {
  DEFAULT_VERSION,
  SecurePayloadClient,
  aeadNonceFrom,
  bodyDigestB64,
  buildRequestAeadAad,
  buildResponseAeadAad,
  canonicalQuery,
  deriveSubkey,
  hmacMessage,
  normalizePath,
  respAeadNonceFrom,
  respMessage,
} from '../src/index';
import { utf8ToBytes } from '../src/crypto';

const fixturesBase = path.resolve(process.cwd(), '../../docs/fixtures');
const keys = JSON.parse(readFileSync(path.join(fixturesBase, 'v3/keys/standard.json'), 'utf8')) as Record<string, string>;
const VERSIONS = ['v3', 'v5'];

function rootFor(version: string): string {
  return path.join(fixturesBase, version);
}

function has(version: string, relPath: string): boolean {
  return existsSync(path.join(rootFor(version), relPath));
}

function loadJson(version: string, relPath: string): any {
  return JSON.parse(readFileSync(path.join(rootFor(version), relPath), 'utf8'));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function extraHeaders(v: any): Record<string, string> {
  if (!v || Array.isArray(v)) return {};
  return v as Record<string, string>;
}

function makeUrl(req: any): string {
  const qs = Object.entries(req.query as Record<string, string>).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  return `https://example.test${req.path}${qs ? `?${qs}` : ''}`;
}

/** Client dengan kredensial standar + clock/nonce ter-inject (deterministik). */
function makeClient(vector: any): SecurePayloadClient {
  return new SecurePayloadClient({
    mode: vector.config.mode,
    signAlg: vector.config.signAlg ?? 'hmac',
    version: vector.protocol_version,
    deriveKeys: Boolean(vector.config.deriveKeys),
    bindHeaders: vector.config.bindHeaders ?? [],
    clientId: keys.clientId,
    keyId: keys.keyId,
    hmacSecretRaw: keys.hmacSecret,
    aeadKeyB64: keys.aeadKeyB64,
    ed25519SecretKeyB64: keys.ed25519ClientSecretB64,
    ed25519PublicKeyServerB64: keys.ed25519ServerPublicB64,
    clock: () => vector.fixed.timestamp,
    nonceGenerator: () => vector.fixed.nonce_b64,
  });
}

/** Client untuk verifikasi response di sisi klien (clock = waktu response). */
function makeRespVerifyClient(vector: any): SecurePayloadClient {
  return new SecurePayloadClient({
    mode: vector.config.mode,
    signAlg: vector.config.signAlg ?? 'hmac',
    version: vector.protocol_version,
    deriveKeys: Boolean(vector.config.deriveKeys),
    clientId: keys.clientId,
    keyId: keys.keyId,
    hmacSecretRaw: keys.hmacSecret,
    aeadKeyB64: keys.aeadKeyB64,
    ed25519PublicKeyServerB64: keys.ed25519ServerPublicB64,
    clock: () => vector.fixed.resp_timestamp,
  });
}

describe('default version', () => {
  test('DEFAULT_VERSION is 5', () => {
    expect(DEFAULT_VERSION).toBe('5');
  });
});

describe.each(VERSIONS)('primitive vectors (%s)', (root) => {
  const ver = root.slice(1);

  test('normalize-path', () => {
    if (!has(root, 'primitive/normalize-path.json')) return;
    const vector = loadJson(root, 'primitive/normalize-path.json');
    for (const c of vector.cases) expect(normalizePath(c.input, ver)).toBe(c.expected);
  });

  test('canonical-query', () => {
    if (!has(root, 'primitive/canonical-query.json')) return;
    const vector = loadJson(root, 'primitive/canonical-query.json');
    for (const c of vector.cases) {
      const input = Array.isArray(c.input) ? {} : c.input;
      expect(canonicalQuery(input)).toBe(c.expected);
    }
  });

  test('body-digest', () => {
    if (!has(root, 'primitive/body-digest.json')) return;
    const vector = loadJson(root, 'primitive/body-digest.json');
    expect(bodyDigestB64(vector.input.json)).toBe(vector.expected.digest_b64);
    expect(`sha256=${bodyDigestB64(vector.input.json)}`).toBe(vector.expected.header_value);
  });

  test('hmac-message & resp-message', () => {
    if (!has(root, 'primitive/hmac-message.json')) return;
    const req = loadJson(root, 'primitive/hmac-message.json');
    expect(hmacMessage(req.input.version, req.input.clientId, req.input.keyId, req.input.timestamp, req.input.nonce_b64, req.input.method, req.input.path, canonicalQuery(req.input.query), req.input.body_digest_b64)).toBe(req.expected.message);

    if (has(root, 'primitive/resp-message.json')) {
      const res = loadJson(root, 'primitive/resp-message.json');
      expect(respMessage(res.input.version, res.input.req_nonce_b64, res.input.resp_timestamp, res.input.resp_nonce_b64, res.input.body_digest_b64)).toBe(res.expected.message);
    }
  });

  test('aead nonce derivation (request & response)', () => {
    if (has(root, 'primitive/aead-nonce-request.json')) {
      const nonceReq = loadJson(root, 'primitive/aead-nonce-request.json');
      expect(toHex(aeadNonceFrom(nonceReq.input.nonce_b64, nonceReq.input.method, nonceReq.input.path, nonceReq.input.query_string, ver))).toBe(nonceReq.expected.nonce_hex);
    }

    if (has(root, 'primitive/resp-aead-nonce.json')) {
      const nonceResp = loadJson(root, 'primitive/resp-aead-nonce.json');
      expect(toHex(respAeadNonceFrom(nonceResp.input.resp_nonce_b64, nonceResp.input.req_nonce_b64))).toBe(nonceResp.expected.nonce_hex);
    }
  });

  test('aead-aad-request', () => {
    if (!has(root, 'primitive/aead-aad-request.json')) return;
    const vector = loadJson(root, 'primitive/aead-aad-request.json');
    expect(buildRequestAeadAad(
      vector.input.version,
      vector.input.timestamp,
      vector.input.bound_headers,
      vector.input.client_id,
      vector.input.key_id,
      vector.input.method,
      vector.input.path,
      vector.input.query_string,
    )).toBe(vector.expected.aad);

    if (has(root, 'primitive/resp-aead-aad.json')) {
      const respAad = loadJson(root, 'primitive/resp-aead-aad.json');
      expect(buildResponseAeadAad(respAad.input.version, respAad.input.req_nonce_b64, respAad.input.resp_timestamp)).toBe(respAad.expected.aad);
    }
  });

  test('hkdf-derive', () => {
    if (!has(root, 'primitive/hkdf-derive.json')) return;
    const vector = loadJson(root, 'primitive/hkdf-derive.json');
    for (const c of vector.cases) {
      const [purpose, suffix] = String(c.purpose).split('|');
      const useVer = suffix ? suffix.replace(/^v/, '') : ver;
      const out = deriveSubkey(utf8ToBytes(c.master), purpose, useVer, true);
      expect(toHex(out)).toBe(c.expected_hex);
    }
  });
});

describe.each(VERSIONS)('wire conformance (client-side build, %s)', (root) => {
  test.each(wireFileNames(root))('%s', async (file: string) => {
    const vector = loadJson(root, `wire/${file}`);
    const client = makeClient(vector);

    const [headers, body] = await client.buildHeadersAndBody(makeUrl(vector.request), vector.request.method, vector.request.payload, extraHeaders(vector.request.extra_headers));
    expect(headers).toEqual(vector.expected.headers);
    expect(body).toBe(vector.expected.body);
  });
});

describe.each(VERSIONS)('response verification against fixture responses (%s)', (root) => {
  test.each(wireFilesWithResponse(root))('%s', (file: string) => {
    const vector = loadJson(root, `wire/${file}`);
    const expected = vector.expected.response;
    const client = makeRespVerifyClient(vector);

    const result = client.verifyResponse(expected.headers, expected.body, vector.fixed.nonce_b64);
    expect(result.ok).toBe(true);
    expect(result.mode).toBe(vector.config.mode === 'both' ? 'BOTH' : vector.config.mode === 'aead' ? 'AEAD' : 'HMAC');
    expect(result.json).toEqual(expected.payload);
    expect(result.bodyPlain).not.toBeNull();
  });
});

describe('negative paths (tamper detection)', () => {
  const base = loadJson('v3', 'wire/roundtrip-both-hmac-v3.json');
  const client = makeRespVerifyClient(base);
  const respHeaders = () => ({ ...base.expected.response.headers });
  const respBody = base.expected.response.body;
  const reqNonce = base.fixed.nonce_b64;

  test('signature yang dimodifikasi ditolak (401)', () => {
    const h = respHeaders();
    h['X-Resp-Signature'] = h['X-Resp-Signature'].slice(0, -2) + (h['X-Resp-Signature'].endsWith('AA') ? 'BB' : 'AA');
    const r = client.verifyResponse(h, respBody, reqNonce);
    expect(r.ok).toBe(false);
    expect(r.status).toBe(401);
  });

  test('body digest yang dimodifikasi ditolak (422)', () => {
    const h = respHeaders();
    h['X-Resp-Body-Digest'] = 'sha256=0000000000000000000000000000000000000000000=';
    const r = client.verifyResponse(h, respBody, reqNonce);
    expect(r.ok).toBe(false);
    expect(r.status).toBe(422);
  });

  test('header response tidak lengkap ditolak (400)', () => {
    const h = respHeaders();
    delete h['X-Resp-Nonce'];
    const r = client.verifyResponse(h, respBody, reqNonce);
    expect(r.ok).toBe(false);
    expect(r.status).toBe(400);
  });

  test('versi protokol asing ditolak (400)', () => {
    const h = respHeaders();
    h['X-Resp-Signature-Version'] = '9';
    const r = client.verifyResponse(h, respBody, reqNonce);
    expect(r.ok).toBe(false);
    expect(r.status).toBe(400);
  });

  test('timestamp response kadaluarsa ditolak (401)', () => {
    const futureFixed = { ...base.fixed, resp_timestamp: base.fixed.resp_timestamp + 10_000 };
    const staleClockClient = makeRespVerifyClient({ ...base, fixed: futureFixed });
    const r = staleClockClient.verifyResponse(respHeaders(), respBody, reqNonce);
    expect(r.ok).toBe(false);
    expect(r.status).toBe(401);
  });

  test('reqNonce kosong ditolak (400)', () => {
    const r = client.verifyResponse(respHeaders(), respBody, '');
    expect(r.ok).toBe(false);
    expect(r.status).toBe(400);
  });

  test('clientId/keyId wajib diisi', async () => {
    const anon = new SecurePayloadClient({ hmacSecretRaw: keys.hmacSecret });
    await expect(anon.buildHeadersAndBody('https://example.test/x', 'POST', {})).rejects.toMatchObject({ status: 400 });
  });
});

describe('raw path AEAD nonce (single normalize)', () => {
  const nonceB64 = Buffer.from('nonce12345678901').toString('base64');
  const rawPath = '/a/%252e%252e/b';
  const qStr = 'a=1';
  const norm = normalizePath(rawPath, '5');
  const seed = Buffer.from(nonceB64, 'base64');
  const expected = createHash('sha256')
    .update(Buffer.concat([Buffer.from(`v5\nPOST\n${norm}\n${qStr}\n`, 'utf8'), seed]))
    .digest()
    .subarray(0, 24);

  test('aeadNonceFrom menormalisasi raw path tepat sekali', () => {
    expect(norm).toBe('/a/%2e%2e/b');
    expect(normalizePath(norm, '5')).toBe('/b');
    const got = Buffer.from(aeadNonceFrom(nonceB64, 'POST', rawPath, qStr, '5'));
    expect(got.equals(expected)).toBe(true);
    const doubleNorm = Buffer.from(aeadNonceFrom(nonceB64, 'POST', norm, qStr, '5'));
    expect(doubleNorm.equals(expected)).toBe(false);
  });

  test('client memakai raw path untuk nonce AEAD v5', async () => {
    const client = new SecurePayloadClient({
      mode: 'aead',
      version: '5',
      clientId: 'c1',
      keyId: 'k1',
      aeadKeyB64: Buffer.alloc(32, 7).toString('base64'),
      clock: () => 1_700_000_000,
      nonceGenerator: () => nonceB64,
    });

    const [headers] = await client.buildHeadersAndBody(
      `https://example.test${rawPath}?${qStr}`,
      'POST',
      { amount: 100 },
    );
    expect(headers['X-AEAD-Nonce']).toBe(expected.toString('base64'));
    expect(Buffer.from(headers['X-Canonical-Request'], 'base64').toString('utf8')).toBe(`POST\n${norm}\n${qStr}`);
  });
});

// --- helper pembaca direktori (fungsi terpisah agar hoisting vitest aman) ---
function wireFileNames(root: string): string[] {
  return readdirSync(path.join(rootFor(root), 'wire')).filter((f) => f.endsWith('.json')).sort();
}

function wireFilesWithResponse(root: string): string[] {
  return wireFileNames(root).filter((f) => {
    try {
      return Boolean(loadJson(root, `wire/${f}`).expected.response);
    } catch {
      return false;
    }
  });
}