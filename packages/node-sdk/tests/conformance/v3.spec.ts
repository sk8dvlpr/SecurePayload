import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { SecurePayloadNode, aeadNonceFrom, bodyDigestB64, buildRequestAeadAad, buildResponseAeadAad, canonicalQuery, hmacMessage, normalizePath, respAeadNonceFrom, respMessage, deriveSubkey } from '../../src/index.ts';

const repoFixtures = path.resolve(process.cwd(), '../../docs/fixtures');
const keys = JSON.parse(readFileSync(path.join(repoFixtures, 'v3/keys/standard.json'), 'utf8')) as Record<string, string>;
const VERSIONS = ['v3', 'v5'];

function loadRoot(version: string) {
  return path.join(repoFixtures, version);
}

function loadJson(rootVersion: string, relPath: string): any {
  return JSON.parse(readFileSync(path.join(loadRoot(rootVersion), relPath), 'utf8'));
}

function exists(rootVersion: string, relPath: string): boolean {
  return existsSync(path.join(loadRoot(rootVersion), relPath));
}

function makeUrl(req: any): string {
  return `https://example.test${req.path}?${new URLSearchParams(req.query).toString()}`;
}

function extraHeaders(v: any): Record<string, string> {
  if (!v) return {};
  return Array.isArray(v) ? {} : v;
}

function serverVersion(vector: any): string {
  return vector.config?.server_version ?? vector.protocol_version;
}

function allowLegacyV4(vector: any): boolean {
  return Boolean(vector.config?.allowLegacyV4);
}

function keyLoader() {
  return {
    hmacSecret: keys.hmacSecret,
    aeadKeyB64: keys.aeadKeyB64,
    ed25519PublicKeyB64: keys.ed25519ClientPublicB64,
    ed25519SecretKeyServerB64: keys.ed25519ServerSecretB64,
    ed25519PublicKeyServerB64: keys.ed25519ServerPublicB64,
  };
}

describe.each(VERSIONS)('primitive vectors (%s)', (root) => {
  test('normalize-path', () => {
    const vector = loadJson(root, 'primitive/normalize-path.json');
    const ver = root.slice(1);
    for (const c of vector.cases) expect(normalizePath(c.input, ver)).toBe(c.expected);
  });

  test('canonical-query', () => {
    const vector = loadJson(root, 'primitive/canonical-query.json');
    for (const c of vector.cases) expect(canonicalQuery(c.input)).toBe(c.expected);
  });

  test('body-digest', () => {
    const vector = loadJson(root, 'primitive/body-digest.json');
    expect(bodyDigestB64(vector.input.json)).toBe(vector.expected.digest_b64);
  });

  test('messages and nonce derivation', () => {
    const ver = root.slice(1);
    const req = loadJson(root, 'primitive/hmac-message.json');
    expect(hmacMessage(req.input.version, req.input.clientId, req.input.keyId, req.input.timestamp, req.input.nonce_b64, req.input.method, req.input.path, canonicalQuery(req.input.query), req.input.body_digest_b64)).toBe(req.expected.message);

    const res = loadJson(root, 'primitive/resp-message.json');
    expect(respMessage(res.input.version, res.input.req_nonce_b64, res.input.resp_timestamp, res.input.resp_nonce_b64, res.input.body_digest_b64)).toBe(res.expected.message);

    const nonceReq = loadJson(root, 'primitive/aead-nonce-request.json');
    expect(Buffer.from(aeadNonceFrom(nonceReq.input.nonce_b64, nonceReq.input.method, nonceReq.input.path, nonceReq.input.query_string, ver)).toString('hex')).toBe(nonceReq.expected.nonce_hex);

    const nonceResp = loadJson(root, 'primitive/resp-aead-nonce.json');
    expect(Buffer.from(respAeadNonceFrom(nonceResp.input.resp_nonce_b64, nonceResp.input.req_nonce_b64)).toString('hex')).toBe(nonceResp.expected.nonce_hex);
  });

  test('aad and hkdf', () => {
    const aadReq = loadJson(root, 'primitive/aead-aad-request.json');
    expect(buildRequestAeadAad(
      aadReq.input.version,
      aadReq.input.timestamp,
      aadReq.input.bound_headers,
      aadReq.input.client_id ?? null,
      aadReq.input.key_id ?? null,
      aadReq.input.method ?? null,
      aadReq.input.path ?? null,
      aadReq.input.query_string ?? null,
    )).toBe(aadReq.expected.aad);

    if (exists(root, 'primitive/resp-aead-aad.json')) {
      const respAad = loadJson(root, 'primitive/resp-aead-aad.json');
      expect(buildResponseAeadAad(respAad.input.version, respAad.input.req_nonce_b64, respAad.input.resp_timestamp)).toBe(respAad.expected.aad);
    }

    const hkdf = loadJson(root, 'primitive/hkdf-derive.json');
    for (const c of hkdf.cases) {
      const [purpose, verPart] = c.purpose.split('|');
      const ver = verPart ? verPart.replace(/^v/, '') : root.slice(1);
      const out = deriveSubkey(Buffer.from(c.master, 'utf8'), purpose, ver, true);
      expect(out.toString('hex')).toBe(c.expected_hex);
    }
  });
});

describe.each(VERSIONS)('wire conformance (%s)', (root) => {
  const files = readdirSync(path.join(loadRoot(root), 'wire')).filter((f) => f.endsWith('.json')).sort();

  for (const file of files) {
    test(file, async () => {
      const vector = loadJson(root, `wire/${file}`);
      const node = new SecurePayloadNode({
        mode: vector.config.mode,
        signAlg: vector.config.signAlg,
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
        respNonceGenerator: () => vector.fixed.resp_nonce_b64,
        replayStore: () => true,
        keyLoader,
      });

      const [headers, body] = await node.buildHeadersAndBody(makeUrl(vector.request), vector.request.method, vector.request.payload, extraHeaders(vector.request.extra_headers));
      expect(headers).toEqual(vector.expected.headers);
      expect(body).toBe(vector.expected.body);

      const verifyServer = new SecurePayloadNode({
        mode: vector.config.mode,
        signAlg: (vector.server_config?.signAlg ?? vector.config.signAlg),
        version: serverVersion(vector),
        allowLegacyV4: allowLegacyV4(vector),
        deriveKeys: Boolean(vector.config.deriveKeys),
        bindHeaders: vector.config.bindHeaders ?? [],
        clock: () => vector.fixed.timestamp,
        replayStore: () => true,
        keyLoader,
      });

      const verified = verifyServer.verify(vector.expected.headers, vector.expected.body, vector.request.method, vector.request.path, vector.request.query);
      expect(verified.ok).toBe(true);

      if (vector.expected.response) {
        const responseServer = new SecurePayloadNode({
          mode: vector.config.mode,
          signAlg: vector.config.signAlg,
          version: serverVersion(vector),
          allowLegacyV4: allowLegacyV4(vector),
          deriveKeys: Boolean(vector.config.deriveKeys),
          clock: () => vector.fixed.resp_timestamp,
          respNonceGenerator: () => vector.fixed.resp_nonce_b64,
          keyLoader,
        });

        const [respHeaders, respBody] = await responseServer.buildResponse(vector.expected.headers, vector.expected.response.payload);
        expect(respHeaders).toEqual(vector.expected.response.headers);
        expect(respBody).toBe(vector.expected.response.body);

        const clientVerify = new SecurePayloadNode({
          mode: vector.config.mode,
          signAlg: vector.config.signAlg,
          version: vector.protocol_version,
          deriveKeys: Boolean(vector.config.deriveKeys),
          hmacSecretRaw: keys.hmacSecret,
          aeadKeyB64: keys.aeadKeyB64,
          ed25519PublicKeyServerB64: keys.ed25519ServerPublicB64,
          clock: () => vector.fixed.resp_timestamp,
        });
        const clientVerifyRes = clientVerify.verifyResponse(vector.expected.response.headers, vector.expected.response.body, vector.fixed.nonce_b64);
        expect(clientVerifyRes.ok).toBe(true);
        expect(clientVerifyRes.json).toEqual(vector.expected.response.payload);
      }
    });
  }
});

describe.each(VERSIONS)('negative vectors (%s)', (root) => {
  const files = readdirSync(path.join(loadRoot(root), 'negative')).filter((f) => f.endsWith('.json')).sort();

  for (const file of files) {
    test(file, () => {
      const vector = loadJson(root, `negative/${file}`);
      const server = new SecurePayloadNode({
        mode: vector.config.mode,
        signAlg: vector.server_config?.signAlg ?? vector.config.signAlg,
        version: serverVersion(vector),
        allowLegacyV4: allowLegacyV4(vector),
        deriveKeys: Boolean(vector.config.deriveKeys),
        bindHeaders: vector.config.bindHeaders ?? [],
        clock: () => vector.fixed.timestamp,
        replayStore: () => true,
        keyLoader,
      });

      const out = server.verify(vector.expected.headers, vector.expected.body, vector.request.method, vector.request.path, vector.request.query);
      expect(out.ok).toBe(false);
      expect([400, 401]).toContain(out.status);
    });
  }
});