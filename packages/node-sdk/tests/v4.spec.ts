import { createHash } from 'node:crypto';
import { describe, it, expect } from 'vitest';
import { SecurePayloadNode, aeadNonceFrom, normalizePath } from '../src/index.js';

const secret = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

describe('protocol v4', () => {
  it('DEFAULT_VERSION is 5', () => {
    expect(SecurePayloadNode.DEFAULT_VERSION).toBe('5');
  });

  it('json roundtrip with version 4', async () => {
    const client = new SecurePayloadNode({
      mode: 'hmac',
      version: '4',
      clientId: 'c1',
      keyId: 'k1',
      hmacSecretRaw: secret,
      clock: () => 1_700_000_000,
      nonceGenerator: () => Buffer.from('nonce12345678901').toString('base64'),
    });
    const server = new SecurePayloadNode({
      mode: 'hmac',
      version: '4',
      hmacSecretRaw: secret,
      clock: () => 1_700_000_000,
      replayStore: () => true,
    });

    const [headers, body] = await client.buildHeadersAndBody('https://api.test/v4', 'POST', { v: 4 });
    expect(headers['X-Signature-Version']).toBe('4');
    const res = server.verify(headers, body, 'POST', '/v4', '');
    expect(res.ok).toBe(true);
    expect(res.json).toEqual({ v: 4 });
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

  it('aeadNonceFrom menormalisasi raw path tepat sekali', () => {
    expect(norm).toBe('/a/%2e%2e/b');
    expect(normalizePath(norm, '5')).toBe('/b');
    const got = Buffer.from(aeadNonceFrom(nonceB64, 'POST', rawPath, qStr, '5'));
    expect(got.equals(expected)).toBe(true);
    const doubleNorm = Buffer.from(aeadNonceFrom(nonceB64, 'POST', norm, qStr, '5'));
    expect(doubleNorm.equals(expected)).toBe(false);
  });

  it('client & server memakai raw path untuk nonce AEAD v5', async () => {
    const aeadKeyB64 = Buffer.alloc(32, 7).toString('base64');
    const base = {
      mode: 'aead' as const,
      version: '5',
      aeadKeyB64,
      clock: () => 1_700_000_000,
      replayStore: () => true,
    };
    const client = new SecurePayloadNode({
      ...base,
      clientId: 'c1',
      keyId: 'k1',
      nonceGenerator: () => nonceB64,
    });
    const server = new SecurePayloadNode(base);

    const [headers, body] = await client.buildHeadersAndBody(
      `https://example.test${rawPath}?${qStr}`,
      'POST',
      { amount: 100 },
    );
    expect(headers['X-AEAD-Nonce']).toBe(expected.toString('base64'));
    expect(Buffer.from(headers['X-Canonical-Request'], 'base64').toString('utf8')).toBe(`POST\n${norm}\n${qStr}`);

    const result = server.verify(headers, body, 'POST', rawPath, qStr);
    expect(result.ok).toBe(true);
    expect(result.json).toEqual({ amount: 100 });
  });
});
