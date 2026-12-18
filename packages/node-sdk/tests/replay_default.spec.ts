import { describe, it, expect } from 'vitest';
import { SecurePayloadNode } from '../src/index.js';

const SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const AEAD_KEY = Buffer.alloc(32, 7).toString('base64');
const NONCE = 'AQEBAQEBAQEBAQEBAQEBAQ==';
const NOW = () => 1_700_000_000;

describe('default in-memory replay store', () => {
  for (const mode of ['hmac', 'aead', 'both'] as const) {
    it(`tanpa replayStore eksplisit, replay kedua ditolak 401 (mode ${mode})`, async () => {
      const client = new SecurePayloadNode({
        mode,
        version: '5',
        clientId: 'c1',
        keyId: 'k1',
        hmacSecretRaw: SECRET,
        aeadKeyB64: AEAD_KEY,
        clock: NOW,
        nonceGenerator: () => NONCE,
      });
      const server = new SecurePayloadNode({
        mode,
        version: '5',
        hmacSecretRaw: SECRET,
        aeadKeyB64: AEAD_KEY,
        clock: NOW,
      });

      const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay?a=1', 'POST', { amount: 100 });
      const first = server.verify(headers, body, 'POST', '/v1/pay', 'a=1');
      expect(first.ok).toBe(true);
      const second = server.verify(headers, body, 'POST', '/v1/pay', 'a=1');
      expect(second.ok).toBe(false);
      expect(second.status).toBe(401);
    });
  }

  it('auth invalid tidak mengisi/membakar default replay store', async () => {
    const client = new SecurePayloadNode({
      mode: 'both',
      version: '5',
      clientId: 'c1',
      keyId: 'k1',
      hmacSecretRaw: SECRET,
      aeadKeyB64: AEAD_KEY,
      clock: NOW,
      nonceGenerator: () => NONCE,
    });
    const server = new SecurePayloadNode({
      mode: 'both',
      version: '5',
      hmacSecretRaw: SECRET,
      aeadKeyB64: AEAD_KEY,
      clock: NOW,
    });

    const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay', 'POST', { amount: 100 });
    const bad = server.verify({ ...headers, 'X-Signature': 'invalid' }, body, 'POST', '/v1/pay', '');
    expect(bad.ok).toBe(false);
    expect(bad.status).toBe(401);
    expect(server.verify(headers, body, 'POST', '/v1/pay', '').ok).toBe(true);
  });

  it('replayStore eksternal yang diinjeksi tetap dipakai dengan TTL = replayTtl + clockSkew', async () => {
    const client = new SecurePayloadNode({
      mode: 'both',
      version: '5',
      clientId: 'c1',
      keyId: 'k1',
      hmacSecretRaw: SECRET,
      aeadKeyB64: AEAD_KEY,
      clock: NOW,
      nonceGenerator: () => NONCE,
    });
    const calls: Array<{ key: string; ttl: number }> = [];
    const server = new SecurePayloadNode({
      mode: 'both',
      version: '5',
      hmacSecretRaw: SECRET,
      aeadKeyB64: AEAD_KEY,
      clock: NOW,
      replayStore: (key, ttl) => {
        calls.push({ key, ttl });
        return true;
      },
    });

    const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay', 'POST', { amount: 100 });
    expect(server.verify(headers, body, 'POST', '/v1/pay', '').ok).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.ttl).toBe(180);
  });
});
