import { describe, expect, it } from 'vitest';
import {
  SecurePayloadClient,
  aeadNonceFrom,
  decodeNonceStrict,
  respAeadNonceFrom,
} from '../src/index';
import { SecurePayloadNode } from '../../node-sdk/src/sdk';

const HMAC_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const AEAD_KEY_B64 = Buffer.alloc(32, 7).toString('base64');
const NONCE = 'AQEBAQEBAQEBAQEBAQEBAQ==';
const RESP_NONCE = 'AgICAgICAgICAgICAgICAg==';
const NOW = 1_700_000_000;
const CLOCK = () => NOW;

function statefulReplayStore() {
  const seen = new Set<string>();
  return (key: string) => {
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  };
}

function invalidNonces(): Array<[string, string]> {
  return [
    ['15-byte', 'bm9uY2UxMjM0NTY3ODkw'],
    ['missing-padding', NONCE.replace(/=+$/, '')],
    ['trailing-space', NONCE + ' '],
    ['inner-space', NONCE.slice(0, 4) + ' ' + NONCE.slice(4)],
    ['tab', NONCE + '\t'],
    ['newline', NONCE + '\n'],
    ['noncanonical-pad-bits', NONCE.replace(/Q==$/, 'R==')],
    ['empty', ''],
  ];
}

function nonceMutations(base: string): Array<[string, string]> {
  return [
    ['remove-padding', base.replace(/=+$/, '')],
    ['trailing-space', base + ' '],
    ['inner-space', base.slice(0, 4) + ' ' + base.slice(4)],
    ['tab', base + '\t'],
    ['newline', base + '\n'],
  ];
}

function makeNodeServer(mode: 'aead' | 'both', replayStore: (key: string, ttl: number) => boolean) {
  return new SecurePayloadNode({
    mode,
    version: '5',
    hmacSecretRaw: HMAC_SECRET,
    aeadKeyB64: AEAD_KEY_B64,
    clock: CLOCK,
    replayStore,
  });
}

function makeRnClient(mode: 'aead' | 'both', nonceGenerator = () => NONCE) {
  return new SecurePayloadClient({
    mode,
    version: '5',
    clientId: 'c1',
    keyId: 'k1',
    hmacSecretRaw: HMAC_SECRET,
    aeadKeyB64: AEAD_KEY_B64,
    clock: CLOCK,
    nonceGenerator,
  });
}

describe('strict nonce validation (RN)', () => {
  for (const mode of ['aead', 'both'] as const) {
    it(`request ${mode} valid diverifikasi server OK`, async () => {
      const client = makeRnClient(mode);
      const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay?a=1', 'POST', { amount: 100 });
      expect(headers['X-Nonce']).toBe(NONCE);
      const result = makeNodeServer(mode, () => true).verify(headers, body, 'POST', '/v1/pay', 'a=1');
      expect(result.ok).toBe(true);
      expect(result.json).toEqual({ amount: 100 });
    });

    it(`mutasi X-Nonce ekuivalen ditolak 400 pada mode ${mode}`, async () => {
      const client = makeRnClient(mode);
      const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay?a=1', 'POST', { amount: 100 });

      for (const [label, mutated] of [...nonceMutations(NONCE), ['noncanonical-pad-bits', NONCE.replace(/Q==$/, 'R==')] as [string, string]]) {
        const calls: string[] = [];
        const result = makeNodeServer(mode, (key) => {
          calls.push(key);
          return true;
        }).verify({ ...headers, 'X-Nonce': mutated }, body, 'POST', '/v1/pay', 'a=1');
        expect(result.ok, label).toBe(false);
        expect(result.status, label).toBe(400);
        expect(calls, label).toHaveLength(0);
      }
    });

    it(`replay nonce valid sama ditolak 401 pada mode ${mode}`, async () => {
      const client = makeRnClient(mode);
      const server = makeNodeServer(mode, statefulReplayStore());
      const [headers, body] = await client.buildHeadersAndBody('https://example.test/v1/pay?a=1', 'POST', { amount: 100 });
      expect(server.verify(headers, body, 'POST', '/v1/pay', 'a=1').ok).toBe(true);
      const second = server.verify(headers, body, 'POST', '/v1/pay', 'a=1');
      expect(second.ok).toBe(false);
      expect(second.status).toBe(401);
    });
  }

  it('primitif menolak nonce invalid tanpa fallback zero seed', () => {
    for (const [label, bad] of invalidNonces()) {
      expect(decodeNonceStrict(bad), label).toBeNull();
      expect(() => aeadNonceFrom(bad, 'POST', '/v1/pay', 'a=1', '5'), label).toThrow();
      expect(() => respAeadNonceFrom(bad, NONCE), label).toThrow();
    }
    expect(decodeNonceStrict(NONCE)?.length).toBe(16);
    expect(aeadNonceFrom(NONCE, 'POST', '/v1/pay', 'a=1', '5').length).toBe(24);
    expect(respAeadNonceFrom(RESP_NONCE, NONCE).length).toBe(24);
  });

  for (const mode of ['aead', 'both'] as const) {
    it(`client menolak generator nonce invalid sebelum kirim (mode ${mode})`, async () => {
      for (const [label, bad] of invalidNonces()) {
        const client = makeRnClient(mode, () => bad);
        await expect(
          client.buildHeadersAndBody('https://example.test/v1/pay', 'POST', { a: 1 }),
          label,
        ).rejects.toMatchObject({ status: 400 });
      }
    });
  }

  it('verifyResponse menolak reqNonce / X-Resp-Nonce invalid (400)', async () => {
    const serverWithNonce = new SecurePayloadNode({
      mode: 'both',
      version: '5',
      hmacSecretRaw: HMAC_SECRET,
      aeadKeyB64: AEAD_KEY_B64,
      clock: CLOCK,
      respNonceGenerator: () => RESP_NONCE,
    });
    const [respHeaders, respBody] = await serverWithNonce.buildResponse({ 'X-Nonce': NONCE }, { ok: true });
    const client = new SecurePayloadClient({
      mode: 'both',
      version: '5',
      hmacSecretRaw: HMAC_SECRET,
      aeadKeyB64: AEAD_KEY_B64,
      clock: CLOCK,
    });

    expect(client.verifyResponse(respHeaders, respBody, NONCE).ok).toBe(true);

    for (const [label, bad] of [...invalidNonces(), ...nonceMutations(NONCE)]) {
      const result = client.verifyResponse(respHeaders, respBody, bad);
      expect(result.ok, `req ${label}`).toBe(false);
      expect(result.status, `req ${label}`).toBe(400);
    }
    for (const [label, bad] of [...invalidNonces(), ...nonceMutations(RESP_NONCE)]) {
      const result = client.verifyResponse({ ...respHeaders, 'X-Resp-Nonce': bad }, respBody, NONCE);
      expect(result.ok, `resp ${label}`).toBe(false);
      expect(result.status, `resp ${label}`).toBe(400);
    }
  });
});
