/**
 * Port portabel dari packages/node-sdk/src/crypto/core.ts (tanpa node:crypto).
 *
 * Kebenaran dijaga oleh tests/drift.test.ts: untuk vektor sama, output fungsi
 * di file ini HARUS byte-identik dengan versi node-sdk.
 */
import { b64Encode, bytesToUtf8, concatBytes, hkdf, hmac, safeB64Decode, sha256, utf8ToBytes } from './crypto';

export const HMAC_ALG = 'HMAC-SHA256';
export const ED25519_ALG = 'ED25519';
export const AEAD_ALG = 'XCHACHA20-POLY1305-IETF';

export const KDF_PURPOSE_AEAD_REQ = 'sp-aead-req';
export const KDF_PURPOSE_SIGN_REQ = 'sp-sign-req';
export const KDF_PURPOSE_AEAD_RESP = 'sp-aead-resp';
export const KDF_PURPOSE_SIGN_RESP = 'sp-sign-resp';

function hexVal(b: number): number {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x37;
  if (b >= 0x61 && b <= 0x66) return b - 0x57;
  return -1;
}

/** rawurldecode byte-wise: decode valid %XX, leave malformed '%' literal, no '+' conversion. */
function rawUrlDecode(path: string): string {
  const bytes = utf8ToBytes(path);
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x25 && i + 2 < bytes.length) {
      const hi = hexVal(bytes[i + 1]!);
      const lo = hexVal(bytes[i + 2]!);
      if (hi >= 0 && lo >= 0) {
        out.push((hi << 4) | lo);
        i += 2;
        continue;
      }
    }
    out.push(b);
  }
  return bytesToUtf8(new Uint8Array(out));
}

export function normalizePath(path: string, version = '5'): string {
  if (version !== '5') {
    if (path === '') return '/';
    const prefixed = '/' + path.replace(/^\/+/, '');
    return prefixed.length > 1 ? prefixed.replace(/\/+$/, '') : prefixed;
  }
  const decoded = rawUrlDecode(path);
  if (decoded === '') return '/';
  const stack: string[] = [];
  for (const segment of decoded.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (stack.length > 0) stack.pop();
    } else {
      stack.push(segment);
    }
  }
  return stack.length === 0 ? '/' : '/' + stack.join('/');
}

export function rawURLEncode(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

export function canonicalQuery(q: Record<string, unknown>): string {
  // Object.keys().sort() memakai urutan ordinal UTF-16 (deterministik lintas engine,
  // termasuk Hermes yang Intl-nya terbatas).
  const keys = Object.keys(q).sort();
  return keys
    .map((k) => {
      const v = q[k];
      const value = Array.isArray(v) ? v.map(String).join(',') : String(v ?? '');
      return `${rawURLEncode(k)}=${rawURLEncode(value)}`;
    })
    .join('&');
}

export function bodyDigestB64(body: string): string {
  return b64Encode(sha256(utf8ToBytes(body)));
}

export function hmacMessage(ver: string, clientId: string, keyId: string, ts: string, nonceB64: string, method: string, path: string, qStr: string, digestB64: string): string {
  return ['v' + ver, 'client=' + clientId, 'key=' + keyId, 'ts=' + ts, 'nonce=' + nonceB64, 'm=' + method, 'p=' + path, 'q=' + qStr, 'bd=sha256:' + digestB64, ''].join('\n');
}

export function respMessage(ver: string, reqNonceB64: string, respTs: string, respNonceB64: string, digestB64: string): string {
  return ['resp-v' + ver, 'req-nonce=' + reqNonceB64, 'resp-ts=' + respTs, 'resp-nonce=' + respNonceB64, 'bd=sha256:' + digestB64, ''].join('\n');
}

export function buildRequestAeadAad(
  version: string,
  ts: string,
  boundHeaders: Record<string, string>,
  clientId?: string | null,
  keyId?: string | null,
  method?: string | null,
  path?: string | null,
  qStr?: string | null,
): string {
  const names = Object.keys(boundHeaders).sort();
  if (version === '5') {
    if (clientId == null || keyId == null || method == null || path == null || qStr == null) {
      throw new Error('Parameter konteks AAD v5 wajib diisi');
    }
    const parts = [
      'v5',
      'ts=' + ts,
      'client=' + clientId,
      'key=' + keyId,
      'm=' + method.toUpperCase(),
      'p=' + path,
      'q=' + qStr,
    ];
    for (const n of names) parts.push(`h:${n}=${boundHeaders[n]}`);
    return parts.join('\n');
  }
  const parts = ['v' + version, 'ts=' + ts];
  for (const n of names) parts.push(`h:${n}=${boundHeaders[n]}`);
  return parts.join('\n');
}

export function buildResponseAeadAad(version: string, reqNonceB64: string, respTs: string): string {
  return `resp-v${version}|req=${reqNonceB64}|ts=${respTs}`;
}

/** Decode nonce ketat: Base64 standar kanonik dari tepat 16 byte. */
export function decodeNonceStrict(nonceB64: string): Uint8Array | null {
  if (typeof nonceB64 !== 'string' || nonceB64.length !== 24 || !nonceB64.endsWith('==')) return null;
  const decoded = safeB64Decode(nonceB64);
  if (!decoded || decoded.length !== 16) return null;
  return b64Encode(decoded) === nonceB64 ? decoded : null;
}

/** Nonce AEAD request: v5 sha256("v5\nMETHOD\npath\nquery\n" + seed), legacy tanpa prefix v5. */
export function aeadNonceFrom(nonceB64: string, method: string, path: string, qStr: string, version = '5'): Uint8Array {
  const seed = decodeNonceStrict(nonceB64);
  if (!seed) throw new Error('Format nonce tidak valid (harus base64 16 byte)');
  const norm = normalizePath(path, version);
  const text = version === '5'
    ? 'v5\n' + String(method).toUpperCase() + '\n' + norm + '\n' + qStr + '\n'
    : String(method).toUpperCase() + '\n' + norm + '\n' + qStr + '\n';
  const msg = utf8ToBytes(text);
  return sha256(concatBytes(msg, seed)).slice(0, 24);
}

/** Nonce AEAD response: sha256("response\nreq-nonce\n" + seed)[0..24]. */
export function respAeadNonceFrom(respNonceB64: string, reqNonceB64: string): Uint8Array {
  const seed = decodeNonceStrict(respNonceB64);
  if (!seed) throw new Error('Format nonce tidak valid (harus base64 16 byte)');
  const msg = utf8ToBytes('response\n' + reqNonceB64 + '\n');
  return sha256(concatBytes(msg, seed)).slice(0, 24);
}

/**
 * Subkey HKDF-SHA256 (salt kosong, info "<purpose>|v<version>", 32 byte).
 * Bila deriveKeys=false, kunci master dipakai langsung (identik node-sdk/PHP).
 */
export function deriveSubkey(master: Uint8Array, purpose: string, version: string, enabled: boolean): Uint8Array {
  if (!enabled) return master;
  return hkdf(sha256, master, new Uint8Array(0), utf8ToBytes(`${purpose}|v${version}`), 32);
}

/** HMAC-SHA256 → base64 standar. */
export function signHmac(msg: string, key: Uint8Array): string {
  return b64Encode(hmac(sha256, key, utf8ToBytes(msg)));
}
