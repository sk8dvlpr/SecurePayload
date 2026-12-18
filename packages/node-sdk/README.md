# @sk8dvlpr/securepayload-node

Node.js/TypeScript SDK (protocol v5; v4/v3 legacy) for SecurePayload.

> Default `version` is `'5'`. Use explicit `version: '4'` for a v4 peer (or `allowLegacyV4: true` on a v5 server during migration) and `version: '3'` for legacy.

## Replay store

Tanpa `replayStore` eksplisit, server memakai replay store in-memory default (single-process; nonce diingat selama `replayTtl + clockSkew`). Untuk produksi multi-proses wajib injeksi `replayStore` bersama (mis. Redis/Memcached).

## Install

```bash
npm i @sk8dvlpr/securepayload-node
```

## API

- `buildHeadersAndBody(url, method, payload, extraHeaders?)`
- `verify(headers, rawBody, method, path, query)`
- `buildResponse(requestHeaders, payload)`
- `verifyResponse(headers, rawBody, reqNonceB64)`

## Express middleware (Phase 17)

```bash
npm i express
```

```ts
import express from 'express';
import { SecurePayloadNode, verifySecurePayload, readVerifyResult } from '@sk8dvlpr/securepayload-node/express';

const server = new SecurePayloadNode({ mode: 'both', version: '5', keyLoader: ... });
const app = express();

// Wajib: raw body agar signature cocok dengan bytes asli
app.post('/webhook', express.raw({ type: '*/*' }), verifySecurePayload(server), (req, res) => {
  const vr = readVerifyResult(req);
  res.json({ ok: true, data: vr?.json });
});
```

## Fastify plugin

```bash
npm i fastify@^5.12.2
```

> Peer dependency: `fastify ^5.12.2` (Fastify 4 tidak lagi didukung).

```ts
import Fastify from 'fastify';
import { SecurePayloadNode } from '@sk8dvlpr/securepayload-node';
import { fastifySecurePayloadPlugin, readVerifyResult } from '@sk8dvlpr/securepayload-node/fastify';

const server = new SecurePayloadNode({ mode: 'both', version: '5', keyLoader: ... });
const app = Fastify();
await app.register(fastifySecurePayloadPlugin(server));

app.post('/webhook', async (request) => {
  const vr = readVerifyResult(request);
  return { ok: true, data: vr?.json };
});
```

## Test

```bash
npm test
```
