<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;
use SecurePayload\Webhook\WebhookVerifier;

/**
 * Menjalankan alur utama yang didokumentasikan di README terhadap API nyata,
 * agar contoh dokumentasi tidak membusuk diam-diam.
 */
final class ReadmeExamplesTest extends TestCase
{
    private const HMAC_SECRET = '0123456789abcdef0123456789abcdef';

    private function aeadKeyB64(): string
    {
        return base64_encode(random_bytes(32));
    }

    private function makeClient(string $mode = 'both'): array
    {
        $aead = $this->aeadKeyB64();
        $client = new SecurePayload([
            'mode' => $mode,
            'clientId' => 'client_001',
            'keyId' => 'key_v1',
            'hmacSecretRaw' => self::HMAC_SECRET,
            'aeadKeyB64' => $aead,
        ]);
        return [$client, $aead];
    }

    private function makeServer(string $mode, string $aead): SecurePayload
    {
        return new SecurePayload([
            'mode' => $mode,
            'keyLoader' => fn (string $cid, string $kid): array => [
                'hmacSecret' => self::HMAC_SECRET,
                'aeadKeyB64' => $aead,
            ],
        ]);
    }

    public function testClientServerFlowFromReadme(): void
    {
        [$client, $aead] = $this->makeClient();
        $server = $this->makeServer('both', $aead);

        $url = 'https://api.tujuan.com/v1/resource?limit=10';
        $payload = ['user_id' => 123, 'action' => 'debit', 'amount' => 50000];
        [$headers, $body] = $client->buildHeadersAndBody($url, 'POST', $payload);

        $result = $server->verify($headers, $body, 'POST', '/v1/resource', ['limit' => '10']);

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame($payload, $result['json']);
    }

    public function testResponseProtectionFlowFromReadme(): void
    {
        [$client, $aead] = $this->makeClient();
        $server = $this->makeServer('both', $aead);

        $url = 'https://api.tujuan.com/v1/resource';
        $payload = ['user_id' => 123];
        [$reqHeaders, $reqBody] = $client->buildHeadersAndBody($url, 'POST', $payload);
        $verify = $server->verify($reqHeaders, $reqBody, 'POST', '/v1/resource', []);
        $this->assertTrue($verify['ok'], $verify['error'] ?? '');

        [$respHeaders, $respBody] = $server->buildResponse($reqHeaders, ['status' => 'ok', 'data' => $verify['json']]);
        $nonce = $reqHeaders[SecurePayload::HX_NONCE];
        $res = $client->verifyResponse($respHeaders, $respBody, $nonce);

        $this->assertTrue($res['ok'], $res['error'] ?? '');
        $this->assertSame(['status' => 'ok', 'data' => $payload], $res['json']);
    }

    public function testWebhookVerifierFlowFromReadme(): void
    {
        [$client, $aead] = $this->makeClient('hmac');
        $server = $this->makeServer('hmac', $aead);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.tujuan.com/v1/hook?x=1', 'POST', ['event' => 'paid']);
        $verifier = new WebhookVerifier($server);
        $result = $verifier->verifyFromGlobals(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/v1/hook?x=1'],
            $body,
            static fn (): array => $headers
        );

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame(['event' => 'paid'], $result['json']);
    }

    public function testDocumentedApiSurfaceExists(): void
    {
        foreach ([
            'buildHeadersAndBody',
            'send',
            'sendFile',
            'buildFilePayload',
            'verify',
            'verifyOrThrow',
            'verifySimple',
            'verifyFilePayload',
            'buildResponse',
            'verifyResponse',
        ] as $method) {
            $this->assertTrue(method_exists(SecurePayload::class, $method), "Method $method hilang");
        }
        $this->assertTrue(method_exists(WebhookVerifier::class, 'verifyFromGlobals'));
        $this->assertTrue(method_exists(WebhookVerifier::class, 'verifyFromRequest'));
    }
}
