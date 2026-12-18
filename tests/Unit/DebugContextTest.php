<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;

/**
 * Regression test SEC-05 — opsi `debugContext`.
 *
 * Default (true): hasil verify()/verifyResponse() yang gagal tetap menyertakan
 * kunci 'debug' (backward compatible). Dengan debugContext=false kunci 'debug'
 * dihilangkan agar konteks internal tidak bocor pada produksi.
 */
final class DebugContextTest extends TestCase
{
    private const HMAC_32 = 'test-hmac-secret-must-be-32bytes!!';

    private function aeadKeyB64(): string
    {
        return base64_encode(str_repeat("\x66", 32));
    }

    private function client(array $extra = []): SecurePayload
    {
        /** @var array<string,mixed> $opts */
        $opts = array_merge([
            'mode' => 'hmac',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_32,
            'aeadKeyB64' => $this->aeadKeyB64(),
        ], $extra);
        return new SecurePayload($opts);
    }

    private function server(array $extra = []): SecurePayload
    {
        /** @var array<string,mixed> $opts */
        $opts = array_merge([
            'mode' => 'hmac',
            'keyLoader' => fn ($c, $k) => [
                'hmacSecret' => self::HMAC_32,
                'aeadKeyB64' => $this->aeadKeyB64(),
            ],
        ], $extra);
        return new SecurePayload($opts);
    }

    /** Bangun request valid lalu merusak signature (jalur gagal terjamin). @return array{0:array<string,string>,1:string} */
    private function request(): array
    {
        return $this->client()->buildHeadersAndBody('https://api/v1/x', 'POST', ['n' => 1]);
    }

    public function testDefaultKeepsDebugKeyOnVerifyFailure(): void
    {
        [$headers, $body] = $this->request();
        $headers[SecurePayload::HX_SIGNATURE] = base64_encode('forged-signature-bytes-here');

        $res = $this->server()->verify($headers, $body, 'POST', '/v1/x', []);

        $this->assertFalse($res['ok']);
        $this->assertArrayHasKey('debug', $res);
    }

    public function testDebugContextFalseOmitsDebugKeyOnVerifyFailure(): void
    {
        [$headers, $body] = $this->request();
        $headers[SecurePayload::HX_SIGNATURE] = base64_encode('forged-signature-bytes-here');

        $res = $this->server(['debugContext' => false])->verify($headers, $body, 'POST', '/v1/x', []);

        $this->assertFalse($res['ok']);
        $this->assertArrayNotHasKey('debug', $res);
        $this->assertArrayHasKey('error', $res);
    }

    public function testDefaultKeepsDebugKeyOnVerifyResponseFailure(): void
    {
        [$headers, $body] = $this->request();

        $server = $this->server();
        [$respHeaders, $respBody] = $server->buildResponse($headers, ['msg' => 'ok']);

        // Tanda tangan response dirusak → jalur gagal verifyResponse.
        $respHeaders[SecurePayload::HX_RESP_SIGNATURE] = base64_encode('forged-resp-signature-bytes');

        $res = $this->client()->verifyResponse($respHeaders, $respBody, (string) $headers[SecurePayload::HX_NONCE]);

        $this->assertFalse($res['ok']);
        $this->assertArrayHasKey('debug', $res);
    }

    public function testDebugContextFalseOmitsDebugKeyOnVerifyResponseFailure(): void
    {
        [$headers, $body] = $this->request();

        $server = $this->server();
        [$respHeaders, $respBody] = $server->buildResponse($headers, ['msg' => 'ok']);
        $respHeaders[SecurePayload::HX_RESP_SIGNATURE] = base64_encode('forged-resp-signature-bytes');

        $res = $this->client(['debugContext' => false])
            ->verifyResponse($respHeaders, $respBody, (string) $headers[SecurePayload::HX_NONCE]);

        $this->assertFalse($res['ok']);
        $this->assertArrayNotHasKey('debug', $res);
        $this->assertArrayHasKey('error', $res);
    }
}
