<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Integration;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;

/**
 * Binding protokol v5: versi default, AAD request v5 (wajib konteks penuh),
 * penolakan tamper method/path/query/client/key/bound-header, serta kompatibilitas
 * client legacy v4 terhadap server v5 (`allowLegacyV4`).
 */
final class V5ProtocolBindingTest extends TestCase
{
    private const CID = 'c1';
    private const KID = 'k1';
    private const HMAC = 'test-hmac-secret-must-be-32bytes!!';
    private const FIXED_TS = 1_700_000_000;

    private function aeadB64(): string
    {
        return base64_encode(str_repeat("\x33", 32));
    }

    /** @return callable():int */
    private function clock(): callable
    {
        return static fn (): int => self::FIXED_TS;
    }

    /** @return callable():string */
    private function nonceGenerator(): callable
    {
        $n = 0;
        return static function () use (&$n): string {
            $n++;
            return base64_encode(pack('N', $n) . str_repeat("\x00", 12));
        };
    }

    /**
     * @param array<string,mixed> $extra
     */
    private function client(string $mode, array $extra = []): SecurePayload
    {
        return new SecurePayload($extra + [
            'mode' => $mode,
            'clientId' => self::CID,
            'keyId' => self::KID,
            'hmacSecretRaw' => self::HMAC,
            'aeadKeyB64' => $this->aeadB64(),
            'clock' => $this->clock(),
            'nonceGenerator' => $this->nonceGenerator(),
        ]);
    }

    /**
     * @param array<string,mixed> $extra
     */
    private function server(string $mode, array $extra = []): SecurePayload
    {
        $hmac = self::HMAC;
        $aead = $this->aeadB64();
        $seen = [];
        return new SecurePayload($extra + [
            'mode' => $mode,
            'keyLoader' => static fn (string $c, string $k): array => [
                'hmacSecret' => $hmac,
                'aeadKeyB64' => $aead,
            ],
            'replayStore' => static function (string $key, int $ttl) use (&$seen): bool {
                if (isset($seen[$key])) {
                    return false;
                }
                $seen[$key] = true;
                return true;
            },
            'clock' => $this->clock(),
            'respNonceGenerator' => $this->nonceGenerator(),
        ]);
    }

    private function skipIfNoSodium(string $mode): void
    {
        if (($mode === 'aead' || $mode === 'both') && !extension_loaded('sodium')) {
            $this->markTestSkipped('ext-sodium tidak tersedia');
        }
    }

    /** @return array<string,array{0:string}> */
    public static function modes(): array
    {
        return ['hmac' => ['hmac'], 'aead' => ['aead'], 'both' => ['both']];
    }

    public function testDefaultVersionIsV5(): void
    {
        $this->assertSame('5', SecurePayload::DEFAULT_VERSION);

        $client = $this->client('hmac');
        $server = $this->server('hmac');

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
        $this->assertSame('5', $headers[SecurePayload::HX_SIG_VER]);

        $res = $server->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertTrue($res['ok'], $res['error'] ?? '');

        [$respHeaders] = $server->buildResponse($headers, ['ok' => true]);
        $this->assertSame('5', $respHeaders[SecurePayload::HX_RESP_SIG_VER]);
    }

    public function testV5PathNormalizedOnceForNonce(): void
    {
        $raw = '/a/%252e%252e/b';
        $this->assertSame('/a/%2e%2e/b', SecurePayload::normalizePath($raw, '5'));

        $seed = str_repeat("\x07", 16);
        $nonceB64 = base64_encode($seed);
        $singlePass = substr(hash('sha256', "v5\nPOST\n/a/%2e%2e/b\na=1\n" . $seed, true), 0, 24);
        $doublePass = substr(hash('sha256', "v5\nPOST\n/b\na=1\n" . $seed, true), 0, 24);

        $nonce = SecurePayload::aeadNonceFrom($nonceB64, 'POST', $raw, 'a=1', '5');
        $this->assertSame($singlePass, $nonce);
        $this->assertNotSame($doublePass, $nonce);
    }

    public function testV5RawEncodedPathRoundTrip(): void
    {
        foreach (['aead', 'both'] as $mode) {
            $this->skipIfNoSodium($mode);

            $client = $this->client($mode);
            $server = $this->server($mode);

            [$headers, $body] = $client->buildHeadersAndBody(
                'https://api.test/a/%252e%252e/b?a=1',
                'POST',
                ['ok' => 1]
            );
            $res = $server->verify($headers, $body, 'POST', '/a/%252e%252e/b', ['a' => '1']);
            $this->assertTrue($res['ok'], "round-trip raw path gagal ($mode): " . ($res['error'] ?? ''));
            $this->assertSame(['ok' => 1], $res['json']);
        }
    }

    public function testBuildRequestAeadAadV5RequiresFullContext(): void
    {
        $base = ['c1', 'k1', 'POST', '/v1/pay', 'a=1'];

        for ($i = 0; $i < 5; $i++) {
            $ctx = $base;
            $ctx[$i] = null;
            try {
                SecurePayload::buildRequestAeadAad('5', '1700000000', [], ...$ctx);
                $this->fail("AAD v5 harus menolak konteks index #$i yang null");
            } catch (InvalidArgumentException $e) {
                $this->assertNotSame('', $e->getMessage());
            }
        }

        $legacy = SecurePayload::buildRequestAeadAad('4', '1700000000');
        $this->assertSame("v4\nts=1700000000", $legacy);
        $this->assertSame(
            $legacy,
            SecurePayload::buildRequestAeadAad('4', '1700000000', [], 'other', 'other-key', 'GET', '/other', 'x=9')
        );

        $aad = SecurePayload::buildRequestAeadAad('5', '1700000000', [], ...$base);
        $this->assertStringStartsWith("v5\nts=1700000000\n", $aad);

        $variants = [
            'clientId' => ['c2', 'k1', 'POST', '/v1/pay', 'a=1'],
            'keyId' => ['c1', 'k2', 'POST', '/v1/pay', 'a=1'],
            'method' => ['c1', 'k1', 'GET', '/v1/pay', 'a=1'],
            'path' => ['c1', 'k1', 'POST', '/v1/other', 'a=1'],
            'qStr' => ['c1', 'k1', 'POST', '/v1/pay', 'a=2'],
        ];
        foreach ($variants as $label => $ctx) {
            $this->assertNotSame(
                $aad,
                SecurePayload::buildRequestAeadAad('5', '1700000000', [], ...$ctx),
                "Perubahan $label harus mengubah AAD v5"
            );
        }
    }

    /**
     * @dataProvider modes
     */
    public function testV5EndToEndAndTamperRejection(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $bindHeaders = $mode === 'hmac' ? [] : ['X-Request-Id'];
        $extraHeaders = $mode === 'hmac' ? [] : ['X-Request-Id' => 'req-1'];

        $client = $this->client($mode, ['bindHeaders' => $bindHeaders]);
        $server = $this->server($mode, ['bindHeaders' => $bindHeaders]);

        $url = 'https://api.test/v1/pay?a=1';
        $method = 'POST';
        $path = '/v1/pay';
        $query = ['a' => '1'];
        $payload = ['amount' => 100];

        // Baseline round-trip harus lolos.
        [$headers, $body] = $client->buildHeadersAndBody($url, $method, $payload, $extraHeaders);
        $ok = $server->verify($headers, $body, $method, $path, $query);
        $this->assertTrue($ok['ok'], $ok['error'] ?? '');
        $this->assertSame($payload, $ok['json']);

        $fresh = function () use ($client, $url, $method, $payload, $extraHeaders): array {
            return $client->buildHeadersAndBody($url, $method, $payload, $extraHeaders);
        };

        // Tamper method.
        [$h, $b] = $fresh();
        $this->assertFalse($server->verify($h, $b, 'GET', $path, $query)['ok'], "tamper method harus ditolak ($mode)");

        // Tamper path.
        [$h, $b] = $fresh();
        $this->assertFalse($server->verify($h, $b, $method, '/v1/evil', $query)['ok'], "tamper path harus ditolak ($mode)");

        // Tamper query.
        [$h, $b] = $fresh();
        $this->assertFalse($server->verify($h, $b, $method, $path, ['a' => '2'])['ok'], "tamper query harus ditolak ($mode)");

        // Tamper X-Client-Id (keyLoader server tetap mengembalikan key map yang sama).
        [$h, $b] = $fresh();
        $h[SecurePayload::HX_CLIENT_ID] = 'other-client';
        $this->assertFalse($server->verify($h, $b, $method, $path, $query)['ok'], "tamper client id harus ditolak ($mode)");

        // Tamper X-Key-Id.
        [$h, $b] = $fresh();
        $h[SecurePayload::HX_KEY_ID] = 'other-key';
        $this->assertFalse($server->verify($h, $b, $method, $path, $query)['ok'], "tamper key id harus ditolak ($mode)");

        // Tamper bound header (hanya mode ber-AEAD yang mengikat header ke AAD).
        if ($bindHeaders !== []) {
            [$h, $b] = $fresh();
            $h['X-Request-Id'] = 'req-2';
            $this->assertFalse($server->verify($h, $b, $method, $path, $query)['ok'], "tamper bound header harus ditolak ($mode)");
        }
    }

    public function testNonceEncodingVariantsRejectedAndReplayBlocked(): void
    {
        if (!extension_loaded('sodium')) {
            $this->markTestSkipped('ext-sodium tidak tersedia');
        }

        foreach (['aead', 'both'] as $mode) {
            $client = $this->client($mode);
            $server = $this->server($mode);

            [$headers, $body] = $client->buildHeadersAndBody(
                'https://api.test/v1/pay?a=1',
                'POST',
                ['amount' => 100]
            );
            $nonce = $headers[SecurePayload::HX_NONCE];

            $ok = $server->verify($headers, $body, 'POST', '/v1/pay', ['a' => '1']);
            $this->assertTrue($ok['ok'], "Request valid awal harus lolos ($mode): " . ($ok['error'] ?? ''));

            $variants = [
                'tanpa padding' => rtrim($nonce, '='),
                'spasi' => substr($nonce, 0, 10) . ' ' . substr($nonce, 10),
                'tab' => substr($nonce, 0, 10) . "\t" . substr($nonce, 10),
                'newline' => substr($nonce, 0, 10) . "\n" . substr($nonce, 10),
            ];
            foreach ($variants as $label => $variant) {
                $mutated = $headers;
                $mutated[SecurePayload::HX_NONCE] = $variant;
                $res = $server->verify($mutated, $body, 'POST', '/v1/pay', ['a' => '1']);
                $this->assertFalse($res['ok'], "Varian X-Nonce ($label) harus ditolak ($mode)");
                $this->assertSame(400, $res['status'] ?? null, "Varian X-Nonce ($label) harus BAD_REQUEST ($mode)");
            }

            $replay = $server->verify($headers, $body, 'POST', '/v1/pay', ['a' => '1']);
            $this->assertFalse($replay['ok'], "Replay nonce sama harus ditolak ($mode)");
            $this->assertSame(401, $replay['status'] ?? null, "Replay nonce sama harus UNAUTHORIZED ($mode)");
        }
    }

    /**
     * @dataProvider modes
     */
    public function testLegacyV4ClientWithV5ServerAllowLegacyV4(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $client = $this->client($mode, ['version' => '4', 'deriveKeys' => true]);
        $server = $this->server($mode, ['deriveKeys' => true, 'allowLegacyV4' => true]);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay?a=1', 'POST', ['x' => 1]);
        $this->assertSame('4', $headers[SecurePayload::HX_SIG_VER]);

        $res = $server->verify($headers, $body, 'POST', '/v1/pay', ['a' => '1']);
        $this->assertTrue($res['ok'], $res['error'] ?? '');

        [$respHeaders, $respBody] = $server->buildResponse($headers, ['ok' => true]);
        $this->assertSame('4', $respHeaders[SecurePayload::HX_RESP_SIG_VER]);

        $resp = $client->verifyResponse($respHeaders, $respBody, $headers[SecurePayload::HX_NONCE]);
        $this->assertTrue($resp['ok'], $resp['error'] ?? '');
        $this->assertSame(['ok' => true], $resp['json']);
    }

    public function testLegacyV4RejectedWhenAllowLegacyV4Disabled(): void
    {
        $client = $this->client('hmac', ['version' => '4']);
        $server = $this->server('hmac');

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
        $this->assertSame('4', $headers[SecurePayload::HX_SIG_VER]);

        $res = $server->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertFalse($res['ok']);
        $this->assertSame(400, $res['status'] ?? null);
    }

    public function testV5ClientRejectedByV4Server(): void
    {
        $client = $this->client('hmac');
        $server = $this->server('hmac', ['version' => '4']);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
        $this->assertSame('5', $headers[SecurePayload::HX_SIG_VER]);

        $res = $server->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertFalse($res['ok']);
        $this->assertSame(400, $res['status'] ?? null);
    }
}
