<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\Http\CurlTransport;
use SecurePayload\Http\HeaderGuard;
use SecurePayload\Http\HttpTransportInterface;
use SecurePayload\Http\Psr18Transport;
use SecurePayload\SecurePayload;

/**
 * Regression test NET-1 — guard header transport.
 *
 * 1. Nama/nilai header ber-CRLF ditolak oleh CurlTransport (sebelum curl_init),
 *    Psr18Transport, dan guard internal — tanpa I/O jaringan.
 * 2. Header keamanan reserved SecurePayload tidak boleh disuntik via
 *    `extraHeaders` pada SecurePayload::send().
 * 3. Header tambahan sah tetap lolos dan tidak menimpa header keamanan hasil
 *    RequestBuilder pada header yang benar-benar dikirim ke transport.
 */
final class CurlTransportSecurityTest extends TestCase
{
    private const HMAC_32 = 'test-hmac-secret-must-be-32bytes!!';

    private function client(): SecurePayload
    {
        return new SecurePayload([
            'mode' => 'hmac',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_32,
            'aeadKeyB64' => base64_encode(str_repeat("\x66", 32)),
            'httpTransport' =>	static fn (): HttpTransportInterface => new CurlTransport(),
        ]);
    }

    // ---------- CRLF guard (statik, tanpa jaringan) ----------

    public function testCrlfInHeaderValueRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('header injection');

        CurlTransport::validateHeaders(['X-Custom' => "value\r\nX-Injected: 1"]);
    }

    public function testCrlfInHeaderNameRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);

        Psr18Transport::validateHeaders(["evil\r\nInjected" => '1']);
    }

    public function testPsr18CrlfInHeaderValueRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('header injection');

        Psr18Transport::validateHeaders(['X-Ok' => "line1\nline2"]);
    }

    public function testBenignHeadersPassTransportValidation(): void
    {
        CurlTransport::validateHeaders(['X-Custom-Header' => 'benang-benang', 'X-User-Id' => '42']);
        Psr18Transport::validateHeaders(['Accept' => 'application/json']);
        $this->addToAssertionCount(2);
    }

    public function testCrlfErrorMessageDoesNotEchoHeaderValue(): void
    {
        try {
            CurlTransport::validateHeaders(['X-Custom' => "secret-value\r\nX-Inj: 1"]);
            $this->fail('Exception diharapkan.');
        } catch (SecurePayloadException $e) {
            $this->assertStringNotContainsString('secret-value', $e->getMessage());
            $this->assertStringNotContainsString('secret-value', (string) json_encode($e->getContext()));
        }
    }

    // ---------- Reserved header deny (titik injeksi extraHeaders) ----------

    public function testRejectReservedFlagsAllReservedNames(): void
    {
        foreach (HttpTransportInterface::RESERVED_HEADERS as $name) {
            try {
                HeaderGuard::rejectReserved([$name => 'spoofed-value']);
                $this->fail("Header reserved '$name' seharusnya ditolak.");
            } catch (SecurePayloadException $e) {
                $this->assertSame(SecurePayloadException::BAD_REQUEST, $e->getCode());
                $this->assertStringContainsString('extraHeaders', $e->getMessage());
            }
        }
    }

    public function testRejectReservedIsCaseInsensitive(): void
    {
        $this->expectException(SecurePayloadException::class);
        HeaderGuard::rejectReserved(['x-sIgNaTuRe' => 'spoofed']);
    }

    public function testBenignExtraHeadersPassRejectReserved(): void
    {
        HeaderGuard::rejectReserved(['X-Custom-Header' => 'ok', 'X-User-Agent' => 'test']);
        $this->addToAssertionCount(1);
    }

    public function testSendRejectsReservedHeaderInjectionBeforeNetwork(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('Header terlarang');

        $this->client()->send('https://api/v1/x', 'POST', ['n' => 1], ['X-Signature' => base64_encode('forged')]);
    }

    // ---------- Header sah tetap terkirim; security header tidak boleh timpa ----------

    public function testBenignExtraHeaderReachesTransportOnceAndSecurityHeadersIntact(): void
    {
        $captured = null;
        $spyTransport = new class ($captured) implements HttpTransportInterface {
            /** @var array{url:string, method:string, headers:array<string,string>}|null */
            public ?array $last;

            public function __construct(?array &$last)
            {
                $this->last = &$last;
            }

            public function send(string $url, string $method, string $body, array $headers): array
            {
                unset($method, $body);
                $this->last = ['url' => $url, 'headers' => $headers];
                return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => null];
            }
        };

        $client = new SecurePayload([
            'mode' => 'hmac',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_32,
            'aeadKeyB64' => base64_encode(str_repeat("\x66", 32)),
            'httpTransport' => static fn (): HttpTransportInterface => $spyTransport,
        ]);

        $client->send('https://api/v1/x', 'POST', ['n' => 1], ['X-Custom-Header' => 'benang']);

        $this->assertNotNull($spyTransport->last);
        $this->assertArrayHasKey('X-Custom-Header', $spyTransport->last['headers']);
        $this->assertSame('benang', $spyTransport->last['headers']['X-Custom-Header']);
        // Header keamanan legit tetap ada setelah pelepasan merge-redundan.
        $this->assertArrayHasKey(SecurePayload::HX_SIGNATURE, $spyTransport->last['headers']);
        $this->assertSame('1', (string) count(array_keys($spyTransport->last['headers'], 'benang')));
    }
}
