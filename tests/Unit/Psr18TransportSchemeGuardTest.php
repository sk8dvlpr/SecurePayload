<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\Http\Psr18Transport;

/**
 * Regression test NET-2 — guard skema URL Psr18Transport.
 *
 * Skema selain http/https selalu ditolak (BAD_REQUEST) sebelum client PSR-18
 * dipanggil; skema non-https ditolak bila requireHttps=true (default false,
 * semantik identik CurlTransport).
 */
final class Psr18TransportSchemeGuardTest extends TestCase
{
    private function transport(bool $requireHttps = false): Psr18Transport
    {
        // Client/factory tidak pernah dipanggil karena penolakan skema terjadi
        // sebelum createRequest — mock minimum yang memicu fail bila dipanggil.
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->never())->method('sendRequest');
        $factory = $this->createMock(RequestFactoryInterface::class);
        $factory->expects($this->never())->method('createRequest');
        $streamFactory = $this->createMock(StreamFactoryInterface::class);

        return new Psr18Transport($client, $factory, $streamFactory, $requireHttps);
    }

    public function testNonHttpSchemeRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('Skema URL tidak diizinkan');

        $this->transport()->send('ftp://example.test/v1', 'POST', '{}', []);
    }

    public function testPhpStreamSchemeRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('Skema URL tidak diizinkan');

        $this->transport()->send('php://x', 'POST', '{}', []);
    }

    public function testMissingSchemeRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('(kosong)');

        $this->transport()->send('/relative/path', 'POST', '{}', []);
    }

    public function testHttpAcceptedWithoutRequireHttps(): void
    {
        $result = $this->sendWithFullMocks('http://example.test/v1', false);

        $this->assertSame(200, $result['status']);
    }

    public function testHttpRejectedWhenRequireHttps(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('Psr18Transport mewajibkan URL https://');

        $this->transport(true)->send('http://example.test/v1', 'POST', '{}', []);
    }

    public function testHttpsAcceptedWhenRequireHttps(): void
    {
        $result = $this->sendWithFullMocks('https://example.test/v1', true);

        $this->assertSame(200, $result['status']);
    }

    /** Mock PSR-17/18 lengkap (pola Psr18TransportTest) — hanya untuk jalur skema sah. @param array<string,string> $headers @return array{status:int, headers:array<string,string>, body:mixed, error:?string} */
    private function sendWithFullMocks(string $url, bool $requireHttps, array $headers = []): array
    {
        $stream = $this->createMock(\Psr\Http\Message\StreamInterface::class);
        $stream->method('__toString')->willReturn('{}');

        $response = $this->createMock(\Psr\Http\Message\ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(200);
        $response->method('getHeaders')->willReturn([]);
        $response->method('getBody')->willReturn($stream);

        $request = $this->createMock(\Psr\Http\Message\RequestInterface::class);
        $request->method('withHeader')->willReturnCallback(function () use ($request) {
            return $request;
        });
        $request->method('withBody')->willReturnCallback(function () use ($request) {
            return $request;
        });
        $request->method('hasHeader')->willReturn(true);

        $factory = $this->createMock(RequestFactoryInterface::class);
        $factory->method('createRequest')->willReturn($request);

        $streamFactory = $this->createMock(StreamFactoryInterface::class);
        $streamFactory->method('createStream')->willReturn($stream);

        $client = $this->createMock(ClientInterface::class);
        $client->method('sendRequest')->willReturn($response);

        return (new Psr18Transport($client, $factory, $streamFactory, $requireHttps))
            ->send($url, 'POST', '{}', $headers);
    }
}
