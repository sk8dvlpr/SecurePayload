<?php
declare(strict_types=1);

namespace SecurePayload\Http;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use SecurePayload\Exceptions\SecurePayloadException;

final class Psr18Transport implements HttpTransportInterface
{
    public function __construct(
        private readonly ClientInterface $client,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly bool $requireHttps = false
    ) {
    }

    #[\Override]
    public function send(string $url, string $method, string $body, array $headers): array
    {
        self::validateHeaders($headers);

        // NET-2: guard skema URL setara CurlTransport — selalu tolak non-http/https,
        // tolak non-https bila requireHttps aktif.
        $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
        if ($this->requireHttps && $scheme !== 'https') {
            throw new SecurePayloadException(
                'Psr18Transport mewajibkan URL https:// (skema ditolak: ' . ($scheme !== '' ? $scheme : '(kosong)') . ')',
                SecurePayloadException::BAD_REQUEST
            );
        }
        if ($scheme !== 'https' && $scheme !== 'http') {
            throw new SecurePayloadException(
                'Skema URL tidak diizinkan (hanya http/https): ' . ($scheme !== '' ? $scheme : '(kosong)'),
                SecurePayloadException::BAD_REQUEST
            );
        }

        $request = $this->requestFactory->createRequest(strtoupper($method), $url);
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }
        if (!$request->hasHeader('Content-Type')) {
            $request = $request->withHeader('Content-Type', 'application/json');
        }
        $request = $request->withBody($this->streamFactory->createStream($body));

        $response = $this->client->sendRequest($request);

        $respHeaders = [];
        foreach ($response->getHeaders() as $name => $values) {
            $respHeaders[$name] = implode(', ', $values);
        }

        return HttpResponseParser::fromParts(
            $response->getStatusCode(),
            $respHeaders,
            (string) $response->getBody()
        );
    }

    /**
     * Validasi header transport (NET-1): tolak nama/nilai ber-CRLF.
     * Tersedia sebagai public static agar mudah diuji tanpa I/O jaringan.
     *
     * @param array<string,string> $headers
     */
    public static function validateHeaders(array $headers): void
    {
        HeaderGuard::validateTransport($headers);
    }
}
