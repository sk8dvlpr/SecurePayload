<?php
declare(strict_types=1);

namespace SecurePayload\Http;

/**
 * Abstraksi pengiriman HTTP untuk helper client `send()` / `sendFile()`.
 */
interface HttpTransportInterface
{
    /**
     * Header keamanan bawaan SecurePayload (nilai konstanta HX_* facade).
     * Tidak boleh disuntik via `extraHeaders` pemanggil — nilai sah
     * diproduksi oleh RequestBuilder; penyuntikan via extraHeaders
     * berpotensi menimpa material keamanan pada wire.
     */
    public const array RESERVED_HEADERS = [
        'X-Signature',
        'X-Signature-Version',
        'X-Signature-Algorithm',
        'X-Client-Id',
        'X-Key-Id',
        'X-Timestamp',
        'X-Nonce',
        'X-Body-Digest',
        'X-AEAD-Nonce',
        'X-AEAD-Algorithm',
        'X-Canonical-Request',
        'X-Payload-Encoding',
    ];

    /**
     * @param array<string,string> $headers
     *
     * @return array{status:int, headers:array<string,string>, body:mixed, error:?string}
     */
    public function send(string $url, string $method, string $body, array $headers): array;
}
