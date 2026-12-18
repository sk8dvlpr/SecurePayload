<?php

declare(strict_types=1);

namespace SecurePayload\Protocol;

/**
 * Utilitas AEAD: AAD, nonce derivasi, dan binding konteks request/response.
 */
final class Aead
{
    /**
     * @param array<string,string> $boundHeaders Header terikat AAD (nama => nilai).
     * @param string|null $clientId Client ID (wajib untuk v5).
     * @param string|null $keyId Key ID (wajib untuk v5).
     * @param string|null $method Metode HTTP (wajib untuk v5).
     * @param string|null $path Path ternormalisasi (wajib untuk v5).
     * @param string|null $qStr Query string kanonik (wajib untuk v5).
     */
    public static function buildRequestAeadAad(
        string $version,
        string $ts,
        array $boundHeaders = [],
        ?string $clientId = null,
        ?string $keyId = null,
        ?string $method = null,
        ?string $path = null,
        ?string $qStr = null,
    ): string {
        if ($version === '5') {
            if ($clientId === null || $keyId === null || $method === null || $path === null || $qStr === null) {
                throw new \InvalidArgumentException('Parameter konteks AAD v5 wajib diisi');
            }
            $parts = [
                'v5',
                'ts=' . $ts,
                'client=' . $clientId,
                'key=' . $keyId,
                'm=' . strtoupper($method),
                'p=' . $path,
                'q=' . $qStr,
            ];
            ksort($boundHeaders);
            foreach ($boundHeaders as $name => $val) {
                $parts[] = 'h:' . $name . '=' . $val;
            }
            return implode("\n", $parts);
        }
        // Legacy v4/v3: exact existing format, ignoring new args
        $parts = ['v' . $version, 'ts=' . $ts];
        ksort($boundHeaders);
        foreach ($boundHeaders as $name => $val) {
            $parts[] = 'h:' . $name . '=' . $val;
        }
        return implode("\n", $parts);
    }

    /**
     * AAD untuk enkripsi RESPONSE (publik untuk spesifikasi / conformance).
     */
    public static function buildResponseAeadAad(string $version, string $reqNonceB64, string $respTs): string
    {
        return 'resp-v' . $version . '|req=' . $reqNonceB64 . '|ts=' . $respTs;
    }

    /**
     * Turunkan AEAD Nonce 24-byte (XChaCha20) yang terikat dengan request context.
     * Mencegah nonce reuse dan memvalidasi binding parameter.
     */
    public static function aeadNonceFrom(string $nonceB64, string $method, string $path, string $qStr, string $version = '5'): string
    {
        // Seed diambil dari random nonce client (wajib Base64 kanonik 16 byte)
        $seed = Digest::decodeNonceStrict($nonceB64);
        if ($seed === null) {
            throw new \InvalidArgumentException('Nonce base64 tidak valid (wajib 16 byte kanonik)');
        }

        if ($version === '5') {
            // V5: domain-separated formula with v5 prefix
            $msg = implode("\n", ['v5', strtoupper($method), Canonical::normalizePath($path, '5'), (string) $qStr, $seed]);
        } else {
            // Legacy v4/v3: exact existing formula without v5 prefix
            $msg = implode("\n", [strtoupper($method), Canonical::normalizePath($path, $version), (string) $qStr, $seed]);
        }

        // Hash jadi 32 byte -> potong sesuai kebutuhan algoritma (biasanya 24 byte untuk XChaCha20)
        $h = hash('sha256', $msg, true);

        $len = defined('SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES')
            ? (int) SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
            : 24;

        return substr($h, 0, $len);
    }

    /**
     * Turunkan AEAD Nonce 24-byte untuk RESPONSE, terikat ke nonce response
     * acak dan nonce request asal (binding dua arah).
     */
    public static function respAeadNonceFrom(string $respNonceB64, string $reqNonceB64): string
    {
        $seed = Digest::decodeNonceStrict($respNonceB64);
        if ($seed === null) {
            throw new \InvalidArgumentException('Nonce response base64 tidak valid (wajib 16 byte kanonik)');
        }
        $msg = implode("\n", ['response', $reqNonceB64, $seed]);
        $h = hash('sha256', $msg, true);

        $len = defined('SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES')
            ? (int) SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
            : 24;

        return substr($h, 0, $len);
    }
}
