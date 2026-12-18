<?php

declare(strict_types=1);

namespace SecurePayload\Protocol;

/**
 * Utilitas digest dan nonce untuk protokol SecurePayload.
 */
final class Digest
{
    /** Generate nonce acak 16 byte (Base64). */
    public static function genNonceB64(): string
    {
        return base64_encode(random_bytes(16));
    }

    /**
     * Decode nonce Base64 kanonik (wajib tepat 16 byte).
     *
     * Menolak whitespace, padding yang dihapus/diubah, pad bits non-kanonik,
     * maupun panjang hasil decode selain 16 byte. Mengembalikan byte mentah
     * nonce jika valid, atau null bila tidak valid.
     */
    public static function decodeNonceStrict(string $nonceB64): ?string
    {
        $decoded = base64_decode($nonceB64, true);
        if (!is_string($decoded) || strlen($decoded) !== 16) {
            return null;
        }
        if (base64_encode($decoded) !== $nonceB64) {
            return null;
        }
        return $decoded;
    }

    /** Hitung SHA-256 digest dari string body. */
    public static function bodyDigestB64(string $body): string
    {
        return base64_encode(hash('sha256', $body, true));
    }
}
