<?php

declare(strict_types=1);

namespace SecurePayload\Client;

use SensitiveParameter;
use SecurePayload\Compression\PayloadCompressor;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\Internal\SecurePayloadConfig;
use SecurePayload\Protocol\Aead;
use SecurePayload\Protocol\Canonical;
use SecurePayload\Protocol\Digest;
use SecurePayload\Protocol\Messages;
use SecurePayload\SecurePayload;

/**
 * Pembangunan header dan body request aman (Client-Side).
 */
final class RequestBuilder
{
    public function __construct(
        private SecurePayloadConfig $config,
    ) {
    }

    /**
     * Membangun Header Keamanan dan Body Request (Client-Side).
     *
     * @param array<string,mixed> $payload Payload data untuk request body.
     * @param array<string,string> $extraHeaders Header tambahan yang ikut dikirim.
     *
     * @return array{0: array<string,string>, 1: string} Tuple [Headers array, Body string]
     *
     * @throws SecurePayloadException Jika parameter salah atau enkripsi gagal
     */
    public function buildHeadersAndBody(string $url, string $method, #[SensitiveParameter] array $payload, array $extraHeaders = []): array
    {
        // Validasi kebutuhan kredensial dasar
        if (($this->config->getClientId() ?? '') === '' || ($this->config->getKeyId() ?? '') === '') {
            throw new SecurePayloadException('clientId & keyId wajib diisi untuk mode client', SecurePayloadException::BAD_REQUEST);
        }

        $method = strtoupper($method);
        $parts = parse_url($url);
        if ($parts === false) {
            throw new SecurePayloadException('Format URL tidak valid', SecurePayloadException::BAD_REQUEST);
        }

        $ver = $this->config->getVersion();
        $rawPath = $parts['path'] ?? '/';
        $path = Canonical::normalizePath($rawPath, $ver);
        $qStr = '';
        if (!empty($parts['query'])) {
            parse_str($parts['query'], $qArr);
            $qStr = Canonical::canonicalQuery($qArr);
        }

        $ts = (string) ($this->config->getClock())();
        $nonceB64 = ($this->config->getNonceGenerator())();
        if (Digest::decodeNonceStrict($nonceB64) === null) {
            throw new SecurePayloadException(
                'Nonce base64 tidak valid (wajib 16 byte kanonik)',
                SecurePayloadException::BAD_REQUEST
            );
        }

        // Header dasar yang selalu ada. Header tambahan digabung lebih dahulu
        // agar header keamanan tidak bisa ditimpa oleh caller.
        $headers = array_merge($extraHeaders, [
            SecurePayload::HX_CLIENT_ID => (string) $this->config->getClientId(),
            SecurePayload::HX_KEY_ID => (string) $this->config->getKeyId(),
            SecurePayload::HX_TIMESTAMP => $ts,
            SecurePayload::HX_NONCE => $nonceB64,
            SecurePayload::HX_SIG_VER => $ver,
                // X-Canonical-Request dikirim sebagai debugging hint, BUKAN source of truth untuk keamanan server
            SecurePayload::HX_CANON_REQ => base64_encode($method . "\n" . $path . "\n" . $qStr),
        ]);

        // --- MODE: AEAD (Enkripsi Saja) ---
        if ($this->config->getMode() === 'aead') {
            $body = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($body === false) {
                throw new SecurePayloadException('Gagal encode JSON payload', SecurePayloadException::BAD_REQUEST);
            }
            // Kompresi opsional: body yang dienkripsi adalah byte terkompresi.
            $body = $this->applyOptionalCompression($body, $headers);
            $boundHeaders = $this->collectBoundHeadersForAad($extraHeaders, $headers, $ver);
            $this->config->ensureSodium();

            $aeadKeyRaw = $this->config->deriveSubkey($this->config->getAeadKeyRaw(), SecurePayload::KDF_PURPOSE_AEAD_REQ);
            $aeadNonce = Aead::aeadNonceFrom($nonceB64, $method, $rawPath, $qStr, $ver);

            // Enkripsi body
            $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $body,
                Aead::buildRequestAeadAad($ver, $ts, $boundHeaders, (string) $this->config->getClientId(), (string) $this->config->getKeyId(), $method, $path, $qStr),
                $aeadNonce,
                $aeadKeyRaw
            );
            $bodyB64 = base64_encode($ciphertext);

            $headers[SecurePayload::HX_AEAD_ALG] = SecurePayload::AEAD_ALG;
            $headers[SecurePayload::HX_AEAD_NONCE] = base64_encode($aeadNonce);

            // Output body dibungkus JSON khusus
            $wrapped = json_encode(['__aead_b64' => $bodyB64], JSON_UNESCAPED_SLASHES);
            if ($wrapped === false) {
                throw new SecurePayloadException('Gagal encode JSON payload', SecurePayloadException::BAD_REQUEST);
            }

            return [$headers, $wrapped];
        }

        // --- MODE: BOTH (Enkripsi + HMAC) ---
        if ($this->config->getMode() === 'both') {
            $plain = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($plain === false) {
                throw new SecurePayloadException('Gagal encode JSON payload', SecurePayloadException::BAD_REQUEST);
            }
            // Kompresi opsional: digest & HMAC dihitung ATAS byte
            // terkompresi — byte inilah yang benar-benar dikirim & diverifikasi server.
            $plain = $this->applyOptionalCompression($plain, $headers);
            $boundHeaders = $this->collectBoundHeadersForAad($extraHeaders, $headers, $ver);
            $this->config->ensureSodium();

            $aeadKeyRaw = $this->config->deriveSubkey($this->config->getAeadKeyRaw(), SecurePayload::KDF_PURPOSE_AEAD_REQ);
            $aeadNonce = Aead::aeadNonceFrom($nonceB64, $method, $rawPath, $qStr, $ver);

            // Enkripsi
            $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $plain,
                Aead::buildRequestAeadAad($ver, $ts, $boundHeaders, (string) $this->config->getClientId(), (string) $this->config->getKeyId(), $method, $path, $qStr),
                $aeadNonce,
                $aeadKeyRaw
            );
            $ctB64 = base64_encode($ciphertext);
            $body = json_encode(['__aead_b64' => $ctB64], JSON_UNESCAPED_SLASHES);
            if ($body === false) {
                throw new SecurePayloadException('Gagal encode JSON payload', SecurePayloadException::BAD_REQUEST);
            }

            // Digest & HMAC dihitung atas plaintext pra-AEAD (byte terkompresi bila
            // opsi compress aktif) — byte inilah yang dikirim dan diverifikasi server,
            // bukan ciphertext.
            $digestB64 = Digest::bodyDigestB64($plain);
            $msg = Messages::hmacMessage(
                $ver,
                (string) $this->config->getClientId(),
                (string) $this->config->getKeyId(),
                $ts,
                $nonceB64,
                $method,
                $path,
                $qStr,
                $digestB64,
                $ver === '5' ? (self::payloadEncodingFromHeaders($headers) ?? '') : ''
            );
            [$sigB64, $sigAlg] = $this->config->signCanonical($msg);

            $headers[SecurePayload::HX_AEAD_ALG] = SecurePayload::AEAD_ALG;
            $headers[SecurePayload::HX_AEAD_NONCE] = base64_encode($aeadNonce);
            $headers[SecurePayload::HX_SIG_ALG] = $sigAlg;
            $headers[SecurePayload::HX_BODY_DIGEST] = 'sha256=' . $digestB64;
            $headers[SecurePayload::HX_SIGNATURE] = $sigB64;

            return [$headers, $body];
        }

        // --- MODE: HMAC (Tanda Tangan Saja) ---
        $plain = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($plain === false) {
            throw new SecurePayloadException('Gagal encode JSON payload', SecurePayloadException::BAD_REQUEST);
        }
        // Kompresi opsional: digest & HMAC atas byte terkompresi.
        $plain = $this->applyOptionalCompression($plain, $headers);

        $digestB64 = Digest::bodyDigestB64($plain);
        $msg = Messages::hmacMessage(
            $ver,
            (string) $this->config->getClientId(),
            (string) $this->config->getKeyId(),
            $ts,
            $nonceB64,
            $method,
            $path,
            $qStr,
            $digestB64,
            $ver === '5' ? (self::payloadEncodingFromHeaders($headers) ?? '') : ''
        );
        [$sigB64, $sigAlg] = $this->config->signCanonical($msg);

        $headers[SecurePayload::HX_SIG_ALG] = $sigAlg;
        $headers[SecurePayload::HX_BODY_DIGEST] = 'sha256=' . $digestB64;
        $headers[SecurePayload::HX_SIGNATURE] = $sigB64;

        return [$headers, $plain];
    }

    /**
     * Header terikat AAD: bindHeaders konfigurasi + (v5) X-Payload-Encoding otomatis.
     *
     * Sejak v5, X-Payload-Encoding diikat otomatis ke AAD/AAD analog bila header
     * ada, sehingga tamper/penghapusan/penambahan header menggagalkan verifikasi.
     * Legacy v3/v4 (residual deprecated: header encoding tidak terautentikasi)
     * tidak diubah demi kompatibilitas.
     *
     * @param array<string,string> $extraHeaders
     * @param array<string,string> $headers
     * @return array<string,string>
     */
    private function collectBoundHeadersForAad(array $extraHeaders, array $headers, string $ver): array
    {
        $bound = $this->config->collectBoundHeaders($extraHeaders);
        if ($ver !== '5') {
            return $bound;
        }
        $enc = self::payloadEncodingFromHeaders($headers);
        if ($enc !== null) {
            $bound['x-payload-encoding'] = $enc;
            ksort($bound);
        }
        return $bound;
    }

    /**
     * Ambil nilai header X-Payload-Encoding (case-insensitive) dari map header rc.
     *
     * @param array<string,string> $headers
     */
    private static function payloadEncodingFromHeaders(array $headers): ?string
    {
        $value = null;
        foreach ($headers as $k => $v) {
            if (is_string($k) && strtolower($k) === 'x-payload-encoding') {
                $value = (string) $v;
            }
        }
        return $value;
    }

    /**
     * Terapkan kompresi opsional atas body JSON (opsi client `compress`, D10).
     *
     * Bila fitur aktif, header X-Payload-Encoding SELALU diisi eksplisit
     * ('gzip'/'br'/'identity') agar keputusan encoding terlihat di wire tanpa
     * menebak. Bila fitur nonaktif, body dan header tidak disentuh sama sekali
     * (wire identik dengan kondisi tanpa kompresi).
     *
     * @param array<string,string> $headers Map header yang sedang disusun (diubah by-reference).
     */
    private function applyOptionalCompression(string $body, array &$headers): string
    {
        if (!$this->config->getCompress()) {
            return $body;
        }
        $res = PayloadCompressor::compress($body);
        $headers[SecurePayload::HX_PAYLOAD_ENCODING] = $res['encoding'];
        return $res['data'];
    }
}
