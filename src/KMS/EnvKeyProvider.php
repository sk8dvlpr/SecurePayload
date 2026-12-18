<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use SecurePayload\Exceptions\SecurePayloadException;
use Override;

/**
 * Penyedia kunci dari environment variable.
 *
 * Format env: SECUREPAYLOAD_{CLIENTID}_{KEYID}_HMAC_SECRET (dst).
 * clientId/keyId WAJIB cocok dengan /^[A-Za-z0-9_]+$/ — karakter lain
 * (termasuk `-` dan `.`) ditolak agar normalisasi tidak menabrak identitas
 * berbeda (mis. client-a vs client_a).
 */
final class EnvKeyProvider implements SecureKeyProvider
{
    #[\Override]
    public function load(string $clientId, string $keyId): array
    {
        if (!$this->isSafeId($clientId) || !$this->isSafeId($keyId)) {
            throw new SecurePayloadException(
                'clientId/keyId EnvKeyProvider hanya boleh [A-Za-z0-9_] (tolak normalisasi yang menabrak identitas)',
                SecurePayloadException::BAD_REQUEST,
                ['clientId' => $clientId, 'keyId' => $keyId]
            );
        }

        $cid = strtoupper($clientId);
        $kid = strtoupper($keyId);

        $hmac = getenv("SECUREPAYLOAD_{$cid}_{$kid}_HMAC_SECRET");
        $aead = getenv("SECUREPAYLOAD_{$cid}_{$kid}_AEAD_KEY_B64");
        $ed25519Pub = getenv("SECUREPAYLOAD_{$cid}_{$kid}_ED25519_PUBLIC_B64");
        $ed25519ServerSecret = getenv("SECUREPAYLOAD_{$cid}_{$kid}_ED25519_SERVER_SECRET_B64");
        $ed25519ServerPub = getenv("SECUREPAYLOAD_{$cid}_{$kid}_ED25519_SERVER_PUBLIC_B64");

        $result = [
            'hmacSecret' => $hmac !== false && $hmac !== '' ? (string)$hmac : null,
            'aeadKeyB64' => $aead !== false && $aead !== '' ? (string)$aead : null,
            'ed25519PublicKeyB64' => $ed25519Pub !== false && $ed25519Pub !== '' ? (string)$ed25519Pub : null,
            'ed25519SecretKeyServerB64' => $ed25519ServerSecret !== false && $ed25519ServerSecret !== '' ? (string)$ed25519ServerSecret : null,
            'ed25519PublicKeyServerB64' => $ed25519ServerPub !== false && $ed25519ServerPub !== '' ? (string)$ed25519ServerPub : null,
        ];

        // KM-2 / SEC-06 residual: kunci yang tersedia divalidasi fail-closed di
        // level provider agar konfigurasi cacat gagal CEPAT dan JELAS — bukan
        // sebagai verifikasi kriptografis tersirat yang gagal misterius nanti.
        // Nilai rahasia TIDAK PERNAH diekho pada pesan/context.
        if ($result['hmacSecret'] !== null && strlen($result['hmacSecret']) < 32) {
            throw new SecurePayloadException(
                'HMAC secret EnvKeyProvider terlalu pendek, minimum 32 byte (rekomendasi 64 byte hex)',
                SecurePayloadException::BAD_REQUEST,
                ['keyId' => $keyId]
            );
        }
        self::validateB64Key($result['aeadKeyB64'], SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, 'AEAD key');
        self::validateB64Key($result['ed25519PublicKeyB64'], SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, 'Ed25519 public key');
        self::validateB64Key($result['ed25519SecretKeyServerB64'], SODIUM_CRYPTO_SIGN_SECRETKEYBYTES, 'Ed25519 server secret key');
        self::validateB64Key($result['ed25519PublicKeyServerB64'], SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, 'Ed25519 server public key');

        return $result;
    }

    /**
     * Validasi satu field kunci base64: strict decode + panjang raw tepat.
     *
     * @param ?string   $b64       Nilai base64 dari env (null = tidak disediakan → lolos).
     * @param int       $expected  Jumlah byte raw yang diharapkan.
     * @param string    $label     Label field untuk pesan error (aman diekho).
     */
    private static function validateB64Key(?string $b64, int $expected, string $label): void
    {
        if ($b64 === null) {
            return;
        }
        $raw = base64_decode($b64, true);
        if ($raw === false || strlen($raw) !== $expected) {
            throw new SecurePayloadException(
                "{$label} EnvKeyProvider harus base64 dari tepat {$expected} byte",
                SecurePayloadException::BAD_REQUEST,
                ['expected' => $expected]
            );
        }
    }

    private function isSafeId(string $id): bool
    {
        return $id !== '' && (bool) preg_match('/^[A-Za-z0-9_]+$/', $id);
    }
}
