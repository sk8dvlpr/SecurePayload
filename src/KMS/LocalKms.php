<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use RuntimeException;
use Override;
use SensitiveParameter;

final class LocalKms implements Kms
{
    /**
     * @param array<string,string> $keks map kekId => raw 32-byte key
     */
    private function __construct(#[SensitiveParameter] private readonly array $keks)
    {
    }

    public static function fromEnv(): self
    {
        $ids = array_filter(array_map('trim', explode(',', getenv('SECURE_KEKS') ?: '')));
        if (!$ids) throw new RuntimeException('No KEKs configured in .env (SECURE_KEKS)');
        $out = [];
        foreach ($ids as $id) {
            $envName = 'SECURE_KEK_' . $id . '_B64';
            $b64 = getenv($envName);
            if (!$b64) throw new RuntimeException("Missing $envName in .env");
            $raw = base64_decode($b64, true);
            if ($raw === false || strlen($raw) !== 32) throw new RuntimeException("$envName must be base64 of 32 bytes");
            $out[$id] = $raw;
        }
        return new self($out);
    }

    #[\Override]
    /**
     * @param array<string,mixed> $aad
     */
    public function wrap(string $kekId, #[SensitiveParameter] string $plaintext, array $aad): string
    {
        if (!extension_loaded('sodium')) throw new RuntimeException('libsodium extension required');
        $key = $this->keks[$kekId] ?? null;
        if ($key === null) throw new RuntimeException("Unknown KEK id: $kekId");

        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        ksort($aad);
        $aadStr = json_encode($aad, JSON_UNESCAPED_SLASHES);
        if ($aadStr === false) throw new RuntimeException('Gagal encode AAD');
        $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $aadStr, $nonce, $key);
        return base64_encode($nonce . $ct);
    }

    #[\Override]
    /**
     * @param array<string,mixed> $aad
     */
    public function unwrap(string $kekId, #[SensitiveParameter] string $blobB64, array $aad): string
    {
        if (!extension_loaded('sodium')) throw new RuntimeException('libsodium extension required');
        $key = $this->keks[$kekId] ?? null;
        if ($key === null) throw new RuntimeException("Unknown KEK id: $kekId");

        $raw = base64_decode($blobB64, true);
        if ($raw === false || strlen($raw) < 24) throw new RuntimeException('Wrapped blob corrupt');

        $nonce = substr($raw, 0, 24);
        $ct    = substr($raw, 24);
        ksort($aad);
        $aadStr = json_encode($aad, JSON_UNESCAPED_SLASHES);
        if ($aadStr === false) throw new RuntimeException('Gagal encode AAD');
        $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ct, $aadStr, $nonce, $key);
        if ($pt === false) throw new RuntimeException('Unwrap failed (bad AAD or key)');
        return $pt;
    }
}
