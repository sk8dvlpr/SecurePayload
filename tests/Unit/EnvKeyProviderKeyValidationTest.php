<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\KMS\EnvKeyProvider;

/**
 * Regression test KM-2 — validasi kunci fail-closed di level EnvKeyProvider.
 *
 * Sebelum fix: HMAC <32 byte dan AEAD base64 yang tidak tepat 32 byte raw
 * lolos dari load() dan gagal misterius di layer verifikasi. Setelah fix:
 * load() melempar SecurePayloadException BAD_REQUEST; nilai tidak disediakan
 * (empty string / env tidak ada) tetap null — tanpa validasi.
 */
final class EnvKeyProviderKeyValidationTest extends TestCase
{
    private array $envBackup = [];

    protected function tearDown(): void
    {
        foreach ($this->envBackup as $key => $value) {
            if ($value === false) {
                putenv($key);
            } else {
                putenv("$key=$value");
            }
        }
    }

    private function setEnv(string $key, string $value): void
    {
        $this->envBackup[$key] = getenv($key);
        putenv("$key=$value");
    }

    private function clearEnv(string $key): void
    {
        $this->envBackup[$key] = getenv($key);
        putenv($key);
    }

    public function testShortHmacSecretRejected(): void
    {
        $this->setEnv('SECUREPAYLOAD_KM2A_H1_HMAC_SECRET', 'too-short-secret');

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('terlalu pendek');

        (new EnvKeyProvider())->load('km2a', 'h1');
    }

    public function testValidSecret64HexPasses(): void
    {
        $secret = bin2hex(random_bytes(32)); // 64 hex chars
        $this->setEnv('SECUREPAYLOAD_VAL_CK1_HMAC_SECRET', $secret);

        $keys = (new EnvKeyProvider())->load('val', 'ck1');

        $this->assertSame($secret, $keys['hmacSecret']);
    }

    public function testShortAeadKeyRejected(): void
    {
        // base64 dari 16 byte — bukan 32.
        $this->setEnv('SECUREPAYLOAD_KM2B_H1_AEAD_KEY_B64', base64_encode(str_repeat("\xAA", 16)));

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('tepat 32 byte');

        (new EnvKeyProvider())->load('km2b', 'h1');
    }

    public function testNonBase64AeadKeyRejected(): void
    {
        $this->setEnv('SECUREPAYLOAD_KM2C_H1_AEAD_KEY_B64', 'bukan!!!base64***');

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('tepat 32 byte');

        (new EnvKeyProvider())->load('km2c', 'h1');
    }

    public function testValidAeadKeyPasses(): void
    {
        $valid = base64_encode(random_bytes(32));
        $this->setEnv('SECUREPAYLOAD_KM2CK2_H1_AEAD_KEY_B64', $valid);

        $keys = (new EnvKeyProvider())->load('km2ck2', 'h1');

        $this->assertSame($valid, $keys['aeadKeyB64']);
    }

    public function testEd25519KeyLengthsValidated(): void
    {
        // public key client harus 32 byte — simpan 10 byte.
        $this->setEnv('SECUREPAYLOAD_KM2D_H1_ED25519_PUBLIC_B64', base64_encode(str_repeat("\xAA", 10)));

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('Ed25519 public key EnvKeyProvider');

        (new EnvKeyProvider())->load('km2d', 'h1');
    }

    public function testShortEd25519ServerSecretRejected(): void
    {
        // secret key server harus 64 byte — simpan 40 byte.
        $this->setEnv('SECUREPAYLOAD_KM2E_H1_ED25519_SERVER_SECRET_B64', base64_encode(str_repeat("\xAA", 40)));

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('Ed25519 server secret key EnvKeyProvider');

        (new EnvKeyProvider())->load('km2e', 'h1');
    }

    public function testMissingKeysPassThroughWithoutValidation(): void
    {
        // Env tidak disediakan → hasil null, TANPA exception.
        $keys = (new EnvKeyProvider())->load('val_absent', 'km2f');

        $this->assertNull($keys['hmacSecret']);
        $this->assertNull($keys['aeadKeyB64']);
        $this->assertNull($keys['ed25519PublicKeyB64']);
        $this->assertNull($keys['ed25519SecretKeyServerB64']);
        $this->assertNull($keys['ed25519PublicKeyServerB64']);
    }

    public function testErrorMessageDoesNotEchoSecretValue(): void
    {
        // Secret pendek (<32 byte) memicu penolakan; canary memastikan nilai
        // rahasia tidak ter-echo pada pesan/context.
        $this->setEnv('SECUREPAYLOAD_KM2G_H1_HMAC_SECRET', 'LEAK-CANARY');

        try {
            (new EnvKeyProvider())->load('km2g', 'h1');
            $this->fail('Exception diharapkan.');
        } catch (SecurePayloadException $e) {
            $this->assertStringNotContainsString('LEAK-CANARY', $e->getMessage());
            $this->assertStringNotContainsString('LEAK-CANARY', (string) json_encode($e->getContext()));
        }
    }
}
