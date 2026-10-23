<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PDO;
use PHPUnit\Framework\TestCase;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\KMS\DbKeyProvider;

/**
 * Regression test KM-2 — validasi fail-closed kunci di level DbKeyProvider.
 *
 * Sebelum fix: HMAC <32 byte dan AEAD base64 yang tidak tepat 32 byte raw
 * lolos dari load() dan gagal misterius di layer verifikasi. Setelah fix:
 * load() melempar SecurePayloadException BAD_REQUEST (nilai rahasia tidak
 * pernah diekho); field null / tidak tersedia tetap null tanpa validasi.
 */
final class DbKeyProviderKeyValidationTest extends TestCase
{
    private PDO $pdo;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->exec("
            CREATE TABLE secure_keys (
                client_id VARCHAR(50),
                key_id VARCHAR(50),
                hmac_secret VARCHAR(255),
                aead_key_b64 VARCHAR(255),
                wrapped_b64 VARCHAR(255),
                kek_id VARCHAR(50),
                PRIMARY KEY(client_id, key_id)
            )
        ");
    }

    private function insertKey(array $data): void
    {
        $stmt = $this->pdo->prepare("
            INSERT INTO secure_keys (client_id, key_id, hmac_secret, aead_key_b64, wrapped_b64, kek_id)
            VALUES (:cid, :kid, :hmac, :aead, :wrap, :kek)
        ");
        $stmt->execute([
            ':cid' => $data['client_id'],
            ':kid' => $data['key_id'],
            ':hmac' => $data['hmac_secret'] ?? null,
            ':aead' => $data['aead_key_b64'] ?? null,
            ':wrap' => $data['wrapped_b64'] ?? null,
            ':kek' => $data['kek_id'] ?? null,
        ]);
    }

    public function testShortHmacSecretRejected(): void
    {
        $this->insertKey([
            'client_id' => 'km2',
            'key_id' => 'k1',
            'hmac_secret' => 'short-secret',
        ]);

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('HMAC secret DbKeyProvider terlalu pendek');

        (new DbKeyProvider($this->pdo))->load('km2', 'k1');
    }

    public function testShortAeadKeyRejected(): void
    {
        $this->insertKey([
            'client_id' => 'km2',
            'key_id' => 'k2',
            'hmac_secret' => 'dbkey-hmac-secret-must-be-32bytes!!',
            'aead_key_b64' => base64_encode(str_repeat("\x11", 16)), // 16 byte, bukan 32
        ]);

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionCode(SecurePayloadException::BAD_REQUEST);
        $this->expectExceptionMessage('tepat 32 byte');

        (new DbKeyProvider($this->pdo))->load('km2', 'k2');
    }

    public function testNonBase64AeadKeyRejected(): void
    {
        $this->insertKey([
            'client_id' => 'km2',
            'key_id' => 'k3',
            'hmac_secret' => 'dbkey-hmac-secret-must-be-32bytes!!',
            'aead_key_b64' => 'bukan!!!base64***',
        ]);

        $this->expectException(SecurePayloadException::class);
        $this->expectExceptionMessage('tepat 32 byte');

        (new DbKeyProvider($this->pdo))->load('km2', 'k3');
    }

    public function testValidKeysPass(): void
    {
        $aeadB64 = base64_encode(random_bytes(32));
        $this->insertKey([
            'client_id' => 'km2',
            'key_id' => 'k4',
            'hmac_secret' => 'dbkey-hmac-secret-must-be-32bytes!!',
            'aead_key_b64' => $aeadB64,
        ]);

        $keys = (new DbKeyProvider($this->pdo))->load('km2', 'k4');

        $this->assertSame('dbkey-hmac-secret-must-be-32bytes!!', $keys['hmacSecret']);
        $this->assertSame($aeadB64, $keys['aeadKeyB64']);
    }

    public function testNullFieldsPassWithoutValidation(): void
    {
        // Baris tidak ada → kembalikan null semua, TANPA exception.
        $keys = (new DbKeyProvider($this->pdo))->load('absent', 'absent');

        $this->assertNull($keys['hmacSecret']);
        $this->assertNull($keys['aeadKeyB64']);
    }

    public function testErrorMessageDoesNotEchoKeyMaterial(): void
    {
        $this->insertKey([
            'client_id' => 'km2',
            'key_id' => 'k5',
            'hmac_secret' => 'LEAK-CANARY',
        ]);

        try {
            (new DbKeyProvider($this->pdo))->load('km2', 'k5');
            $this->fail('Exception diharapkan.');
        } catch (SecurePayloadException $e) {
            $this->assertStringNotContainsString('LEAK-CANARY', $e->getMessage());
            $this->assertStringNotContainsString('LEAK-CANARY', (string) json_encode($e->getContext()));
        }
    }
}
