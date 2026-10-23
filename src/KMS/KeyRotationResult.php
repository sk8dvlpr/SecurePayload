<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use InvalidArgumentException;

/**
 * Value Object hasil rotasi kunci.
 */
final class KeyRotationResult
{
    public function __construct(
        public string $clientId,
        public string $oldKeyId,
        public string $newKeyId,
        public int $graceEndsAt,
        public GeneratedKeyResult $newKey,
        public ?string $ed25519SecretKeyB64 = null
    ) {
    }

    public function toSqlUpdateRetiring(string $tableName = 'secure_keys'): string
    {
        $tableName = $this->qIdentifier($tableName);

        return sprintf(
            "UPDATE `%s` SET status = '%s', valid_until = %d WHERE client_id = %s AND key_id = %s;",
            $tableName,
            KeyStatus::RETIRING,
            $this->graceEndsAt,
            $this->q($this->clientId),
            $this->q($this->oldKeyId)
        );
    }

    public function toSqlInsertNew(string $tableName = 'secure_keys'): string
    {
        return $this->newKey->toSqlInsert($tableName, KeyStatus::ACTIVE, true);
    }

    private function q(string $s): string
    {
        return KeyManager::sqlQuote($s);
    }

    /**
     * @throws InvalidArgumentException Jika nama tabel tidak valid.
     */
    private function qIdentifier(string $id): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $id)) {
            throw new InvalidArgumentException(
                "Nama tabel tidak valid: '$id'. Hanya huruf, angka, dan underscore yang diizinkan."
            );
        }
        return $id;
    }
}
