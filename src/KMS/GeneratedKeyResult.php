<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use SensitiveParameter;

/**
 * Value Object untuk hasil generate kunci.
 * Bisa di-cast ke array atau generate SQL.
 */
final class GeneratedKeyResult
{
    public function __construct(
        public readonly string $clientId,
        public readonly string $keyId,
        #[SensitiveParameter] public readonly string $hmacSecret,
        #[SensitiveParameter] public readonly string $aeadKeyB64,
        public readonly ?string $wrappedKeyB64,
        public readonly ?string $kekId,
        public readonly ?string $ed25519PublicB64 = null,
        #[SensitiveParameter] public readonly ?string $ed25519ServerSecretB64 = null,
        public readonly ?string $ed25519ServerPublicB64 = null
    ) {
    }

    /**
     * @return array<string, string|null>
     */
    public function toArray(): array
    {
        $data = [
            'client_id' => $this->clientId,
            'key_id' => $this->keyId,
            'hmac_secret' => $this->hmacSecret,
            // Jika wrapped tersedia, aead_key_b64 sebaiknya NULL di database agar aman
            // Semua info dikembalikan di sini untuk konfigurasi sisi client.
            'aead_key_b64' => $this->aeadKeyB64,
            'wrapped_b64' => $this->wrappedKeyB64,
            'kek_id' => $this->kekId,
        ];

        if ($this->ed25519PublicB64 !== null) {
            $data['ed25519_public_b64'] = $this->ed25519PublicB64;
        }
        if ($this->ed25519ServerSecretB64 !== null) {
            $data['ed25519_server_secret_b64'] = $this->ed25519ServerSecretB64;
        }
        if ($this->ed25519ServerPublicB64 !== null) {
            $data['ed25519_server_public_b64'] = $this->ed25519ServerPublicB64;
        }

        return $data;
    }

    /**
     * Buat statement SQL INSERT untuk database.
     * Secara otomatis men-set NULL pada kolom AEAD plaintext jika wrapped key tersedia (Keamanan++).
     *
     * @param string $tableName        Nama tabel tujuan.
     * @param string $status           Status lifecycle (active/retiring/revoked).
     * @param bool   $includeLifecycle Sertakan kolom status + valid_until.
     */
    public function toSqlInsert(
        string $tableName = 'secure_keys',
        string $status = KeyStatus::ACTIVE,
        bool $includeLifecycle = false
    ): string {
        $tableName = $this->qIdentifier($tableName);

        $columns = ['client_id', 'key_id', 'hmac_secret', 'aead_key_b64', 'wrapped_b64', 'kek_id'];
        $values = [
            $this->q($this->clientId),
            $this->q($this->keyId),
            $this->q($this->hmacSecret),
        ];

        $kekSql = $this->kekId ? $this->q($this->kekId) : 'NULL';

        if ($this->wrappedKeyB64) {
            $wrapSql = $this->q($this->wrappedKeyB64);
            $values[] = 'NULL';
            $values[] = $wrapSql;
            $values[] = $kekSql;
        } else {
            $aeadSql = $this->q($this->aeadKeyB64);
            $values[] = $aeadSql;
            $values[] = 'NULL';
            $values[] = 'NULL';
        }

        if ($this->ed25519PublicB64 !== null && $this->ed25519PublicB64 !== '') {
            $columns[] = 'ed25519_public_b64';
            $values[] = $this->q($this->ed25519PublicB64);
        }
        if ($this->ed25519ServerSecretB64 !== null && $this->ed25519ServerSecretB64 !== '') {
            $columns[] = 'ed25519_server_secret_b64';
            $values[] = $this->q($this->ed25519ServerSecretB64);
        }
        if ($this->ed25519ServerPublicB64 !== null && $this->ed25519ServerPublicB64 !== '') {
            $columns[] = 'ed25519_server_public_b64';
            $values[] = $this->q($this->ed25519ServerPublicB64);
        }

        if ($includeLifecycle) {
            $columns[] = 'status';
            $columns[] = 'valid_until';
            $values[] = $this->q($status);
            $values[] = 'NULL';
        }

        return sprintf(
            'INSERT INTO `%s` (%s) VALUES (%s);',
            $tableName,
            implode(', ', $columns),
            implode(', ', $values)
        );
    }

    private function q(string $s): string
    {
        return KeyManager::sqlQuote($s);
    }

    /**
     * Validasi identifier SQL (nama tabel) dengan whitelist.
     * Hanya mengizinkan huruf, angka, dan underscore untuk mencegah SQL injection,
     * karena identifier ini di-interpolasi langsung ke query (tidak bisa di-bind).
     *
     * @throws \InvalidArgumentException Jika nama tabel tidak valid.
     */
    private function qIdentifier(string $id): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $id)) {
            throw new \InvalidArgumentException(
                "Nama tabel tidak valid: '$id'. Hanya huruf, angka, dan underscore yang diizinkan."
            );
        }
        return $id;
    }
}
