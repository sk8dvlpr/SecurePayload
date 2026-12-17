<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use RuntimeException;
use Override;
use SensitiveParameter;

/**
 * Adapter KMS berbasis AWS KMS (Phase 7).
 *
 * Mengimplementasikan {@see Kms} dengan membungkus sebuah klien AWS KMS — biasanya
 * `Aws\Kms\KmsClient` dari `aws/aws-sdk-php` (dependency OPSIONAL, lihat `suggest`).
 * Klien cukup memiliki method `encrypt(array): mixed` dan `decrypt(array): mixed`
 * yang kompatibel dengan SDK; hasilnya boleh `Aws\Result` (punya `get()`), array,
 * atau `ArrayAccess`.
 *
 * Kontrak AAD (`['client_id','key_id','purpose']`) dipetakan ke **EncryptionContext**
 * AWS KMS — yang memang berfungsi sebagai AAD. unwrap dengan context berbeda akan
 * gagal di sisi AWS (binding terjaga), konsisten dengan {@see LocalKms}.
 *
 * Contoh wiring:
 *
 *     $client = new \Aws\Kms\KmsClient(['region' => 'ap-southeast-1', 'version' => 'latest']);
 *     $kms = new AwsKms($client); // kekId = ARN/alias key dilewatkan per-wrap()
 *
 * Adapter ini TIDAK mengubah format wire — hanya cara kunci AEAD di-*wrap/unwrap*.
 */
final class AwsKms implements Kms
{
    private ?string $defaultKekId;

    /** @var callable(array<string,mixed>): mixed */
    private $encrypt;
    /** @var callable(array<string,mixed>): mixed */
    private $decrypt;

    /**
     * @param object  $kmsClient    Klien AWS KMS (punya encrypt()/decrypt()).
     * @param ?string $defaultKekId KeyId/alias/ARN default bila tidak dilewatkan ke wrap().
     */
    public function __construct(object $kmsClient, ?string $defaultKekId = null)
    {
        /** @var callable(array<string,mixed>): mixed $encrypt */
        $encrypt = [$kmsClient, 'encrypt'];
        /** @var callable(array<string,mixed>): mixed $decrypt */
        $decrypt = [$kmsClient, 'decrypt'];
        if (!is_callable($encrypt) || !is_callable($decrypt)) {
            throw new RuntimeException('Klien AWS KMS harus memiliki method encrypt() dan decrypt()');
        }
        $this->encrypt = $encrypt;
        $this->decrypt = $decrypt;
        $this->defaultKekId = $defaultKekId;
    }

    /**
     * @param array<string,mixed> $aad
     */
    #[\Override]
    public function wrap(string $kekId, #[SensitiveParameter] string $plaintext, array $aad): string
    {
        $keyId = $kekId !== '' ? $kekId : (string) $this->defaultKekId;
        if ($keyId === '') {
            throw new RuntimeException('AWS KMS: KeyId (kekId) wajib diisi untuk encrypt');
        }
        $result = ($this->encrypt)([
            'KeyId' => $keyId,
            'Plaintext' => $plaintext,
            'EncryptionContext' => self::context($aad),
        ]);
        $blob = self::resultField($result, 'CiphertextBlob');
        if (!is_string($blob) || $blob === '') {
            throw new RuntimeException('AWS KMS: CiphertextBlob kosong pada respons encrypt');
        }
        return base64_encode($blob);
    }

    /**
     * @param array<string,mixed> $aad
     */
    #[\Override]
    public function unwrap(string $kekId, #[SensitiveParameter] string $blobB64, array $aad): string
    {
        $ct = base64_decode($blobB64, true);
        if ($ct === false || $ct === '') {
            throw new RuntimeException('AWS KMS: wrapped blob rusak');
        }
        $args = [
            'CiphertextBlob' => $ct,
            'EncryptionContext' => self::context($aad),
        ];
        // KeyId opsional untuk decrypt (AWS dapat menyimpulkan dari blob), sertakan bila ada.
        if ($kekId !== '') {
            $args['KeyId'] = $kekId;
        }
        $result = ($this->decrypt)($args);
        $pt = self::resultField($result, 'Plaintext');
        if (!is_string($pt)) {
            throw new RuntimeException('AWS KMS: Plaintext kosong pada respons decrypt');
        }
        return $pt;
    }

    /**
     * Petakan AAD ke EncryptionContext (map string→string, di-ksort untuk determinisme).
     *
     * @param array<string,mixed> $aad
     * @return array<string,string>
     */
    private static function context(array $aad): array
    {
        ksort($aad);
        $out = [];
        foreach ($aad as $k => $v) {
            $out[(string) $k] = is_scalar($v) ? (string) $v : (string) json_encode($v);
        }
        return $out;
    }

    /**
     * Ambil sebuah field dari hasil panggilan KMS (Aws\Result, array, atau ArrayAccess).
     *
     * @param mixed $result
     * @return mixed
     */
    private static function resultField($result, string $field)
    {
        if (is_object($result) && is_callable([$result, 'get'])) {
            return call_user_func([$result, 'get'], $field);
        }
        if (is_array($result) || $result instanceof \ArrayAccess) {
            return $result[$field] ?? null;
        }
        throw new RuntimeException("AWS KMS: tidak bisa membaca field '$field' dari hasil");
    }
}
