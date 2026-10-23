<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use PDO;
use RuntimeException;
use Override;
use SecurePayload\Exceptions\SecurePayloadException;

/**
 * DbKeyProvider
 * -------------
 * Penyedia kunci yang mengambil data dari database via PDO.
 * Mendukung kunci plaintext (HMAC) dan kunci terenkripsi (AEAD + KMS).
 *
 * Skema tabel default 'secure_keys':
 * - client_id (string)
 * - key_id (string)
 * - hmac_secret (string|null)
 * - aead_key_b64 (string|null)
 * - wrapped_b64 (string|null)
 * - kek_id (string|null)
 * - ed25519_public_b64 (string|null)  -- opsional, hanya dibaca jika opts['useEd25519']=true
 * - ed25519_server_secret_b64 (string|null) -- opsional, jika opts['useEd25519Server']=true
 * - ed25519_server_public_b64 (string|null) -- opsional, jika opts['useEd25519Server']=true
 * - status (string|null) -- opsional, jika opts['useKeyLifecycle']=true (active/retiring/revoked)
 * - valid_until (integer|null) -- unix timestamp akhir grace untuk status retiring
 */
final class DbKeyProvider implements SecureKeyProvider
{
    private readonly PDO $pdo;
    private readonly string $table;
    private readonly string $colClient;
    private readonly string $colKey;
    private readonly string $colHmac;
    private readonly string $colAeadB64;
    private readonly string $colWrapped;
    private readonly string $colKekId;
    private readonly string $colEd25519Pub;
    private readonly bool $useEd25519;
    private readonly string $colEd25519ServerSecret;
    private readonly string $colEd25519ServerPub;
    private readonly bool $useEd25519Server;
    private readonly bool $useKeyLifecycle;
    private readonly string $colStatus;
    private readonly string $colValidUntil;

    /** @var callable */
    private $clock;

    private readonly ?Kms $kms;

    /**
     * @param PDO   $pdo  Koneksi database (harus sudah terkoneksi).
     * @param array $opts Opsional mapping nama tabel/kolom:
     *                    ['table'=>'...', 'colClient'=>'...', 'colKey'=>'...',
     *                     'colHmac'=>'...', 'colAeadB64'=>'...',
     *                     'colWrapped'=>'...', 'colKekId'=>'...',
     *                     'colEd25519Pub'=>'...', 'useEd25519'=>bool,
     *                     'colEd25519ServerSecret'=>'...', 'colEd25519ServerPub'=>'...',
     *                     'useEd25519Server'=>bool,
     *                     'useKeyLifecycle'=>bool, 'colStatus'=>'...', 'colValidUntil'=>'...',
     *                     'clock'=>callable]
     *                    Set 'useEd25519'=>true untuk membaca kolom public key Ed25519 client.
     *                    Set 'useEd25519Server'=>true untuk kolom kunci Ed25519 server (response).
     *                    Set 'useKeyLifecycle'=>true untuk filter status active/retiring/revoked.
     *                    CATATAN: Nama tabel dan kolom hanya boleh mengandung [A-Za-z0-9_].
     *                             Jangan gunakan SQL Reserved Words sebagai nama kolom.
     * @param Kms|null $kms Instance KMS untuk membuka kunci AEAD yang terbungkus (wrapped).
     */
    public function __construct(PDO $pdo, array $opts = [], ?Kms $kms = null)
    {
        $this->pdo = $pdo;
        $this->table = $opts['table'] ?? 'secure_keys';
        $this->colClient = $opts['colClient'] ?? 'client_id';
        $this->colKey = $opts['colKey'] ?? 'key_id';
        $this->colHmac = $opts['colHmac'] ?? 'hmac_secret';
        $this->colAeadB64 = $opts['colAeadB64'] ?? 'aead_key_b64';
        $this->colWrapped = $opts['colWrapped'] ?? 'wrapped_b64';
        $this->colKekId = $opts['colKekId'] ?? 'kek_id';
        $this->colEd25519Pub = $opts['colEd25519Pub'] ?? 'ed25519_public_b64';
        // Kolom Ed25519 bersifat opt-in agar kompatibel dengan skema lama yang
        // belum memiliki kolom ini. Aktifkan via opts['useEd25519'] = true.
        $this->useEd25519 = (bool) ($opts['useEd25519'] ?? false);
        $this->colEd25519ServerSecret = $opts['colEd25519ServerSecret'] ?? 'ed25519_server_secret_b64';
        $this->colEd25519ServerPub = $opts['colEd25519ServerPub'] ?? 'ed25519_server_public_b64';
        $this->useEd25519Server = (bool) ($opts['useEd25519Server'] ?? false);
        $this->useKeyLifecycle = (bool) ($opts['useKeyLifecycle'] ?? false);
        $this->colStatus = $opts['colStatus'] ?? 'status';
        $this->colValidUntil = $opts['colValidUntil'] ?? 'valid_until';
        $this->clock = $opts['clock'] ?? static fn (): int => time();
        $this->kms = $kms;
    }

    /**
     * @return array{
     *   hmacSecret:?string,
     *   aeadKeyB64:?string,
     *   ed25519PublicKeyB64:?string,
     *   ed25519SecretKeyServerB64:?string,
     *   ed25519PublicKeyServerB64:?string,
     *   keyStatus?:string,
     *   validUntil?:?int
     * }
     * @throws RuntimeException Jika terjadi kesalahan query atau dekripsi KMS.
     */
    #[\Override]
    public function load(string $clientId, string $keyId): array
    {
        $empty = [
            'hmacSecret' => null,
            'aeadKeyB64' => null,
            'ed25519PublicKeyB64' => null,
            'ed25519SecretKeyServerB64' => null,
            'ed25519PublicKeyServerB64' => null,
        ];

        $cols = [
            $this->q($this->colHmac),
            $this->q($this->colAeadB64),
            $this->q($this->colWrapped),
            $this->q($this->colKekId),
        ];
        if ($this->useEd25519) {
            $cols[] = $this->q($this->colEd25519Pub);
        }
        if ($this->useEd25519Server) {
            $cols[] = $this->q($this->colEd25519ServerSecret);
            $cols[] = $this->q($this->colEd25519ServerPub);
        }
        if ($this->useKeyLifecycle) {
            $cols[] = $this->q($this->colStatus);
            $cols[] = $this->q($this->colValidUntil);
        }

        $sql = sprintf(
            "SELECT %s FROM %s WHERE %s = :cid AND %s = :kid LIMIT 1",
            implode(', ', $cols),
            $this->q($this->table),
            $this->q($this->colClient),
            $this->q($this->colKey),
        );

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':cid' => $clientId, ':kid' => $keyId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$row) {
            return $empty;
        }

        if ($this->useKeyLifecycle) {
            $status = $row[$this->colStatus] ?? null;
            $validUntil = $row[$this->colValidUntil] ?? null;
            $validUntilInt = ($validUntil !== null && $validUntil !== '') ? (int) $validUntil : null;

            if (!$this->isKeyLoadable($status, $validUntilInt)) {
                return $empty;
            }
        }

        $hmacSecret = $row[$this->colHmac] ?? null;
        $aeadKeyB64 = $row[$this->colAeadB64] ?? null;
        $wrappedB64 = $row[$this->colWrapped] ?? null;
        $kekId = $row[$this->colKekId] ?? null;
        $ed25519Pub = $this->useEd25519 ? ($row[$this->colEd25519Pub] ?? null) : null;
        $ed25519ServerSecret = $this->useEd25519Server ? ($row[$this->colEd25519ServerSecret] ?? null) : null;
        $ed25519ServerPub = $this->useEd25519Server ? ($row[$this->colEd25519ServerPub] ?? null) : null;

        if (
            empty($aeadKeyB64) &&
            is_string($wrappedB64) && $wrappedB64 !== '' &&
            is_string($kekId) && $kekId !== ''
        ) {
            if (!$this->kms) {
                throw new RuntimeException('Data kunci terenkripsi ditemukan, tapi KMS provider belum dikonfigurasi di DbKeyProvider.');
            }

            try {
                $aeadKeyRaw = $this->kms->unwrap($kekId, $wrappedB64, [
                    'client_id' => $clientId,
                    'key_id' => $keyId,
                    'purpose' => 'securepayload-aead-key',
                ]);
            } catch (\Exception $e) {
                throw new RuntimeException('Gagal membuka kunci (unwrap) via KMS: ' . $e->getMessage(), 0, $e);
            }

            if (strlen($aeadKeyRaw) !== 32) {
                throw new RuntimeException('Hasil unwrap KMS tidak valid (harus 32 byte raw).');
            }
            $aeadKeyB64 = base64_encode($aeadKeyRaw);
        }

        $result = [
            'hmacSecret' => ($hmacSecret !== null && $hmacSecret !== '') ? (string) $hmacSecret : null,
            'aeadKeyB64' => ($aeadKeyB64 !== null && $aeadKeyB64 !== '') ? (string) $aeadKeyB64 : null,
            'ed25519PublicKeyB64' => ($ed25519Pub !== null && $ed25519Pub !== '') ? (string) $ed25519Pub : null,
            'ed25519SecretKeyServerB64' => ($ed25519ServerSecret !== null && $ed25519ServerSecret !== '') ? (string) $ed25519ServerSecret : null,
            'ed25519PublicKeyServerB64' => ($ed25519ServerPub !== null && $ed25519ServerPub !== '') ? (string) $ed25519ServerPub : null,
        ];

        // KM-2 / SEC-06 residual: validasi fail-closed kunci yang dimuat —
        // HMAC minimal 32 byte, AEAD harus base64 dari tepat 32 byte raw
        // (jalur wrapped-KEK sudah dicek di atas). Nilai rahasia TIDAK diekho.
        if ($result['hmacSecret'] !== null && strlen($result['hmacSecret']) < 32) {
            throw new SecurePayloadException(
                'HMAC secret DbKeyProvider terlalu pendek, minimum 32 byte (rekomendasi 64 byte hex)',
                SecurePayloadException::BAD_REQUEST,
                ['keyId' => $keyId]
            );
        }
        if ($result['aeadKeyB64'] !== null) {
            $aeadDecoded = base64_decode($result['aeadKeyB64'], true);
            if ($aeadDecoded === false || strlen($aeadDecoded) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
                throw new SecurePayloadException(
                    'AEAD key DbKeyProvider harus base64 dari tepat 32 byte',
                    SecurePayloadException::BAD_REQUEST,
                    ['keyId' => $keyId]
                );
            }
        }

        if ($this->useKeyLifecycle) {
            $status = $row[$this->colStatus] ?? null;
            $validUntil = $row[$this->colValidUntil] ?? null;
            $normalizedStatus = ($status === null || $status === '') ? KeyStatus::ACTIVE : (string) $status;
            $result['keyStatus'] = $normalizedStatus;
            $result['validUntil'] = ($validUntil !== null && $validUntil !== '') ? (int) $validUntil : null;
        }

        return $result;
    }

    private function isKeyLoadable(?string $status, ?int $validUntil): bool
    {
        $now = ($this->clock)();

        if ($status === null || $status === '') {
            return true;
        }

        if ($status === KeyStatus::ACTIVE) {
            return true;
        }

        if ($status === KeyStatus::RETIRING) {
            return $validUntil !== null && $validUntil >= $now;
        }

        return false;
    }

    /**
     * Memvalidasi identifier SQL (nama tabel/kolom) agar aman digunakan dalam query.
     * Hanya mengizinkan karakter alfanumerik dan underscore (whitelist).
     * Melempar exception jika identifier mengandung karakter berbahaya.
     *
     * @throws \InvalidArgumentException Jika identifier tidak valid.
     */
    private function q(string $id): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $id)) {
            throw new \InvalidArgumentException(
                "Nama tabel/kolom tidak valid: '$id'. Hanya huruf, angka, dan underscore yang diizinkan."
            );
        }
        return $id; // Identifier sudah bersih, tidak perlu quoting
    }
}
