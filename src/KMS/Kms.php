<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

use SensitiveParameter;

interface Kms {
    /** Enkripsi plaintext dengan KEK terpilih; blob hasil berupa base64. */
    public function wrap(string $kekId, #[SensitiveParameter] string $plaintext, array $aad): string;
    /** Buka blob hasil wrap() dan kembalikan plaintext asli. */
    public function unwrap(string $kekId, #[SensitiveParameter] string $blobB64, array $aad): string;
}
