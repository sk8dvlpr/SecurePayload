<?php
declare(strict_types=1);

namespace SecurePayload\KMS;

/**
 * Konstanta status lifecycle kunci di database.
 */
final class KeyStatus
{
    public const string ACTIVE = 'active';
    public const string RETIRING = 'retiring';
    public const string REVOKED = 'revoked';
    /** Kunci telah dihancurkan (destroy) — tidak dapat dipulihkan untuk dekripsi. */
    public const string DESTROYED = 'destroyed';
}
