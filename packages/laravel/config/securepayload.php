<?php
declare(strict_types=1);

use SecurePayload\SecurePayload;

// Parser bool eksplisit: fail-closed untuk nilai tak dikenal (mis. "off"/"disabled").
$envBool = static function (string $key, bool $default = false): bool {
    $raw = env($key);
    if (is_bool($raw)) {
        return $raw;
    }
    if ($raw === null || $raw === '') {
        return $default;
    }
    if (is_int($raw)) {
        return $raw === 1 ? true : ($raw === 0 ? false : $default);
    }
    if (!is_string($raw)) {
        return $default;
    }
    return match (strtolower(trim($raw))) {
        '1', 'true', 'yes', 'on' => true,
        '0', 'false', 'no', 'off' => false,
        default => $default,
    };
};

return [
    'mode' => env('SECUREPAYLOAD_MODE', 'both'),
    'version' => env('SECUREPAYLOAD_VERSION', SecurePayload::DEFAULT_VERSION),
    'allow_legacy_v4' => $envBool('SECUREPAYLOAD_ALLOW_LEGACY_V4'),
    'sign_alg' => env('SECUREPAYLOAD_SIGN_ALG', 'hmac'),
    'derive_keys' => $envBool('SECUREPAYLOAD_DERIVE_KEYS'),
    'bind_headers' => [],
    'replay_ttl' => (int) env('SECUREPAYLOAD_REPLAY_TTL', 120),
    'clock_skew' => (int) env('SECUREPAYLOAD_CLOCK_SKEW', 60),

    'server' => [
        'key_provider' => env('SECUREPAYLOAD_SERVER_KEY_PROVIDER', 'env'),
        'db' => [
            'table' => env('SECUREPAYLOAD_KEYS_TABLE', 'secure_keys'),
            'use_key_lifecycle' => $envBool('SECUREPAYLOAD_USE_KEY_LIFECYCLE'),
            'use_ed25519' => $envBool('SECUREPAYLOAD_USE_ED25519'),
            'use_ed25519_server' => $envBool('SECUREPAYLOAD_USE_ED25519_SERVER'),
        ],
    ],

    'client' => [
        'base_url' => env('SECUREPAYLOAD_BASE_URL', ''),
        'client_id' => env('SECUREPAYLOAD_CLIENT_ID', ''),
        'key_id' => env('SECUREPAYLOAD_KEY_ID', ''),
        'hmac_secret' => env('SECUREPAYLOAD_HMAC_SECRET', ''),
        'hmac_secret_is_hex' => $envBool('SECUREPAYLOAD_HMAC_SECRET_IS_HEX'),
        'aead_key_b64' => env('SECUREPAYLOAD_AEAD_KEY_B64', ''),
        'ed25519_secret_b64' => env('SECUREPAYLOAD_ED25519_SECRET_B64', ''),
        'ed25519_public_server_b64' => env('SECUREPAYLOAD_ED25519_PUBLIC_SERVER_B64', ''),
    ],

    'replay_store' => [
        'driver' => env('SECUREPAYLOAD_REPLAY_DRIVER', 'file'),
    ],
];
