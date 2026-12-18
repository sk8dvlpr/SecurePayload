<?php
declare(strict_types=1);

namespace SecurePayload\Ci4\Tests;

use PHPUnit\Framework\TestCase;
use SecurePayload\Ci4\Config\SecurePayload as SecurePayloadConfig;
use SecurePayload\Ci4\SecurePayloadFactory;
use SecurePayload\SecurePayload;

final class SecurePayloadFactoryTest extends TestCase
{
    public function testDefaultConfigHasProtocolDefaultVersion(): void
    {
        $config = SecurePayloadFactory::defaultConfig();
        $this->assertSame(SecurePayload::DEFAULT_VERSION, $config['version']);
    }

    public function testCreateClient(): void
    {
        $config = SecurePayloadFactory::defaultConfig();
        $config['client']['client_id'] = 'ci4-client';
        $config['client']['key_id'] = 'key-1';
        $config['client']['hmac_secret'] = str_repeat('d', 32);

        $client = SecurePayloadFactory::createClient($config);
        $this->assertInstanceOf(SecurePayload::class, $client);
    }

    public function testNormalizeHeaders(): void
    {
        $out = SecurePayloadFactory::normalizeHeaders(['x-nonce' => 'n1']);
        $this->assertSame(['X-NONCE' => 'n1'], $out);
    }

    public function testDefaultConfigAllowLegacyV4DefaultFalse(): void
    {
        $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', null, function (): void {
            $config = SecurePayloadFactory::defaultConfig();
            $this->assertArrayHasKey('allow_legacy_v4', $config);
            $this->assertFalse($config['allow_legacy_v4']);
        });
    }

    public function testConfigToArrayIncludesAllowLegacyV4(): void
    {
        $config = (new \ReflectionClass(SecurePayloadConfig::class))->newInstanceWithoutConstructor();
        $this->assertFalse($config->toArray()['allow_legacy_v4']);
    }

    public function testAllowLegacyV4WiringRejectsOrAcceptsV4(): void
    {
        $secret = str_repeat('a', 32);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $secret, function () use ($secret): void {
            $sign = static function () use ($secret): array {
                $client = new SecurePayload([
                    'mode' => 'hmac',
                    'version' => '4',
                    'deriveKeys' => true,
                    'clientId' => 'c1',
                    'keyId' => 'k1',
                    'hmacSecretRaw' => $secret,
                ]);

                return $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
            };

            $buildConfig = static function (): array {
                $config = SecurePayloadFactory::defaultConfig();
                $config['mode'] = 'hmac';
                $config['derive_keys'] = true;
                $config['server']['key_provider'] = 'env';

                return $config;
            };

            [$headers, $body] = $sign();

            $config = $buildConfig();
            $config['allow_legacy_v4'] = false;
            $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertFalse($rejected['ok']);
            $this->assertSame(400, $rejected['status'] ?? null);

            $config['allow_legacy_v4'] = true;
            $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
        });
    }

    public function testAllowLegacyV4EnvFalseValuesAndWiring(): void
    {
        $secret = str_repeat('a', 32);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $secret, function () use ($secret): void {
            $sign = static function () use ($secret): array {
                $client = new SecurePayload([
                    'mode' => 'hmac',
                    'version' => '4',
                    'deriveKeys' => true,
                    'clientId' => 'c1',
                    'keyId' => 'k1',
                    'hmacSecretRaw' => $secret,
                ]);

                return $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
            };

            $buildConfig = static function (): array {
                $config = SecurePayloadFactory::defaultConfig();
                $config['mode'] = 'hmac';
                $config['derive_keys'] = true;
                $config['server']['key_provider'] = 'env';

                return $config;
            };

            foreach (['false', '0', 'no', 'off', 'FALSE', ' FALSE ', 'garbage'] as $raw) {
                $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($raw, $sign, $buildConfig): void {
                    $this->assertFalse(SecurePayloadFactory::defaultConfig()['allow_legacy_v4'], "nilai env: {$raw}");
                    [$headers, $body] = $sign();
                    $res = SecurePayloadFactory::createServer($buildConfig())->verify($headers, $body, 'POST', '/v1/pay', []);
                    $this->assertFalse($res['ok'], "nilai env: {$raw}");
                    $this->assertSame(400, $res['status'] ?? null, "nilai env: {$raw}");
                });
            }

            foreach (['true', '1', 'yes', 'on', 'TRUE', ' On '] as $raw) {
                $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($raw, $sign, $buildConfig): void {
                    $this->assertTrue(SecurePayloadFactory::defaultConfig()['allow_legacy_v4'], "nilai env: {$raw}");
                    [$headers, $body] = $sign();
                    $res = SecurePayloadFactory::createServer($buildConfig())->verify($headers, $body, 'POST', '/v1/pay', []);
                    $this->assertTrue($res['ok'], "nilai env: {$raw}: " . ($res['error'] ?? ''));
                });
            }
        });
    }

    public function testAllBoolEnvOptionsUseExplicitParser(): void
    {
        $map = [
            'SECUREPAYLOAD_ALLOW_LEGACY_V4' => fn (array $c): bool => $c['allow_legacy_v4'],
            'SECUREPAYLOAD_DERIVE_KEYS' => fn (array $c): bool => $c['derive_keys'],
            'SECUREPAYLOAD_USE_KEY_LIFECYCLE' => fn (array $c): bool => $c['server']['db']['use_key_lifecycle'],
            'SECUREPAYLOAD_USE_ED25519' => fn (array $c): bool => $c['server']['db']['use_ed25519'],
            'SECUREPAYLOAD_USE_ED25519_SERVER' => fn (array $c): bool => $c['server']['db']['use_ed25519_server'],
            'SECUREPAYLOAD_HMAC_SECRET_IS_HEX' => fn (array $c): bool => $c['client']['hmac_secret_is_hex'],
        ];
        foreach ($map as $env => $reader) {
            foreach (['false', '0', 'no', 'off'] as $raw) {
                $this->withEnv($env, $raw, function () use ($reader, $env, $raw): void {
                    $this->assertFalse($reader(SecurePayloadFactory::defaultConfig()), "{$env}={$raw}");
                });
            }
            foreach (['true', '1', 'yes', 'on'] as $raw) {
                $this->withEnv($env, $raw, function () use ($reader, $env, $raw): void {
                    $this->assertTrue($reader(SecurePayloadFactory::defaultConfig()), "{$env}={$raw}");
                });
            }
        }
    }

    public function testFactoryStringBoolConfigDoesNotFailOpen(): void
    {
        $secret = str_repeat('e', 32);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $secret, function () use ($secret): void {
            $sign = static function (bool $deriveKeys) use ($secret): array {
                $client = new SecurePayload([
                    'mode' => 'hmac',
                    'version' => '4',
                    'deriveKeys' => $deriveKeys,
                    'clientId' => 'c1',
                    'keyId' => 'k1',
                    'hmacSecretRaw' => $secret,
                ]);

                return $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
            };

            $config = SecurePayloadFactory::defaultConfig();
            $config['mode'] = 'hmac';
            $config['derive_keys'] = true;
            $config['server']['key_provider'] = 'env';

            foreach (['off', 'false', 'no', '0', 'disabled'] as $raw) {
                [$headers, $body] = $sign(true);
                $config['allow_legacy_v4'] = $raw;
                $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertSame(400, $rejected['status'] ?? null, 'allow_legacy_v4=' . $raw);
            }
            foreach (['on', 'true', 'yes', '1'] as $raw) {
                [$headers, $body] = $sign(true);
                $config['allow_legacy_v4'] = $raw;
                $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertTrue($accepted['ok'], 'allow_legacy_v4=' . $raw . ': ' . ($accepted['error'] ?? ''));
            }

            $config['allow_legacy_v4'] = true;
            foreach (['off', 'false'] as $raw) {
                [$headers, $body] = $sign(false);
                $config['derive_keys'] = $raw;
                $result = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertTrue($result['ok'], 'derive_keys=' . $raw . ': ' . ($result['error'] ?? ''));

                [$headers, $body] = $sign(true);
                $mismatch = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertFalse($mismatch['ok'], 'derive_keys=' . $raw . ' harus menolak signature terderivasi');
            }
            [$headers, $body] = $sign(true);
            $config['derive_keys'] = 'true';
            $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
        });
    }

    public function testFactoryDbBoolStringConfigDoesNotFailOpen(): void
    {
        $pdo = new \PDO('sqlite::memory:');
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $pdo->exec('CREATE TABLE secure_keys (client_id TEXT, key_id TEXT, hmac_secret TEXT, aead_key_b64 TEXT, wrapped_b64 TEXT, kek_id TEXT)');
        $secret = str_repeat('e', 32);
        $pdo->prepare('INSERT INTO secure_keys (client_id, key_id, hmac_secret) VALUES (?, ?, ?)')
            ->execute(['c1', 'k1', $secret]);

        $client = new SecurePayload([
            'mode' => 'hmac',
            'deriveKeys' => false,
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => $secret,
        ]);
        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

        $config = SecurePayloadFactory::defaultConfig();
        $config['mode'] = 'hmac';
        $config['server']['key_provider'] = 'db';
        $config['server']['db']['use_key_lifecycle'] = 'off';
        $config['server']['db']['use_ed25519'] = 'false';
        $config['server']['db']['use_ed25519_server'] = 'no';

        $result = SecurePayloadFactory::createServer($config, $pdo)->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertTrue($result['ok'], $result['error'] ?? '');
    }

    public function testFactoryHmacSecretIsHexStringBoolDoesNotFailOpen(): void
    {
        $hex = str_repeat('61', 32);
        $rawBin = (string) hex2bin($hex);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $rawBin, function () use ($hex): void {
            $verify = static function (mixed $isHex) use ($hex): array {
                $client = SecurePayloadFactory::createClient([
                    'mode' => 'hmac',
                    'version' => SecurePayload::DEFAULT_VERSION,
                    'client' => [
                        'client_id' => 'c1',
                        'key_id' => 'k1',
                        'hmac_secret' => $hex,
                        'hmac_secret_is_hex' => $isHex,
                    ],
                ]);
                [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

                $config = SecurePayloadFactory::defaultConfig();
                $config['mode'] = 'hmac';
                $config['server']['key_provider'] = 'env';

                return SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            };

            foreach (['off', 'false', 'no', '0', 'disabled'] as $raw) {
                $res = $verify($raw);
                $this->assertFalse($res['ok'], 'hmac_secret_is_hex=' . $raw . ' tidak boleh hex-decode');
            }
            foreach (['on', 'true', 'yes', '1'] as $raw) {
                $res = $verify($raw);
                $this->assertTrue($res['ok'], 'hmac_secret_is_hex=' . $raw . ': ' . ($res['error'] ?? ''));
            }
        });
    }

    /**
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    private function withEnv(string $name, ?string $value, callable $fn): mixed
    {
        $prev = getenv($name);
        if ($value === null) {
            putenv($name);
        } else {
            putenv($name . '=' . $value);
        }
        try {
            return $fn();
        } finally {
            if ($prev === false) {
                putenv($name);
            } else {
                putenv($name . '=' . $prev);
            }
        }
    }
}
