<?php
declare(strict_types=1);

namespace SecurePayload\Symfony\Tests;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;
use SecurePayload\Symfony\DependencyInjection\Configuration;
use SecurePayload\Symfony\SecurePayloadFactory;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Yaml\Yaml;

final class SecurePayloadFactoryTest extends TestCase
{
    public function testDefaultConfiguration(): void
    {
        $processor = new Processor();
        $config = $processor->processConfiguration(new Configuration(), [[]]);

        $this->assertSame('both', $config['mode']);
        $this->assertSame('5', $config['version']);
        $this->assertSame(SecurePayload::DEFAULT_VERSION, $config['version']);
        $this->assertFalse($config['allow_legacy_v4']);

        $yaml = Yaml::parseFile(__DIR__ . '/../config/securepayload.yaml');
        $this->assertFalse($yaml['securepayload']['allow_legacy_v4']);
        $this->assertStringContainsString('default:5:', $yaml['securepayload']['version']);
    }

    public function testAllowLegacyV4TrueConfigurationValid(): void
    {
        $processor = new Processor();
        $config = $processor->processConfiguration(new Configuration(), [['allow_legacy_v4' => true]]);
        $this->assertTrue($config['allow_legacy_v4']);
    }

    public function testFactoryAllowLegacyV4Wiring(): void
    {
        $secret = str_repeat('f', 32);
        putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET=' . $secret);
        try {
            $client = new SecurePayload([
                'mode' => 'hmac',
                'version' => '4',
                'deriveKeys' => true,
                'clientId' => 'c1',
                'keyId' => 'k1',
                'hmacSecretRaw' => $secret,
            ]);
            [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

            $base = [
                'mode' => 'hmac',
                'version' => SecurePayload::DEFAULT_VERSION,
                'derive_keys' => true,
                'sign_alg' => 'hmac',
                'server' => ['key_provider' => 'env'],
            ];

            $rejected = SecurePayloadFactory::createServer($base + ['allow_legacy_v4' => false])
                ->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertFalse($rejected['ok']);
            $this->assertSame(400, $rejected['status'] ?? null);

            $accepted = SecurePayloadFactory::createServer($base + ['allow_legacy_v4' => true])
                ->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
        } finally {
            putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET');
        }
    }

    public function testCreateClient(): void
    {
        $config = [
            'mode' => 'hmac',
            'version' => SecurePayload::DEFAULT_VERSION,
            'sign_alg' => 'hmac',
            'client' => [
                'client_id' => 'c1',
                'key_id' => 'k1',
                'hmac_secret' => str_repeat('c', 32),
            ],
        ];

        $client = SecurePayloadFactory::createClient($config);
        $this->assertInstanceOf(SecurePayload::class, $client);
    }

    public function testFactoryStringBoolConfigDoesNotFailOpen(): void
    {
        $secret = str_repeat('e', 32);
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
                [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

                return [$headers, $body];
            };

            $config = [
                'mode' => 'hmac',
                'version' => SecurePayload::DEFAULT_VERSION,
                'derive_keys' => true,
                'sign_alg' => 'hmac',
                'server' => ['key_provider' => 'env'],
            ];

            foreach (['off', 'false', 'no', '0', 'disabled'] as $raw) {
                [$headers, $body] = $sign();
                $config['allow_legacy_v4'] = $raw;
                $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertSame(400, $rejected['status'] ?? null, 'allow_legacy_v4=' . $raw);
            }
            foreach (['on', 'true', 'yes', '1'] as $raw) {
                [$headers, $body] = $sign();
                $config['allow_legacy_v4'] = $raw;
                $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertTrue($accepted['ok'], 'allow_legacy_v4=' . $raw . ': ' . ($accepted['error'] ?? ''));
            }

            $config['allow_legacy_v4'] = true;
            foreach (['off', 'false'] as $raw) {
                $client = new SecurePayload([
                    'mode' => 'hmac',
                    'version' => '4',
                    'deriveKeys' => false,
                    'clientId' => 'c1',
                    'keyId' => 'k1',
                    'hmacSecretRaw' => $secret,
                ]);
                [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
                $config['derive_keys'] = $raw;
                $result = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertTrue($result['ok'], 'derive_keys=' . $raw . ': ' . ($result['error'] ?? ''));

                $client = new SecurePayload([
                    'mode' => 'hmac',
                    'version' => '4',
                    'deriveKeys' => true,
                    'clientId' => 'c1',
                    'keyId' => 'k1',
                    'hmacSecretRaw' => $secret,
                ]);
                [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);
                $mismatch = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
                $this->assertFalse($mismatch['ok'], 'derive_keys=' . $raw . ' harus menolak signature terderivasi');
            }
            $client = new SecurePayload([
                'mode' => 'hmac',
                'version' => '4',
                'deriveKeys' => true,
                'clientId' => 'c1',
                'keyId' => 'k1',
                'hmacSecretRaw' => $secret,
            ]);
            [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 101]);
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

        $config = [
            'mode' => 'hmac',
            'version' => SecurePayload::DEFAULT_VERSION,
            'server' => [
                'key_provider' => 'db',
                'db' => [
                    'use_key_lifecycle' => 'off',
                    'use_ed25519' => 'false',
                    'use_ed25519_server' => 'no',
                ],
            ],
        ];
        $result = SecurePayloadFactory::createServer($config, $pdo)->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertTrue($result['ok'], $result['error'] ?? '');
    }

    public function testFactoryHmacSecretIsHexStringBoolDoesNotFailOpen(): void
    {
        $hex = str_repeat('ab', 32);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $hex, function () use ($hex): void {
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

                return SecurePayloadFactory::createServer([
                    'mode' => 'hmac',
                    'version' => SecurePayload::DEFAULT_VERSION,
                    'sign_alg' => 'hmac',
                    'server' => ['key_provider' => 'env'],
                ])->verify($headers, $body, 'POST', '/v1/pay', []);
            };

            foreach (['off', 'false', 'no', '0', 'disabled'] as $raw) {
                $res = $verify($raw);
                $this->assertTrue($res['ok'], 'hmac_secret_is_hex=' . $raw . ': ' . ($res['error'] ?? ''));
            }
            foreach (['on', 'true', 'yes', '1'] as $raw) {
                $res = $verify($raw);
                $this->assertFalse($res['ok'], 'hmac_secret_is_hex=' . $raw . ' harus hex-decode');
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

    public function testCreateServerEnvProvider(): void
    {
        $config = [
            'mode' => 'both',
            'version' => SecurePayload::DEFAULT_VERSION,
            'server' => ['key_provider' => 'env'],
        ];

        $server = SecurePayloadFactory::createServer($config);
        $this->assertInstanceOf(SecurePayload::class, $server);
    }
}
