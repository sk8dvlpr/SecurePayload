<?php
declare(strict_types=1);

namespace SecurePayload\Slim\Tests;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;
use SecurePayload\Slim\Middleware\VerifySecurePayload;
use SecurePayload\Slim\SecurePayloadFactory;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;

final class SecurePayloadFactoryTest extends TestCase
{
    /** @var array<string, string> */
    private array $savedSecurePayloadEnv = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->savedSecurePayloadEnv = [];
        foreach ((array) getenv() as $name => $value) {
            $name = (string) $name;
            if (!str_starts_with(strtoupper($name), 'SECUREPAYLOAD_')) {
                continue;
            }
            $this->savedSecurePayloadEnv[$name] = (string) $value;
            putenv($name);
        }
    }

    protected function tearDown(): void
    {
        foreach ((array) getenv() as $name => $value) {
            $name = (string) $name;
            if (str_starts_with(strtoupper($name), 'SECUREPAYLOAD_') && !array_key_exists($name, $this->savedSecurePayloadEnv)) {
                putenv($name);
            }
        }
        foreach ($this->savedSecurePayloadEnv as $name => $value) {
            putenv($name . '=' . $value);
        }
        $this->savedSecurePayloadEnv = [];
        parent::tearDown();
    }

    public function testCreateServer(): void
    {
        $config = SecurePayloadFactory::defaultConfig();
        $server = SecurePayloadFactory::createServer($config);
        $this->assertInstanceOf(SecurePayload::class, $server);
    }

    public function testDefaultConfigVersionAndAllowLegacyV4(): void
    {
        $config = SecurePayloadFactory::defaultConfig();
        $this->assertSame(SecurePayload::DEFAULT_VERSION, $config['version']);
        $this->assertSame('5', $config['version']);
        $this->assertFalse($config['allow_legacy_v4']);
    }

    public function testAllowLegacyV4Wiring(): void
    {
        $secret = str_repeat('a', 32);
        $this->withEnv('SECUREPAYLOAD_C1_K1_HMAC_SECRET', $secret, function () use ($secret): void {
            $client = new SecurePayload([
                'mode' => 'hmac',
                'version' => '4',
                'deriveKeys' => true,
                'clientId' => 'c1',
                'keyId' => 'k1',
                'hmacSecretRaw' => $secret,
            ]);
            [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

            $config = SecurePayloadFactory::defaultConfig();
            $config['mode'] = 'hmac';
            $config['derive_keys'] = true;
            $config['server']['key_provider'] = 'env';

            $config['allow_legacy_v4'] = false;
            $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertFalse($rejected['ok']);
            $this->assertSame(400, $rejected['status'] ?? null);

            $config['allow_legacy_v4'] = true;
            $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
        });
    }

    public function testAllowLegacyV4EnvFalseValues(): void
    {
        foreach (['false', '0', 'no', 'off', 'FALSE', ' FALSE '] as $raw) {
            $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($raw): void {
                $config = SecurePayloadFactory::defaultConfig();
                $this->assertFalse($config['allow_legacy_v4'], "nilai env: {$raw}");
            });
        }
        $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', 'garbage', function (): void {
            $this->assertFalse(SecurePayloadFactory::defaultConfig()['allow_legacy_v4']);
        });
    }

    public function testAllowLegacyV4EnvTrueValues(): void
    {
        foreach (['true', '1', 'yes', 'on', 'TRUE', ' On '] as $raw) {
            $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($raw): void {
                $config = SecurePayloadFactory::defaultConfig();
                $this->assertTrue($config['allow_legacy_v4'], "nilai env: {$raw}");
            });
        }
    }

    public function testAllowLegacyV4EnvUnsetDefaultFalse(): void
    {
        $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', null, function (): void {
            $this->assertFalse(SecurePayloadFactory::defaultConfig()['allow_legacy_v4']);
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

    public function testAllowLegacyV4EnvWiringRejectsOrAcceptsV4(): void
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

            $verify = static function () use ($buildConfig, $sign): array {
                [$headers, $body] = $sign();

                return SecurePayloadFactory::createServer($buildConfig())->verify($headers, $body, 'POST', '/v1/pay', []);
            };

            foreach (['false', '0', 'no', 'off'] as $raw) {
                $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($verify, $raw): void {
                    $res = $verify();
                    $this->assertFalse($res['ok'], "env={$raw}");
                    $this->assertSame(400, $res['status'] ?? null, "env={$raw}");
                });
            }

            foreach (['true', '1', 'yes', 'on'] as $raw) {
                $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($verify, $raw): void {
                    $res = $verify();
                    $this->assertTrue($res['ok'], "env={$raw}: " . ($res['error'] ?? ''));
                });
            }

            $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', null, function () use ($verify): void {
                $res = $verify();
                $this->assertFalse($res['ok']);
                $this->assertSame(400, $res['status'] ?? null);
            });
        });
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

                $config = SecurePayloadFactory::defaultConfig();
                $config['mode'] = 'hmac';
                $config['server']['key_provider'] = 'env';

                return SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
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

    public function testMiddlewareRejectsUnsignedRequest(): void
    {
        $server = SecurePayloadFactory::createServer(SecurePayloadFactory::defaultConfig());
        $middleware = new VerifySecurePayload($server, new ResponseFactory());
        $request = (new ServerRequestFactory())->createServerRequest('POST', 'https://example.test/v1/pay');
        $request->getBody()->write('{}');

        $response = $middleware->process($request, new class implements \Psr\Http\Server\RequestHandlerInterface {
            public function handle(\Psr\Http\Message\ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return (new ResponseFactory())->createResponse(200);
            }
        });

        $this->assertGreaterThanOrEqual(400, $response->getStatusCode());
    }
}
