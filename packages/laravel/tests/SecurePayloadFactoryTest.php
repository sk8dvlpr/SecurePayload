<?php
declare(strict_types=1);

namespace SecurePayload\Laravel\Tests;

use Orchestra\Testbench\TestCase;
use SecurePayload\Laravel\SecurePayloadFactory;
use SecurePayload\Laravel\SecurePayloadServiceProvider;
use SecurePayload\SecurePayload;

final class SecurePayloadFactoryTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [SecurePayloadServiceProvider::class];
    }

    public function testConfigMerged(): void
    {
        $this->assertSame(SecurePayload::DEFAULT_VERSION, config('securepayload.version'));
        $this->assertFalse((bool) config('securepayload.allow_legacy_v4'));
    }

    public function testFactoryAllowLegacyV4Wiring(): void
    {
        $secret = str_repeat('e', 32);
        putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET=' . $secret);
        try {
            $config = config('securepayload');
            $config['mode'] = 'hmac';
            $config['derive_keys'] = true;
            $config['server']['key_provider'] = 'env';

            $client = new SecurePayload([
                'mode' => 'hmac',
                'version' => '4',
                'deriveKeys' => true,
                'clientId' => 'c1',
                'keyId' => 'k1',
                'hmacSecretRaw' => $secret,
            ]);
            [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

            $config['allow_legacy_v4'] = false;
            $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertFalse($rejected['ok']);
            $this->assertSame(400, $rejected['status'] ?? null);

            $config['allow_legacy_v4'] = true;
            $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', '/v1/pay', []);
            $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
        } finally {
            putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET');
        }
    }

    public function testCreateClientWithHmac(): void
    {
        $config = config('securepayload');
        $config['client']['client_id'] = 'client-a';
        $config['client']['key_id'] = 'key-v1';
        $config['client']['hmac_secret'] = str_repeat('b', 32);

        $client = SecurePayloadFactory::createClient($config);
        $this->assertInstanceOf(SecurePayload::class, $client);
    }

    public function testCreateServerWithEnvProvider(): void
    {
        $config = config('securepayload');
        $config['server']['key_provider'] = 'env';

        $server = SecurePayloadFactory::createServer($config);
        $this->assertInstanceOf(SecurePayload::class, $server);
    }

    public function testNormalizeHeaders(): void
    {
        $out = SecurePayloadFactory::normalizeHeaders(['X-Nonce' => ['abc']]);
        $this->assertSame(['X-NONCE' => 'abc'], $out);
    }

    public function testConfigBoolEnvParsingFailClosed(): void
    {
        $configPath = __DIR__ . '/../config/securepayload.php';

        $cases = [
            ['1', true],
            ['true', true],
            ['yes', true],
            ['on', true],
            ['0', false],
            ['false', false],
            ['no', false],
            ['off', false],
            ['disabled', false],
            ['garbage', false],
        ];

        foreach ($cases as [$raw, $expected]) {
            $this->withEnv('SECUREPAYLOAD_ALLOW_LEGACY_V4', $raw, function () use ($configPath, $raw, $expected): void {
                $cfg = require $configPath;
                $this->assertSame($expected, $cfg['allow_legacy_v4'], 'allow_legacy_v4 env=' . $raw);
            });
        }

        $boolKeys = [
            'SECUREPAYLOAD_ALLOW_LEGACY_V4' => 'allow_legacy_v4',
            'SECUREPAYLOAD_DERIVE_KEYS' => 'derive_keys',
            'SECUREPAYLOAD_USE_KEY_LIFECYCLE' => ['server', 'db', 'use_key_lifecycle'],
            'SECUREPAYLOAD_USE_ED25519' => ['server', 'db', 'use_ed25519'],
            'SECUREPAYLOAD_USE_ED25519_SERVER' => ['server', 'db', 'use_ed25519_server'],
            'SECUREPAYLOAD_HMAC_SECRET_IS_HEX' => ['client', 'hmac_secret_is_hex'],
        ];
        foreach ($boolKeys as $envKey => $path) {
            foreach (['off', 'disabled'] as $raw) {
                $this->withEnv($envKey, $raw, function () use ($configPath, $path, $envKey, $raw): void {
                    $cfg = require $configPath;
                    $segments = is_array($path) ? $path : [$path];
                    $value = $cfg;
                    foreach ($segments as $segment) {
                        $value = $value[$segment];
                    }
                    $this->assertFalse($value, $envKey . '=' . $raw);
                });
            }
        }
    }

    public function testFactoryStringBoolConfigDoesNotFailOpen(): void
    {
        $secret = str_repeat('e', 32);
        putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET=' . $secret);
        try {
            $this->runFactoryStringBoolConfigDoesNotFailOpen($secret);
        } finally {
            putenv('SECUREPAYLOAD_C1_K1_HMAC_SECRET');
        }
    }

    private function runFactoryStringBoolConfigDoesNotFailOpen(string $secret): void
    {
        $config = config('securepayload');
        $config['mode'] = 'hmac';
        $config['derive_keys'] = true;
        $config['server']['key_provider'] = 'env';

        $counter = 0;
        $sign = function (bool $deriveKeys) use ($secret, &$counter): array {
            $counter++;
            $path = '/v1/pay' . $counter;
            $client = new SecurePayload([
                'mode' => 'hmac',
                'version' => '4',
                'deriveKeys' => $deriveKeys,
                'clientId' => 'c1',
                'keyId' => 'k1',
                'hmacSecretRaw' => $secret,
            ]);
            [$headers, $body] = $client->buildHeadersAndBody('https://api.test' . $path, 'POST', ['x' => 1]);

            return [$headers, $body, $path];
        };

        foreach (['off', 'false', 'no', '0', 'disabled'] as $raw) {
            [$headers, $body, $path] = $sign(true);
            $config['allow_legacy_v4'] = $raw;
            $rejected = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', $path, []);
            $this->assertSame(400, $rejected['status'] ?? null, 'allow_legacy_v4=' . $raw);
        }
        foreach (['on', 'true', 'yes', '1'] as $raw) {
            [$headers, $body, $path] = $sign(true);
            $config['allow_legacy_v4'] = $raw;
            $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', $path, []);
            $this->assertTrue($accepted['ok'], 'allow_legacy_v4=' . $raw . ': ' . ($accepted['error'] ?? ''));
        }

        // derive_keys string "false"/"off" tidak boleh fail-open menjadi true.
        $config['allow_legacy_v4'] = true;
        foreach (['off', 'false'] as $raw) {
            [$headers, $body, $path] = $sign(false);
            $config['derive_keys'] = $raw;
            $result = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', $path, []);
            $this->assertTrue($result['ok'], 'derive_keys=' . $raw . ': ' . ($result['error'] ?? ''));

            [$headers, $body, $path] = $sign(true);
            $mismatch = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', $path, []);
            $this->assertFalse($mismatch['ok'], 'derive_keys=' . $raw . ' harus menolak signature terderivasi');
        }
        [$headers, $body, $path] = $sign(true);
        $config['derive_keys'] = 'true';
        $accepted = SecurePayloadFactory::createServer($config)->verify($headers, $body, 'POST', $path, []);
        $this->assertTrue($accepted['ok'], $accepted['error'] ?? '');
    }

    public function testFactoryDbBoolStringConfigDoesNotFailOpen(): void
    {
        $pdo = new \PDO('sqlite::memory:');
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $pdo->exec('CREATE TABLE secure_keys (client_id TEXT, key_id TEXT, hmac_secret TEXT, aead_key_b64 TEXT, wrapped_b64 TEXT, kek_id TEXT)');
        $secret = str_repeat('e', 32);
        $stmt = $pdo->prepare('INSERT INTO secure_keys (client_id, key_id, hmac_secret) VALUES (?, ?, ?)');
        $stmt->execute(['c1', 'k1', $secret]);

        $client = new SecurePayload([
            'mode' => 'hmac',
            'deriveKeys' => false,
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => $secret,
        ]);
        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/pay', 'POST', ['x' => 1]);

        $config = config('securepayload');
        $config['mode'] = 'hmac';
        $config['server']['key_provider'] = 'db';
        $config['server']['db']['use_key_lifecycle'] = 'off';
        $config['server']['db']['use_ed25519'] = 'false';
        $config['server']['db']['use_ed25519_server'] = 'no';

        $result = SecurePayloadFactory::createServer($config, $pdo)->verify($headers, $body, 'POST', '/v1/pay', []);
        $this->assertTrue($result['ok'], $result['error'] ?? '');
    }

    private function withEnv(string $key, string $value, callable $fn): void
    {
        $hadEnv = array_key_exists($key, $_ENV);
        $oldEnv = $_ENV[$key] ?? null;
        $hadServer = array_key_exists($key, $_SERVER);
        $oldServer = $_SERVER[$key] ?? null;
        $oldPutenv = getenv($key);

        $_ENV[$key] = $value;
        $_SERVER[$key] = $value;
        putenv($key . '=' . $value);
        try {
            $fn();
        } finally {
            if ($hadEnv) {
                $_ENV[$key] = $oldEnv;
            } else {
                unset($_ENV[$key]);
            }
            if ($hadServer) {
                $_SERVER[$key] = $oldServer;
            } else {
                unset($_SERVER[$key]);
            }
            if ($oldPutenv === false) {
                putenv($key);
            } else {
                putenv($key . '=' . $oldPutenv);
            }
        }
    }
}
