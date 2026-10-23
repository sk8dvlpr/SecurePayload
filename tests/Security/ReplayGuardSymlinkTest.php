<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Security;

use SecurePayload\Internal\SecurePayloadConfig;
use SecurePayload\Server\ReplayGuard;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\Protocol\Digest;
use PHPUnit\Framework\TestCase;

/**
 * Regression test for SEC-09: ReplayGuard symlink rejection in file fallback.
 *
 * Test that checkReplay() throws SecurePayloadException(SERVER_ERROR)
 * when the nonce file is a symlink in the shared temp directory.
 */
final class ReplayGuardSymlinkTest extends TestCase
{
    /** @var string */
    private static string $TEMP_DIR;

    /** Set up once per test class. */
    public static function setUpBeforeClass(): void
    {
        self::$TEMP_DIR = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sp_test_symlink_';
        @mkdir(self::$TEMP_DIR, 0700, true);
    }

    /** Tear down once per test class. */
    public static function tearDownAfterClass(): void
    {
        @array_map('unlink', glob(self::$TEMP_DIR . 'sp_*'));
        @rmdir(self::$TEMP_DIR);
    }

    /**
     * Helper: build minimal ReplayGuard config.
     *
     * @return \SecurePayload\Internal\SecurePayloadConfig
     */
    private function buildConfig(): SecurePayloadConfig
    {
        $replayTtl = 120;
        $clockSkew = 60;
        $clock = function(): int { return time(); };
        $nonceGen = function(): string { return Digest::genNonceB64(); };

        $opts = [
            'mode' => 'hmac',
            'version' => '4',
            'clientId' => 'test-client',
            'keyId' => 'test-key',
            'hmacSecretRaw' => hash('sha256', 'secret'),
            'clock' => $clock,
            'nonceGenerator' => $nonceGen,
            'replayTtl' => $replayTtl,
            'clockSkew' => $clockSkew,
        ];

        return SecurePayloadConfig::fromOptions($opts);
    }

    /**
     * Test: symlink in temp dir triggers SERVER_ERROR.
     *
     * Pre-condition: a file exists at the cacheKey path.
     * Action: symlink() the cacheKey path to an unrelated file.
     * Expect: SecurePayloadException with code SERVER_ERROR.
     */
    public function testSymlinkRejection(): void
    {
        $config = $this->buildConfig();
        $guard = new ReplayGuard($config);

        $cid = 'test-client';
        $kid = 'test-key';
        $tsStr = '1730000000';
        $nonceB64 = Digest::genNonceB64();

        // Compute cacheKey exactly as ReplayGuard does
        $cacheKey = 'sp_' . substr(hash('sha256', "$cid|$kid|$nonceB64"), 0, 48);
        $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . $cacheKey;

        // Pre-create a file at the path (so file_exists is true)
        file_put_contents($f, 'existing nonce data');

        // Now symlink the cacheKey path to a different file in the same temp dir
        $target = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sp_symlink_target_' . uniqid();
        file_put_contents($target, 'different nonce data');

        $linkCreated = @symlink($target, $f);
        if (!$linkCreated) {
            // Windows may not support symlinks without admin privileges
            $this->markTestSkipped('symlink() not supported on this system (requires admin privileges)');
        }

        try {
            $guard->checkReplay($cid, $kid, $tsStr, $nonceB64);
            $this->fail('Expected SecurePayloadException(SERVER_ERROR) but no exception was thrown');
        } catch (SecurePayloadException $e) {
            // Clean up
            @unlink($f);
            @unlink($target);

            $this->assertEquals(SecurePayloadException::SERVER_ERROR, $e->getCode());
            $this->assertStringContainsString('symlink', $e->getMessage());
        }
    }

    /**
     * Test: pre-existing symlink (file at path is already a symlink before checkReplay).
     *
     * Pre-condition: symlink() already created before checkReplay.
     * Expect: SecurePayloadException(SERVER_ERROR) with symlink message.
     */
    public function testPreexistingSymlink(): void
    {
        $config = $this->buildConfig();
        $guard = new ReplayGuard($config);

        $cid = 'test-client';
        $kid = 'test-key';
        $tsStr = '1730000000';
        $nonceB64 = Digest::genNonceB64();

        $cacheKey = 'sp_' . substr(hash('sha256', "$cid|$kid|$nonceB64"), 0, 48);
        $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . $cacheKey;
        $target = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sp_target_' . uniqid();
        file_put_contents($target, 'target data');

        // Buat symlink sebelum test
        $linkCreated = @symlink($target, $f);
        if (!$linkCreated) {
            $this->markTestSkipped('symlink() not supported on this system (requires admin privileges)');
        }

        try {
            $guard->checkReplay($cid, $kid, $tsStr, $nonceB64);
            $this->fail('Expected SecurePayloadException(SERVER_ERROR) but no exception was thrown');
        } catch (SecurePayloadException $e) {
            // Clean up
            @unlink($f);
            @unlink($target);

            $this->assertEquals(SecurePayloadException::SERVER_ERROR, $e->getCode());
            $this->assertStringContainsString('symlink', $e->getMessage());
        }
    }
}