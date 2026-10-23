<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Security;

use SecurePayload\Internal\SecurePayloadConfig;
use SecurePayload\Protocol\Digest;
use SecurePayload\Server\ReplayGuard;
use SecurePayload\Exceptions\SecurePayloadException;
use PHPUnit\Framework\TestCase;

/**
 * Regression test for SEC-12: probability GC nonce configurable.
 *
 * Observasi dilakukan via efek filesystem: file `sp_*` di temp dir yang
 * mtime-nya lebih tua dari (replayTtl + clockSkew) akan dihapus oleh
 * cleanupNonceFiles(). Dengan gcProbability=1, GC dijamin jalan pada request
 * pertama; dengan gcProbability=0, GC tidak pernah jalan.
 */
final class ReplayGuardGcProbabilityTest extends TestCase
{
    /** @var list<string> file bantu yang harus dibersihkan */
    private array $createdFiles = [];

    protected function tearDown(): void
    {
        foreach ($this->createdFiles as $f) {
            @unlink($f);
        }
        $this->createdFiles = [];
    }

    /**
     * @param array<string,mixed> $extra
     */
    private function buildConfig(array $extra = []): SecurePayloadConfig
    {
        $opts = [
            'mode' => 'hmac',
            'version' => '4',
            'clientId' => 'test-client',
            'keyId' => 'test-key',
            'hmacSecretRaw' => hash('sha256', 'secret'),
            'replayTtl' => 120,
            'clockSkew' => 60,
        ];
        return SecurePayloadConfig::fromOptions(array_merge($opts, $extra));
    }

    /** Buat file "stale" sp_* di temp dir untuk menjadi sasaran GC. */
    private function createStaleNonceFile(): string
    {
        $file = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sp_test_stale_' . uniqid();
        file_put_contents($file, 'stale');
        touch($file, time() - 9999); // jauh melewati replayTtl+clockSkew (180)
        $this->createdFiles[] = $file;
        return $file;
    }

    public function testDefaultGcProbabilityIs500(): void
    {
        $config = $this->buildConfig();
        $this->assertSame(500, $config->getGcProbability());
    }

    public function testGcProbabilityZeroDisablesGc(): void
    {
        $stale = $this->createStaleNonceFile();
        $guard = new ReplayGuard($this->buildConfig(['gcProbability' => 0]));

        for ($i = 0; $i < 3; $i++) {
            $guard->checkReplay('gc-test', 'k' . $i, (string) time(), Digest::genNonceB64());
        }

        $this->assertFileExists($stale, 'GC tidak boleh berjalan ketika gcProbability=0');
    }

    public function testGcProbabilityOneCleansStaleFilesOnFirstRequest(): void
    {
        $stale = $this->createStaleNonceFile();
        $guard = new ReplayGuard($this->buildConfig(['gcProbability' => 1]));

        $guard->checkReplay('gc-test', 'k1', (string) time(), Digest::genNonceB64());

        clearstatcache();
        $this->assertFileDoesNotExist($stale, 'GC dengan gcProbability=1 harus menghapus file stale');
    }

    public function testNegativeGcProbabilityRejected(): void
    {
        $this->expectException(SecurePayloadException::class);
        $this->buildConfig(['gcProbability' => -1]);
    }
}
