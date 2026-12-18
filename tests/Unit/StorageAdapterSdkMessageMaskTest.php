<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use SecurePayload\Exceptions\SecurePayloadException;
use SecurePayload\Storage\Adapter\GcsStorageAdapter;
use SecurePayload\Storage\Adapter\S3StorageAdapter;

/**
 * Regression test FILE-02 — masking pesan SDK pada adapter storage.
 *
 * Sebelum fix: SecurePayloadException::getMessage() menyematkan
 * $e->getMessage() SDK mentah (bisa membocorkan bucket/endpoint/URL).
 * Setelah fix: pesan top-level generik; detail SDK hanya di context
 * ('sdkMessage'/'sdkException') dan chain $previous tetap utuh.
 */
final class StorageAdapterSdkMessageMaskTest extends TestCase
{
    private const KEY = '0123456789abcdef0123456789abcdef';

    public function testS3MessageMasksSdkDetailButContextAndPreviousCarryIt(): void
    {
        $leak = 'boom: endpoint http://s3.internal-pool.zone:9000/bkt sdk/detail=SECRET-SDK-CANARY';
        $fake = new class ($leak) {
            private string $leak;

            public function __construct(string $leak)
            {
                $this->leak = $leak;
            }

            public function putObject(array $args): void
            {
                unset($args);
                throw new RuntimeException($this->leak, 42);
            }

            public function getObject(array $args): array
            {
                unset($args);
                throw new RuntimeException($this->leak);
            }

            public function headObject(array $args): array
            {
                unset($args);
                throw new RuntimeException($this->leak);
            }

            public function deleteObject(array $args): void
            {
                unset($args);
                throw new RuntimeException($this->leak);
            }
        };
        $adapter = new S3StorageAdapter($fake, ['bucket' => 'bkt']);

        foreach (['put', 'get', 'delete', 'exists'] as $op) {
            try {
                $adapter->{$op}(self::KEY, 'blob');
                self::fail("Operasi $op harus melempar SecurePayloadException.");
            } catch (SecurePayloadException $e) {
                // Pesan top-level tidak boleh memuat detail SDK/endpoint.
                self::assertStringNotContainsString('SECRET-SDK-CANARY', $e->getMessage(), "op $op");
                self::assertStringNotContainsString('s3.internal-pool.zone', $e->getMessage(), "op $op");
                self::assertStringNotContainsString('http://', $e->getMessage(), "op $op");
                // Namun context memuat detail, dan chain previous tetap utuh.
                self::assertSame($leak, $e->getContext()['sdkMessage'] ?? null, "op $op");
                self::assertSame(RuntimeException::class, $e->getContext()['sdkException'] ?? null, "op $op");
                self::assertInstanceOf(RuntimeException::class, $e->getPrevious(), "op $op");
                self::assertSame($leak, $e->getPrevious()->getMessage(), "op $op");
            }
        }
    }

    public function testGcsMessageMasksSdkDetailButContextAndPreviousCarryIt(): void
    {
        $leak = 'sinkron error http://storage.googleapis.com/download/bkt/obj SECRET-GCS-CANARY';
        $fake = new class ($leak) {
            private string $leak;

            public function __construct(string $leak)
            {
                $this->leak = $leak;
            }

            public function upload($data, array $options = []): void
            {
                unset($data, $options);
                throw new RuntimeException($this->leak);
            }

            public function object(string $name): object
            {
                unset($name);
                return new class ($this->leak) {
                    public function __construct(private readonly string $leak)
                    {
                    }

                    public function downloadAsString(): string
                    {
                        throw new RuntimeException($this->leak);
                    }

                    public function delete(): void
                    {
                        throw new RuntimeException($this->leak);
                    }

                    public function exists(): bool
                    {
                        throw new RuntimeException($this->leak);
                    }
                };
            }
        };
        $adapter = new GcsStorageAdapter($fake);

        foreach (['put', 'get', 'delete', 'exists'] as $op) {
            try {
                $adapter->{$op}(self::KEY, 'blob');
                self::fail("Operasi $op harus melempar SecurePayloadException.");
            } catch (SecurePayloadException $e) {
                self::assertStringNotContainsString('SECRET-GCS-CANARY', $e->getMessage(), "op $op");
                self::assertStringNotContainsString('http://', $e->getMessage(), "op $op");
                // Pesan top-level tetap menjelaskan operasi.
                self::assertStringContainsString('GcsStorageAdapter:', $e->getMessage(), "op $op");
            }
        }

        // Context + previous pada satu operasi (put).
        try {
            $adapter->put(self::KEY, 'blob');
            self::fail('put harus melempar.');
        } catch (SecurePayloadException $e) {
            self::assertSame($leak, $e->getContext()['sdkMessage'] ?? null);
            self::assertInstanceOf(RuntimeException::class, $e->getPrevious());
            self::assertSame($leak, $e->getPrevious()->getMessage());
        }
    }
}
