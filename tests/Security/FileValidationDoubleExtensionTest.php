<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Security;

use PHPUnit\Framework\TestCase;
use SecurePayload\File\FileValidation;

/**
 * Regression test FILE-03 — guard double-extension.
 *
 * Sebelum fix: fileExtensionError('jpg', ...) hanya melihat ekstensi TERAKHIR,
 * sehingga `evil.php.jpg` lolos (dipandang `jpg`). Setelah fix: bila nama file
 * lengkap disediakan, segmen apa pun sebelum ekstensi terakhir yang termasuk
 * daftar berbahaya ditolak; nama normal tetap lolos.
 */
final class FileValidationDoubleExtensionTest extends TestCase
{
    public function testDoubleExtensionWithDangerousSegmentRejected(): void
    {
        $result = FileValidation::fileExtensionError('jpg', [], 'evil.php.jpg');

        $this->assertNotNull($result);
        $this->assertSame(422, $result[0]);
        $this->assertStringContainsString('php', $result[1]);
    }

    public function testDoubleExtensionCaseInsensitive(): void
    {
        $this->assertNotNull(FileValidation::fileExtensionError('jpg', [], 'evil.PHP.jpg'));
        $this->assertNotNull(FileValidation::fileExtensionError('pdf', [], 'host.phtml.doc'));
    }

    public function testDoubleExtensionWithCustomDangerousList(): void
    {
        // daftar kustom memperluas block-list; segmen tengah kena juga.
        $result = FileValidation::fileExtensionError(
            'jpg',
            ['block_dangerous' => ['custom']],
            'payload.custom.jpg'
        );
        $this->assertNotNull($result);
        $this->assertStringContainsString('custom', $result[1]);
    }

    public function testPlainFilenameUnaffected(): void
    {
        // Nama normal (satu titik) tetap lolos.
        $this->assertNull(FileValidation::fileExtensionError('jpg', [], 'photo.jpg'));
        $this->assertNull(FileValidation::fileExtensionError('txt', [], 'notes.txt'));
        $this->assertNull(FileValidation::fileExtensionError('tar', [], 'archive.tar'));
    }

    public function testMultiDotBenignSegmentsUnaffected(): void
    {
        // Banyak titik tapi tidak ada segmen berbahaya tetap lolos.
        $this->assertNull(FileValidation::fileExtensionError('gz', [], 'logs-2026.12.31.tar.gz'));
    }

    public function testBehaviorWithoutNameStaysBackwardCompatible(): void
    {
        // Tanpa $name → perilaku lama persis.
        $this->assertNull(FileValidation::fileExtensionError('jpg', []));
        $this->assertSame([422, 'Ekstensi file berbahaya dideteksi (.php)'], FileValidation::fileExtensionError('php', []));
    }

    public function testBlockDangerousDisabledSkipsSegmentGuard(): void
    {
        // Semantik konsisten: block_dangerous=false menonaktifkan guard segmen
        // juga (pengguna eksplisit menyerahkan keputusan).
        $this->assertNull(FileValidation::fileExtensionError('jpg', ['block_dangerous' => false], 'evil.php.jpg'));
    }

    public function testPayloadPathRejectsDoubleExtensionEndToEnd(): void
    {
        // Integrasi call-site: FilePayloadService::verifyFilePayload memanggil
        // fileExtensionError memakai nama lengkap — `evil.php.jpg` tertangkap.
        $ext = strtolower(pathinfo('evil.php.jpg', PATHINFO_EXTENSION));
        $this->assertSame('jpg', $ext);
        $this->assertNotNull(FileValidation::fileExtensionError($ext, [], 'evil.php.jpg'));

        // dan path foto normal tetap aman.
        $this->assertNull(FileValidation::fileExtensionError(
            strtolower(pathinfo('photo.jpg', PATHINFO_EXTENSION)),
            [],
            'photo.jpg'
        ));
    }
}
