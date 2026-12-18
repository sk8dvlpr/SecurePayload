<?php

declare(strict_types=1);

/**
 * Lint semua file PHP di src/ menggunakan `php -l` per file.
 *
 * Portable lintas OS (Windows/Linux/macOS): tidak bergantung pada `find`/`xargs`.
 * Dipakai oleh `composer lint` / `composer cs-check` dan bisa dipanggil langsung:
 *   php tools/lint.php
 *
 * Exit code 0 bila semua file lolos, 1 bila ada yang gagal.
 */

$root = dirname(__DIR__);
$targets = [$root . DIRECTORY_SEPARATOR . 'src'];

$failures = 0;
$checked = 0;

foreach ($targets as $dir) {
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
    );

    foreach ($iterator as $file) {
        if (!$file->isFile() || strtolower($file->getExtension()) !== 'php') {
            continue;
        }

        ++$checked;

        $command = escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file->getPathname());
        exec($command . ' 2>&1', $output, $exitCode);

        if ($exitCode !== 0) {
            ++$failures;
            fwrite(STDERR, implode(PHP_EOL, $output) . PHP_EOL);
        }

        $output = [];
    }
}

fwrite(STDOUT, sprintf("Lint: %d file diperiksa, %d gagal.\n", $checked, $failures));

exit($failures === 0 ? 0 : 1);
