<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Security;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;

/**
 * Race-process anti-replay: beberapa proses PHP paralel memverifikasi request
 * dengan nonce sama ke replay store file-based yang sama. Tepat satu harus
 * lolos; sisanya ditolak sebagai replay.
 */
final class ReplayRaceProcessTest extends TestCase
{
    private const HMAC_SECRET = '0123456789abcdef0123456789abcdef';
    private const CLIENTS = 4;

    private string $dir;
    private ?string $nonceCacheKey = null;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sp-race-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700, true);
    }

    protected function tearDown(): void
    {
        if ($this->nonceCacheKey !== null) {
            $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . $this->nonceCacheKey;
            if (is_file($f)) {
                @unlink($f);
            }
        }
        foreach (glob($this->dir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->dir);
    }

    public function testConcurrentVerifySameNonceOnlyOneWins(): void
    {
        $aead = base64_encode(random_bytes(32));
        $client = new SecurePayload([
            'mode' => 'both',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_SECRET,
            'aeadKeyB64' => $aead,
        ]);
        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/race', 'POST', ['n' => 1]);

        $nonce = $headers[SecurePayload::HX_NONCE] ?? '';
        $this->assertNotSame('', $nonce);
        $this->nonceCacheKey = 'sp_' . substr(hash('sha256', "c1|k1|$nonce"), 0, 48);

        $reqFile = $this->dir . DIRECTORY_SEPARATOR . 'request.json';
        file_put_contents($reqFile, json_encode([
            'headers' => $headers,
            'body' => $body,
            'aead' => $aead,
        ], JSON_UNESCAPED_SLASHES));
        $goFile = $this->dir . DIRECTORY_SEPARATOR . 'go.flag';
        $worker = $this->dir . DIRECTORY_SEPARATOR . 'worker.php';
        $autoload = realpath(__DIR__ . '/../../vendor/autoload.php');
        $this->assertNotFalse($autoload);

        file_put_contents($worker, $this->workerSource((string) $autoload));

        $procs = [];
        $pipes = [];
        for ($i = 0; $i < self::CLIENTS; $i++) {
            $p = [];
            $proc = proc_open(
                [PHP_BINARY, $worker, $reqFile, $goFile],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $p,
                $this->dir
            );
            $this->assertIsResource($proc);
            fclose($p[0]);
            $procs[$i] = $proc;
            $pipes[$i] = $p;
        }

        // Lepas semua worker hampir bersamaan (barrier file).
        usleep(200000);
        file_put_contents($goFile, '1');

        $okCount = 0;
        $outputs = [];
        foreach ($procs as $i => $proc) {
            $stdout = trim((string) stream_get_contents($pipes[$i][1]));
            $stderr = trim((string) stream_get_contents($pipes[$i][2]));
            fclose($pipes[$i][1]);
            fclose($pipes[$i][2]);
            $code = proc_close($proc);
            $outputs[$i] = [$stdout, $stderr, $code];
            if ($stdout === 'OK') {
                $okCount++;
            }
        }

        $this->assertSame(1, $okCount, 'Hasil worker tidak unik: ' . json_encode($outputs));
    }

    private function workerSource(string $autoload): string
    {
        $template = <<<'PHP'
<?php
declare(strict_types=1);
require %s;

$reqFile = $argv[1];
$goFile = $argv[2];
for ($i = 0; $i < 10000 && !file_exists($goFile); $i++) {
    usleep(1000);
}
$req = json_decode((string) file_get_contents($reqFile), true);
$server = new \SecurePayload\SecurePayload([
    'mode' => 'both',
    'keyLoader' => static fn (string $cid, string $kid): array => [
        'hmacSecret' => %s,
        'aeadKeyB64' => $req['aead'],
    ],
]);
$res = $server->verify($req['headers'], $req['body'], 'POST', '/v1/race', []);
echo ($res['ok'] ?? false) ? 'OK' : 'FAIL';
PHP;
        return sprintf(
            $template,
            var_export($autoload, true),
            var_export(self::HMAC_SECRET, true)
        );
    }
}
