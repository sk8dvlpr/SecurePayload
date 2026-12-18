<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Integration;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;

/**
 * Integrasi round-trip kompresi payload.
 *
 * Mencakup:
 *  - client `compress:true` mode hmac|aead|both → server verifyOrThrow()['json'] benar,
 *  - header X-Payload-Encoding eksplisit ('gzip'/'br', atau 'identity' untuk body kecil),
 *  - REGRESI: client compress:false kompatibel dua arah dengan server tanpa fitur ini
 *    (wire tidak berubah, header encoding TIDAK dikirim),
 *  - header X-Payload-Encoding terautentikasi otomatis pada v5 (AAD AEAD / pesan
 *    tanda tangan): tamper, penghapusan, atau injeksi header → ok:false status 401.
 */
final class CompressedRoundTripTest extends TestCase
{
    private const HMAC_32 = 'test-hmac-secret-must-be-32bytes!!';

    private function aeadKeyB64(): string
    {
        return base64_encode(str_repeat("\x33", 32));
    }

    private function client(string $mode, bool $compress): SecurePayload
    {
        return new SecurePayload([
            'mode' => $mode,
            'compress' => $compress,
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_32,
            'aeadKeyB64' => $this->aeadKeyB64(),
        ]);
    }

    /** Server dengan opsi dekompresi saja - tanpa opsi client lain. */
    private function server(string $mode): SecurePayload
    {
        return new SecurePayload([
            'mode' => $mode,
            'keyLoader' => fn($c, $k) => ['hmacSecret' => self::HMAC_32, 'aeadKeyB64' => $this->aeadKeyB64()],
        ]);
    }

    private function skipIfNoSodium(string $mode): void
    {
        if (($mode === 'aead' || $mode === 'both') && !extension_loaded('sodium')) {
            $this->markTestSkipped('ext-sodium tidak tersedia');
        }
    }

    /** @return array<string,array{0:string}> */
    public static function modes(): array
    {
        return ['hmac' => ['hmac'], 'aead' => ['aead'], 'both' => ['both']];
    }

    /** @return array<string,mixed> Payload besar & compressible (> MIN_SIZE). */
    private function bigPayload(): array
    {
        return [
            'deskripsi' => str_repeat('data berulang yang sangat mudah dikompresi ', 120),
            'flag' => true,
        ];
    }

    /**
     * @dataProvider modes
     */
    public function testCompressedRoundTrip(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $client = $this->client($mode, true);
        $server = $this->server($mode);
        $payload = $this->bigPayload();

        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/data?b=2&a=1', 'POST', $payload);

        // Header encoding eksplisit dan bernilai algoritma terkompresi.
        $this->assertArrayHasKey(SecurePayload::HX_PAYLOAD_ENCODING, $headers);
        $this->assertContains($headers[SecurePayload::HX_PAYLOAD_ENCODING], ['gzip', 'br']);
        $this->assertLessThan(
            strlen(json_encode($payload) ?: ''),
            strlen($body),
            "Mode $mode: byte terkirim harus lebih kecil dari JSON asli."
        );

        $res = $server->verifyOrThrow($headers, $body, 'POST', '/v1/data', 'b=2&a=1');
        $this->assertSame($payload, $res['json'], "Mode $mode: isi setelah dekompresi harus identik dengan payload asli.");
        $this->assertSame(json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $res['bodyPlain']);
    }

    /**
     * @dataProvider modes
     */
    public function testCompressAktifBodyKecilIdentityEksplisit(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $client = $this->client($mode, true);
        $server = $this->server($mode);

        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/kecil', 'POST', ['n' => 1]);
        $this->assertSame('identity', $headers[SecurePayload::HX_PAYLOAD_ENCODING], "Mode $mode: body kecil wajib dilabel identity eksplisit.");

        $res = $server->verifyOrThrow($headers, $body, 'POST', '/v1/kecil', []);
        $this->assertSame(['n' => 1], $res['json']);
    }

    /**
     * Regresi inti : tanpa opsi compress, wire IDENTIK — header
     * encoding tidak pernah muncul, dan server lama (tanpa fitur kompresi) tetap
     * menerima request; sebaliknya server baru juga menerima client lama.
     *
     * @dataProvider modes
     */
    public function testRegresiTanpaFiturKompatibelDuaArah(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        // Client compress:false (default) → perilaku existing.
        $clientLama = new SecurePayload([
            'mode' => $mode,
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_32,
            'aeadKeyB64' => $this->aeadKeyB64(),
        ]);
        $payload = ['hello' => 'dunia'];

        [$headers, $body] = $clientLama->buildHeadersAndBody('https://api/v1/x', 'POST', $payload);
        $this->assertArrayNotHasKey(SecurePayload::HX_PAYLOAD_ENCODING, $headers, 'Tanpa compress, header encoding TIDAK boleh dikirim.');

        // Server tanpa opsi kompresi apa pun (simulasi deployment lawan yang belum upgrade).
        $serverLama = new SecurePayload([
            'mode' => $mode,
            'keyLoader' => fn($c, $k) => ['hmacSecret' => self::HMAC_32, 'aeadKeyB64' => $this->aeadKeyB64()],
        ]);
        $res = $serverLama->verifyOrThrow($headers, $body, 'POST', '/v1/x', []);
        $this->assertSame($payload, $res['json']);

        // Server berkemampuan dekompresi menerima client lama secara identik.
        // Request dibangun ulang (nonce segar) agar tidak tertangkap anti-replay
        // karena memakai request yang sama persis dua kali.
        [$headers2, $body2] = $clientLama->buildHeadersAndBody('https://api/v1/x', 'POST', $payload);
        $resBaru = $this->server($mode)->verifyOrThrow($headers2, $body2, 'POST', '/v1/x', []);
        $this->assertSame($payload, $resBaru['json']);
    }

    /**
     * Header encoding dipalsukan pada v5: header terautentikasi otomatis
     * (AAD AEAD / pesan tanda tangan), sehingga injeksi 'zstd' oleh attacker
     * gagal autentikasi → 401 (bukan 400), fail-closed.
     *
     * @dataProvider modes
     */
    public function testHeaderEncodingAsingDipalsukanDitolak401(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $client = $this->client($mode, false); // request sah tanpa kompresi
        $server = $this->server($mode);

        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/x', 'POST', ['n' => 7]);
        $headers['X-Payload-Encoding'] = 'zstd'; // injeksi attacker

        $res = $server->verify($headers, $body, 'POST', '/v1/x', []);
        $this->assertFalse($res['ok'], "Mode $mode: encoding palsu harus ditolak.");
        $this->assertSame(401, $res['status']);
    }

    /**
     * Tamper X-Payload-Encoding pada request sah ber-kompresi v5: ganti nilai,
     * hapus header, dan injeksi header pada request uncompressed semua ditolak
     * 401 karena header ikut terautentikasi (AAD untuk aead/both, pesan
     * tanda tangan untuk hmac/both).
     *
     * @dataProvider modes
     */
    public function testTamperHeaderEncodingDitolak401(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $client = $this->client($mode, true);
        $server = $this->server($mode);
        $payload = $this->bigPayload();
        $url = 'https://api/v1/data';

        // 1. Ganti gzip/br → identity (body tetap terkompresi).
        [$headers, $body] = $client->buildHeadersAndBody($url, 'POST', $payload);
        $this->assertContains($headers[SecurePayload::HX_PAYLOAD_ENCODING], ['gzip', 'br']);
        $mutated = $headers;
        $mutated[SecurePayload::HX_PAYLOAD_ENCODING] = 'identity';
        $res = $server->verify($mutated, $body, 'POST', '/v1/data', []);
        $this->assertFalse($res['ok'], "Mode $mode: ganti encoding harus ditolak.");
        $this->assertSame(401, $res['status']);

        // 2. Hapus header encoding.
        [$headers, $body] = $client->buildHeadersAndBody($url, 'POST', $payload);
        $mutated = $headers;
        unset($mutated[SecurePayload::HX_PAYLOAD_ENCODING]);
        $res = $server->verify($mutated, $body, 'POST', '/v1/data', []);
        $this->assertFalse($res['ok'], "Mode $mode: hapus header encoding harus ditolak.");
        $this->assertSame(401, $res['status']);

        // 3. Request uncompressed sah + injeksi header encoding oleh attacker.
        $compressedOff = $this->client($mode, false);
        [$headers, $body] = $compressedOff->buildHeadersAndBody($url, 'POST', $payload);
        $this->assertArrayNotHasKey(SecurePayload::HX_PAYLOAD_ENCODING, $headers);
        $mutated = $headers;
        $mutated[SecurePayload::HX_PAYLOAD_ENCODING] = 'gzip';
        $res = $server->verify($mutated, $body, 'POST', '/v1/data', []);
        $this->assertFalse($res['ok'], "Mode $mode: injeksi header encoding harus ditolak.");
        $this->assertSame(401, $res['status']);
    }

    /**
     * Replay commit setelah autentikasi, sebelum dekompresi/schema (TEMUAN 6):
     * request v5 terautentikasi yang gagal payloadSchema (422) tetap membakar
     * nonce, sehingga pengulangan identik ditolak 401 replay sebelum schema.
     *
     * @dataProvider modes
     */
    public function testReplayNonceTerbakarSaatGagalSchema422(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $seen = [];
        $store = static function (string $key, int $ttl) use (&$seen): bool {
            if (isset($seen[$key])) {
                return false;
            }
            $seen[$key] = true;
            return true;
        };

        $client = $this->client($mode, false);
        $server = new SecurePayload([
            'mode' => $mode,
            'payloadSchema' => [
                'type' => 'object',
                'required' => ['wajib'],
                'properties' => ['wajib' => ['type' => 'string']],
            ],
            'replayStore' => $store,
            'keyLoader' => fn($c, $k) => ['hmacSecret' => self::HMAC_32, 'aeadKeyB64' => $this->aeadKeyB64()],
        ]);

        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/x', 'POST', ['n' => 1]);

        $first = $server->verify($headers, $body, 'POST', '/v1/x', []);
        $this->assertFalse($first['ok']);
        $this->assertSame(422, $first['status'], "Mode $mode: schema invalid harus 422.");
        $this->assertCount(1, $seen, "Mode $mode: nonce harus sudah di-commit saat auth sukses.");

        $second = $server->verify($headers, $body, 'POST', '/v1/x', []);
        $this->assertFalse($second['ok']);
        $this->assertSame(401, $second['status'], "Mode $mode: replay harus ditolak 401 replay, bukan 422.");
        $this->assertStringContainsString('Replay detected', (string) ($second['error'] ?? ''));
        $this->assertCount(1, $seen, "Mode $mode: checkReplay tidak boleh menambah entry kedua.");
    }

    /**
     * Auth gagal (digest/signature/tag AEAD rusak) TIDAK boleh memanggil
     * replayStore (auth-then-commit).
     *
     * @dataProvider modes
     */
    public function testAuthGagalTidakMemanggilReplayStore(string $mode): void
    {
        $this->skipIfNoSodium($mode);

        $calls = 0;
        $store = static function (string $key, int $ttl) use (&$calls): bool {
            $calls++;
            return true;
        };

        $client = $this->client($mode, false);
        $server = new SecurePayload([
            'mode' => $mode,
            'replayStore' => $store,
            'keyLoader' => fn($c, $k) => ['hmacSecret' => self::HMAC_32, 'aeadKeyB64' => $this->aeadKeyB64()],
        ]);

        [$headers, $body] = $client->buildHeadersAndBody('https://api/v1/x', 'POST', ['n' => 1]);
        // Rusak body (ciphertext pada aead/both, plaintext pada hmac) → auth gagal.
        $body = substr($body, 0, -2) . 'xx';
        $headers[SecurePayload::HX_BODY_DIGEST] = 'sha256=' . base64_encode(str_repeat("\x00", 32));
        $headers[SecurePayload::HX_SIGNATURE] = base64_encode(str_repeat("\x00", 32));

        $res = $server->verify($headers, $body, 'POST', '/v1/x', []);
        $this->assertFalse($res['ok']);
        $this->assertSame(0, $calls, "Mode $mode: auth gagal tidak boleh memanggil replayStore.");
    }
}
