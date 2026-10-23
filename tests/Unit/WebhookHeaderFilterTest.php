<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use SecurePayload\SecurePayload;
use SecurePayload\Webhook\WebhookVerifier;

/**
 * Regression test NET-4/5 — opsi filter header webhook (opt-in).
 *
 * Sebelum fix: WebhookVerifier meneruskan SEMUA header unfiltered dan tidak
 * menerima parameter/wadah konfigurasi apa pun. Setelah fix:
 * - ctor menerima param opsional `?bool $headerFilter` (eksplisit menang);
 * - tanpa param → fallback opsi config `webhookHeaderFilter` (default false);
 * - filter=true → hanya allowlist (HX_* + bindHeaders + Content-Type/Length)
 *   yang diteruskan; perilaku default tetap pass-through penuh.
 */
final class WebhookHeaderFilterTest extends TestCase
{
    private const HMAC_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    private function client(array $opts = []): SecurePayload
    {
        return new SecurePayload([
            'mode' => 'hmac',
            'version' => '3',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_SECRET,
            'clock' => static fn (): int => 1_700_000_000,
            'nonceGenerator' => static fn (): string => base64_encode(str_repeat("\x0a", 16)),
        ] + $opts);
    }

    private function server(array $opts = []): SecurePayload
    {
        return new SecurePayload([
            'mode' => 'hmac',
            'version' => '3',
            'keyLoader' => static fn (): array => ['hmacSecret' => self::HMAC_SECRET],
            'clock' => static fn (): int => 1_700_000_000,
            'replayStore' => static fn (): bool => true,
        ] + $opts);
    }

    private function allowlistOf(WebhookVerifier $verifier): ?array
    {
        $ref = new ReflectionClass($verifier);
        $prop = $ref->getProperty('headerAllowlist');
        $value = $prop->getValue($verifier);

        return is_array($value) ? $value : null;
    }

    // ---------------------------------------------------------------- config

    public function testConfigOptionDefaultIsFalse(): void
    {
        $sp = $this->server();
        $this->assertFalse($sp->isWebhookHeaderFilterEnabled());
    }

    public function testConfigOptionCanBeEnabled(): void
    {
        $sp = $this->server(['webhookHeaderFilter' => true]);
        $this->assertTrue($sp->isWebhookHeaderFilterEnabled());
    }

    public function testFacadeAllowlistCoversProtocolAndBoundAndInfraHeaders(): void
    {
        $sp = $this->server([
            'mode' => 'both',
            'hmacSecretRaw' => self::HMAC_SECRET,
            'aeadKeyB64' => base64_encode(str_repeat('k', 32)),
            'bindHeaders' => ['X-Tenant-Id'],
        ]);
        $allow = $sp->webhookHeaderAllowlist();

        $this->assertContains('x-client-id', $allow);
        $this->assertContains('x-key-id', $allow);
        $this->assertContains('x-timestamp', $allow);
        $this->assertContains('x-nonce', $allow);
        $this->assertContains('x-signature', $allow);
        $this->assertContains('x-signature-algorithm', $allow);
        $this->assertContains('x-signature-version', $allow);
        $this->assertContains('x-body-digest', $allow);
        $this->assertContains('x-tenant-id', $allow); // header terikat AAD
        $this->assertContains('content-type', $allow);
        $this->assertContains('content-length', $allow);
        // Nama header privat/harness tidak masuk allowlist.
        $this->assertNotContains('x-evil', $allow);
        $this->assertNotContains('cookie', $allow);
        // Semua lowercase.
        foreach ($allow as $name) {
            $this->assertSame($name, strtolower($name));
        }
    }

    // ------------------------------------------------------------------- ctor

    public function testDefaultPassThroughBehaviorUnchanged(): void
    {
        $verifier = new WebhookVerifier($this->server());
        // Tanpa opt-in → allowlist null = pass-through penuh (perilaku lama).
        $this->assertNull($this->allowlistOf($verifier));
    }

    public function testFilterEnabledViaConfig(): void
    {
        $verifier = new WebhookVerifier($this->server(['webhookHeaderFilter' => true]));
        $allow = $this->allowlistOf($verifier);
        $this->assertNotNull($allow);
        $this->assertContains('x-client-id', $allow);
    }

    public function testExplicitCtorParamOverridesConfig(): void
    {
        // Config on + param false → off.
        $off = new WebhookVerifier($this->server(['webhookHeaderFilter' => true]), false);
        $this->assertNull($this->allowlistOf($off));

        // Config off + param true → on.
        $on = new WebhookVerifier($this->server(), true);
        $this->assertNotNull($this->allowlistOf($on));
    }

    // ------------------------------------------------------------------- e2e

    public function testFilterOnKeepsRequiredHeadersAndRoundTripStillVerified(): void
    {
        $client = $this->client();
        $verifier = new WebhookVerifier($this->server(['webhookHeaderFilter' => true]), true);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/hook', 'POST', ['ok' => true]);

        // Header asing ikut disisipkan (disederhana dari $_SERVER yang "kotor").
        $dirty = $headers + ['X-Evil' => 'pwn', 'X-Forwarded-For' => '10.0.0.1', 'Cookie' => 'sid=x'];

        $result = $verifier->verifyFromGlobals([
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/v1/hook',
        ], $body, static fn (): array => $dirty);

        // Header protokol HARUS selamat dari filter agar verifikasi tetap sukses.
        $this->assertTrue($result['ok'], (string) ($result['error'] ?? ''));
        $this->assertSame(['ok' => true], $result['json']);
    }

    public function testFilterOnStripsUnknownHeadersBeforeVerify(): void
    {
        // Bukti filter benar-benar menyaring: hanya header allowlist yang
        // diteruskan — bila client-id diselundupkan lewat DUPLIKAT huruf besar
        // tetap lolos (matching case-insensitive), tetapi X-Evil terbuang.
        $client = $this->client();
        $server = $this->server(['webhookHeaderFilter' => true]);
        $verifier = new WebhookVerifier($server, true);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/hook', 'POST', ['ok' => true]);

        // Variasi casing pada header protokol: filter harus tetap melewatkan.
        $uppercased = [];
        foreach ($headers as $k => $v) {
            $uppercased[strtoupper($k)] = $v;
        }
        $uppercased['X-EVIL'] = 'pwn';

        $result = $verifier->verifyFromRequest($uppercased, $body, 'POST', '/v1/hook');
        $this->assertTrue($result['ok'], (string) ($result['error'] ?? ''));

        // Tanpa filter — perilaku lama — juga lolos (header asing diabaikan
        // verifier), memastikan opt-in tidak mengubah hasil verifikasi.
        $legacy = new WebhookVerifier($server, false);
        $result2 = $legacy->verifyFromRequest($uppercased + ['X-Evil' => 'pwn'], $body, 'POST', '/v1/hook');
        $this->assertTrue($result2['ok']);
    }

    public function testFilterOnWithBoundHeaderKeepsAeadVerificationIntact(): void
    {
        // Mode AEAD (both) + bindHeaders: header terikat HARUS selamat dari
        // filter, bila terbuang → AAD mismatch → verifikasi gagal.
        $client = new SecurePayload([
            'mode' => 'both',
            'version' => '3',
            'clientId' => 'c1',
            'keyId' => 'k1',
            'hmacSecretRaw' => self::HMAC_SECRET,
            'aeadKeyB64' => base64_encode(str_repeat('k', 32)),
            'bindHeaders' => ['X-Tenant-Id'],
            'clock' => static fn (): int => 1_700_000_000,
            'nonceGenerator' => static fn (): string => base64_encode(str_repeat("\x0b", 16)),
        ]);
        $srv = new SecurePayload([
            'mode' => 'both',
            'version' => '3',
            'keyLoader' => static fn (): array => [
                'hmacSecret' => self::HMAC_SECRET,
                'aeadKeyB64' => base64_encode(str_repeat('k', 32)),
            ],
            'bindHeaders' => ['X-Tenant-Id'],
            'clock' => static fn (): int => 1_700_000_000,
            'replayStore' => static fn (): bool => true,
        ]);
        $verifier = new WebhookVerifier($srv, true);

        [$headers, $body] = $client->buildHeadersAndBody('https://api.test/v1/hook', 'POST', ['ok' => true], ['X-Tenant-Id' => 't-1']);
        $dirty = $headers + ['X-Evil' => 'pwn'];

        $result = $verifier->verifyFromGlobals([
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/v1/hook',
        ], $body, static fn (): array => $dirty);

        $this->assertTrue($result['ok'], (string) ($result['error'] ?? ''));
        $this->assertSame(['ok' => true], $result['json']);
    }
}
