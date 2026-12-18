<?php

declare(strict_types=1);

namespace SecurePayload\Webhook;

use SecurePayload\SecurePayload;
use SecurePayload\Exceptions\SecurePayloadException;

/**
 * Helper verifikasi request webhook (raw body + header HTTP).
 *
 * Method/path/query diturunkan dari input server — BUKAN dari header keamanan SecurePayload.
 */
final class WebhookVerifier
{
    /**
     * NET-4/5: Allowlist nama header (lowercase) bila filter aktif; null =
     * pass-through penuh (perilaku lama, backward compatible).
     *
     * @var list<string>|null
     */
    private readonly ?array $headerAllowlist;

    /**
     * @param bool|null $headerFilter NET-4/5: nilai eksplisit selalu menang;
     *        null (default) → fallback ke opsi config `webhookHeaderFilter`
     *        di server (default false = pass-through penuh).
     */
    public function __construct(
        private readonly SecurePayload $server,
        ?bool $headerFilter = null,
    ) {
        $enabled = $headerFilter !== null
            ? $headerFilter
            : $this->server->isWebhookHeaderFilterEnabled();
        $this->headerAllowlist = $enabled
            ? array_map('strtolower', $this->server->webhookHeaderAllowlist())
            : null;
    }

    /**
     * Verifikasi dari superglobal PHP (`$_SERVER`) dan body mentah.
     *
     * @param array<string,mixed> $serverGlobals Biasanya `$_SERVER`
     * @param callable(): array<string,string>|null $headerReader Callable pembaca header; default nginx/fpm fallback
     *
     * @return array{ok:bool, status?:int, error?:string, debug?:array<string,mixed>, mode?:string, bodyPlain?:string|null, json?:mixed}
     */
    public function verifyFromGlobals(array $serverGlobals, string $rawBody, ?callable $headerReader = null): array
    {
        $methodVal = $serverGlobals['REQUEST_METHOD'] ?? null;
        $method = is_scalar($methodVal) ? (string) $methodVal : 'GET';
        $uriVal = $serverGlobals['REQUEST_URI'] ?? null;
        $uri = is_scalar($uriVal) ? (string) $uriVal : '/';
        $path = parse_url($uri, PHP_URL_PATH);
        if (!is_string($path) || $path === '') {
            $path = '/';
        }
        $query = parse_url($uri, PHP_URL_QUERY);
        if (!is_string($query)) {
            $query = '';
        }

        $headers = $headerReader !== null ? ($headerReader() ?? []) : self::readHeadersFromServer($serverGlobals);

        return $this->verifyFromRequest($headers, $rawBody, $method, $path, $query);
    }

    /**
     * Verifikasi dari komponen request eksplisit.
     *
     * @param array<string,string> $headers
     * @param array<string,mixed>|string $query
     *
     * @return array{ok:bool, status?:int, error?:string, debug?:array<string,mixed>, mode?:string, bodyPlain?:string|null, json?:mixed}
     */
    public function verifyFromRequest(array $headers, string $rawBody, string $method, string $path, array|string $query = []): array
    {
        // NET-4/5: bila filter aktif, hanya header allowlist yang diteruskan.
        $resolved = $headers;
        if ($this->headerAllowlist !== null) {
            $resolved = self::filterHeaders($headers, $this->headerAllowlist);
        }
        return $this->server->verify($resolved, $rawBody, $method, $path, $query);
    }

    /**
     * NET-4/5: Saring map header hanya menyisakan nama yang masuk allowlist
     * (pencocokan nama case-insensitive; key asli dipertahankan).
     *
     * @param array<string,string> $headers
     * @param list<string> $allowlist Nama header lowercase.
     * @return array<string,string>
     */
    private static function filterHeaders(array $headers, array $allowlist): array
    {
        $allowed = array_flip($allowlist);
        $out = [];
        foreach ($headers as $name => $value) {
            if (is_string($name) && isset($allowed[strtolower($name)])) {
                $out[$name] = (string) $value;
            }
        }
        return $out;
    }

    /**
     * Baca header HTTP dari `getallheaders()` atau `$_SERVER` (fallback nginx/PHP-FPM),
     * lalu normalisasi semua nama header ke lowercase (`_` → `-`).
     *
     * Deteksi tabrakan: dua nama berbeda yang normalisasi ke nama sama dengan
     * nilai berbeda → throw SecurePayloadException fail-closed. Nilai identik
     * diterima sekali.
     *
     * @param array<string,mixed> $serverGlobals
     *
     * @return array<string,string> Map header lowercase.
     * @throws SecurePayloadException bila ditemukan tabrakan nilai header.
     */
    public static function readHeadersFromServer(array $serverGlobals): array
    {
        $raw = [];
        $fromFn = function_exists('getallheaders') ? getallheaders() : false;
        if (is_array($fromFn) && $fromFn !== []) {
            foreach ($fromFn as $k => $v) {
                if (is_string($k) && is_scalar($v)) {
                    $raw[$k] = (string) $v;
                }
            }
        } else {
            foreach ($serverGlobals as $key => $value) {
                if (is_string($key) && is_scalar($value) && str_starts_with($key, 'HTTP_')) {
                    $raw[substr($key, 5)] = (string) $value;
                }
            }
        }

        foreach (['CONTENT_TYPE' => 'Content-Type', 'CONTENT_LENGTH' => 'Content-Length'] as $src => $name) {
            if (isset($serverGlobals[$src]) && is_scalar($serverGlobals[$src])) {
                $raw[$name] = (string) $serverGlobals[$src];
            }
        }

        $headers = [];
        foreach ($raw as $name => $value) {
            $normalized = strtolower(str_replace('_', '-', $name));
            if (isset($headers[$normalized]) && $headers[$normalized] !== $value) {
                throw new SecurePayloadException(
                    'Tabrakan header: dua header berbeda normalize ke "' . $normalized . '" dengan nilai yang berbeda.',
                    SecurePayloadException::UNPROCESSABLE
                );
            }
            $headers[$normalized] = $value;
        }

        return $headers;
    }
}
