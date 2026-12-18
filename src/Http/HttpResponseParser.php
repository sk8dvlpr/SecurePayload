<?php

declare(strict_types=1);

namespace SecurePayload\Http;

/**
 * Parser response HTTP mentah → struktur return `send()`.
 *
 * - Menangani garis lipat/lanjutan (leading space/tab menambahkan satu space
 *   ke nilai header sebelumnya).
 * - Menangani nama header duplikat (case-insensitive, nilai digabung dengan `, `).
 * - Key header output mempertahankan casing asli kemunculan pertama.
 */
final class HttpResponseParser
{
    /** Baris lanjutan HTTP diawali spasi atau tab. */
    private const string CONTINUATION_PATTERN = '/^[ \t]/';

    /** Pemisah nilai header duplikat. */
    private const string DUPLICATE_JOIN = ', ';

    /**
     * @param array<string,string> $headers
     * @return array{status:int, headers:array<string,string>, body:mixed, error:?string}
     */
    public static function fromParts(int $status, array $headers, string $bodyStr, ?string $error = null): array
    {
        $json = json_decode($bodyStr, true);

        return [
            'status' => $status,
            'headers' => $headers,
            'body' => $json !== null ? $json : $bodyStr,
            'error' => $error,
        ];
    }

    /**
     * Parsing blok header mentah HTTP respons.
     *
     * @return array<string,string> Header dengan key casing asli; duplikat digabung.
     */
    public static function parseHeaderBlock(string $rawHeaders): array
    {
        $respHeaders = [];
        /** @var array<string,string> lowercase name => original key */
        $canon = [];
        $lastKey = null;

        $lines = preg_split("/\r?\n/", $rawHeaders);
        if ($lines === false) {
            return [];
        }

        foreach ($lines as $line) {
            if (preg_match(self::CONTINUATION_PATTERN, $line) === 1) {
                if ($lastKey === null) {
                    continue;
                }
                $append = trim($line);
                if ($append === '') {
                    continue;
                }
                $respHeaders[$lastKey] = $respHeaders[$lastKey] !== ''
                    ? $respHeaders[$lastKey] . ' ' . $append
                    : $append;
                continue;
            }

            $pos = strpos($line, ':');
            if ($pos === false) {
                continue;
            }
            $name = trim(substr($line, 0, $pos));
            if ($name === '') {
                continue;
            }
            $value = trim(substr($line, $pos + 1));
            $lower = strtolower($name);

            if (isset($canon[$lower])) {
                $key = $canon[$lower];
                $respHeaders[$key] = $respHeaders[$key] !== '' && $value !== ''
                    ? $respHeaders[$key] . self::DUPLICATE_JOIN . $value
                    : ($respHeaders[$key] !== '' ? $respHeaders[$key] : $value);
                $lastKey = $key;
            } else {
                $canon[$lower] = $name;
                $respHeaders[$name] = $value;
                $lastKey = $name;
            }
        }

        return $respHeaders;
    }
}
