<?php

declare(strict_types=1);

namespace SecurePayload\Protocol;

/**
 * Utilitas kanonisasi path dan query string untuk protokol SecurePayload.
 */
final class Canonical
{
    /**
     * Normalisasi path URL.
     * Pastikan selalu diawali '/' dan tidak diakhiri '/' (kecuali root).
     */
    public static function normalizePath(string $path, string $version = '5'): string
    {
        if ($version !== '5') {
            // Legacy behavior (v4/v3)
            if ($path === '') {
                return '/';
            }
            $path = '/' . ltrim($path, '/');
            if (strlen($path) > 1) {
                $path = rtrim($path, '/');
            }
            return $path;
        }
        // V5: strict canonical path with raw URL decoding and stack-based resolution
        $decoded = rawurldecode($path);
        if ($decoded === '') {
            return '/';
        }
        // Split on '/', build stack with .. handling
        $segments = explode('/', $decoded);
        $stack = [];
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                // Skip empty segments and current directory
                continue;
            }
            if ($segment === '..') {
                // Pop last segment if stack non-empty, else ignore (clamp at root)
                if (count($stack) > 0) {
                    array_pop($stack);
                }
            } else {
                $stack[] = $segment;
            }
        }
        // Return '/' . implode('/', $stack) - empty stack means root
        if (count($stack) === 0) {
            return '/';
        }
        return '/' . implode('/', $stack);
    }

    /**
     * Canonicalisasi Query String.
     * Urutkan key secara ASC, lalu bangun string query ter-encode.
     *
     * @param array<int|string,mixed> $q
     */
    public static function canonicalQuery(array $q): string
    {
        if (!$q) {
            return '';
        }
        ksort($q, SORT_STRING);
        $out = [];
        foreach ($q as $k => $v) {
            if (is_array($v)) {
                // Konvensi: array digabung koma atau abaikan nested kompleks
                $v = implode(',', array_map(static fn ($x): string => is_scalar($x) ? (string) $x : '', $v));
            } else {
                $v = is_scalar($v) ? (string) $v : '';
            }
            $out[] = rawurlencode((string) $k) . '=' . rawurlencode($v);
        }
        return implode('&', $out);
    }
}
