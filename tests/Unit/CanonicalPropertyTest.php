<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\Protocol\Canonical;

/**
 * Property-based/fuzz ringan untuk Canonical: determinisme, invarian urutan,
 * dan kecocokan dengan implementasi referensi independen.
 */
final class CanonicalPropertyTest extends TestCase
{
    public function testCanonicalQueryProperty(): void
    {
        mt_srand(42);
        $chars = preg_split('//u', "abcXYZ019 _-./:@!~é漢", -1, PREG_SPLIT_NO_EMPTY) ?: [];

        for ($case = 0; $case < 200; $case++) {
            $q = [];
            $count = mt_rand(0, 8);
            for ($i = 0; $i < $count; $i++) {
                $key = '';
                $keyLen = mt_rand(1, 8);
                for ($c = 0; $c < $keyLen; $c++) {
                    $key .= $chars[mt_rand(0, count($chars) - 1)];
                }
                $kind = mt_rand(0, 3);
                if ($kind === 0) {
                    $q[$key] = (string) mt_rand(-1000, 1000);
                } elseif ($kind === 1) {
                    $q[$key] = mt_rand(-1000, 1000);
                } elseif ($kind === 2) {
                    $q[$key] = [(string) mt_rand(0, 99), (string) mt_rand(0, 99)];
                } else {
                    // Elemen non-skalar di dalam array: harus jadi string kosong, bukan TypeError.
                    $q[$key] = [(string) mt_rand(0, 99), ['nested'], new \stdClass(), null, true];
                }
            }

            $actual = Canonical::canonicalQuery($q);
            $expected = $this->reference($q);

            $this->assertSame($expected, $actual);
            // Invarian urutan key masukan (array_reverse mempertahankan nilai).
            $this->assertSame($actual, Canonical::canonicalQuery(array_reverse($q, true)));
            // Determinisme.
            $this->assertSame($actual, Canonical::canonicalQuery($q));
        }
    }

    /**
     * Implementasi referensi independen untuk canonical query.
     *
     * @param array<int|string,mixed> $q
     */
    private function reference(array $q): string
    {
        if ($q === []) {
            return '';
        }
        $keys = array_map(static fn ($k): string => (string) $k, array_keys($q));
        sort($keys, SORT_STRING);
        $pairs = [];
        foreach ($keys as $k) {
            $v = $q[$k];
            if (is_array($v)) {
                $v = implode(',', array_map(static fn ($x): string => is_scalar($x) ? (string) $x : '', $v));
            } else {
                $v = is_scalar($v) ? (string) $v : '';
            }
            $pairs[] = rawurlencode($k) . '=' . rawurlencode($v);
        }
        return implode('&', $pairs);
    }
}
