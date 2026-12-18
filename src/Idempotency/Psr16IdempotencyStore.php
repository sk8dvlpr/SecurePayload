<?php

declare(strict_types=1);

namespace SecurePayload\Idempotency;

use SecurePayload\Exceptions\SecurePayloadException;
use Psr\SimpleCache\CacheInterface;
use Throwable;

/**
 * Adapter store idempotensi berbasis PSR-16 (SimpleCache).
 *
 * Memungkinkan aplikasi memakai backend cache apa pun yang mengimplementasikan
 * PSR-16 (Redis, Memcached, APCu, dsb.) sebagai penyimpan hasil idempotensi,
 * melalui kontrak {@see IdempotencyStoreInterface}. Setiap kunci diberi prefiks
 * namespace agar beberapa aplikasi yang berbagi satu cache tidak saling
 * menimpa entri.
 *
 * **Default: fail-closed.** Pada kondisi error backend cache, metode `get()`
 * dan `set()` melempar `SecurePayloadException` sehingga request idempotent
 * tidak dilanjutkan dengan data yang hilang/tidak valid.
 *
 * Opt-out untuk perilaku fail-open legacy: beri `$failClosed = false` di
 * konstruktor. Kasus penggunaan: backend cache tidak stabil di produksi dan
 * aplikasi memilih melanjutkan request utama meski idempotensi gagal.
 *
 * Nilai cache yang bukan array (korup/tipe salah) tetap dianggap miss.
 */
final class Psr16IdempotencyStore implements IdempotencyStoreInterface
{
    /** Prefiks namespace bawaan untuk semua kunci cache. */
    public const string DEFAULT_PREFIX = 'sp-idem-';

    private readonly CacheInterface $cache;
    private readonly string $prefix;
    private readonly bool $failClosed;

    /**
     * @param CacheInterface $cache Backend cache PSR-16.
     * @param string         $prefix Prefiks namespace kunci (harus non-kosong).
     * @param bool           $failClosed Jika true (default), error backend cache
     *                                   melempar SecurePayloadException.
     *                                   Jika false, error backend cache diabaikan
     *                                   (perilaku lama/fail-open).
     */
    public function __construct(CacheInterface $cache, string $prefix = self::DEFAULT_PREFIX, bool $failClosed = true)
    {
        if ($prefix === '') {
            throw new \InvalidArgumentException('Prefiks idempotensi tidak boleh kosong.');
        }
        $this->cache = $cache;
        $this->prefix = $prefix;
        $this->failClosed = $failClosed;
    }

    /**
     * Ambil hasil eksekusi tersimpan.
     *
     * - Jika cache menghasilkan exception dan $failClosed=true: melempar
     *   SecurePayloadException dengan kode appropriate.
     * - Jika cache menghasilkan exception dan $failClosed=false: kembali ke null
     *   (miss), melanjutkan eksekusi ulang request.
     * - Nilai korup/non-array dianggap miss.
     */
    #[\Override]
    public function get(string $key): ?array
    {
        try {
            $value = $this->cache->get($this->prefix . $key);
        } catch (Throwable) {
            if ($this->failClosed) {
                throw new SecurePayloadException(
                    'Gagal membaca cache idempotensi (error backend)',
                    SecurePayloadException::SERVER_ERROR
                );
            }
            // fail-open: cache error dianggap miss, lanjutkan eksekusi ulang.
            return null;
        }
        if (!is_array($value)) {
            // Korup/non-array dianggap miss.
            return null;
        }
        $out = [];
        foreach ($value as $k => $v) {
            $out[(string) $k] = $v;
        }
        return $out;
    }

    /**
     * Simpan hasil eksekusi.
     *
     * TTL <= 0 dipetakan ke null (tanpa kedaluwarsa menurut semantik PSR-16).
     *
     * - Jika cache menghasilkan exception dan $failClosed=true: melempar
     *   SecurePayloadException.
     * - Jika cache menghasilkan exception dan $failClosed=false: error diabaikan
     *   (perilaku lama), request utama tetap berjalan.
     */
    #[\Override]
    public function set(string $key, array $result, int $ttl): void
    {
        try {
            $ok = $this->cache->set($this->prefix . $key, $result, $ttl > 0 ? $ttl : null);
        } catch (Throwable) {
            if ($this->failClosed) {
                throw new SecurePayloadException(
                    'Gagal menyimpan cache idempotensi (error backend)',
                    SecurePayloadException::SERVER_ERROR
                );
            }
            // fail-open: error backend ditelan, request utama tetap berjalan.
            return;
        }
        if ($ok === false && $this->failClosed) {
            throw new SecurePayloadException(
                'Gagal menyimpan cache idempotensi: backend menolak penyimpanan',
                SecurePayloadException::SERVER_ERROR
            );
        }
    }
}