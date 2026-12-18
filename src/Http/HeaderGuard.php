<?php
declare(strict_types=1);

namespace SecurePayload\Http;

/**
 * Guard header transport (NET-1): tolak CRLF injection pada nama/nilai header
 * dan tolak penyuntikan header keamanan reserved via `extraHeaders` pemanggil.
 *
 * Dipanggil dari CurlTransport/Psr18Transport (validasi sebelum pengiriman)
 * dan dari SecurePayload::send()/sendFile() (penyaringan extraHeaders).
 *
 * @internal
 */
final class HeaderGuard
{
    private function __construct()
    {
        // Kelas util statis murni — tidak bisa diinstansiasi.
    }

    /**
     * Validasi header yang akan dikirim transport:
     * - nama/nilai tidak boleh mengandung CR/LF (header injection via cURL
     *   atau HTTP client PSR-18);
     * - uji dilakukan sebelum curl_init / createRequest sehingga request
     *   ditolak tanpa I/O jaringan.
     *
     * @param array<string,string> $headers
     *
     * @throws \SecurePayload\Exceptions\SecurePayloadException BAD_REQUEST.
     *         Pesan hanya memuat NAMA header yang ditolak — NILAI tidak
     *         pernah diekho (bisa berisi material sensitif/tak tepercaya).
     */
    public static function validateTransport(array $headers): void
    {
        foreach ($headers as $name => $value) {
            if (
                preg_match('/[\r\n]/', (string) $name) === 1
                || preg_match('/[\r\n]/', (string) $value) === 1
            ) {
                throw new \SecurePayload\Exceptions\SecurePayloadException(
                    'Header mengandung karakter CRLF — potensi header injection (nama: '
                    . self::safeName($name) . ')',
                    \SecurePayload\Exceptions\SecurePayloadException::BAD_REQUEST,
                    ['name' => self::safeName($name)]
                );
            }
        }
    }

    /**
     * Tolak `extraHeaders` yang mencoba menyuntikkan header keamanan reserved
     * SecurePayload (nilai sah keduanya diproduksi internal oleh RequestBuilder).
     *
     * @param array<string,string> $extraHeaders
     *
     * @throws \SecurePayload\Exceptions\SecurePayloadException BAD_REQUEST.
     *         Pembandingan nama bersifat case-insensitive (strtolower).
     */
    public static function rejectReserved(array $extraHeaders): void
    {
        $reserved = [];
        foreach (HttpTransportInterface::RESERVED_HEADERS as $h) {
            $reserved[strtolower($h)] = true;
        }
        foreach ($extraHeaders as $name => $value) {
            if (is_string($name) && isset($reserved[strtolower($name)])) {
                throw new \SecurePayload\Exceptions\SecurePayloadException(
                    'Header terlarang: tidak boleh disuntik via extraHeaders (nama: ' . $name . ')',
                    \SecurePayload\Exceptions\SecurePayloadException::BAD_REQUEST,
                    ['name' => $name]
                );
            }
        }
    }

    private static function safeName(mixed $name): string
    {
        $nameStr = is_scalar($name) ? (string) $name : '';
        return substr(preg_replace('/[\r\n]/', ' ', $nameStr) ?? '', 0, 64);
    }
}
