<?php
declare(strict_types=1);

namespace SecurePayload\Observability;

use SecurePayload\SecurePayload;

/**
 * Exporter metrik Prometheus untuk event keamanan SecurePayload (Phase 15).
 *
 * Pasang callback dari {@see onSecurityEvent()} ke instance SecurePayload untuk
 * menghitung counter kegagalan verifikasi tanpa mengekspos secret/plaintext.
 *
 * Secara default hanya label `event` (cardinality rendah). Aktifkan
 * `includeClientId` / `includeKeyId` hanya bila Anda sadar risiko cardinality tinggi.
 */
final class PrometheusSecurityExporter
{
    /**
     * DOS-04: Batas maksimum jumlah seri (kombinasi label) yang berbeda.
     * Kombinasi label BARU di atas batas ini tidak lagi masuk counter —
     * dihitung ke counter overflow terpisah; seri yang sudah ada tidak
     * pernah di-reset. Atur `maxLabelSeries` di konstruktor untuk override.
     */
    public const int MAX_LABEL_SERIES = 10000;

    private readonly string $namespace;
    private readonly bool $includeClientId;
    private readonly bool $includeKeyId;
    private readonly int $maxLabelSeries;

    /** @var array<string,int> key = serialized label set */
    private array $counters = [];

    /** DOS-04: hitungan kombinasi label baru yang ditolak karena cap seri. */
    private int $seriesOverflow = 0;

    /**
     * @param array<string,mixed> $opts
     *   - namespace: string (default 'securepayload')
     *   - includeClientId: bool (default false)
     *   - includeKeyId: bool (default false)
     *   - maxLabelSeries: int (default MAX_LABEL_SERIES; nilai <1 → default)
     */
    public function __construct(array $opts = [])
    {
        $this->namespace = is_string($opts['namespace'] ?? null) && $opts['namespace'] !== ''
            ? (string) $opts['namespace']
            : 'securepayload';
        $this->includeClientId = !empty($opts['includeClientId']);
        $this->includeKeyId = !empty($opts['includeKeyId']);
        // DOS-04: cap cardinality; tidak pernah throw (observability harus aman).
        $cap = $opts['maxLabelSeries'] ?? self::MAX_LABEL_SERIES;
        $this->maxLabelSeries = is_int($cap) && $cap >= 1 ? $cap : self::MAX_LABEL_SERIES;
    }

    /**
     * Factory callback untuk opsi `onSecurityEvent` di SecurePayload.
     *
     * @return callable(string, array<string,mixed>): void
     */
    public function onSecurityEvent(): callable
    {
        return function (string $event, array $context): void {
            $this->record($event, $context);
        };
    }

    /**
     * Catat satu event keamanan (aman dipanggil langsung untuk testing).
     *
     * @param array<string,mixed> $context
     */
    public function record(string $event, array $context): void
    {
        $labels = ['event' => $event];
        if ($this->includeClientId && isset($context['clientId'])) {
            $labels['client_id'] = self::labelString($context['clientId']);
        }
        if ($this->includeKeyId && isset($context['keyId'])) {
            $labels['key_id'] = self::labelString($context['keyId']);
        }
        $key = $this->labelKey($labels);

        // DOS-04: tolak kombinasi label BARU di atas cap; seri yang sudah ada
        // terus bertambah, tidak pernah di-reset.
        if (!isset($this->counters[$key]) && count($this->counters) >= $this->maxLabelSeries) {
            $this->seriesOverflow++;
            return;
        }
        $this->counters[$key] = ($this->counters[$key] ?? 0) + 1;
    }

    /**
     * Render metrik dalam format Prometheus text 0.0.4.
     */
    public function render(): string
    {
        $metric = $this->namespace . '_security_events_total';
        $lines = [];
        $lines[] = '# HELP ' . $metric . ' Total event keamanan SecurePayload';
        $lines[] = '# TYPE ' . $metric . ' counter';

        if ($this->counters === []) {
            $lines[] = $metric . '{event=""} 0';
            return implode("\n", $lines) . "\n";
        }

        ksort($this->counters);
        foreach ($this->counters as $key => $value) {
            $labels = $this->labelKeyDecode($key);
            $parts = [];
            foreach ($labels as $k => $v) {
                $parts[] = $k . '="' . self::escapeLabel((string) $v) . '"';
            }
            $lines[] = $metric . '{' . implode(',', $parts) . '} ' . $value;
        }

        // DOS-04: baris overflow tambahan HANYA bila ada kombinasi baru yang
        // pernah ditolak — output untuk volume normal persis seperti sebelumnya.
        if ($this->seriesOverflow > 0) {
            $overflow = $this->namespace . '_security_event_series_overflow_total';
            $lines[] = '# HELP ' . $overflow . ' Total kombinasi label baru yang ditolak karena batas seri (DOS-04)';
            $lines[] = '# TYPE ' . $overflow . ' counter';
            $lines[] = $overflow . ' ' . $this->seriesOverflow;
        }

        return implode("\n", $lines) . "\n";
    }

    /** DOS-04: Jumlah kombinasi label baru yang ditolak karena cap seri. */
    public function getOverflowCount(): int
    {
        return $this->seriesOverflow;
    }

    /** Reset counter (hanya untuk testing). */
    public function reset(): void
    {
        $this->counters = [];
        $this->seriesOverflow = 0;
    }

    /**
     * Daftar event yang dikenali (mirror SecurePayload::EVENT_*).
     *
     * @return list<string>
     */
    public static function knownEvents(): array
    {
        return [
            SecurePayload::EVENT_TIMESTAMP_INVALID,
            SecurePayload::EVENT_REPLAY_DETECTED,
            SecurePayload::EVENT_DECRYPT_FAILED,
            SecurePayload::EVENT_SIGNATURE_INVALID,
            SecurePayload::EVENT_KEY_NOT_FOUND,
            SecurePayload::EVENT_NONCE_MISMATCH,
            SecurePayload::EVENT_FILE_STORED,
            SecurePayload::EVENT_FILE_ACCESSED,
            SecurePayload::EVENT_FILE_ACCESS_DENIED,
            SecurePayload::EVENT_FILE_DELETED,
            SecurePayload::EVENT_FILE_WATERMARKED,
            SecurePayload::EVENT_FILE_WATERMARK_FAILED,
            SecurePayload::EVENT_PAYLOAD_SCHEMA_INVALID,
        ];
    }

    /**
     * @param array<string,string> $labels
     */
    private function labelKey(array $labels): string
    {
        ksort($labels);
        return (string) json_encode($labels, JSON_UNESCAPED_SLASHES);
    }

    /**
     * @return array<string,string>
     */
    private function labelKeyDecode(string $key): array
    {
        $decoded = json_decode($key, true);
        if (!is_array($decoded)) {
            return [];
        }
        $out = [];
        foreach ($decoded as $k => $v) {
            $out[(string) $k] = self::labelString($v);
        }
        return $out;
    }

    private static function labelString(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    private static function escapeLabel(string $value): string
    {
        // Prometheus text format: escape \, \n, ", plus tolak CR/NUL (label injection).
        $value = str_replace(["\r", "\0"], '', $value);
        return str_replace(['\\', "\n", '"'], ['\\\\', '\\n', '\\"'], $value);
    }
}
