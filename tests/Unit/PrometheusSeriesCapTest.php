<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\Observability\PrometheusSecurityExporter;
use SecurePayload\SecurePayload;

/**
 * Regression test DOS-04 — cap cardinality label pada PrometheusSecurityExporter.
 *
 * Sebelum fix: $counters tumbuh tak terbatas saat includeClientId/includeKeyId
 * aktif (setiap clientId/keyId melahirkan seri baru). Setelah fix: kombinasi
 * label BARU berhenti dicatat di atas cap (konstruktor `maxLabelSeries`,
 * default `MAX_LABEL_SERIES`), dihitung ke counter overflow; seri yang sudah
 * ada tidak pernah di-reset; output normal-volume tidak berubah.
 */
final class PrometheusSeriesCapTest extends TestCase
{
    public function testCapStopsNewSeriesAndOverflowIncrements(): void
    {
        $exporter = new PrometheusSecurityExporter([
            'includeClientId' => true,
            'maxLabelSeries' => 3,
        ]);

        // 3 kombinasi pertama → masuk counter.
        foreach (['c1', 'c2', 'c3'] as $cid) {
            $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, ['clientId' => $cid]);
        }
        $this->assertSame(0, $exporter->getOverflowCount());

        // Kombinasi baru → ditolak, overflow bertambah; seri tetap 3.
        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, ['clientId' => 'c4']);
        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, ['clientId' => 'c5']);
        $exporter->record(SecurePayload::EVENT_SIGNATURE_INVALID, ['clientId' => 'c4']);

        $this->assertSame(3, $exporter->getOverflowCount());

        $out = $exporter->render();
        $this->assertSame(3, substr_count($out, 'security_events_total{'));
        $this->assertStringContainsString('client_id="c1"', $out);
        $this->assertStringNotContainsString('client_id="c4"', $out);
        $this->assertStringNotContainsString('client_id="c5"', $out);

        // Baris overflow render additif ( baru muncul saat >0 ).
        $this->assertSame('securepayload_security_event_series_overflow_total 3', $this->overflowLine($out));
    }

    public function testExistingSeriesKeepGrowingAfterCapNotReset(): void
    {
        $exporter = new PrometheusSecurityExporter(['maxLabelSeries' => 1]);

        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, []);
        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, []); // seri sama tetap naik.
        $this->assertSame(0, $exporter->getOverflowCount());

        // Seri baru ditolak; seri lama lanjut.
        $exporter->record(SecurePayload::EVENT_DECRYPT_FAILED, []);
        $this->assertSame(1, $exporter->getOverflowCount());
        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, []);
        $this->assertSame(1, $exporter->getOverflowCount());

        $this->assertStringContainsString('security_events_total{event="' . SecurePayload::EVENT_REPLAY_DETECTED . '"} 3', $exporter->render());
        $this->assertStringNotContainsString('security_events_total{event="' . SecurePayload::EVENT_DECRYPT_FAILED . '"}', $exporter->render());
    }

    public function testNoOverflowLineForNormalVolume(): void
    {
        $exporter = new PrometheusSecurityExporter([
            'includeClientId' => true,
            'includeKeyId' => true,
            'maxLabelSeries' => 100,
        ]);
        for ($i = 0; $i < 50; $i++) {
            $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, ['clientId' => 'c' . $i, 'keyId' => 'k' . $i]);
        }

        $out = $exporter->render();
        $this->assertSame(0, $exporter->getOverflowCount());
        $this->assertStringNotContainsString('series_overflow', $out);
        // 50 kombinasi distinct di bawah cap 100 → 50 seri, tanpa overflow.
        $this->assertSame(50, substr_count($out, 'security_events_total{'));
        $this->assertStringNotContainsString('# HELP securepayload_security_event_series_overflow_total', $out);
    }

    public function testInvalidCapFallsBackToConst(): void
    {
        // maxLabelSeries tak valid (<1 / bukan int) → fallback konstanta,
        // tidak pernah membuat cap tak sengaja terpasang (atau exceptions).
        foreach ([0, -5, '10', null, false, 1.5] as $bad) {
            $exporter = new PrometheusSecurityExporter(['maxLabelSeries' => $bad]);
            $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, ['a' => 1]);
            // 2 kombinasi jauh di bawah const 10k — tidak boleh overflow.
            $this->assertSame(0, $exporter->getOverflowCount(), 'cap=' . var_export($bad, true));
        }
        $this->assertSame(10000, PrometheusSecurityExporter::MAX_LABEL_SERIES);
    }

    public function testResetClearsOverflowToo(): void
    {
        $exporter = new PrometheusSecurityExporter(['maxLabelSeries' => 1]);
        $exporter->record(SecurePayload::EVENT_REPLAY_DETECTED, []);
        $exporter->record(SecurePayload::EVENT_DECRYPT_FAILED, []);
        $this->assertSame(1, $exporter->getOverflowCount());

        $exporter->reset();
        $this->assertSame(0, $exporter->getOverflowCount());
        $out = $exporter->render();
        $this->assertStringNotContainsString('series_overflow', $out);
        $this->assertSame('securepayload_security_events_total{event=""} 0', trim(explode("\n", $out)[2]));
    }

    private function overflowLine(string $render): string|false
    {
        foreach (explode("\n", $render) as $line) {
            if (str_starts_with($line, 'securepayload_security_event_series_overflow_total ')) {
                return $line;
            }
        }
        return false;
    }
}
