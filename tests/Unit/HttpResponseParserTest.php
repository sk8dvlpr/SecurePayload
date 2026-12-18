<?php
declare(strict_types=1);

namespace SecurePayload\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SecurePayload\Http\HttpResponseParser;

/**
 * Unit HttpResponseParser.
 */
final class HttpResponseParserTest extends TestCase
{
    public function testFromPartsDecodesJsonBody(): void
    {
        $result = HttpResponseParser::fromParts(200, ['X-Test' => 'abc'], '{"a":1}');
        $this->assertSame(200, $result['status']);
        $this->assertSame('abc', $result['headers']['X-Test']);
        $this->assertSame(['a' => 1], $result['body']);
    }

    public function testParseHeaderBlockBasic(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock("HTTP/1.1 200 OK\r\nX-Test: abc\r\n");
        $this->assertSame('abc', $headers['X-Test']);
    }

    public function testParseHeaderBlockFoldedContinuation(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: initial\r\n continuation-value\r\n"
        );
        $this->assertSame('initial continuation-value', $headers['X-Test']);
    }

    public function testParseHeaderBlockFoldedWithTab(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: initial\r\n\tcontinuation\r\n"
        );
        $this->assertSame('initial continuation', $headers['X-Test']);
    }

    public function testParseHeaderBlockDuplicateHeadersMerge(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: first\r\nX-Test: second\r\n"
        );
        $this->assertSame('first, second', $headers['X-Test']);
    }

    public function testParseHeaderBlockDuplicateMixedCaseMerge(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: first\r\nx-test: second\r\n"
        );
        $this->assertSame('first, second', $headers['X-Test']);
        $this->assertCount(1, $headers);
    }

    public function testParseHeaderBlockDuplicateHeadersMergePreserveOrder(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: first\r\nX-Other: val\r\nX-Test: second\r\n"
        );
        $this->assertSame('first, second', $headers['X-Test']);
        $this->assertSame('val', $headers['X-Other']);
    }

    public function testParseHeaderBlockContinuationSetelahDuplikat(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Test: a\r\nX-Other: v\r\nX-Test: b\r\n continuation\r\n"
        );
        $this->assertSame('a, b continuation', $headers['X-Test']);
        $this->assertSame('v', $headers['X-Other']);
    }

    public function testParseHeaderBlockEmptyValue(): void
    {
        $headers = HttpResponseParser::parseHeaderBlock(
            "HTTP/1.1 200 OK\r\nX-Empty:\r\nX-Test: value\r\n"
        );
        $this->assertSame('', $headers['X-Empty']);
        $this->assertSame('value', $headers['X-Test']);
    }

    public function testParseHeaderBlockMalformedLine(): void
    {
        // Baris tanpa titik dua diabaikan; baris lanjutan tanpa header sebelumnya juga.
        $headers = HttpResponseParser::parseHeaderBlock(
            " tidak valid\r\nJustSomeGarbage\r\nX-Test: value\r\n"
        );
        $this->assertCount(1, $headers);
        $this->assertSame('value', $headers['X-Test']);
    }
}
