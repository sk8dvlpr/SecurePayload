<?php

declare(strict_types=1);

namespace SecurePayload\Tests\Conformance;

use PHPUnit\Framework\TestCase;
use SecurePayload\SecurePayload;

/**
 * Vektor primitif protokol v5.
 */
final class V5PrimitiveVectorsTest extends TestCase
{
    private static function fixture(string $name): array
    {
        return FixtureLoader::loadFile(FixtureLoader::root('v5') . '/primitive/' . $name . '.json');
    }

    public function testNormalizePathV5Vectors(): void
    {
        $data = self::fixture('normalize-path');
        foreach ($data['cases'] as $case) {
            $this->assertSame($case['expected'], SecurePayload::normalizePath($case['input']), 'normalizePath default v5');
            $this->assertSame($case['expected'], SecurePayload::normalizePath($case['input'], '5'));
        }
    }

    public function testNormalizePathLegacyV4Dipertahankan(): void
    {
        $this->assertSame('/api/v1/resource', SecurePayload::normalizePath('/api/v1/resource', '4'));
        $this->assertSame('/api/v1', SecurePayload::normalizePath('/api/v1/', '4'));
        $this->assertSame('/a/./b/../c', SecurePayload::normalizePath('/a/./b/../c', '4'));
    }

    public function testCanonicalQueryVectors(): void
    {
        $data = self::fixture('canonical-query');
        foreach ($data['cases'] as $case) {
            $this->assertSame($case['expected'], SecurePayload::canonicalQuery($case['input']));
        }
    }

    public function testBodyDigestVector(): void
    {
        $data = self::fixture('body-digest');
        $this->assertSame($data['expected']['digest_b64'], SecurePayload::bodyDigestB64($data['input']['json']));
    }

    public function testHmacMessageV5Vector(): void
    {
        $data = self::fixture('hmac-message');
        $in = $data['input'];
        $msg = SecurePayload::hmacMessage(
            $in['version'],
            $in['clientId'],
            $in['keyId'],
            $in['timestamp'],
            $in['nonce_b64'],
            $in['method'],
            $in['path'],
            SecurePayload::canonicalQuery($in['query']),
            $in['body_digest_b64']
        );
        $this->assertSame($data['expected']['message'], $msg);
        $this->assertStringStartsWith("v5\n", $msg);
    }

    public function testAeadNonceRequestV5Vector(): void
    {
        $data = self::fixture('aead-nonce-request');
        $in = $data['input'];
        $nonce = SecurePayload::aeadNonceFrom(
            $in['nonce_b64'],
            $in['method'],
            $in['path'],
            $in['query_string'],
            '5'
        );
        $this->assertSame($data['expected']['nonce_hex'], bin2hex($nonce));
    }

    public function testAeadAadRequestV5Vector(): void
    {
        $data = self::fixture('aead-aad-request');
        $in = $data['input'];
        $aad = SecurePayload::buildRequestAeadAad(
            $in['version'],
            $in['timestamp'],
            $in['bound_headers'],
            $in['client_id'],
            $in['key_id'],
            $in['method'],
            $in['path'],
            $in['query_string']
        );
        $this->assertSame($data['expected']['aad'], $aad);
        $this->assertStringContainsString("\nclient=conf-client\n", $aad);
        $this->assertStringContainsString("\nkey=conf-key-v1\n", $aad);
        $this->assertStringContainsString("\nm=POST\n", $aad);
        $this->assertStringContainsString("\np=/v1/pay\n", $aad);
        $this->assertStringContainsString("\nq=a=1&b=2\n", $aad);
    }

    public function testRespMessageV5Vector(): void
    {
        $data = self::fixture('resp-message');
        $in = $data['input'];
        $msg = SecurePayload::respMessage(
            $in['version'],
            $in['req_nonce_b64'],
            $in['resp_timestamp'],
            $in['resp_nonce_b64'],
            $in['body_digest_b64']
        );
        $this->assertSame($data['expected']['message'], $msg);
    }

    public function testRespAeadNonceVector(): void
    {
        $data = self::fixture('resp-aead-nonce');
        $nonce = SecurePayload::respAeadNonceFrom($data['input']['resp_nonce_b64'], $data['input']['req_nonce_b64']);
        $this->assertSame($data['expected']['nonce_hex'], bin2hex($nonce));
    }

    public function testRespAeadAadV5Vector(): void
    {
        $data = self::fixture('resp-aead-aad');
        $in = $data['input'];
        $aad = SecurePayload::buildResponseAeadAad($in['version'], $in['req_nonce_b64'], $in['resp_timestamp']);
        $this->assertSame($data['expected']['aad'], $aad);
    }

    public function testHkdfDeriveVectors(): void
    {
        $data = self::fixture('hkdf-derive');
        foreach ($data['cases'] as $i => $case) {
            $this->assertSame($case['expected_hex'], bin2hex(SecurePayload::deriveKey($case['master'], $case['purpose'])), "hkdf v5 kasus #$i");
        }
    }
}
