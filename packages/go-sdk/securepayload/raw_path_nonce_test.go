package securepayload_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/sk8dvlpr/securepayload-go/securepayload"
	spcrypto "github.com/sk8dvlpr/securepayload-go/securepayload/crypto"
)

func expectedV5Nonce(nonceB64, method, normalizedPath, qStr string) []byte {
	seed, _ := base64.StdEncoding.DecodeString(nonceB64)
	msg := append([]byte("v5\n"+method+"\n"+normalizedPath+"\n"+qStr+"\n"), seed...)
	sum := sha256.Sum256(msg)
	return sum[:24]
}

func TestRawPathAeadNonceSingleNormalize(t *testing.T) {
	nonceB64 := base64.StdEncoding.EncodeToString([]byte("nonce12345678901"))
	rawPath := "/a/%252e%252e/b"
	qStr := "a=1"

	norm := spcrypto.NormalizePath(rawPath, "5")
	if norm != "/a/%2e%2e/b" {
		t.Fatalf("NormalizePath(%q) = %q, want /a/%%2e%%2e/b", rawPath, norm)
	}
	if doubleNorm := spcrypto.NormalizePath(norm, "5"); doubleNorm != "/b" {
		t.Fatalf("double NormalizePath = %q, want /b", doubleNorm)
	}

	expected := expectedV5Nonce(nonceB64, "POST", norm, qStr)
	got := spcrypto.AeadNonceFrom(nonceB64, "POST", rawPath, qStr, "5")
	if !bytes.Equal(got, expected) {
		t.Fatalf("nonce = %x, want %x", got, expected)
	}
	doubleNorm := spcrypto.AeadNonceFrom(nonceB64, "POST", norm, qStr, "5")
	if bytes.Equal(doubleNorm, expected) {
		t.Fatalf("nonce double-normalized tidak boleh sama dengan expected")
	}
}

func TestClientServerRawPathAeadNonce(t *testing.T) {
	keyB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	nonceB64 := base64.StdEncoding.EncodeToString([]byte("nonce12345678901"))
	rawPath := "/a/%252e%252e/b"
	qStr := "a=1"
	expected := expectedV5Nonce(nonceB64, "POST", "/a/%2e%2e/b", qStr)

	client := securepayload.New(securepayload.Options{
		Mode:       securepayload.ModeAEAD,
		Version:    "5",
		ClientID:   "c1",
		KeyID:      "k1",
		AEADKeyB64: keyB64,
		Clock:      func() int64 { return 1_700_000_000 },
		NonceGen:   func() string { return nonceB64 },
	})
	headers, body, err := client.BuildHeadersAndBody(
		"https://example.test"+rawPath+"?"+qStr,
		"POST",
		map[string]interface{}{"amount": 100},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := headers["X-AEAD-Nonce"]; got != base64.StdEncoding.EncodeToString(expected) {
		t.Fatalf("X-AEAD-Nonce = %q, want %q", got, base64.StdEncoding.EncodeToString(expected))
	}
	canonical, err := base64.StdEncoding.DecodeString(headers["X-Canonical-Request"])
	if err != nil {
		t.Fatal(err)
	}
	if want := "POST\n/a/%2e%2e/b\na=1"; string(canonical) != want {
		t.Fatalf("X-Canonical-Request = %q, want %q", canonical, want)
	}

	server := securepayload.New(securepayload.Options{
		Mode:        securepayload.ModeAEAD,
		Version:     "5",
		AEADKeyB64:  keyB64,
		Clock:       func() int64 { return 1_700_000_000 },
		ReplayStore: func(string, int) bool { return true },
	})
	result := server.Verify(headers, body, "POST", rawPath, qStr)
	if !result.OK {
		t.Fatalf("verify failed: %s (status %d)", result.Error, result.Status)
	}
}
