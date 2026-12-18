package securepayload_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sk8dvlpr/securepayload-go/securepayload"
	spcrypto "github.com/sk8dvlpr/securepayload-go/securepayload/crypto"
)

const (
	strictHMACSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	strictNonce      = "AQEBAQEBAQEBAQEBAQEBAQ=="
	strictRespNonce  = "AgICAgICAgICAgICAgICAg=="
	strictNow        = int64(1_700_000_000)
)

var strictAEADKeyB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func strictClock() int64 { return strictNow }

func strictInvalidNonces() []struct {
	label string
	value string
} {
	noncanonical := strings.TrimSuffix(strictNonce, "Q==") + "R=="
	return []struct {
		label string
		value string
	}{
		{"15-byte", "bm9uY2UxMjM0NTY3ODkw"},
		{"missing-padding", strings.TrimRight(strictNonce, "=")},
		{"trailing-space", strictNonce + " "},
		{"inner-space", strictNonce[:4] + " " + strictNonce[4:]},
		{"tab", strictNonce + "\t"},
		{"newline", strictNonce + "\n"},
		{"noncanonical-pad-bits", noncanonical},
		{"empty", ""},
	}
}

func strictNonceMutations(base string) []struct {
	label string
	value string
} {
	return []struct {
		label string
		value string
	}{
		{"remove-padding", strings.TrimRight(base, "=")},
		{"trailing-space", base + " "},
		{"inner-space", base[:4] + " " + base[4:]},
		{"tab", base + "\t"},
		{"newline", base + "\n"},
		{"noncanonical-pad-bits", noncanonicalPadBits(base)},
	}
}

func noncanonicalPadBits(base string) string {
	if !strings.HasSuffix(base, "==") || len(base) < 4 {
		return base
	}
	i := len(base) - 3
	replacement := byte(0)
	switch base[i] {
	case 'A':
		replacement = 'B'
	case 'Q':
		replacement = 'R'
	case 'g':
		replacement = 'h'
	case 'w':
		replacement = 'x'
	default:
		return base
	}
	return base[:i] + string(replacement) + "=="
}

func strictServer(mode securepayload.Mode, store securepayload.ReplayStore) *securepayload.Client {
	return securepayload.New(securepayload.Options{
		Mode:          mode,
		Version:       "5",
		HMACSecretRaw: strictHMACSecret,
		AEADKeyB64:    strictAEADKeyB64,
		Clock:         strictClock,
		ReplayStore:   store,
	})
}

func strictClient(mode securepayload.Mode, nonceGen func() string) *securepayload.Client {
	return securepayload.New(securepayload.Options{
		Mode:          mode,
		Version:       "5",
		ClientID:      "c1",
		KeyID:         "k1",
		HMACSecretRaw: strictHMACSecret,
		AEADKeyB64:    strictAEADKeyB64,
		Clock:         strictClock,
		NonceGen:      nonceGen,
	})
}

func strictErrorStatus(t *testing.T, err error) int {
	t.Helper()
	var spErr *securepayload.Error
	if !errors.As(err, &spErr) {
		t.Fatalf("expected *securepayload.Error, got %T: %v", err, err)
	}
	return spErr.Status
}

func TestStrictNonceRequestValidAndMutations(t *testing.T) {
	for _, mode := range []securepayload.Mode{securepayload.ModeAEAD, securepayload.ModeBoth} {
		t.Run(string(mode), func(t *testing.T) {
			client := strictClient(mode, func() string { return strictNonce })
			headers, body, err := client.BuildHeadersAndBody(
				"https://example.test/v1/pay?a=1",
				"POST",
				map[string]interface{}{"amount": 100},
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			if headers["X-Nonce"] != strictNonce {
				t.Fatalf("X-Nonce=%q want %q", headers["X-Nonce"], strictNonce)
			}

			storeCalls := 0
			result := strictServer(mode, func(string, int) bool {
				storeCalls++
				return true
			}).Verify(headers, body, "POST", "/v1/pay", "a=1")
			if !result.OK {
				t.Fatalf("valid verify failed: %s (status %d)", result.Error, result.Status)
			}
			if storeCalls != 1 {
				t.Fatalf("replay store calls=%d want 1", storeCalls)
			}

			for _, mut := range strictNonceMutations(strictNonce) {
				calls := 0
				mutated := make(map[string]string, len(headers))
				for k, v := range headers {
					mutated[k] = v
				}
				mutated["X-Nonce"] = mut.value
				res := strictServer(mode, func(string, int) bool {
					calls++
					return true
				}).Verify(mutated, body, "POST", "/v1/pay", "a=1")
				if res.OK || res.Status != securepayload.StatusBadRequest {
					t.Fatalf("%s: ok=%v status=%d want 400 (%s)", mut.label, res.OK, res.Status, res.Error)
				}
				if calls != 0 {
					t.Fatalf("%s: replay store called %d times before validation", mut.label, calls)
				}
			}
		})
	}
}

func TestStrictNonceReplaySecondRequest(t *testing.T) {
	for _, mode := range []securepayload.Mode{securepayload.ModeAEAD, securepayload.ModeBoth} {
		t.Run(string(mode), func(t *testing.T) {
			client := strictClient(mode, func() string { return strictNonce })
			headers, body, err := client.BuildHeadersAndBody(
				"https://example.test/v1/pay?a=1",
				"POST",
				map[string]interface{}{"amount": 100},
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			seen := make(map[string]bool)
			var gotKey string
			server := strictServer(mode, func(key string, _ int) bool {
				gotKey = key
				if seen[key] {
					return false
				}
				seen[key] = true
				return true
			})
			if res := server.Verify(headers, body, "POST", "/v1/pay", "a=1"); !res.OK {
				t.Fatalf("first verify failed: %s", res.Error)
			}
			wantSum := sha256.Sum256([]byte("c1|k1|" + strictNonce))
			if want := fmt.Sprintf("%x", wantSum[:]); gotKey != want {
				t.Fatalf("replay key=%s want %s", gotKey, want)
			}
			second := server.Verify(headers, body, "POST", "/v1/pay", "a=1")
			if second.OK || second.Status != securepayload.StatusUnauthorized {
				t.Fatalf("second verify ok=%v status=%d want 401", second.OK, second.Status)
			}
		})
	}
}

func TestStrictNoncePrimitiveRejectsInvalid(t *testing.T) {
	for _, bad := range strictInvalidNonces() {
		if got, ok := spcrypto.CanonicalNonceB64(bad.value); ok || got != "" {
			t.Fatalf("%s: CanonicalNonceB64=%q,%v want empty,false", bad.label, got, ok)
		}
		if _, ok := spcrypto.DecodeNonceStrict(bad.value); ok {
			t.Fatalf("%s: DecodeNonceStrict accepted invalid", bad.label)
		}
		if got := spcrypto.AeadNonceFrom(bad.value, "POST", "/v1/pay", "a=1", "5"); got != nil {
			t.Fatalf("%s: AeadNonceFrom=%x want nil", bad.label, got)
		}
		if got := spcrypto.RespAeadNonceFrom(bad.value, strictNonce); got != nil {
			t.Fatalf("%s: RespAeadNonceFrom=%x want nil", bad.label, got)
		}
	}
	seed, ok := spcrypto.DecodeNonceStrict(strictNonce)
	if !ok || len(seed) != 16 {
		t.Fatalf("valid DecodeNonceStrict=%x,%v want 16 bytes", seed, ok)
	}
	if got := spcrypto.AeadNonceFrom(strictNonce, "POST", "/v1/pay", "a=1", "5"); len(got) != 24 {
		t.Fatalf("valid AeadNonceFrom len=%d want 24", len(got))
	}
	if got := spcrypto.RespAeadNonceFrom(strictRespNonce, strictNonce); len(got) != 24 {
		t.Fatalf("valid RespAeadNonceFrom len=%d want 24", len(got))
	}
}

func TestStrictNonceClientGeneratorRejected(t *testing.T) {
	for _, mode := range []securepayload.Mode{securepayload.ModeHMAC, securepayload.ModeAEAD, securepayload.ModeBoth} {
		for _, bad := range strictInvalidNonces() {
			client := strictClient(mode, func() string { return bad.value })
			_, _, err := client.BuildHeadersAndBody(
				"https://example.test/v1/pay",
				"POST",
				map[string]interface{}{"a": 1},
				nil,
			)
			if err == nil {
				t.Fatalf("mode=%s %s: expected error", mode, bad.label)
			}
			if status := strictErrorStatus(t, err); status != securepayload.StatusBadRequest {
				t.Fatalf("mode=%s %s: status=%d want 400", mode, bad.label, status)
			}
		}
	}
}

func TestStrictNonceBuildAndVerifyResponse(t *testing.T) {
	server := securepayload.New(securepayload.Options{
		Mode:          securepayload.ModeBoth,
		Version:       "5",
		HMACSecretRaw: strictHMACSecret,
		AEADKeyB64:    strictAEADKeyB64,
		Clock:         strictClock,
		RespNonceGen:  func() string { return strictRespNonce },
	})
	requestHeaders := map[string]string{
		"X-Client-ID":         "c1",
		"X-Key-ID":            "k1",
		"X-Signature-Version": "5",
		"X-Nonce":             strictNonce,
	}

	for _, bad := range strictInvalidNonces() {
		req := cloneHeaders(requestHeaders)
		req["X-Nonce"] = bad.value
		if _, _, err := server.BuildResponse(req, map[string]interface{}{"ok": true}); err == nil || strictErrorStatus(t, err) != securepayload.StatusBadRequest {
			t.Fatalf("BuildResponse invalid request nonce %s: err=%v", bad.label, err)
		}
	}

	for _, bad := range strictInvalidNonces() {
		badServer := securepayload.New(securepayload.Options{
			Mode:          securepayload.ModeBoth,
			Version:       "5",
			HMACSecretRaw: strictHMACSecret,
			AEADKeyB64:    strictAEADKeyB64,
			Clock:         strictClock,
			RespNonceGen:  func() string { return bad.value },
		})
		if _, _, err := badServer.BuildResponse(requestHeaders, map[string]interface{}{"ok": true}); err == nil || strictErrorStatus(t, err) != securepayload.StatusBadRequest {
			t.Fatalf("BuildResponse invalid resp nonce %s: err=%v", bad.label, err)
		}
	}

	respHeaders, respBody, err := server.BuildResponse(requestHeaders, map[string]interface{}{"ok": true})
	if err != nil {
		t.Fatal(err)
	}
	client := securepayload.New(securepayload.Options{
		Mode:          securepayload.ModeBoth,
		Version:       "5",
		HMACSecretRaw: strictHMACSecret,
		AEADKeyB64:    strictAEADKeyB64,
		Clock:         strictClock,
	})
	if res := client.VerifyResponse(respHeaders, respBody, strictNonce); !res.OK {
		t.Fatalf("valid VerifyResponse failed: %s (status %d)", res.Error, res.Status)
	}

	for _, bad := range append(strictInvalidNonces(), strictNonceMutations(strictNonce)...) {
		res := client.VerifyResponse(respHeaders, respBody, bad.value)
		if res.OK || res.Status != securepayload.StatusBadRequest {
			t.Fatalf("VerifyResponse invalid req nonce %s: ok=%v status=%d want 400", bad.label, res.OK, res.Status)
		}
	}
	for _, bad := range append(strictInvalidNonces(), strictNonceMutations(strictRespNonce)...) {
		resp := cloneHeaders(respHeaders)
		resp["X-Resp-Nonce"] = bad.value
		res := client.VerifyResponse(resp, respBody, strictNonce)
		if res.OK || res.Status != securepayload.StatusBadRequest {
			t.Fatalf("VerifyResponse invalid resp nonce %s: ok=%v status=%d want 400", bad.label, res.OK, res.Status)
		}
	}
}

func cloneHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
