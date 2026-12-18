package securepayload_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/sk8dvlpr/securepayload-go/securepayload"
)

const defaultReplaySecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var defaultReplayAEADKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func defaultReplayPair(mode securepayload.Mode) (*securepayload.Client, *securepayload.Client) {
	client := securepayload.New(securepayload.Options{
		Mode:          mode,
		Version:       "5",
		ClientID:      "c1",
		KeyID:         "k1",
		HMACSecretRaw: defaultReplaySecret,
		AEADKeyB64:    defaultReplayAEADKey,
		Clock:         func() int64 { return 1_700_000_000 },
		NonceGen:      func() string { return "AQEBAQEBAQEBAQEBAQEBAQ==" },
	})
	server := securepayload.New(securepayload.Options{
		Mode:          mode,
		Version:       "5",
		HMACSecretRaw: defaultReplaySecret,
		AEADKeyB64:    defaultReplayAEADKey,
		Clock:         func() int64 { return 1_700_000_000 },
	})
	return client, server
}

func TestDefaultReplayStoreRejectsSecondRequest(t *testing.T) {
	for _, mode := range []securepayload.Mode{securepayload.ModeHMAC, securepayload.ModeAEAD, securepayload.ModeBoth} {
		t.Run(string(mode), func(t *testing.T) {
			client, server := defaultReplayPair(mode)
			headers, body, err := client.BuildHeadersAndBody("https://example.test/v1/pay?a=1", "POST", map[string]interface{}{"amount": 100}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res := server.Verify(headers, body, "POST", "/v1/pay", "a=1"); !res.OK {
				t.Fatalf("first verify failed: %s (status %d)", res.Error, res.Status)
			}
			second := server.Verify(headers, body, "POST", "/v1/pay", "a=1")
			if second.OK || second.Status != securepayload.StatusUnauthorized {
				t.Fatalf("second verify ok=%v status=%d want 401", second.OK, second.Status)
			}
		})
	}
}

func TestDefaultReplayStoreNotBurnedByInvalidAuth(t *testing.T) {
	client, server := defaultReplayPair(securepayload.ModeBoth)
	headers, body, err := client.BuildHeadersAndBody("https://example.test/v1/pay", "POST", map[string]interface{}{"amount": 100}, nil)
	if err != nil {
		t.Fatal(err)
	}

	bad := cloneHeaders(headers)
	bad["X-Signature"] = "invalid"
	if res := server.Verify(bad, body, "POST", "/v1/pay", ""); res.OK || res.Status != securepayload.StatusUnauthorized {
		t.Fatalf("invalid auth ok=%v status=%d want 401", res.OK, res.Status)
	}

	if res := server.Verify(headers, body, "POST", "/v1/pay", ""); !res.OK {
		t.Fatalf("valid verify after invalid auth failed: %s (status %d)", res.Error, res.Status)
	}
}

func TestInjectedReplayStoreStillUsed(t *testing.T) {
	calls := 0
	client := securepayload.New(securepayload.Options{
		Mode:          securepayload.ModeBoth,
		Version:       "5",
		ClientID:      "c1",
		KeyID:         "k1",
		HMACSecretRaw: defaultReplaySecret,
		AEADKeyB64:    defaultReplayAEADKey,
		Clock:         func() int64 { return 1_700_000_000 },
		NonceGen:      func() string { return "AQEBAQEBAQEBAQEBAQEBAQ==" },
	})
	server := securepayload.New(securepayload.Options{
		Mode:          securepayload.ModeBoth,
		Version:       "5",
		HMACSecretRaw: defaultReplaySecret,
		AEADKeyB64:    defaultReplayAEADKey,
		Clock:         func() int64 { return 1_700_000_000 },
		ReplayStore: func(key string, ttl int) bool {
			calls++
			if ttl != 120+60 {
				t.Errorf("ttl=%d want 180", ttl)
			}
			return true
		},
	})
	headers, body, err := client.BuildHeadersAndBody("https://example.test/v1/pay", "POST", map[string]interface{}{"amount": 100}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := server.Verify(headers, body, "POST", "/v1/pay", ""); !res.OK {
		t.Fatalf("verify failed: %s", res.Error)
	}
	if calls != 1 {
		t.Fatalf("external store calls=%d want 1", calls)
	}
}
