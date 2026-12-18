package securepayload

import "sync"

type KeyLoader func(clientID, keyID string) LoadedKeys

type ReplayStore func(cacheKey string, ttl int) bool

type Options struct {
	Mode     Mode
	SignAlg  SignAlg
	Version  string
	ClientID string
	KeyID    string

	HMACSecretRaw             string
	AEADKeyB64                string
	Ed25519SecretKeyB64       string
	Ed25519PublicKeyB64       string
	Ed25519SecretKeyServerB64 string
	Ed25519PublicKeyServerB64 string

	DeriveKeys    bool
	BindHeaders   []string
	AllowLegacyV4 bool
	ReplayTTL     int
	ClockSkew     int
	KeyLoader     KeyLoader
	ReplayStore   ReplayStore
	Clock         func() int64
	NonceGen      func() string
	RespNonceGen  func() string
}

func (o Options) withDefaults() Options {
	if o.Mode == "" {
		o.Mode = ModeBoth
	}
	if o.SignAlg == "" {
		o.SignAlg = SignAlgHMAC
	}
	if o.Version == "" {
		o.Version = DefaultVersion
	}
	if o.ReplayTTL == 0 {
		o.ReplayTTL = 120
	}
	if o.ClockSkew == 0 {
		o.ClockSkew = 60
	}
	if o.Clock == nil {
		o.Clock = func() int64 { return unixNow() }
	}
	if o.NonceGen == nil {
		o.NonceGen = genNonceB64
	}
	if o.RespNonceGen == nil {
		o.RespNonceGen = genNonceB64
	}
	if o.ReplayStore == nil {
		o.ReplayStore = newMemoryReplayStore()
	}
	return o
}

// newMemoryReplayStore menyimpan nonce yang sudah dipakai selama TTL (single-process).
// Untuk produksi multi-proses, injeksi ReplayStore bersama (mis. Redis/Memcached).
func newMemoryReplayStore() ReplayStore {
	var mu sync.Mutex
	seen := make(map[string]int64)
	return func(cacheKey string, ttl int) bool {
		now := unixNow()
		mu.Lock()
		defer mu.Unlock()
		for k, exp := range seen {
			if now >= exp {
				delete(seen, k)
			}
		}
		if exp, ok := seen[cacheKey]; ok && now < exp {
			return false
		}
		seen[cacheKey] = now + int64(ttl)
		return true
	}
}
