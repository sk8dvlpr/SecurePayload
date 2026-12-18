package spcrypto

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	HMACAlg    = "HMAC-SHA256"
	Ed25519Alg = "ED25519"
	AEADAlg    = "XCHACHA20-POLY1305-IETF"
)

func fromHex(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'A' && b <= 'F':
		return int(b - 'A' + 10)
	case b >= 'a' && b <= 'f':
		return int(b - 'a' + 10)
	}
	return -1
}

// rawURLDecode meniru PHP rawurldecode: decode %XX valid, biarkan '%' rusak apa adanya, '+' tidak jadi spasi.
func rawURLDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi := fromHex(s[i+1])
			lo := fromHex(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte((hi << 4) | lo))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func NormalizePath(path string, version ...string) string {
	ver := "5"
	if len(version) > 0 && version[0] != "" {
		ver = version[0]
	}
	if ver != "5" {
		if path == "" {
			return "/"
		}
		prefixed := "/" + strings.TrimLeft(path, "/")
		if len(prefixed) > 1 {
			return strings.TrimRight(prefixed, "/")
		}
		return prefixed
	}
	decoded := rawURLDecode(path)
	if decoded == "" {
		return "/"
	}
	stack := make([]string, 0)
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "" || segment == "." {
			continue
		}
		if segment == ".." {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		stack = append(stack, segment)
	}
	if len(stack) == 0 {
		return "/"
	}
	return "/" + strings.Join(stack, "/")
}

func CanonicalQuery(q map[string]interface{}) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, rawURLEncode(k)+"="+rawURLEncode(formatQueryValue(q[k])))
	}
	return strings.Join(parts, "&")
}

func formatQueryValue(v interface{}) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case []interface{}:
		ss := make([]string, len(t))
		for i, item := range t {
			ss[i] = formatQueryValue(item)
		}
		return strings.Join(ss, ",")
	case []string:
		return strings.Join(t, ",")
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func rawURLEncode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func HMACMessage(ver, clientID, keyID, ts, nonceB64, method, path, qStr, digestB64 string) string {
	lines := []string{
		"v" + ver,
		"client=" + clientID,
		"key=" + keyID,
		"ts=" + ts,
		"nonce=" + nonceB64,
		"m=" + method,
		"p=" + path,
		"q=" + qStr,
		"bd=sha256:" + digestB64,
		"",
	}
	return strings.Join(lines, "\n")
}

func RespMessage(ver, reqNonceB64, respTs, respNonceB64, digestB64 string) string {
	lines := []string{
		"resp-v" + ver,
		"req-nonce=" + reqNonceB64,
		"resp-ts=" + respTs,
		"resp-nonce=" + respNonceB64,
		"bd=sha256:" + digestB64,
		"",
	}
	return strings.Join(lines, "\n")
}

func BuildRequestAeadAad(version, ts string, boundHeaders map[string]string, context ...string) string {
	names := make([]string, 0, len(boundHeaders))
	for n := range boundHeaders {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	if version == "5" {
		if len(context) < 5 {
			panic("Parameter konteks AAD v5 wajib diisi")
		}
		parts = []string{
			"v5",
			"ts=" + ts,
			"client=" + context[0],
			"key=" + context[1],
			"m=" + strings.ToUpper(context[2]),
			"p=" + context[3],
			"q=" + context[4],
		}
	} else {
		parts = []string{"v" + version, "ts=" + ts}
	}
	for _, n := range names {
		parts = append(parts, "h:"+n+"="+boundHeaders[n])
	}
	return strings.Join(parts, "\n")
}

func BuildResponseAeadAad(version, reqNonceB64, respTs string) string {
	return "resp-v" + version + "|req=" + reqNonceB64 + "|ts=" + respTs
}

// DecodeNonceStrict mendekode nonce Base64 standar kanonik dari tepat 16 byte.
func DecodeNonceStrict(v string) ([]byte, bool) {
	if len(v) != 24 || !strings.HasSuffix(v, "==") {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != 16 {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(b) != v {
		return nil, false
	}
	return b, true
}

// CanonicalNonceB64 mengembalikan bentuk Base64 kanonik nonce bila valid.
func CanonicalNonceB64(v string) (string, bool) {
	b, ok := DecodeNonceStrict(v)
	if !ok {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(b), true
}

func AeadNonceFrom(nonceB64, method, path, qStr string, version ...string) []byte {
	ver := "5"
	if len(version) > 0 && version[0] != "" {
		ver = version[0]
	}
	seed, ok := DecodeNonceStrict(nonceB64)
	if !ok {
		return nil
	}
	prefix := strings.ToUpper(method) + "\n" + NormalizePath(path, ver) + "\n" + qStr + "\n"
	if ver == "5" {
		prefix = "v5\n" + prefix
	}
	msg := append([]byte(prefix), seed...)
	sum := sha256.Sum256(msg)
	return sum[:24]
}

func RespAeadNonceFrom(respNonceB64, reqNonceB64 string) []byte {
	seed, ok := DecodeNonceStrict(respNonceB64)
	if !ok {
		return nil
	}
	msg := append([]byte("response\n"+reqNonceB64+"\n"), seed...)
	sum := sha256.Sum256(msg)
	return sum[:24]
}

func SafeB64Decode(v string) []byte {
	if v == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}
