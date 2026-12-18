package middleware_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
	"github.com/sk8dvlpr/securepayload-go/middleware"
	"github.com/sk8dvlpr/securepayload-go/securepayload"
)

// TestMiddlewareRawPathV5 memastikan Gin/Echo/Fiber meneruskan raw path (sebelum decode)
// ke Verify sehingga request yang dibangun client v5 (EscapedPath) lolos, bukan 401.
func TestMiddlewareRawPathV5(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rawPaths := []string{
		"/a/%252e%252e/b",
		"/a/%2e%2e/b",
		"/a%2Fb",
	}
	// Nama subtest + path yang didaftarkan di router (decoded/normalized oleh framework
	// diperlakukan sebagai path terpisah; middleware tetap memakai raw path).
	for _, rawPath := range rawPaths {
		t.Run("gin "+rawPath, func(t *testing.T) {
			client, server := rawPathPair(t, securepayload.ModeBoth)
			headers, body, err := client.BuildHeadersAndBody("https://api.test"+rawPath+"?a=1", "POST", map[string]interface{}{"ok": true}, nil)
			if err != nil {
				t.Fatalf("BuildHeadersAndBody: %v", err)
			}

			r := gin.New()
			r.Use(middleware.GinVerify(server))
			r.POST("/*rest", func(c *gin.Context) {
				res, ok := middleware.GinVerifyResult(c)
				if !ok || !res.OK {
					t.Errorf("expected verify result in context")
				}
				c.JSON(200, gin.H{"ok": true})
			})

			req := httptest.NewRequest(http.MethodPost, rawPath+"?a=1", bytes.NewBufferString(body))
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})

		t.Run("echo "+rawPath, func(t *testing.T) {
			client, server := rawPathPair(t, securepayload.ModeBoth)
			headers, body, err := client.BuildHeadersAndBody("https://api.test"+rawPath+"?a=1", "POST", map[string]interface{}{"ok": true}, nil)
			if err != nil {
				t.Fatalf("BuildHeadersAndBody: %v", err)
			}

			e := echo.New()
			e.Use(middleware.EchoVerify(server))
			e.POST("/*", func(c echo.Context) error {
				res, ok := middleware.EchoVerifyResult(c)
				if !ok || !res.OK {
					t.Errorf("expected verify result in context")
				}
				return c.JSON(200, map[string]bool{"ok": true})
			})

			req := httptest.NewRequest(http.MethodPost, rawPath+"?a=1", bytes.NewBufferString(body))
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})

		t.Run("fiber "+rawPath, func(t *testing.T) {
			client, server := rawPathPair(t, securepayload.ModeBoth)
			headers, body, err := client.BuildHeadersAndBody("https://api.test"+rawPath+"?a=1", "POST", map[string]interface{}{"ok": true}, nil)
			if err != nil {
				t.Fatalf("BuildHeadersAndBody: %v", err)
			}

			app := fiber.New()
			app.Use(middleware.FiberVerify(server))
			app.Post("/*", func(c *fiber.Ctx) error {
				res, ok := middleware.FiberVerifyResult(c)
				if !ok || !res.OK {
					t.Errorf("expected verify result in context")
				}
				return c.JSON(fiber.Map{"ok": true})
			})

			req := httptest.NewRequest(http.MethodPost, rawPath+"?a=1", bytes.NewBufferString(body))
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := app.Test(req)
			if err != nil {
				t.Fatalf("app.Test: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status=%d", resp.StatusCode)
			}
		})
	}
}

func rawPathPair(t *testing.T, mode securepayload.Mode) (*securepayload.Client, *securepayload.Client) {
	t.Helper()
	keyB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	base := securepayload.Options{
		Mode:          mode,
		Version:       "5",
		HMACSecretRaw: hmacSecret,
		AEADKeyB64:    keyB64,
		Clock:         func() int64 { return 1_700_000_000 },
	}
	clientOpts := base
	clientOpts.ClientID = "c1"
	clientOpts.KeyID = "k1"
	clientOpts.NonceGen = func() string { return "AQEBAQEBAQEBAQEBAQEBAQ==" }
	serverOpts := base
	serverOpts.ReplayStore = func(string, int) bool { return true }
	return securepayload.New(clientOpts), securepayload.New(serverOpts)
}
