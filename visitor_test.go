package captcha_protect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newVisitorTestMiddleware(t *testing.T, mutate func(*Config)) *CaptchaProtect {
	t.Helper()

	config := CreateConfig()
	config.SiteKey = "site"
	config.SecretKey = "secret"
	config.CaptchaProvider = "poj"
	config.VerificationMode = "visitor"
	config.ProtectRoutes = []string{"/"}
	config.EnableCommonCrawlIPCheck = "false"
	if mutate != nil {
		mutate(config)
	}

	bc, err := NewCaptchaProtect(t.Context(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), config, "test-middleware")
	if err != nil {
		t.Fatalf("NewCaptchaProtect failed: %v", err)
	}
	bc.goodBotLookup = func(context.Context, string, []string) bool { return false }
	return bc
}

func doVisitorGet(bc *CaptchaProtect, target, remoteAddr, ua, acceptLang string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = remoteAddr
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if acceptLang != "" {
		req.Header.Set("Accept-Language", acceptLang)
	}
	rw := httptest.NewRecorder()
	bc.ServeHTTP(rw, req)
	return rw
}

func doVisitorSolve(bc *CaptchaProtect, target, remoteAddr, ua, acceptLang, destination string) *httptest.ResponseRecorder {
	form := url.Values{"poj-captcha-response": {"solved"}, "destination": {destination}}
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remoteAddr
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if acceptLang != "" {
		req.Header.Set("Accept-Language", acceptLang)
	}
	rw := httptest.NewRecorder()
	bc.ServeHTTP(rw, req)
	return rw
}

func TestVisitorVerificationSeparatesClientsSharingIP(t *testing.T) {
	bc := newVisitorTestMiddleware(t, nil)

	const (
		browserAUA   = "Mozilla/5.0 Chrome/135"
		browserALang = "en-US,en;q=0.9"
	)

	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:1111", browserAUA, browserALang).Code; got != http.StatusFound {
		t.Fatalf("unverified browser A status = %d, want %d", got, http.StatusFound)
	}

	solveResp := doVisitorSolve(bc, "https://example.com/challenge", "203.0.113.1:2222", browserAUA, browserALang, "/private")
	if solveResp.Code != http.StatusFound {
		t.Fatalf("challenge solve status = %d, want %d", solveResp.Code, http.StatusFound)
	}
	if cookies := solveResp.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("expected no Set-Cookie headers in visitor mode, got %+v", cookies)
	}

	// Same IP (different ephemeral port), same UA, same primary Accept-Language tag should pass.
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:3333", browserAUA, " en-US ; q=0.8 , de;q=0.4 ").Code; got != http.StatusNoContent {
		t.Errorf("verified browser A status = %d, want %d", got, http.StatusNoContent)
	}

	// Browser B: same IP and language, different User-Agent.
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:4444", "Mozilla/5.0 Firefox/136", browserALang).Code; got != http.StatusFound {
		t.Errorf("browser B (different UA on same IP) status = %d, want %d", got, http.StatusFound)
	}

	// Browser C: same IP and User-Agent, different primary Accept-Language.
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:5555", browserAUA, "fr-FR,fr;q=0.9").Code; got != http.StatusFound {
		t.Errorf("browser C (different primary language on same IP) status = %d, want %d", got, http.StatusFound)
	}

	// Browser D: same User-Agent and Accept-Language on a different IP.
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.2:1111", browserAUA, browserALang).Code; got != http.StatusFound {
		t.Errorf("browser D (different IP) status = %d, want %d", got, http.StatusFound)
	}

	// Headerless client on same IP is challenged, can solve independently, and does not unlock others.
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:6666", "", "").Code; got != http.StatusFound {
		t.Fatalf("unverified headerless client status = %d, want %d", got, http.StatusFound)
	}
	if solveEmpty := doVisitorSolve(bc, "https://example.com/challenge", "203.0.113.1:6666", "", "", "/private"); solveEmpty.Code != http.StatusFound {
		t.Fatalf("headerless solve status = %d, want %d", solveEmpty.Code, http.StatusFound)
	}
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:7777", "", "").Code; got != http.StatusNoContent {
		t.Errorf("verified headerless client status = %d, want %d", got, http.StatusNoContent)
	}
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.2:7777", "", "").Code; got != http.StatusFound {
		t.Errorf("headerless client on different IP status = %d, want %d", got, http.StatusFound)
	}
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:4444", "Mozilla/5.0 Firefox/136", browserALang).Code; got != http.StatusFound {
		t.Errorf("browser B after headerless solve status = %d, want %d", got, http.StatusFound)
	}
}

func TestVisitorVerificationChallengeOnPage(t *testing.T) {
	bc := newVisitorTestMiddleware(t, func(c *Config) {
		c.ChallengeURL = ""
	})

	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:1111", "Mozilla/5.0 Chrome/135", "en-US").Code; got != http.StatusTooManyRequests {
		t.Fatalf("unverified browser A status = %d, want %d", got, http.StatusTooManyRequests)
	}

	solveResp := doVisitorSolve(bc, "https://example.com/private?challenge=true", "203.0.113.1:2222", "Mozilla/5.0 Chrome/135", "en-US", "/private")
	if solveResp.Code != http.StatusFound {
		t.Fatalf("challenge-on-page solve status = %d, want %d", solveResp.Code, http.StatusFound)
	}
	if cookies := solveResp.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("expected no Set-Cookie headers in visitor mode, got %+v", cookies)
	}

	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:3333", "Mozilla/5.0 Chrome/135", "en-US").Code; got != http.StatusNoContent {
		t.Errorf("verified browser A status = %d, want %d", got, http.StatusNoContent)
	}
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.1:4444", "Mozilla/5.0 Firefox/136", "en-US").Code; got != http.StatusTooManyRequests {
		t.Errorf("unverified browser B status = %d, want %d", got, http.StatusTooManyRequests)
	}
}

func TestVisitorVerificationPersistsAcrossRestart(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")

	bc1 := newVisitorTestMiddleware(t, nil)
	solveResp := doVisitorSolve(bc1, "https://example.com/challenge", "203.0.113.1:2222", "Mozilla/5.0 Chrome/135", "en-US", "/private")
	if solveResp.Code != http.StatusFound {
		t.Fatalf("challenge solve status = %d, want %d", solveResp.Code, http.StatusFound)
	}

	items := bc1.verifiedCache.Items()
	if len(items) != 1 {
		t.Fatalf("verifiedCache item count = %d, want 1", len(items))
	}
	if _, hasRawIP := items["203.0.113.1"]; hasRawIP {
		t.Fatal("expected visitor cache key, found raw IP key")
	}
	for k := range items {
		if !strings.HasPrefix(k, "visitor:") {
			t.Fatalf("cache key = %q, want visitor: prefix", k)
		}
	}

	bc1.config.PersistentStateFile = stateFile
	if !bc1.saveStateNow() {
		t.Fatal("expected saveStateNow to succeed")
	}

	bc2 := newVisitorTestMiddleware(t, nil)
	bc2.loadStateFrom(stateFile)

	if got := doVisitorGet(bc2, "https://example.com/private", "203.0.113.1:3333", "Mozilla/5.0 Chrome/135", "en-US").Code; got != http.StatusNoContent {
		t.Errorf("persisted visitor status = %d, want %d", got, http.StatusNoContent)
	}
	if got := doVisitorGet(bc2, "https://example.com/private", "203.0.113.1:4444", "Mozilla/5.0 Firefox/136", "en-US").Code; got != http.StatusFound {
		t.Errorf("different visitor on same IP after reload status = %d, want %d", got, http.StatusFound)
	}
}

func TestVisitorVerificationCircuitBreakerFallbackTTL(t *testing.T) {
	bc := newVisitorTestMiddleware(t, func(c *Config) {
		c.Window = 86400
		c.CaptchaProvider = "turnstile"
		c.PeriodSeconds = 3600
		c.FailureThreshold = 1
	})
	bc.recordHealthCheckFailure()

	solveResp := doVisitorSolve(bc, "https://example.com/challenge", "203.0.113.1:2222", "Mozilla/5.0 Chrome/135", "en-US", "/private")
	if solveResp.Code != http.StatusFound {
		t.Fatalf("fallback challenge solve status = %d, want %d", solveResp.Code, http.StatusFound)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/private", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/135")
	req.Header.Set("Accept-Language", "en-US")
	key := visitorCacheKey(req, "203.0.113.1")

	item, ok := bc.verifiedCache.Items()[key]
	if !ok {
		t.Fatalf("expected cache entry %q to exist", key)
	}
	ttl := time.Until(time.Unix(0, item.Expiration))
	if ttl < 55*time.Minute || ttl > 65*time.Minute {
		t.Fatalf("fallback TTL = %v, want ~1h", ttl)
	}
}

func TestVisitorVerificationExemptionsStillApply(t *testing.T) {
	bc := newVisitorTestMiddleware(t, func(c *Config) {
		c.ExemptIPs = []string{"198.51.100.0/24"}
		c.ExemptUserAgents = []string{"FriendlyBot"}
	})

	if got := doVisitorGet(bc, "https://example.com/private", "198.51.100.5:1234", "Mozilla/5.0", "en-US").Code; got != http.StatusNoContent {
		t.Errorf("exempt IP status = %d, want %d", got, http.StatusNoContent)
	}
	if got := doVisitorGet(bc, "https://example.com/private", "203.0.113.9:1234", "MyFriendlyBot/1.0", "en-US").Code; got != http.StatusNoContent {
		t.Errorf("exempt UA status = %d, want %d", got, http.StatusNoContent)
	}
}
