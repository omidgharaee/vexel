package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/usecase"
)

type stubRepo struct {
	cfg domain.AppConfig
}

func (r *stubRepo) Load() (domain.AppConfig, error) { return r.cfg, nil }
func (r *stubRepo) Save(cfg domain.AppConfig) error { r.cfg = cfg; return nil }
func (r *stubRepo) Path() string                    { return "memory" }

type stubAdapters struct{}

func (a *stubAdapters) ListAdapters() ([]domain.NetworkAdapter, error) {
	return []domain.NetworkAdapter{
		{Index: 1, Name: "Ethernet", Kind: domain.AdapterKindPhysical, IsUp: true, IPv4Addrs: []string{"192.168.1.10"}, Gateways: []string{"192.168.1.1"}},
	}, nil
}

func newTestHandler(t *testing.T, expectedHost string) (http.Handler, *usecase.GatewayService, string) {
	t.Helper()
	repo := &stubRepo{cfg: domain.DefaultConfig()}
	svc, err := usecase.NewGatewayService(usecase.GatewayDeps{
		Adapters: &stubAdapters{},
		Repo:     repo,
	})
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte(`<html><meta name="session-token" content="__SESSION_TOKEN__"></html>`)},
		"app.js":     &fstest.MapFile{Data: []byte(`console.log("ok");`)},
	}
	const token = "test-secret-session-token-1234"
	h := NewHandlerWithHost(svc, webFS, token, expectedHost, nil, nil, nil)
	return h, svc, token
}

func TestRuleSyncErrorPreservesSavedStateAndCause(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		cfg := domain.DefaultConfig()
		cfg.Language = lang
		svc, err := usecase.NewGatewayService(usecase.GatewayDeps{Repo: &stubRepo{cfg: cfg}})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h := &Handler{service: svc}
		h.writeDomainError(rec, &usecase.RuleSyncError{Cause: domain.ErrNotAdmin})
		var body struct {
			Error      string
			RulesSaved bool
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		saved := "Changes saved"
		if lang == "fa" {
			saved = "تغییرات ذخیره شد"
		}
		if rec.Code != http.StatusForbidden || !body.RulesSaved || !strings.Contains(body.Error, saved) || !strings.Contains(body.Error, "Administrator") {
			t.Errorf("%s: unexpected response %d %s", lang, rec.Code, rec.Body.String())
		}
	}
}

func TestSecurityMiddlewareDNSRebindingAndCSRF(t *testing.T) {
	h, _, token := newTestHandler(t, "127.0.0.1:54321")

	// 1. DNS Rebinding host rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:54321/api/status", nil)
	req.Host = "evil.example:54321"
	req.Header.Set(sessionTokenHeader, token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Host header, got %d", rec.Code)
	}

	// 2. Cross-site Sec-Fetch-Site rejected with 403.
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:54321/api/app/exit", nil)
	req2.Host = "127.0.0.1:54321"
	req2.Header.Set(sessionTokenHeader, token)
	req2.Header.Set("Sec-Fetch-Site", "cross-site")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site request, got %d", rec2.Code)
	}

	// 3. Forged Origin rejected with 403.
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:54321/api/status", nil)
	req3.Host = "127.0.0.1:54321"
	req3.Header.Set(sessionTokenHeader, token)
	req3.Header.Set("Origin", "https://attacker.tld")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin, got %d", rec3.Code)
	}
}

func TestIndexSetsStrictHeadersAndHttpOnlyCookie(t *testing.T) {
	h, _, token := newTestHandler(t, "127.0.0.1:54321")

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:54321/", nil)
	req.Host = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("expected strict script-src 'self' CSP, got %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}
	if !strings.Contains(rec.Body.String(), token) {
		t.Fatalf("expected injected session token in index.html")
	}

	cookies := rec.Result().Cookies()
	var sessCookie *http.Cookie
	for _, ck := range cookies {
		if ck.Name == sessionCookieName {
			sessCookie = ck
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode || sessCookie.Value != token {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", sessCookie)
	}

	// Verify query-string ?token=... is REJECTED on /api/apps/icon (no token leakage in URLs).
	qReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:54321/api/apps/icon?name=app.exe&token="+token, nil)
	qReq.Host = "127.0.0.1:54321"
	qRec := httptest.NewRecorder()
	h.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing ?token= query param without cookie/header, got %d", qRec.Code)
	}

	// Verify HttpOnly cookie authenticates /api/apps/icon cleanly.
	cReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:54321/api/apps/icon?name=app.exe", nil)
	cReq.Host = "127.0.0.1:54321"
	cReq.AddCookie(sessCookie)
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, cReq)
	if cRec.Code == http.StatusUnauthorized {
		t.Fatalf("expected session cookie to authenticate /api/apps/icon, got 401")
	}
}

func TestPatchSettingsPreservesNetworkFields(t *testing.T) {
	h, svc, token := newTestHandler(t, "127.0.0.1:54321")

	if err := svc.UpdateSettings(context.Background(), usecase.SettingsUpdate{
		ListenAddr:    "127.0.0.1:19999",
		DefaultAction: domain.ActionDirect,
		DirectDNS:     "1.1.1.1",
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPatch, "http://127.0.0.1:54321/api/settings", strings.NewReader(`{"language":"fa","theme":"light"}`))
	req.Host = "127.0.0.1:54321"
	req.Header.Set(sessionTokenHeader, token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/settings failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var snap domain.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode status failed: %v", err)
	}
	if snap.Language != "fa" || snap.Theme != "light" {
		t.Fatalf("expected patched language=fa theme=light, got %q / %q", snap.Language, snap.Theme)
	}
	if snap.ListenAddr != "127.0.0.1:19999" || snap.DirectDNS != "1.1.1.1" {
		t.Fatalf("PATCH /api/settings clobbered network settings: listen=%q dns=%q", snap.ListenAddr, snap.DirectDNS)
	}
}

func TestEventsSSEStreamsStatusAndClosesCleanly(t *testing.T) {
	h, _, token := newTestHandler(t, "")
	ts := httptest.NewServer(h)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /api/events failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/events, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
	}

	sc := bufio.NewScanner(resp.Body)
	var sawEvent, sawData bool
	for sc.Scan() {
		line := sc.Text()
		if line == "event: status" {
			sawEvent = true
		}
		if strings.HasPrefix(line, "data: {") {
			sawData = true
			cancel()
			break
		}
	}
	if !sawEvent || !sawData {
		t.Fatalf("expected SSE event: status and JSON data payload, got event=%v data=%v", sawEvent, sawData)
	}
}
