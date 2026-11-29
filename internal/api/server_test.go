package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sshscope/internal/auth"
)

const Host = "sshscope-0123456789abcdef0123456789abcdef.localhost:8484"
const Origin = "http://" + Host

func issueLaunch(t *testing.T, tokens *auth.Tokens) string {
	t.Helper()
	var launch string
	if _, err := tokens.PrepareLaunch(func(token string) (func(bool), error) {
		launch = token
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	return launch
}

func request(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = Host
	if method == http.MethodPost {
		r.Header.Set("Origin", Origin)
		r.Header.Set(RequestHeader, "1")
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func call(handler http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestBrowserAuthorization(t *testing.T) {
	tokens := auth.New()
	server := NewServer(tokens, Dependencies{}, Origin)
	h := server.Handler
	launch := issueLaunch(t, tokens)
	exchange := func() *http.Request {
		return request("POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, launch))
	}
	w := call(h, exchange())
	var sessionToken exchangeResponse
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), launch) ||
		w.Header().Get("Set-Cookie") != "" || json.Unmarshal(w.Body.Bytes(), &sessionToken) != nil ||
		!tokens.Valid(sessionToken.SessionToken) {
		t.Fatal("exchange failed or returned an unexpected credential")
	}
	bearer := "Bearer " + sessionToken.SessionToken
	if w := call(h, exchange()); w.Code != 401 {
		t.Fatalf("launch was reused: %d", w.Code)
	}

	session := func() *http.Request {
		r := request("GET", "/api/v1/auth/session", "")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Authorization", bearer)
		return r
	}
	if w := call(h, session()); w.Code != 200 || strings.Contains(w.Body.String(), sessionToken.SessionToken) {
		t.Fatal("browser bearer authentication failed")
	}
	for _, headers := range [][]string{nil, {sessionToken.SessionToken}, {"Basic " + sessionToken.SessionToken}, {bearer, bearer}} {
		r := session()
		r.Header.Del("Authorization")
		r.AddCookie(&http.Cookie{Name: "__Host-sshscope-session", Value: sessionToken.SessionToken})
		for _, value := range headers {
			r.Header.Add("Authorization", value)
		}
		if w := call(h, r); w.Code != http.StatusUnauthorized {
			t.Fatal("cookie or malformed Authorization header authenticated a request")
		}
	}
	r := session()
	r.Header.Del("Sec-Fetch-Site")
	if w := call(h, r); w.Code != 403 {
		t.Fatal("missing origin and browser metadata accepted for a protected endpoint")
	}
	if w := call(NewServer(auth.New(), Dependencies{}, Origin).Handler, session()); w.Code != 401 {
		t.Fatal("session survived service restart")
	}
	logout := request("POST", "/api/v1/auth/logout", "{}")
	logout.Header.Set("Authorization", bearer)
	logout.Header.Del(RequestHeader)
	if w := call(h, logout); w.Code != 403 || !tokens.Valid(sessionToken.SessionToken) {
		t.Fatal("logout without marker altered the session")
	}
	logout.Header.Set(RequestHeader, "1")
	w = call(h, logout)
	if w.Code != 204 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("logout unexpectedly used cookies")
	}
	if w := call(h, session()); w.Code != 401 {
		t.Fatal("logout did not revoke the session")
	}
}

func TestHTTPBoundary(t *testing.T) {
	server := NewServer(auth.New(), Dependencies{}, Origin)
	const health = "/api/v1/health"
	const exchange = "/api/v1/auth/exchange"
	tests := []struct {
		name, method, path string
		edit               func(*http.Request)
		want               int
	}{
		{"health", "GET", health, nil, 200},
		{"missing session", "GET", "/api/v1/auth/session", nil, 401},
		{"public page", "GET", "/", nil, 200},
		{"public script", "GET", "/assets/app.js", nil, 200},
		{"wrong port", "GET", health, func(r *http.Request) { r.Host = "sshscope.localhost:8080" }, 403},
		{"other instance host", "GET", health, func(r *http.Request) { r.Host = "sshscope-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.localhost:8484" }, 403},
		{"rebinding", "GET", health, func(r *http.Request) { r.Host = "unexpected.example:8484" }, 403},
		{"proxy host ignored", "GET", health, func(r *http.Request) {
			r.Host = "unexpected.example:8484"
			r.Header.Set("Forwarded", "host="+Host)
			r.Header.Set("X-Forwarded-Host", Host)
		}, 403},
		{"absolute-form request", "GET", Origin + health, nil, 403},
		{"foreign origin", "GET", health, func(r *http.Request) { r.Header.Set("Origin", "https://unexpected.example") }, 403},
		{"null origin", "GET", health, func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		{"duplicate origin", "GET", health, func(r *http.Request) { r.Header.Add("Origin", Origin); r.Header.Add("Origin", Origin) }, 403},
		{"different local origin", "GET", health, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, 403},
		{"proxy origin ignored", "POST", exchange, func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("X-Forwarded-Origin", Origin)
		}, 403},
		{"missing marker", "POST", exchange, func(r *http.Request) { r.Header.Del(RequestHeader) }, 403},
		{"invalid type", "POST", exchange, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"oversize known", "POST", exchange, func(r *http.Request) { r.ContentLength = MaxJSONBytes + 1 }, 413},
		{"oversize streaming", "POST", exchange, func(r *http.Request) {
			r.ContentLength = -1
			r.Body = oversizedBody(MaxJSONBytes + 1)
		}, 413},
		{"no GET exchange", "GET", exchange, nil, 405},
		{"no GET logout", "GET", "/api/v1/auth/logout", nil, 405},
		{"no CORS", "OPTIONS", exchange, func(r *http.Request) { r.Header.Set("Origin", "https://unexpected.example") }, 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := request(tt.method, tt.path, "{}")
			if tt.edit != nil {
				tt.edit(r)
			}
			w := call(server.Handler, r)
			if w.Code != tt.want {
				t.Fatalf("got %d, want %d", w.Code, tt.want)
			}
			for k, v := range map[string]string{
				"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
				"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
			} {
				if w.Header().Get(k) != v {
					t.Errorf("missing protective response header %s", k)
				}
			}
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "worker-src 'none'") || strings.Contains(csp, "unsafe-") ||
				w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("unsafe CSP or CORS")
			}
		})
	}
	if server.Addr != Address || server.MaxHeaderBytes != 8<<10 || server.ReadHeaderTimeout <= 0 ||
		server.ReadTimeout <= 0 || server.WriteTimeout <= 0 || server.IdleTimeout <= 0 {
		t.Fatal("server limits absent")
	}
}

type readerCloser struct{ *strings.Reader }

func (readerCloser) Close() error { return nil }
func oversizedBody(n int) readerCloser {
	return readerCloser{strings.NewReader(strings.Repeat(" ", n))}
}

func TestAuthorizationRateLimit(t *testing.T) {
	server := NewServer(auth.New(), Dependencies{}, Origin)
	for i := 0; i < 11; i++ {
		w := call(server.Handler, request("POST", "/api/v1/auth/exchange", `{"launch":"wrong"}`))
		want := 401
		if i == 10 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("attempt %d returned %d, want %d", i, w.Code, want)
		}
	}
}

func TestScanGateRetainsPermitUntilReturn(t *testing.T) {
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	gate := ScanGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/block" {
			close(started)
			<-r.Context().Done()
			<-release
		}
		http.Error(w, "test error", 500)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		call(gate, request("GET", "/block", "").WithContext(ctx))
	}()
	<-started
	cancel()
	w := call(gate, request("GET", "/next", ""))
	close(release)
	<-done
	if w.Code != 429 || call(gate, request("GET", "/next", "")).Code != 500 {
		t.Fatal("permit was released too early or leaked after handler error")
	}
}

func TestPrivateFileNavigationOnlyReachesLandingDocument(t *testing.T) {
	handler := NewServer(auth.New(), Dependencies{}, Origin).Handler
	for _, test := range []struct {
		method, path, origin, mode, destination string
		want                                    int
	}{
		{"GET", "/", "", "navigate", "document", 200},
		{"GET", "/", "null", "navigate", "document", 403},
		{"GET", "/", "", "navigate", "iframe", 403},
		{"GET", "/assets/app.js", "", "navigate", "document", 403},
		{"GET", "/api/v1/health", "", "navigate", "document", 403},
		{"GET", "/api/v1/sources", "", "navigate", "document", 403},
		{"POST", "/api/v1/auth/exchange", Origin, "navigate", "document", 403},
	} {
		r := request(test.method, test.path, "{}")
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Mode", test.mode)
		r.Header.Set("Sec-Fetch-Dest", test.destination)
		if got := call(handler, r).Code; got != test.want {
			t.Errorf("%s %s (%s, %s, %s): got %d, want %d",
				test.method, test.path, test.origin, test.mode, test.destination, got, test.want)
		}
	}
}
