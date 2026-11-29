package api

import (
	"strings"
	"testing"

	"sshscope/internal/auth"
)

func TestEmbeddedFrontendRoutes(t *testing.T) {
	handler := NewServer(auth.New(), Dependencies{}, Origin).Handler
	for _, route := range []string{"/", "/keys", "/hosts", "/settings", "/sources", "/tunnels"} {
		page := call(handler, request("GET", route, ""))
		csp := page.Header().Get("Content-Security-Policy")
		if page.Code != 200 || !strings.Contains(page.Body.String(), `<div id="root"></div>`) ||
			strings.Contains(csp, "unsafe-") || !strings.Contains(csp, "worker-src 'none'") {
			t.Fatalf("wrong response on frontend route %s", route)
		}
	}
	for _, route := range []string{"/api/v1/unknown", "/assets/unknown.js", "/assets/..%2findex.html"} {
		if got := call(handler, request("GET", route, "")); got.Code != 404 {
			t.Errorf("unexpected fallback for %s (%d)", route, got.Code)
		}
	}
}
