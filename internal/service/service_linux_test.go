package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"sshscope/internal/api"
	"sshscope/internal/control"
)

func TestServiceLifecycle(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	runtime := t.TempDir()
	if err := os.Chmod(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	stop := startService(t, runtime)
	defer func() { _ = stop() }()
	if listener, err := net.Listen("tcp6", "[::1]:8484"); err == nil {
		listener.Close()
		t.Fatal("IPv6 port was not reserved during IPv4 service lifetime")
	}

	launch, err := control.Launch(context.Background(), runtime)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(launch.URI)
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(uri.Path)
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`#launch=([A-Za-z0-9_-]{43})`).FindSubmatch(page)
	if len(match) != 2 {
		t.Fatal("missing handoff credential")
	}
	origin := launch.Origin
	client := &http.Client{Timeout: time.Second}
	request := func(method, path, payload string, session string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, "http://"+api.Address+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = strings.TrimPrefix(origin, "http://")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if method == "POST" {
			r.Header.Set("Origin", origin)
			r.Header.Set(api.RequestHeader, "1")
			r.Header.Set("Content-Type", "application/json")
		}
		if session != "" {
			r.Header.Set("Authorization", "Bearer "+session)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	if response := request("GET", "/api/v1/health", "", ""); response.StatusCode != 200 {
		t.Fatal("health check failed")
	}
	oversized, err := http.NewRequest("GET", "http://"+api.Address+"/api/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	oversized.Host = strings.TrimPrefix(origin, "http://")
	oversized.Header.Set("X-Test-Large", strings.Repeat("a", 32<<10))
	oversizedResult, err := client.Do(oversized)
	if err != nil {
		t.Fatal(err)
	}
	defer oversizedResult.Body.Close()
	if oversizedResult.StatusCode != 431 {
		t.Fatalf("oversized headers returned %d, want 431", oversizedResult.StatusCode)
	}
	exchange := request("POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, match[1]), "")
	var credentials struct {
		SessionToken string `json:"sessionToken"`
	}
	if exchange.StatusCode != 200 || exchange.Header.Get("Set-Cookie") != "" ||
		json.NewDecoder(exchange.Body).Decode(&credentials) != nil || credentials.SessionToken == "" {
		t.Fatal("private handoff could not create a browser session")
	}
	if response := request("GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 200 {
		t.Fatal("session not authorized")
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(runtime, "sshscope", "control.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("service did not remove its socket")
	}
	stopAgain := startService(t, runtime)
	defer func() { _ = stopAgain() }()
	if response := request("GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 403 {
		t.Fatal("old host survived service restart")
	}
	next, err := control.Launch(t.Context(), runtime)
	if err != nil || next.Origin == origin {
		t.Fatal("service did not generate a fresh origin")
	}
	origin = next.Origin
	if response := request("POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, match[1]), ""); response.StatusCode != 401 {
		t.Fatal("old launch credential survived service restart")
	}
	if response := request("GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 401 {
		t.Fatal("session survived service restart")
	}

	if err := stopAgain(); err != nil {
		t.Fatal(err)
	}
}

func TestFailedControlStartupReleasesHTTPPort(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ready := false
	err := Run(context.Background(), "relative", func() { ready = true })
	if err == nil || ready {
		t.Fatal("partial startup declared readiness")
	}
	listener, err := net.Listen("tcp4", api.Address)
	if err != nil {
		t.Fatalf("HTTP port leaked after control initialization failure: %v", err)
	}
	listener.Close()
}

func startService(t *testing.T, runtime string) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() { done <- Run(ctx, runtime, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("service did not start: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("service startup timed out")
	}
	stopped := false
	return func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("service did not shut down in time")
		}
	}
}

func TestOccupiedLoopbackPreventsControlStartup(t *testing.T) {
	for _, address := range []struct{ network, name string }{
		{"tcp4", api.Address}, {"tcp6", "[::1]:8484"},
	} {
		t.Run(address.network, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			other, err := net.Listen(address.network, address.name)
			if err != nil {
				if address.network == "tcp6" {
					t.Skip("IPv6 loopback listener unavailable")
				}
				t.Fatal(err)
			}
			defer other.Close()
			runtime := t.TempDir()
			if err := os.Chmod(runtime, 0o700); err != nil {
				t.Fatal(err)
			}
			ready := false
			if err := Run(t.Context(), runtime, func() { ready = true }); err == nil || ready {
				t.Fatal("occupied loopback endpoint did not stop service startup")
			}
			if _, err := os.Lstat(filepath.Join(runtime, "sshscope", "control.sock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("control exposed before loopback listeners were secured")
			}
		})
	}
}

func TestServiceRejectsCorruptSettingsBeforeReady(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	path := filepath.Join(base, "sshscope", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := Run(t.Context(), t.TempDir(), func() { called = true }); err == nil || called {
		t.Fatal("service became ready with corrupt settings")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{bad" {
		t.Fatal("invalid settings were replaced")
	}
}
