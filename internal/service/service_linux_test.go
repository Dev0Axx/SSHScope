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
	"runtime"
	"strings"
	"testing"
	"time"

	"sshscope/internal/api"
	"sshscope/internal/control"
)

// loopbackFDs counts the process's open file descriptors. Sockets, listeners and
// regular files all appear under /proc/self/fd, so this also catches socket and
// listener leaks.
func loopbackFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// freeLoopback binds an ephemeral loopback listener and reports its address. The
// listener stays bound, so the port is occupied the instant it is discovered:
// passing the listener to run removes any race between picking a free port and
// actually using it.
func freeLoopback(t *testing.T, network, host string) (net.Listener, int) {
	t.Helper()
	listener, err := net.Listen(network, host+":0")
	if err != nil {
		t.Skipf("%s loopback unavailable: %v", network, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, listener.Addr().(*net.TCPAddr).Port
}

func assertPortReleased(t *testing.T, network, addr string) {
	t.Helper()
	listener, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("%s %s was not released after shutdown: %v", network, addr, err)
	}
	_ = listener.Close()
}

func TestServiceLifecycle(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var tracked []*http.Response
	client := &http.Client{Timeout: time.Second}
	request := func(addr, origin, method, path, payload, session string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		// The canonical origin is an identity, not the live TCP port: the test
		// dials the ephemeral address but presents the origin as Host/Origin,
		// exactly as a browser would present the service's declared origin.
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
		tracked = append(tracked, response)
		return response
	}

	fdsBefore := loopbackFDs(t)

	// First instance on a race-free ephemeral port.
	listener, port := freeLoopback(t, "tcp4", "127.0.0.1")
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	stop := startService(t, runtimeDir, listener)

	// The IPv6 variant of the live port must be reserved for the whole lifetime.
	if reserved, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
		_ = reserved.Close()
		t.Fatal("IPv6 port was not reserved during IPv4 service lifetime")
	}

	launch, err := control.Launch(context.Background(), runtimeDir)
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

	if response := request(addr, origin, "GET", "/api/v1/health", "", ""); response.StatusCode != 200 {
		t.Fatal("health check failed")
	}
	oversized, err := http.NewRequest("GET", "http://"+addr+"/api/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	oversized.Host = strings.TrimPrefix(origin, "http://")
	oversized.Header.Set("X-Test-Large", strings.Repeat("a", 32<<10))
	oversizedResult, err := client.Do(oversized)
	if err != nil {
		t.Fatal(err)
	}
	tracked = append(tracked, oversizedResult)
	if oversizedResult.StatusCode != 431 {
		t.Fatalf("oversized headers returned %d, want 431", oversizedResult.StatusCode)
	}
	exchange := request(addr, origin, "POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, match[1]), "")
	var credentials struct {
		SessionToken string `json:"sessionToken"`
	}
	if exchange.StatusCode != 200 || exchange.Header.Get("Set-Cookie") != "" ||
		json.NewDecoder(exchange.Body).Decode(&credentials) != nil || credentials.SessionToken == "" {
		t.Fatal("private handoff could not create a browser session")
	}
	if response := request(addr, origin, "GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 200 {
		t.Fatal("session not authorized")
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(runtimeDir, "sshscope", "control.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("service did not remove its socket")
	}
	assertPortReleased(t, "tcp4", addr)
	assertPortReleased(t, "tcp6", fmt.Sprintf("[::1]:%d", port))

	// Restart on a fresh ephemeral port; the previous origin and credentials die.
	listener2, port2 := freeLoopback(t, "tcp4", "127.0.0.1")
	addr2 := fmt.Sprintf("127.0.0.1:%d", port2)
	stopAgain := startService(t, runtimeDir, listener2)
	defer func() { _ = stopAgain() }()

	if response := request(addr2, origin, "GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 403 {
		t.Fatal("old host survived service restart")
	}
	next, err := control.Launch(t.Context(), runtimeDir)
	if err != nil || next.Origin == origin {
		t.Fatal("service did not generate a fresh origin")
	}
	origin = next.Origin
	if response := request(addr2, origin, "POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, match[1]), ""); response.StatusCode != 401 {
		t.Fatal("old launch credential survived service restart")
	}
	if response := request(addr2, origin, "GET", "/api/v1/auth/session", "", credentials.SessionToken); response.StatusCode != 401 {
		t.Fatal("session survived service restart")
	}

	if err := stopAgain(); err != nil {
		t.Fatal(err)
	}
	assertPortReleased(t, "tcp4", addr2)
	assertPortReleased(t, "tcp6", fmt.Sprintf("[::1]:%d", port2))

	// Release every response body and pooled connection, then confirm the process
	// did not accumulate descriptors across the two lifetimes.
	for _, response := range tracked {
		_ = response.Body.Close()
	}
	client.CloseIdleConnections()
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	if fdsAfter := loopbackFDs(t); fdsAfter > fdsBefore+4 {
		t.Fatalf("descriptor leak across service lifetimes: %d before, %d after", fdsBefore, fdsAfter)
	}
}

func TestFailedControlStartupReleasesHTTPPort(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	listener, port := freeLoopback(t, "tcp4", "127.0.0.1")
	ready := false
	// "relative" is not a valid runtime directory, so control initialization
	// fails after the listeners are secured. run owns the listener and must
	// release it and the IPv6 reservation on the way out.
	err := run(context.Background(), "relative", func() { ready = true }, listener, "")
	if err == nil || ready {
		t.Fatal("partial startup declared readiness")
	}
	assertPortReleased(t, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	assertPortReleased(t, "tcp6", fmt.Sprintf("[::1]:%d", port))
}

// startService runs the service core in a goroutine on the given listener and
// waits for readiness. The returned stop function cancels the run and reports
// its exit error.
func startService(t *testing.T, runtimeDir string, listener net.Listener) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() { done <- run(ctx, runtimeDir, func() { close(ready) }, listener, "") }()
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
	tests := []struct {
		name    string
		network string
		host    string
	}{
		{"tcp4", "tcp4", "127.0.0.1"},
		{"tcp6", "tcp6", "::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			// Occupy an ephemeral port on the target network. The service is
			// then pointed at the same port number, so its bind or IPv6
			// reservation collides with the occupied endpoint.
			other, port := freeLoopback(t, tt.network, bracket(tt.host))
			runtimeDir := t.TempDir()
			if err := os.Chmod(runtimeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			ready := false
			err := run(t.Context(), runtimeDir, func() { ready = true }, nil, fmt.Sprintf("127.0.0.1:%d", port))
			if err == nil || ready {
				t.Fatal("occupied loopback endpoint did not stop service startup")
			}
			if _, err := os.Lstat(filepath.Join(runtimeDir, "sshscope", "control.sock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("control exposed before loopback listeners were secured")
			}
			_ = other.Close()
		})
	}
}

func bracket(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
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
	// Corrupt settings abort startup before any listener is bound, so this runs
	// through the production Run without touching port 8484.
	if err := Run(t.Context(), t.TempDir(), func() { called = true }); err == nil || called {
		t.Fatal("service became ready with corrupt settings")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{bad" {
		t.Fatal("invalid settings were replaced")
	}
}
