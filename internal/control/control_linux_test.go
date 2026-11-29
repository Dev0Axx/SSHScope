package control

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"sshscope/internal/auth"
)

func privateRuntime(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestControlAuthorizationAndSingleInstance(t *testing.T) {
	temp := privateRuntime(t)
	tokens := auth.New()
	socket, err := Listen(temp, auth.NewOrigin(), tokens)
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- socket.Serve() }()
	t.Cleanup(func() {
		socket.StopAccepting()
		if err := <-serverDone; err != nil {
			t.Error(err)
		}
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(filepath.Join(temp, appDir, socketName)); !errors.Is(err, os.ErrNotExist) {
			t.Error("socket was not cleaned up")
		}
	})

	if _, err := Listen(temp, auth.NewOrigin(), tokens); !errors.Is(err, ErrRunning) {
		t.Fatalf("second instance returned %v", err)
	}
	if err := Status(context.Background(), temp); err != nil {
		t.Fatal(err)
	}
	launch, err := Launch(context.Background(), temp)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(launch.URI)
	if err != nil || uri.Scheme != "file" || uri.Fragment != "" || uri.RawQuery != "" || launch.Origin != socket.origin {
		t.Fatal("invalid file handoff")
	}
	content, err := os.ReadFile(uri.Path)
	if err != nil {
		t.Fatal(err)
	}
	parts := regexp.MustCompile(`#launch=([A-Za-z0-9_-]{43})`).FindSubmatch(content)
	if len(parts) != 2 || strings.Contains(launch.URI, string(parts[1])) {
		t.Fatal("credential absent from private page or present in its URI")
	}
	if _, err := tokens.Exchange(string(parts[1]), ""); err != nil {
		t.Fatal("control-issued token did not authorize exchange")
	}
	if state, err := LaunchState(t.Context(), temp, launch.Name); err != nil || state != LaunchUsed {
		t.Fatal("successful exchange was not acknowledged")
	}
	if _, err := os.Stat(uri.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("used handoff file was not removed")
	}
	for entry, want := range map[string]os.FileMode{
		appDir: 0o700, appDir + "/" + socketName: 0o600, appDir + "/" + lockName: 0o600,
	} {
		info, err := os.Lstat(filepath.Join(temp, entry))
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("unexpected permissions for %s", entry)
		}
	}

	peer, err := dial(context.Background(), temp)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if verifyPeer(peer, uint32(os.Geteuid())) != nil ||
		!errors.Is(verifyPeer(peer, uint32(os.Geteuid())+1), ErrUnsafe) {
		t.Fatal("peer credential check accepted an incorrect UID")
	}
}

func TestStaleSocketAndActiveSocketWithoutLock(t *testing.T) {
	temp := privateRuntime(t)
	dir, err := openDirectory(temp, true)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath(dir), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if _, err := Listen(temp, auth.NewOrigin(), auth.New()); !errors.Is(err, ErrRunning) {
		listener.Close()
		t.Fatalf("active socket was not preserved: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Listen(temp, auth.NewOrigin(), auth.New())
	if err != nil {
		t.Fatalf("stale socket was not recovered: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeRuntimeAndSocket(t *testing.T) {
	temp := privateRuntime(t)
	for _, path := range []string{"", "relative", temp + "/../sibling"} {
		if _, err := Listen(path, auth.NewOrigin(), auth.New()); !errors.Is(err, ErrUnsafe) {
			t.Fatal("unsafe runtime accepted")
		}
	}
	if err := os.Chmod(temp, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(temp, auth.NewOrigin(), auth.New()); !errors.Is(err, ErrUnsafe) {
		t.Fatal("public runtime accepted")
	}
	if err := os.Chmod(temp, 0o700); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(temp, appDir)
	if err := os.Mkdir(app, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(temp, "target")
	socket := filepath.Join(app, socketName)
	if err := os.Symlink(target, socket); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(temp, auth.NewOrigin(), auth.New()); !errors.Is(err, ErrUnsafe) {
		t.Fatal("symlink accepted as a stale socket")
	}
	if _, err := os.Readlink(socket); err != nil {
		t.Fatal("symlink was removed")
	}
}

func TestControlRequestLimits(t *testing.T) {
	temp := privateRuntime(t)
	socket, err := Listen(temp, auth.NewOrigin(), auth.New())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- socket.Serve() }()
	t.Cleanup(func() {
		socket.StopAccepting()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
	})
	large, err := dial(context.Background(), temp)
	if err != nil {
		t.Fatal(err)
	}
	_ = large.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(large, strings.Repeat(" ", maxMessage+64)+"\n")
	if data, _ := io.ReadAll(large); len(data) != 0 {
		t.Fatal("oversized message received a reply")
	}
	large.Close()

	var clients []*net.UnixConn
	defer func() {
		for _, conn := range clients {
			conn.Close()
		}
	}()
	for range maxClients {
		conn, err := dial(context.Background(), temp)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, conn)
	}
	extra, err := dial(context.Background(), temp)
	if err == nil {
		defer extra.Close()
		_ = extra.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, unix.ECONNRESET) {
			t.Fatal("excess control connection was not rejected promptly")
		}
	}
	for _, conn := range clients {
		conn.Close()
	}
}

func TestLaunchFilesBoundedAndReapedOnStartup(t *testing.T) {
	runtime := privateRuntime(t)
	app := filepath.Join(runtime, appDir)
	if err := os.Mkdir(app, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(app, "launch-00000000000000000000000000000000.html")
	other := filepath.Join(app, "keep.html")
	for _, name := range []string{stale, other} {
		if err := os.WriteFile(name, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	symbolic := filepath.Join(app, "launch-11111111111111111111111111111111.html")
	if err := os.Symlink(other, symbolic); err != nil {
		t.Fatal(err)
	}
	server, err := Listen(runtime, auth.NewOrigin(), auth.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})

	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale launch was not reaped")
	}
	for _, name := range []string{other, symbolic} {
		if _, err := os.Lstat(name); err != nil {
			t.Fatal("cleanup touched an unrelated entry")
		}
	}
	var names []string
	for range maxHandoffs {
		name, err := server.newHandoff()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inspectLaunch(server.dir, name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if _, err := server.newHandoff(); !errors.Is(err, auth.ErrBusy) {
		t.Fatal("launch limit was not enforced")
	}
	server.discardHandoff(names[0])
	if _, err := os.Stat(filepath.Join(app, names[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("discard left a private file behind")
	}
	if _, err := server.newHandoff(); err != nil {
		t.Fatal("discard did not release the launch limit")
	}
	server.tokens.Close()
	for _, name := range names[1:] {
		if _, err := os.Stat(filepath.Join(app, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("shutdown left a private file behind")
		}
	}
}
