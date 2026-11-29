package safereader

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(nested, "identity")
	writeTestFile(t, path, "synthetic", 0o640)
	writeTestFile(t, filepath.Join(nested, "neighbor"), "unregistered", 0o600)
	outside := filepath.Join(t.TempDir(), "outside")
	writeTestFile(t, outside, "outside", 0o600)
	link(t, path, filepath.Join(dir, "inside-link"))
	link(t, outside, filepath.Join(dir, "outside-link"))
	link(t, nested, filepath.Join(dir, "parent-link"))
	link(t, dir, filepath.Join(dir, "source-link"))

	fifo := filepath.Join(dir, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	// An abstract socket has no filesystem entry. Use a short temporary
	// filesystem path so the pathname fits in Linux's sockaddr_un.
	socketDir, err := os.MkdirTemp("/tmp", "ssh-reader-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "sock")
	socketFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(socketFD) })
	if err := unix.Bind(socketFD, &unix.SockaddrUnix{Name: socketPath}); err != nil {
		t.Fatal(err)
	}

	root := Source{Path: dir, Kind: Directory}
	single := Source{Path: path, Kind: SingleFile}
	tests := []struct {
		name   string
		source Source
		path   string
		limit  int64
		kind   ErrorKind
	}{
		{"nested file", root, "nested/identity", 0, ""},
		{"registered file", single, "", 9, ""},
		{"neighbor of registered file", single, "neighbor", 0, OutsideSource},
		{"file source replaced by directory", Source{Path: nested, Kind: SingleFile}, "", 0, UnsupportedType},
		{"directory source replaced by file", Source{Path: path, Kind: Directory}, "another", 0, UnsupportedType},
		{"parent traversal", root, "../outside", 0, OutsideSource},
		{"parent component within root", root, "nested/../nested/identity", 0, OutsideSource},
		{"absolute target", root, path, 0, OutsideSource},
		{"symlink to inside", root, "inside-link", 0, SymbolicLink},
		{"symlink to outside", root, "outside-link", 0, SymbolicLink},
		{"intermediate symlink", root, "parent-link/identity", 0, SymbolicLink},
		{"symlink directory source", Source{Path: filepath.Join(dir, "source-link"), Kind: Directory}, "nested/identity", 0, SymbolicLink},
		{"symlink file source", Source{Path: filepath.Join(dir, "inside-link"), Kind: SingleFile}, "", 0, SymbolicLink},
		{"symlink ancestor of source", Source{Path: filepath.Join(dir, "parent-link", "identity"), Kind: SingleFile}, "", 0, SymbolicLink},
		{"limit", root, "nested/identity", 8, TooLarge},
		{"FIFO", root, "pipe", 0, UnsupportedType},
		{"socket", Source{Path: socketDir, Kind: Directory}, "sock", 0, UnsupportedType},
		{"directory", root, "nested", 0, UnsupportedType},
		{"missing target", root, "missing", 0, NotFound},
		{"missing source", Source{Path: filepath.Join(dir, "missing"), Kind: SingleFile}, "", 0, NotFound},
		{"relative registered path", Source{Path: "identity", Kind: SingleFile}, "", 0, InvalidArgument},
		{"invalid limit", single, "", -1, InvalidArgument},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			type outcome struct {
				file File
				err  error
			}
			done := make(chan outcome, 1)
			go func() {
				file, err := Read(tt.source, tt.path, tt.limit)
				done <- outcome{file, err}
			}()
			select {
			case got := <-done:
				if tt.kind != "" {
					requireKind(t, got.err, tt.kind)
					if got.file.Content != nil {
						t.Fatal("failed read returned content")
					}
					return
				}
				if got.err != nil {
					t.Fatal(got.err)
				}
				if string(got.file.Content) != "synthetic" || got.file.Size != 9 ||
					got.file.Permissions != 0o640 || got.file.ModTime.IsZero() {
					t.Fatal("unexpected content or metadata")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("read blocked")
			}
		})
	}
}

func TestReadPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may bypass file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "unreadable")
	writeTestFile(t, path, "synthetic", 0)
	_, err := Read(Source{Path: dir, Kind: Directory}, "unreadable", 0)
	requireKind(t, err, Permission)
	if !errors.Is(err, unix.EACCES) {
		t.Fatal("expected EACCES from reopening the descriptor")
	}
}

func TestDefaultLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity")
	writeTestFile(t, path, strings.Repeat("x", DefaultMaxBytes+1), 0o600)
	_, err := Read(Source{Path: path, Kind: SingleFile}, "", 0)
	requireKind(t, err, TooLarge)
}

func TestReadLimitedWhileFileGrows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "growing")
	writeTestFile(t, path, "ab", 0o600)
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	growing := &growingFile{reader: r, writer: writer}
	content, consumed, err := readLimited(growing, 4)
	requireKind(t, err, TooLarge)
	if content != nil || consumed != 5 || growing.bytesRead != 5 {
		t.Fatal("bounded reader must reject after reading only limit plus one byte")
	}
}

type growingFile struct {
	reader    io.Reader
	writer    io.Writer
	bytesRead int
}

func (f *growingFile) Read(buf []byte) (int, error) {
	n, err := f.reader.Read(buf)
	f.bytesRead += n
	if err == nil && f.bytesRead == 2 {
		_, err = io.WriteString(f.writer, "growing")
	}
	return n, err
}

func TestConcurrentSymlinkReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidate")
	writeTestFile(t, path, "inside", 0o600)
	outside := filepath.Join(t.TempDir(), "outside")
	writeTestFile(t, outside, "outside", 0o600)

	source := Source{Path: dir, Kind: Directory}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		next := filepath.Join(dir, "next")
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := os.Symlink(outside, next); err != nil {
				done <- err
				return
			}
			if err := os.Rename(next, path); err != nil {
				done <- err
				return
			}
			if err := os.WriteFile(next, []byte("inside"), 0o600); err != nil {
				done <- err
				return
			}
			if err := os.Rename(next, path); err != nil {
				done <- err
				return
			}
		}
	}()
	defer func() {
		close(stop)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	for range 500 {
		file, err := Read(source, "candidate", 0)
		if err == nil {
			if string(file.Content) != "inside" {
				t.Fatal("read escaped the registered source")
			}
		} else {
			requireKind(t, err, SymbolicLink)
		}
	}
}

func TestReopenKeepsCheckedObjectAfterReplacements(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidate")
	writeTestFile(t, path, "original", 0o600)
	fd, err := openPath(unix.AT_FDCWD, path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var original unix.Stat_t
	if err := unix.Fstat(fd, &original); err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(t.TempDir(), "outside")
	writeTestFile(t, outside, "outside", 0o600)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	link(t, outside, path)

	file, err := reopen(fd, &original)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	content, _, err := readLimited(file, DefaultMaxBytes)
	if err != nil || string(content) != "original" {
		t.Fatal("reopen did not retain the checked object")
	}
}

func TestNoDescriptorLeaks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity")
	writeTestFile(t, path, "synthetic", 0o600)
	denied := filepath.Join(dir, "denied")
	writeTestFile(t, denied, "synthetic", 0)
	link(t, path, filepath.Join(dir, "link"))
	source := Source{Path: dir, Kind: Directory}
	run := func() {
		for _, path := range []string{"identity", "missing", "link", ".", "denied"} {
			_, _ = Read(source, path, 0)
		}
	}
	run() // Allow any one-time Go runtime descriptor initialization.
	runtime.GC()
	before := descriptorCount(t)
	for range 100 {
		run()
	}
	if after := descriptorCount(t); after != before {
		t.Fatalf("descriptor count changed from %d to %d", before, after)
	}
}

func TestOpenErrorClassification(t *testing.T) {
	tests := []struct {
		err  error
		kind ErrorKind
	}{
		{unix.ENOSYS, Unsupported},
		{unix.EINVAL, Unsupported},
		{unix.E2BIG, Unsupported},
		{unix.EXDEV, OutsideSource},
		{unix.EAGAIN, ReadFailure},
		{unix.EIO, ReadFailure},
	}
	for _, tt := range tests {
		t.Run(tt.err.Error(), func(t *testing.T) {
			err := openError("open with openat2", tt.err)
			requireKind(t, err, tt.kind)
			if !errors.Is(err, tt.err) {
				t.Fatal("underlying error was lost")
			}
		})
	}
}

func descriptorCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func requireKind(t *testing.T, err error, want ErrorKind) {
	t.Helper()
	var typed *Error
	if !errors.As(err, &typed) || typed.Kind != want {
		t.Fatalf("got %v, want error kind %s", err, want)
	}
}
