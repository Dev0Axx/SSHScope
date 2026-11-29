// Package control implements the private, same-UID Linux control socket.
package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	appDir     = "sshscope"
	socketName = "control.sock"
	lockName   = "instance.lock"
	deadline   = 2 * time.Second
)

var (
	ErrUnavailable = errors.New("control socket unavailable")
	ErrUnsafe      = errors.New("unsafe runtime directory, socket, or peer")
	ErrRunning     = errors.New("another service instance is active")
)

func openDirectory(runtime string, create bool) (int, error) {
	if os.Geteuid() == 0 {
		return -1, errors.New("run SSHScope as a regular user")
	}
	if !filepath.IsAbs(runtime) || strings.ContainsRune(runtime, 0) || hasParentComponent(runtime) {
		return -1, fmt.Errorf("%w: XDG_RUNTIME_DIR must be an absolute path without parent components", ErrUnsafe)
	}
	const dirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	root, err := unix.Openat2(unix.AT_FDCWD, runtime, &unix.OpenHow{
		Flags: dirFlags, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("open XDG_RUNTIME_DIR securely: %w", err)
	}
	defer unix.Close(root)
	if !privateDir(root) {
		return -1, fmt.Errorf("%w: XDG_RUNTIME_DIR must be owned by this user with mode 0700", ErrUnsafe)
	}

	if create {
		if err := unix.Mkdirat(root, appDir, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, fmt.Errorf("create runtime application directory: %w", err)
		}
	}
	dir, err := unix.Openat(root, appDir, dirFlags|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, ErrUnavailable
		}
		return -1, fmt.Errorf("open private application directory: %w", err)
	}
	if !privateDir(dir) {
		unix.Close(dir)
		return -1, fmt.Errorf("%w: application directory must be owned by this user with mode 0700", ErrUnsafe)
	}
	return dir, nil
}

func privateDir(fd int) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Uid == uint32(os.Geteuid()) && stat.Mode&0o7777 == 0o700
}

func hasParentComponent(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func socketPath(dir int) string {
	return "/proc/self/fd/" + strconv.Itoa(dir) + "/" + socketName
}

func inspectSocket(dir int) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(dir, socketName, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
		return stat, ErrUnsafe
	}
	return stat, nil
}

func removeSocket(dir int, expected unix.Stat_t) error {
	actual, err := inspectSocket(dir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if actual.Ino != expected.Ino || actual.Dev != expected.Dev {
		return ErrUnsafe
	}
	return unix.Unlinkat(dir, socketName, 0)
}

func lockInstance(dir int) (int, error) {
	fd, err := unix.Openat(dir, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return -1, fmt.Errorf("open instance lock: %w", err)
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return -1, ErrUnsafe
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return -1, ErrRunning
		}
		return -1, fmt.Errorf("lock service instance: %w", err)
	}
	return fd, nil
}

func removeStale(dir int) error {
	stat, err := inspectSocket(dir)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", socketPath(dir), deadline)
	if err == nil {
		conn.Close()
		return ErrRunning
	}
	if !errors.Is(err, unix.ECONNREFUSED) {
		return errors.New("could not establish that the existing control socket is stale")
	}
	return removeSocket(dir, stat)
}

func verifyPeer(conn *net.UnixConn, uid uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return ErrUnsafe
	}
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || sockErr != nil || cred == nil || cred.Uid != uid {
		return ErrUnsafe
	}
	return nil
}

func dial(ctx context.Context, runtime string) (*net.UnixConn, error) {
	dir, err := openDirectory(runtime, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	stat, err := inspectSocket(dir)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrUnavailable
	}
	if err != nil || stat.Mode&0o7777 != 0o600 {
		return nil, ErrUnsafe
	}

	dialer := net.Dialer{Timeout: deadline}
	conn, err := dialer.DialContext(ctx, "unix", socketPath(dir))
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, fmt.Errorf("connect to control socket: %w", err)
	}
	peer := conn.(*net.UnixConn)
	if err := verifyPeer(peer, uint32(os.Geteuid())); err != nil {
		peer.Close()
		return nil, err
	}
	return peer, nil
}
