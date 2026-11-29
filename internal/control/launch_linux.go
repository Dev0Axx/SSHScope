package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html/template"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"sshscope/internal/auth"
)

const maxHandoffs = 32

const (
	launchPending = "pending"
	LaunchUsed    = "used"
	LaunchFailed  = "failed"
)

var launchPage = template.Must(template.New("launch").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; worker-src 'none'">
<meta http-equiv="refresh" content="0;url={{.}}">
<title>Open SSHScope</title>
<p>If SSHScope does not open, run <code>sshscope</code> again.</p>
</html>
`))

type handoff struct {
	state   string
	expires time.Time
	cancel  func()
}

func validLaunchName(name string) bool {
	const prefix, suffix = "launch-", ".html"
	if len(name) != len(prefix)+32+len(suffix) || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	for _, c := range name[len(prefix) : len(name)-len(suffix)] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func privateLaunch(stat unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Mode&0o7777 == 0o600 &&
		stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1
}

func inspectLaunch(dir int, name string) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if !validLaunchName(name) {
		return stat, ErrUnsafe
	}
	if err := unix.Fstatat(dir, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat, err
	}
	if !privateLaunch(stat) {
		return stat, ErrUnsafe
	}
	return stat, nil
}

func removeLaunch(dir int, name string, expected unix.Stat_t) error {
	stat, err := inspectLaunch(dir, name)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if stat.Dev != expected.Dev || stat.Ino != expected.Ino {
		return ErrUnsafe
	}
	return unix.Unlinkat(dir, name, 0)
}

// Only the instance holding the runtime lock reaps files left by a crash.
func reapLaunchFiles(dir int) error {
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	files := os.NewFile(uintptr(fd), "launch directory")
	defer files.Close()
	for {
		names, err := files.Readdirnames(32)
		for _, name := range names {
			stat, inspectErr := inspectLaunch(dir, name)
			if errors.Is(inspectErr, ErrUnsafe) || errors.Is(inspectErr, unix.ENOENT) {
				continue
			}
			if inspectErr != nil {
				return inspectErr
			}
			if removeErr := removeLaunch(dir, name, stat); removeErr != nil {
				return removeErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func writeLaunchFile(dir int, origin, token string) (string, unix.Stat_t, error) {
	var random [16]byte
	rand.Read(random[:])
	name := "launch-" + hex.EncodeToString(random[:]) + ".html"
	var stat unix.Stat_t
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", stat, err
	}
	file := os.NewFile(uintptr(fd), name)
	if err := unix.Fchmod(fd, 0o600); err != nil {
		file.Close()
		unix.Unlinkat(dir, name, 0)
		return "", stat, err
	}
	if err := unix.Fstat(fd, &stat); err != nil || !privateLaunch(stat) {
		file.Close()
		unix.Unlinkat(dir, name, 0)
		return "", stat, ErrUnsafe
	}
	target := url.URL{Scheme: "http", Host: strings.TrimPrefix(origin, "http://"), Path: "/", Fragment: "launch=" + token}
	err = errors.Join(launchPage.Execute(file, target.String()), file.Close())
	if err != nil {
		_ = removeLaunch(dir, name, stat)
		return "", stat, err
	}
	return name, stat, nil
}

func (s *Server) newHandoff() (string, error) {
	var name string
	var entry *handoff
	cancel, err := s.tokens.PrepareLaunch(func(token string) (func(bool), error) {
		s.handoffMu.Lock()
		defer s.handoffMu.Unlock()
		now := time.Now()
		for name, candidate := range s.handoffs {
			if candidate.state != launchPending && !now.Before(candidate.expires) {
				delete(s.handoffs, name)
			}
		}
		if len(s.handoffs) >= maxHandoffs {
			return nil, auth.ErrBusy
		}

		filename, stat, err := writeLaunchFile(s.dir, s.origin, token)
		if err != nil {
			return nil, err
		}
		name = filename
		entry = &handoff{state: launchPending, expires: time.Now().Add(auth.LaunchTTL)}
		s.handoffs[name] = entry
		return func(used bool) {
			s.handoffMu.Lock()
			defer s.handoffMu.Unlock()
			if err := removeLaunch(s.dir, name, stat); err != nil {
				s.cleanupErr = errors.New("could not remove a private browser launch file")
			}
			entry.state = LaunchFailed
			if used {
				entry.state = LaunchUsed
			}
		}, nil
	})
	if err != nil {
		return "", err
	}
	s.handoffMu.Lock()
	current := s.handoffs[name]
	if current == entry {
		entry.cancel = cancel
	}
	s.handoffMu.Unlock()
	if current != entry {
		cancel()
		return "", errors.New("browser launch was discarded")
	}
	return name, nil
}

func (s *Server) handoffState(name string) string {
	s.handoffMu.Lock()
	defer s.handoffMu.Unlock()
	entry := s.handoffs[name]
	if entry == nil {
		return LaunchFailed
	}
	if entry.state != launchPending {
		delete(s.handoffs, name)
	}
	return entry.state
}

func (s *Server) discardHandoff(name string) {
	s.handoffMu.Lock()
	var cancel func()
	if entry := s.handoffs[name]; entry != nil {
		cancel = entry.cancel
		delete(s.handoffs, name)
	}
	s.handoffMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type LaunchFile struct {
	Name   string
	Origin string
	URI    string
}

func Launch(ctx context.Context, runtime string) (LaunchFile, error) {
	reply, err := call(ctx, runtime, request{Operation: "launch"})
	if err != nil {
		return LaunchFile{}, err
	}
	if !validLaunchName(reply.File) || !auth.ValidOrigin(reply.Origin) {
		return LaunchFile{}, errors.New("invalid launch reply from control socket")
	}
	dir, err := openDirectory(runtime, false)
	if err != nil {
		_ = Discard(ctx, runtime, reply.File)
		return LaunchFile{}, err
	}
	defer unix.Close(dir)
	if _, err := inspectLaunch(dir, reply.File); err != nil {
		_ = Discard(ctx, runtime, reply.File)
		return LaunchFile{}, errors.New("could not verify the private browser launch file")
	}
	uri := url.URL{Scheme: "file", Path: filepath.Join(runtime, appDir, reply.File)}
	return LaunchFile{Name: reply.File, Origin: reply.Origin, URI: uri.String()}, nil
}

func LaunchState(ctx context.Context, runtime, name string) (string, error) {
	reply, err := call(ctx, runtime, request{Operation: "launch-state", File: name})
	return reply.State, err
}

func Discard(ctx context.Context, runtime, name string) error {
	_, err := call(ctx, runtime, request{Operation: "discard-launch", File: name})
	return err
}
