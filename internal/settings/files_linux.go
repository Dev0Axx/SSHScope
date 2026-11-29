package settings

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const directoryFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func (s *Store) openDirectory(create bool) (int, error) {
	fd, err := unix.Open("/", directoryFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("open filesystem root: %w", err)
	}
	for name := range strings.SplitSeq(strings.TrimPrefix(filepath.Dir(s.path), "/"), "/") {
		if name == "" {
			continue
		}
		next, err := openDirectoryAt(fd, name, create)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("inspect settings directory: %w", err)
	}
	if stat.Uid != uint32(unix.Geteuid()) || stat.Mode&0o022 != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("%w: application directory must be owned by the current user and writable only by them", ErrUnsafePath)
	}
	return fd, nil
}

func openDirectoryAt(parent int, name string, create bool) (int, error) {
	fd, err := unix.Openat(parent, name, directoryFlags, 0)
	if create && errors.Is(err, unix.ENOENT) {
		if err = unix.Mkdirat(parent, name, 0o700); err != nil {
			return -1, fmt.Errorf("create settings directory: %w", err)
		}
		// Persist newly created ancestors before relying on them for a save.
		if err = unix.Fsync(parent); err != nil {
			return -1, fmt.Errorf("sync parent of new settings directory: %w", err)
		}
		fd, err = unix.Openat(parent, name, directoryFlags, 0)
	}
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		return -1, fmt.Errorf("%w: directory component is a symlink or is not a directory", ErrUnsafePath)
	}
	if err != nil {
		return -1, fmt.Errorf("open settings directory: %w", err)
	}
	return fd, nil
}

func (s *Store) loadAt(dir int) (Settings, error) {
	name := filepath.Base(s.path)
	var before unix.Stat_t
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return Settings{}, fmt.Errorf("inspect settings file: %w", err)
	}
	if !safeSettingsFile(before) {
		return Settings{}, fmt.Errorf("%w: expected a private regular settings file", ErrUnsafePath)
	}
	if before.Size > MaxSettingsBytes {
		return Settings{}, ErrSettingsTooLarge
	}

	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return Settings{}, fmt.Errorf("%w: symbolic link at settings file", ErrUnsafePath)
	}
	if err != nil {
		return Settings{}, fmt.Errorf("open settings file: %w", err)
	}
	file := os.NewFile(uintptr(fd), "settings.json")
	defer file.Close()

	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return Settings{}, fmt.Errorf("check opened settings file: %w", err)
	}
	if !safeSettingsFile(after) || after.Dev != before.Dev || after.Ino != before.Ino {
		return Settings{}, fmt.Errorf("%w: settings file changed while opening", ErrUnsafePath)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxSettingsBytes+1))
	if err != nil {
		return Settings{}, fmt.Errorf("read settings file: %w", err)
	}
	if len(data) > MaxSettingsBytes {
		return Settings{}, ErrSettingsTooLarge
	}
	return s.decode(data)
}

func safeSettingsFile(stat unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Nlink == 1 &&
		stat.Uid == uint32(unix.Geteuid()) && stat.Mode&0o022 == 0
}

func (s *Store) replace(dir int, data []byte) (err error) {
	temp := ".settings-" + rand.Text()
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary settings file: %w", err)
	}
	replaced := false
	defer func() {
		if !replaced {
			if cleanupErr := unix.Unlinkat(dir, temp, 0); cleanupErr != nil && !errors.Is(cleanupErr, unix.ENOENT) {
				err = errors.Join(err, fmt.Errorf("remove temporary settings file: %w", cleanupErr))
			}
		}
	}()
	if err := writeTemporary(fd, data); err != nil {
		return err
	}

	if err := unix.Renameat(dir, temp, dir, filepath.Base(s.path)); err != nil {
		return fmt.Errorf("replace settings file: %w", err)
	}
	replaced = true
	if err := s.syncDir(dir); err != nil {
		return &DurabilityError{Err: err}
	}
	return nil
}

// writeTemporary owns fd and closes it before rename can publish the file.
func writeTemporary(fd int, data []byte) (err error) {
	file := os.NewFile(uintptr(fd), "temporary settings file")
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close temporary settings file: %w", closeErr))
		}
	}()
	if err := unix.Fchmod(fd, 0o600); err != nil {
		return fmt.Errorf("set temporary settings file permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write temporary settings file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary settings file: %w", err)
	}
	return nil
}
