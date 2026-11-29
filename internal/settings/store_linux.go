// Package settings persists the application's settings on Linux.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"sshscope/internal/sources"
)

const (
	SchemaVersion    = 1
	MaxSettingsBytes = 1 << 20
)

var (
	ErrInvalidSettings    = errors.New("invalid settings")
	ErrUnsupportedVersion = errors.New("unsupported settings version")
	ErrSettingsTooLarge   = errors.New("settings exceed 1 MiB")
	ErrUnsafePath         = errors.New("unsafe settings path")
)

type Settings struct {
	Version int              `json:"version"`
	Sources []sources.Source `json:"sources"`
	UI      UIPreferences    `json:"ui,omitzero"`
}

// DurabilityError means the new file was installed, but the directory sync
// failed. The new state is visible and its crash durability is uncertain.
type DurabilityError struct {
	Err error
}

func (e *DurabilityError) Error() string {
	return "settings replaced; directory sync failed: " + e.Err.Error()
}
func (e *DurabilityError) Unwrap() error { return e.Err }

type Store struct {
	path    string
	home    string
	syncDir func(int) error
}

// NewStore accepts an explicit settings file and home directory, or uses the
// XDG location and current user's home for empty arguments.
func NewStore(path, home string) (*Store, error) {
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("determine home directory: %w", err)
		}
	}
	home, err := sources.NormalizePath(sources.Directory, home, "")
	if err != nil {
		return nil, fmt.Errorf("invalid home directory: %w", err)
	}
	if path == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
		if !filepath.IsAbs(base) {
			base = filepath.Join(home, ".config")
		}
		// Keep parent components visible until validation.
		path = strings.TrimRight(base, "/") + "/sshscope/settings.json"
	}
	if _, err := sources.NormalizePath(sources.File, path, ""); err != nil {
		return nil, fmt.Errorf("%w: settings file must be an absolute file path without parent components", ErrUnsafePath)
	}
	return &Store{path: filepath.Clean(path), home: home, syncDir: unix.Fsync}, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) Load() (Settings, error) {
	dir, err := s.openDirectory(false)
	if errors.Is(err, unix.ENOENT) {
		return s.defaults()
	}
	if err != nil {
		return Settings{}, err
	}
	defer unix.Close(dir)

	settings, err := s.loadAt(dir)
	if errors.Is(err, unix.ENOENT) {
		return s.defaults()
	}
	return settings, err
}

// Save atomically replaces valid existing settings or creates a new file.
// A DurabilityError is the only error returned after the replacement.
func (s *Store) Save(settings Settings) error {
	settings, err := validateSettings(settings, s.home)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}
	data = append(data, '\n')
	if len(data) > MaxSettingsBytes {
		return ErrSettingsTooLarge
	}

	dir, err := s.openDirectory(true)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	if _, err := s.loadAt(dir); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return s.replace(dir, data)
}

func (s *Store) defaults() (Settings, error) {
	source, err := sources.DefaultSourceAt(s.home)
	if err != nil {
		return Settings{}, err
	}
	return Settings{Version: SchemaVersion, Sources: []sources.Source{source}}, nil
}

func (s *Store) decode(data []byte) (Settings, error) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return Settings{}, fmt.Errorf("%w: malformed JSON", ErrInvalidSettings)
	}
	var header struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(data, &header); err != nil || header.Version == nil {
		return Settings{}, fmt.Errorf("%w: missing or invalid schema version", ErrInvalidSettings)
	}
	if *header.Version != SchemaVersion {
		return Settings{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, *header.Version)
	}

	var settings Settings
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return Settings{}, fmt.Errorf("%w: invalid schema fields", ErrInvalidSettings)
	}
	return validateSettings(settings, s.home)
}
