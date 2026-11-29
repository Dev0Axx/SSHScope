package sources

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type Purpose string

const (
	All     Purpose = "all"
	Keys    Purpose = "keys"
	Configs Purpose = "configs"
)

type Kind string

const (
	Directory Kind = "directory"
	File      Kind = "file"
)

const (
	MaxSources = 64
	DefaultID  = "default"
)

type Source struct {
	ID        string  `json:"id"`
	Path      string  `json:"path"`
	IsDefault bool    `json:"isDefault"`
	Purpose   Purpose `json:"purpose,omitempty"`
	Kind      Kind    `json:"kind,omitempty"`
	Disabled  bool    `json:"disabled,omitempty"`
}

func DefaultSource() (Source, error) {
	home, err := os.UserHomeDir()

	if err != nil {
		return Source{}, err
	}

	return DefaultSourceAt(home)
}

// DefaultSourceAt constructs a registration without inspecting the filesystem.
func DefaultSourceAt(home string) (Source, error) {
	path, err := NormalizePath(Directory, "~/.ssh", home)
	if err != nil {
		return Source{}, err
	}
	return Source{ID: DefaultID, Path: path, IsDefault: true, Kind: Directory, Purpose: All}, nil
}

// NormalizePath expands ~/ and normalizes a registration lexically. Reject
// parent components before cleaning, just as safereader rejects them on input.
func NormalizePath(kind Kind, path, home string) (string, error) {
	if suffix, ok := strings.CutPrefix(path, "~/"); ok {
		if !validAbsolutePath(home) || hasParentComponent(suffix) {
			return "", errors.New("invalid home directory or parent component")
		}
		path = strings.TrimRight(home, "/") + "/" + suffix
	}
	if !validAbsolutePath(path) {
		return "", errors.New("source path must be absolute and contain no parent components or invalid characters")
	}
	if kind == File && (strings.HasSuffix(path, "/") || filepath.Base(path) == ".") {
		return "", errors.New("file source path cannot end with a directory component")
	}
	return filepath.Clean(path), nil
}

func validAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && utf8.ValidString(path) && !strings.ContainsRune(path, 0) && !hasParentComponent(path)
}

func hasParentComponent(path string) bool {
	for component := range strings.SplitSeq(path, "/") {
		if component == ".." {
			return true
		}
	}
	return false
}
