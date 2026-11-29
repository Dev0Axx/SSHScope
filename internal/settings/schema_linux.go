package settings

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"sshscope/internal/sources"
)

var (
	ErrSourceLimit     = errors.New("source registry limit reached")
	ErrDuplicateSource = errors.New("source path is already registered")
	ErrSourceNotFound  = errors.New("source ID not found")
	ErrInvalidSource   = errors.New("invalid source")
)

func validateSettings(settings Settings, home string) (Settings, error) {
	if settings.Version != SchemaVersion {
		return Settings{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, settings.Version)
	}
	if !settings.UI.valid() {
		return Settings{}, fmt.Errorf("%w: %w", ErrInvalidSettings, ErrInvalidUIPreferences)
	}
	if settings.Sources == nil {
		return Settings{}, fmt.Errorf("%w: sources must be an array", ErrInvalidSettings)
	}
	if len(settings.Sources) > sources.MaxSources {
		return Settings{}, ErrSourceLimit
	}

	settings.Sources = slices.Clone(settings.Sources)
	ids := make(map[string]bool, len(settings.Sources))
	paths := make(map[string]bool, len(settings.Sources))
	for i, source := range settings.Sources {
		if strings.TrimSpace(source.ID) == "" || ids[source.ID] || source.IsDefault != (source.ID == sources.DefaultID) {
			return Settings{}, fmt.Errorf("%w: invalid or repeated source ID at entry %d", ErrInvalidSettings, i+1)
		}
		source, err := normalizeSource(source, home)
		if err != nil {
			return Settings{}, fmt.Errorf("source entry %d: %w", i+1, err)
		}
		if paths[source.Path] {
			return Settings{}, fmt.Errorf("source entry %d: %w", i+1, ErrDuplicateSource)
		}
		ids[source.ID] = true
		paths[source.Path] = true
		settings.Sources[i] = source
	}
	return settings, nil
}

func normalizeSource(source sources.Source, home string) (sources.Source, error) {
	switch source.Kind {
	case sources.Directory, sources.File:
	default:
		return sources.Source{}, fmt.Errorf("%w: expected kind directory or file", ErrInvalidSource)
	}
	switch source.Purpose {
	case "", sources.All:
		source.Purpose = sources.All
	case sources.Keys, sources.Configs:
	default:
		return sources.Source{}, fmt.Errorf("%w: expected scope all, keys or configs", ErrInvalidSource)
	}
	path, err := sources.NormalizePath(source.Kind, source.Path, home)
	if err != nil {
		return sources.Source{}, fmt.Errorf("%w: %w", ErrInvalidSource, err)
	}
	source.Path = path
	return source, nil
}
