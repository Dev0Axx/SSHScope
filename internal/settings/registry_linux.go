package settings

import (
	"crypto/rand"
	"errors"
	"slices"
	"sync"

	"sshscope/internal/sources"
)

// Registry owns one Store's state. Open only one registry for a settings file
// and route all mutations through that registry.
type Registry struct {
	mu    sync.RWMutex
	store *Store
	state Settings
}

func OpenRegistry(store *Store) (*Registry, error) {
	state, err := store.Load()
	if err != nil {
		return nil, err
	}
	return &Registry{store: store, state: state}, nil
}

func (r *Registry) List() []sources.Source {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.state.Sources)
}

func (r *Registry) Active() []sources.Source {
	r.mu.RLock()
	defer r.mu.RUnlock()
	active := make([]sources.Source, 0, len(r.state.Sources))
	for _, source := range r.state.Sources {
		if !source.Disabled {
			active = append(active, source)
		}
	}
	return active
}

func (r *Registry) Add(path string, kind sources.Kind, purpose sources.Purpose) (sources.Source, error) {
	return r.Register(path, kind, purpose, false)
}

func (r *Registry) Register(path string, kind sources.Kind, purpose sources.Purpose, disabled bool) (sources.Source, error) {
	source, err := normalizeSource(sources.Source{
		ID: rand.Text(), Path: path, Kind: kind, Purpose: purpose, Disabled: disabled,
	}, r.store.home)
	if err != nil {
		return sources.Source{}, err
	}
	err = r.change(func(next *Settings) error {
		next.Sources = append(next.Sources, source)
		return nil
	})
	return mutationResult(source, err)
}

// SourcePatch applies all supplied fields in one persisted registry mutation.
type SourcePatch struct {
	Path     *string
	Kind     *sources.Kind
	Purpose  *sources.Purpose
	Disabled *bool
}

// Update preserves the existing identity and disabled state of the source.
func (r *Registry) Update(id, path string, kind sources.Kind, purpose sources.Purpose) (sources.Source, error) {
	return r.Patch(id, SourcePatch{Path: &path, Kind: &kind, Purpose: &purpose})
}

func (r *Registry) Patch(id string, patch SourcePatch) (sources.Source, error) {
	var updated sources.Source
	err := r.change(func(next *Settings) error {
		i, err := findSource(next.Sources, id)
		if err != nil {
			return err
		}
		source := next.Sources[i]
		if patch.Path != nil {
			source.Path = *patch.Path
		}
		if patch.Kind != nil {
			source.Kind = *patch.Kind
		}
		if patch.Purpose != nil {
			source.Purpose = *patch.Purpose
		}
		if patch.Disabled != nil {
			source.Disabled = *patch.Disabled
		}
		updated, err = normalizeSource(source, r.store.home)
		if err != nil {
			return err
		}
		next.Sources[i] = updated
		return nil
	})
	return mutationResult(updated, err)
}

func (r *Registry) Remove(id string) error {
	return r.change(func(next *Settings) error {
		i, err := findSource(next.Sources, id)
		if err != nil {
			return err
		}
		next.Sources = slices.Delete(next.Sources, i, i+1)
		return nil
	})
}

func (r *Registry) SetDisabled(id string, disabled bool) error {
	_, err := r.Patch(id, SourcePatch{Disabled: &disabled})
	return err
}

func (r *Registry) change(edit func(*Settings) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := r.state
	next.Sources = slices.Clone(next.Sources)
	if err := edit(&next); err != nil {
		return err
	}
	err := r.store.Save(next)
	if applied(err) {
		r.state = next
	}
	return err
}

func findSource(items []sources.Source, id string) (int, error) {
	for i, source := range items {
		if source.ID == id {
			return i, nil
		}
	}
	return 0, ErrSourceNotFound
}

func mutationResult(source sources.Source, err error) (sources.Source, error) {
	if !applied(err) {
		return sources.Source{}, err
	}
	return source, err
}

func applied(err error) bool {
	var durability *DurabilityError
	return err == nil || errors.As(err, &durability)
}
