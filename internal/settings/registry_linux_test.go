package settings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"sshscope/internal/sources"
)

func TestRegistryLifecycle(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	if err := registry.SetDisabled(sources.DefaultID, true); err != nil {
		t.Fatal(err)
	}
	if len(registry.Active()) != 0 || !registry.List()[0].Disabled {
		t.Fatal("default source was not disabled")
	}

	missing := filepath.Join(store.home, "missing")
	source, err := registry.Add(missing+"/./", sources.Directory, sources.All)
	if err != nil || source.Path != missing || source.ID == "" {
		t.Fatalf("failed to register missing directory: %+v, %v", source, err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("registry created a missing source")
	}
	if _, err := registry.Add("~/missing", sources.Directory, sources.Keys); !errors.Is(err, ErrDuplicateSource) {
		t.Fatalf("normalized duplicate returned %v", err)
	}

	// Descendant sources may overlap a registered directory.
	file := filepath.Join(missing, "identity")
	child, err := registry.Add("~/missing/identity", sources.File, sources.Keys)
	if err != nil || child.Path != file || child.ID == source.ID {
		t.Fatalf("overlapping child was not registered: %+v, %v", child, err)
	}
	if err := registry.SetDisabled(child.ID, true); err != nil {
		t.Fatal(err)
	}
	updatedPath := filepath.Join(store.home, "synthetic")
	if err := os.WriteFile(updatedPath, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	updated, err := registry.Update(child.ID, updatedPath, sources.File, sources.Configs)
	if err != nil || updated.ID != child.ID || !updated.Disabled || updated.Purpose != sources.Configs {
		t.Fatalf("update lost source identity or disabled state: %+v, %v", updated, err)
	}

	reopened := openTestRegistry(t, store)
	if !reflect.DeepEqual(registry.List(), reopened.List()) {
		t.Fatal("persisted state differs after reopening")
	}
	snapshot := registry.List()
	snapshot[0].Disabled = false
	snapshot[1].Path = "mutated"
	active := registry.Active()
	active[0].Path = "mutated"
	if !registry.List()[0].Disabled || registry.Active()[0].Path != missing {
		t.Fatal("snapshot shares mutable state")
	}

	if err := reopened.Remove(child.ID); err != nil {
		t.Fatal(err)
	}
	assertFileBytes(t, updatedPath, []byte("unchanged"))
	if err := reopened.SetDisabled(sources.DefaultID, false); err != nil {
		t.Fatal(err)
	}
	if len(reopened.Active()) != 2 {
		t.Fatal("default source was not re-enabled")
	}
	for _, id := range []string{sources.DefaultID, source.ID} {
		if err := reopened.Remove(id); err != nil {
			t.Fatal(err)
		}
	}
	if len(openTestRegistry(t, store).List()) != 0 {
		t.Fatal("a persisted empty registry incorrectly recreated the default source")
	}
	if err := reopened.Remove("unknown"); !errors.Is(err, ErrSourceNotFound) {
		t.Fatalf("missing source removal returned %v", err)
	}
}

func TestRegistryRejectsInvalidPathsAndLimit(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	for _, path := range []string{
		"relative", "~/name/../other", store.home + "/name/../other",
		"~another/file", store.home + "/nul\x00",
		store.home + "/file/", store.home + "/file/.",
	} {
		if _, err := registry.Add(path, sources.File, sources.Keys); !errors.Is(err, ErrInvalidSource) {
			t.Fatalf("invalid path %q returned %v", path, err)
		}
	}
	if _, err := registry.Add(store.home+"/path", "unknown", sources.All); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("invalid kind returned %v", err)
	}
	if _, err := registry.Add(store.home+"/path", sources.File, "unknown"); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("invalid purpose returned %v", err)
	}

	for i := 1; i < sources.MaxSources; i++ {
		if _, err := registry.Add(filepath.Join(store.home, fmt.Sprintf("source-%d", i)), sources.File, sources.Keys); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := registry.Add(filepath.Join(store.home, "one-too-many"), sources.File, sources.Keys); !errors.Is(err, ErrSourceLimit) {
		t.Fatalf("source limit returned %v", err)
	}
	if len(registry.List()) != sources.MaxSources {
		t.Fatal("failed add altered the registry")
	}
}

func TestConcurrentMutationsAndSnapshots(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	var workers sync.WaitGroup
	for i := range 24 {
		workers.Go(func() {
			path := filepath.Join(store.home, fmt.Sprintf("worker-%d", i))
			source, err := registry.Add(path, sources.File, sources.Keys)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := registry.Update(source.ID, path, sources.File, sources.Configs); err != nil {
				t.Error(err)
			}
			if err := registry.SetDisabled(source.ID, true); err != nil {
				t.Error(err)
			}
			_ = registry.Active()
			_ = registry.List()
		})
	}
	workers.Wait()
	snapshot := registry.List()
	if len(snapshot) != 25 || len(registry.Active()) != 1 {
		t.Fatal("concurrent mutations were lost")
	}
	ids := make(map[string]bool)
	for _, source := range snapshot {
		if ids[source.ID] || !source.IsDefault && (!source.Disabled || source.Purpose != sources.Configs) {
			t.Fatal("unexpected persisted source after concurrent edits")
		}
		ids[source.ID] = true
	}
	if !reflect.DeepEqual(snapshot, openTestRegistry(t, store).List()) {
		t.Fatal("persisted settings differ after concurrent writes")
	}
}

func TestRegistryPreAndPostReplacementFailures(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	if err := registry.SetDisabled(sources.DefaultID, true); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	corrupt := []byte(`{"version":1,`)
	writeStoredFixture(t, store, corrupt)
	if _, err := registry.Add(filepath.Join(store.home, "aborted"), sources.File, sources.Keys); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("save failure before rename returned %v", err)
	}
	if len(registry.List()) != 1 || len(registry.Active()) != 0 {
		t.Fatal("pre-replacement failure published new state")
	}
	assertFileBytes(t, store.Path(), corrupt)

	writeStoredFixture(t, store, previous)
	syncFailure := errors.New("injected directory sync failure")
	store.syncDir = func(int) error { return syncFailure }
	added, err := registry.Add(filepath.Join(store.home, "applied"), sources.File, sources.Keys)
	var durability *DurabilityError
	if !errors.As(err, &durability) || !errors.Is(err, syncFailure) || added.ID == "" {
		t.Fatalf("expected applied change and durability error, got: %+v, %v", added, err)
	}
	if len(registry.Active()) != 1 || !reflect.DeepEqual(registry.List(), openTestRegistry(t, store).List()) {
		t.Fatal("post-replacement failure left memory and disk inconsistent")
	}

	store.syncDir = unix.Fsync
	if err := registry.SetDisabled(added.ID, true); err != nil {
		t.Fatal(err)
	}
	if len(registry.Active()) != 0 || !reflect.DeepEqual(registry.List(), openTestRegistry(t, store).List()) {
		t.Fatal("later save did not recover from the durability failure")
	}
	assertSettingsEntries(t, store, "settings.json")
}

func openTestRegistry(t *testing.T, store *Store) *Registry {
	t.Helper()
	registry, err := OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}
