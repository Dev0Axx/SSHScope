package settings

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"sshscope/internal/sources"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	home := t.TempDir()
	store, err := NewStore(filepath.Join(home, "private", "sshscope", "settings.json"), home)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestXDGAndDefaults(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	tests := []struct {
		name, xdg, base string
	}{
		{"absolute", xdg, xdg},
		{"empty", "", filepath.Join(home, ".config")},
		{"relative", "relative/config", filepath.Join(home, ".config")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", tt.xdg)
			store, err := NewStore("", home)
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(tt.base, "sshscope", "settings.json"); store.Path() != want {
				t.Fatalf("got path %q, want %q", store.Path(), want)
			}
			state, err := store.Load()
			want := Settings{Version: SchemaVersion, Sources: []sources.Source{{
				ID: sources.DefaultID, Path: filepath.Join(home, ".ssh"), IsDefault: true,
				Kind: sources.Directory, Purpose: sources.All,
			}}}
			if err != nil || !reflect.DeepEqual(state, want) {
				t.Fatalf("unexpected defaults: %+v, %v", state, err)
			}
			if _, err := os.Lstat(filepath.Dir(store.Path())); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("loading defaults created settings directory")
			}
		})
	}
	if _, err := NewStore("relative/settings.json", home); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("relative override returned %v", err)
	}
	if _, err := NewStore(home+"/blocked/../settings.json", home); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("parent components returned %v", err)
	}
}

func TestStoreRoundTripAndModes(t *testing.T) {
	store := newTestStore(t)
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	state.Sources[0].Disabled = true
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{
		filepath.Dir(store.Path()): 0o700,
		store.Path():               0o600,
	} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("expected mode %o for %s, got %v", mode, path, err)
		}
	}
	got, err := store.Load()
	if err != nil || !reflect.DeepEqual(got, state) {
		t.Fatalf("settings did not round-trip: %+v, %v", got, err)
	}
	assertSettingsEntries(t, store, "settings.json")
}

func TestInvalidSettingsStayOnDisk(t *testing.T) {
	tests := []struct {
		name, data string
		want       error
	}{
		{"malformed", `{"version":`, ErrInvalidSettings},
		{"multiple values", `{"version":1,"sources":[]} {}`, ErrInvalidSettings},
		{"version absent", `{"sources":[]}`, ErrInvalidSettings},
		{"unknown version", `{"version":2,"newSchemaField":true}`, ErrUnsupportedVersion},
		{"unknown field", `{"version":1,"sources":[],"password":"synthetic"}`, ErrInvalidSettings},
		{"null sources", `{"version":1,"sources":null}`, ErrInvalidSettings},
		{"too large", strings.Repeat(" ", MaxSettingsBytes+1), ErrSettingsTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestStore(t)
			original := []byte(tt.data)
			writeStoredFixture(t, store, original)
			if _, err := OpenRegistry(store); !errors.Is(err, tt.want) {
				t.Fatalf("opening registry returned %v, want %v", err, tt.want)
			}
			defaults, err := store.defaults()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Save(defaults); !errors.Is(err, tt.want) {
				t.Fatalf("save over invalid settings returned %v", err)
			}
			assertFileBytes(t, store.Path(), original)
			assertSettingsEntries(t, store, "settings.json")
		})
	}
}

func TestStoreRejectsUnsafePaths(t *testing.T) {
	t.Run("settings symlink", func(t *testing.T) {
		store := newTestStore(t)
		outside := filepath.Join(t.TempDir(), "target")
		original := []byte(`{"version":1,"sources":[]}`)
		if err := os.WriteFile(outside, original, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(store.Path()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, store.Path()); err != nil {
			t.Fatal(err)
		}
		assertUnsafeStore(t, store)
		assertFileBytes(t, outside, original)
		if target, err := os.Readlink(store.Path()); err != nil || target != outside {
			t.Fatal("settings symlink was replaced")
		}
	})

	t.Run("intermediate directory symlink", func(t *testing.T) {
		store := newTestStore(t)
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(store.home, "private")); err != nil {
			t.Fatal(err)
		}
		assertUnsafeStore(t, store)
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatal("settings operations changed the symlink target")
		}
	})

	t.Run("FIFO", func(t *testing.T) {
		store := newTestStore(t)
		if err := os.MkdirAll(filepath.Dir(store.Path()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(store.Path(), 0o600); err != nil {
			t.Fatal(err)
		}
		assertUnsafeStore(t, store)
	})

	t.Run("hard link", func(t *testing.T) {
		store := newTestStore(t)
		writeStoredFixture(t, store, []byte(`{"version":1,"sources":[]}`))
		if err := os.Link(store.Path(), filepath.Join(filepath.Dir(store.Path()), "alias")); err != nil {
			t.Fatal(err)
		}
		assertUnsafeStore(t, store)
	})
}

func TestFailedRenameCleansTemporaryFile(t *testing.T) {
	store := newTestStore(t)
	dir, err := store.openDirectory(true)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	if err := unix.Mkdirat(dir, "settings.json", 0o700); err != nil {
		t.Fatal(err)
	}
	// Test the replacement primitive with a destination that makes rename fail
	// after the temporary file has already been written and synced.
	err = store.replace(dir, []byte(`{"version":1,"sources":[]}`))
	var durability *DurabilityError
	if err == nil || errors.As(err, &durability) {
		t.Fatalf("expected pre-replacement error, got %v", err)
	}
	assertSettingsEntries(t, store, "settings.json")
}

func writeStoredFixture(t *testing.T, store *Store, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(store.Path()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.Path(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertUnsafeStore(t *testing.T, store *Store) {
	t.Helper()
	if _, err := store.Load(); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("unsafe load returned %v", err)
	}
	if err := store.Save(Settings{Version: SchemaVersion, Sources: []sources.Source{}}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("unsafe save returned %v", err)
	}
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("file changed or could not be read: %v", err)
	}
}

func assertSettingsEntries(t *testing.T, store *Store, name string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(store.Path()))
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("unexpected directory contents or leaked temporary file: %v", err)
	}
}
