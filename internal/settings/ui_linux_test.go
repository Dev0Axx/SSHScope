package settings

import (
	"errors"
	"testing"
)

func TestUIPatchAcceptsAllThemesAndRejectsUnknown(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	for _, theme := range []Theme{ThemeLight, ThemeMedium, ThemeDark, ThemeNord, ThemeSand} {
		patch := theme
		prefs, err := registry.PatchUI(UIPatch{Theme: &patch})
		if err != nil || prefs.Theme != theme || prefs.Language != "" {
			t.Fatalf("theme %q returned %+v, %v", theme, prefs, err)
		}
	}
	for _, theme := range []Theme{"", "blue", "Medium", "NORD", "graphite"} {
		patch := theme
		if _, err := registry.PatchUI(UIPatch{Theme: &patch}); !errors.Is(err, ErrInvalidUIPreferences) {
			t.Fatalf("theme %q returned %v, want invalid preferences", theme, err)
		}
	}
	language := Language("fr")
	if _, err := registry.PatchUI(UIPatch{Language: &language}); !errors.Is(err, ErrInvalidUIPreferences) {
		t.Fatalf("language %q returned %v", language, err)
	}
	if _, err := registry.PatchUI(UIPatch{}); !errors.Is(err, ErrInvalidUIPreferences) {
		t.Fatalf("empty patch returned %v", err)
	}
	if prefs := registry.UI(); prefs.Theme != ThemeSand {
		t.Fatalf("rejected patches changed the theme: %+v", prefs)
	}
}

func TestUIPreferencesPersistAcrossRegistryReopen(t *testing.T) {
	store := newTestStore(t)
	registry := openTestRegistry(t, store)
	if prefs := registry.UI(); prefs.Theme != ThemeMedium || prefs.Language != "" {
		t.Fatalf("unexpected default preferences: %+v", prefs)
	}
	theme, language := ThemeNord, LanguageRU
	prefs, err := registry.PatchUI(UIPatch{Theme: &theme, Language: &language})
	if err != nil || prefs.Theme != ThemeNord || prefs.Language != LanguageRU {
		t.Fatalf("patch returned %+v, %v", prefs, err)
	}
	reopened := openTestRegistry(t, store)
	if got := reopened.UI(); got != (UIPreferences{Theme: ThemeNord, Language: LanguageRU}) {
		t.Fatalf("preferences did not survive reopen: %+v", got)
	}
	theme = ThemeSand
	if _, err := reopened.PatchUI(UIPatch{Theme: &theme}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil || reloaded.UI.Theme != ThemeSand || reloaded.UI.Language != LanguageRU {
		t.Fatalf("saved settings lost preferences: %+v, %v", reloaded.UI, err)
	}
}

func TestUIPreferencesLoadWithPreviousVersionsValues(t *testing.T) {
	store := newTestStore(t)
	// Settings written by releases before Nord and Sand must keep working.
	writeStoredFixture(t, store, []byte(`{"version":1,"sources":[{"id":"default","path":"`+store.home+`/.ssh","isDefault":true,"kind":"directory","purpose":"all"}],"ui":{"theme":"medium","language":"ru"}}`))
	registry, err := OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	if prefs := registry.UI(); prefs != (UIPreferences{Theme: ThemeMedium, Language: LanguageRU}) {
		t.Fatalf("previous-version preferences were not loaded: %+v", prefs)
	}
	writeStoredFixture(t, store, []byte(`{"version":1,"sources":[],"ui":{}}`))
	if prefs := openTestRegistry(t, store).UI(); prefs.Theme != ThemeMedium {
		t.Fatalf("empty UI object did not fall back to the default theme: %+v", prefs)
	}
}

func TestUIPreferencesRejectUnknownStoredThemes(t *testing.T) {
	store := newTestStore(t)
	original := []byte(`{"version":1,"sources":[],"ui":{"theme":"blue"}}`)
	writeStoredFixture(t, store, original)
	if _, err := OpenRegistry(store); !errors.Is(err, ErrInvalidSettings) || !errors.Is(err, ErrInvalidUIPreferences) {
		t.Fatalf("unknown stored theme returned %v", err)
	}
	assertFileBytes(t, store.Path(), original)
	assertSettingsEntries(t, store, "settings.json")
}
