package api

import (
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"sshscope/internal/auth"
	"sshscope/internal/settings"
	"sshscope/internal/sources"
)

func TestPreferencesPersistWithSources(t *testing.T) {
	store, deps, home := testDependencies(t)
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	const endpoint = "/api/v1/preferences"
	requireError(t, call(handler, signedRequest("", "GET", endpoint, "")), 401, "authentication_required")
	session, _ := login(t, handler, tokens)

	initial := parseResponse[uiDTO](t, call(handler, signedRequest(session, "GET", endpoint, "")), 200)
	if initial.Theme != settings.ThemeMedium || initial.Language != "" {
		t.Fatalf("unexpected preferences for version-one settings: %+v", initial)
	}

	bad := signedRequest(session, "PATCH", endpoint, `{"theme":"dark"}`)
	bad.Header.Del(RequestHeader)
	requireError(t, call(handler, bad), 403, "csrf_rejected")
	for _, body := range []string{`{}`, `{"theme":""}`, `{"theme":"blue"}`, `{"theme":"graphite"}`, `{"language":"fr"}`} {
		requireError(t, call(handler, signedRequest(session, "PATCH", endpoint, body)), 400, "invalid_preferences")
	}
	for _, body := range []string{
		`{"theme":null}`, `{"theme":2}`, `{"language":null}`, `{"theme":"light","theme":"dark"}`, `{"Theme":"dark"}`, `{"sources":[]}`,
	} {
		requireError(t, call(handler, signedRequest(session, "PATCH", endpoint, body)), 400, "invalid_json")
	}

	if _, err := deps.Registry.Register(filepath.Join(home, "synthetic"), sources.Directory, sources.All, false); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"theme":"nord"}`, `{"theme":"sand"}`, `{"theme":"dark"}`, `{"language":"ru"}`} {
		if out := call(handler, signedRequest(session, "PATCH", endpoint, body)); out.Code != http.StatusOK {
			t.Fatalf("preferences update returned %d: %s", out.Code, out.Body)
		}
	}
	reopened, err := settings.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	if prefs := reopened.UI(); prefs.Theme != settings.ThemeDark || prefs.Language != settings.LanguageRU || len(reopened.List()) != 2 {
		t.Fatalf("unexpected persisted preferences or sources: %+v", prefs)
	}
	for _, theme := range []settings.Theme{settings.ThemeLight, settings.ThemeMedium, settings.ThemeNord, settings.ThemeSand} {
		out := call(handler, signedRequest(session, "PATCH", endpoint, `{"theme":"`+string(theme)+`"}`))
		if got := parseResponse[uiDTO](t, out, http.StatusOK); got.Theme != theme {
			t.Fatalf("theme %q was not applied: %+v", theme, got)
		}
	}
	if err := reopened.Remove(sources.DefaultID); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil || saved.UI != reopened.UI() || len(saved.Sources) != 1 {
		t.Fatalf("source mutation lost preferences: %+v, %v", saved, err)
	}
}

type uiDurabilityRegistry struct{ Registry }

func (r uiDurabilityRegistry) PatchUI(patch settings.UIPatch) (settings.UIPreferences, error) {
	prefs, err := r.Registry.PatchUI(patch)
	if err != nil {
		return prefs, err
	}
	return prefs, &settings.DurabilityError{Err: errors.New("temporary internal detail")}
}

func TestPreferencesAppliedWithDurabilityWarning(t *testing.T) {
	_, deps, _ := testDependencies(t)
	deps.Registry = uiDurabilityRegistry{deps.Registry}
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, handler, tokens)
	got := parseResponse[struct {
		Theme   settings.Theme `json:"theme"`
		Durable *bool          `json:"durable"`
	}](t, call(handler, signedRequest(session, "PATCH", "/api/v1/preferences", `{"theme":"dark"}`)), 200)
	if got.Theme != settings.ThemeDark || got.Durable == nil || *got.Durable {
		t.Fatalf("unexpected durability response: %+v", got)
	}
}
