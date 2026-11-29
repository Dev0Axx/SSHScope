package api

import (
	"errors"
	"net/http"

	"sshscope/internal/settings"
)

type uiRequest struct {
	Theme    field[settings.Theme]    `json:"theme"`
	Language field[settings.Language] `json:"language"`
}

type uiDTO struct {
	Theme    settings.Theme    `json:"theme"`
	Language settings.Language `json:"language,omitempty"`
}

func projectUI(prefs settings.UIPreferences) uiDTO {
	return uiDTO{Theme: prefs.Theme, Language: prefs.Language}
}

func (a *handlers) getUI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, projectUI(a.deps.Registry.UI()))
}

func (a *handlers) patchUI(w http.ResponseWriter, r *http.Request) {
	var body uiRequest
	if !readJSON(w, r, &body, "theme", "language") {
		return
	}
	prefs, err := a.deps.Registry.PatchUI(settings.UIPatch{Theme: body.Theme.value, Language: body.Language.value})
	var durability *settings.DurabilityError
	switch {
	case errors.Is(err, settings.ErrInvalidUIPreferences):
		writeError(w, http.StatusBadRequest, "invalid_preferences", "invalid UI preferences")
	case errors.As(err, &durability), err == nil:
		out := struct {
			uiDTO
			Durable bool `json:"durable"`
		}{uiDTO: projectUI(prefs), Durable: err == nil}
		writeJSON(w, out)
	default:
		writeError(w, http.StatusInternalServerError, "save_failed", "could not save UI preferences")
	}
}
