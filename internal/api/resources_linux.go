package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"sshscope/internal/discovery"
	"sshscope/internal/settings"
	"sshscope/internal/sources"
)

// Registry is the small interface required by the resource HTTP handlers.
type Registry interface {
	UI() settings.UIPreferences
	PatchUI(settings.UIPatch) (settings.UIPreferences, error)
	List() []sources.Source
	Active() []sources.Source
	Register(string, sources.Kind, sources.Purpose, bool) (sources.Source, error)
	Patch(string, settings.SourcePatch) (sources.Source, error)
	Remove(string) error
}

type Dependencies struct {
	Registry Registry
	Scan     func(context.Context, []sources.Source) (discovery.Result, error)
}

type field[T any] struct{ value *T }

func (f *field[T]) UnmarshalJSON(data []byte) error {
	if f.value != nil || bytes.Equal(data, []byte("null")) {
		return errors.New("null or repeated request field")
	}
	f.value = new(T)
	return json.Unmarshal(data, f.value)
}

type sourceRequest struct {
	Path    field[string]          `json:"path"`
	Kind    field[sources.Kind]    `json:"kind"`
	Purpose field[sources.Purpose] `json:"purpose"`

	Disabled field[bool] `json:"disabled"`
}

type sourceDTO struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Purpose   string `json:"purpose"`
	IsDefault bool   `json:"isDefault"`
	Disabled  bool   `json:"disabled"`
}

type listSourcesResponse struct {
	Sources []sourceDTO `json:"sources"`
}

type mutationResponse struct {
	Applied bool       `json:"applied"`
	Durable bool       `json:"durable"`
	Source  *sourceDTO `json:"source,omitempty"`
	Warning *apiError  `json:"warning,omitempty"`
}

func projectSource(source sources.Source) sourceDTO {
	return sourceDTO{
		ID: source.ID, Path: source.Path, Kind: string(source.Kind), Purpose: string(source.Purpose),
		IsDefault: source.IsDefault, Disabled: source.Disabled,
	}
}

func (a *handlers) registerResources(mux *http.ServeMux) {
	registerEndpoint(mux, "/api/v1/sources", map[string]http.HandlerFunc{
		"GET": a.authenticated(a.listSources), "POST": a.authenticated(a.addSource),
	})
	registerEndpoint(mux, "/api/v1/sources/{id}", map[string]http.HandlerFunc{
		"PATCH": a.authenticated(a.patchSource), "DELETE": a.authenticated(a.deleteSource),
	})
	gate := ScanGate(http.HandlerFunc(a.scan))
	registerEndpoint(mux, "/api/v1/scan", map[string]http.HandlerFunc{
		"POST": a.authenticated(gate.ServeHTTP),
	})
}

func (a *handlers) listSources(w http.ResponseWriter, _ *http.Request) {
	list := a.deps.Registry.List()
	dtos := make([]sourceDTO, 0, len(list))
	for _, source := range list {
		dtos = append(dtos, projectSource(source))
	}
	writeJSON(w, listSourcesResponse{Sources: dtos})
}

func (a *handlers) addSource(w http.ResponseWriter, r *http.Request) {
	var request sourceRequest
	if !readJSON(w, r, &request, "path", "kind", "purpose", "disabled") {
		return
	}
	if request.Path.value == nil || request.Kind.value == nil || request.Purpose.value == nil ||
		*request.Purpose.value == "" {
		writeError(w, http.StatusBadRequest, "invalid_source", "path, kind and purpose are required")
		return
	}
	source, err := a.deps.Registry.Register(*request.Path.value, *request.Kind.value, *request.Purpose.value,
		request.Disabled.value != nil && *request.Disabled.value)
	writeMutation(w, http.StatusCreated, &source, err)
}

func (a *handlers) patchSource(w http.ResponseWriter, r *http.Request) {
	var request sourceRequest
	if !readJSON(w, r, &request, "path", "kind", "purpose", "disabled") {
		return
	}
	patch := settings.SourcePatch{
		Path: request.Path.value, Kind: request.Kind.value,
		Purpose: request.Purpose.value, Disabled: request.Disabled.value,
	}
	if patch == (settings.SourcePatch{}) || patch.Purpose != nil && *patch.Purpose == "" {
		writeError(w, http.StatusBadRequest, "invalid_source", "expected at least one valid source field")
		return
	}
	source, err := a.deps.Registry.Patch(r.PathValue("id"), patch)
	writeMutation(w, http.StatusOK, &source, err)
}

func (a *handlers) deleteSource(w http.ResponseWriter, r *http.Request) {
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	writeMutation(w, http.StatusOK, nil, a.deps.Registry.Remove(r.PathValue("id")))
}

func writeMutation(w http.ResponseWriter, status int, source *sources.Source, err error) {
	out := mutationResponse{Applied: true, Durable: true}
	var durability *settings.DurabilityError
	switch {
	case errors.As(err, &durability):
		out.Durable = false
		out.Warning = &apiError{Code: "durability_uncertain", Message: "change applied; persistence after a crash is uncertain"}
	case errors.Is(err, settings.ErrSourceNotFound):
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	case errors.Is(err, settings.ErrDuplicateSource):
		writeError(w, http.StatusConflict, "duplicate_source", "source path is already registered")
		return
	case errors.Is(err, settings.ErrSourceLimit):
		writeError(w, http.StatusConflict, "source_limit", "source registry limit reached")
		return
	case errors.Is(err, settings.ErrInvalidSource):
		writeError(w, http.StatusBadRequest, "invalid_source", "invalid source path, kind or purpose")
		return
	case errors.Is(err, settings.ErrSettingsTooLarge):
		writeError(w, http.StatusConflict, "settings_limit", "source settings size limit reached")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "save_failed", "could not save source settings")
		return
	}
	if source != nil {
		dto := projectSource(*source)
		out.Source = &dto
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func (a *handlers) scan(w http.ResponseWriter, r *http.Request) {
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	active := a.deps.Registry.Active()
	result, err := a.deps.Scan(r.Context(), active)
	canceled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	if err != nil && !canceled {
		writeError(w, http.StatusInternalServerError, "scan_failed", "could not scan sources")
		return
	}
	writeScan(w, r.Context(), result, canceled, MaxScanResponseBytes)
}
