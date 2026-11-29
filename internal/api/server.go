package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"time"

	"sshscope/internal/auth"
	"sshscope/internal/buildinfo"
)

const (
	Address       = "127.0.0.1:8484"
	RequestHeader = "X-SSHScope-Request"
	MaxJSONBytes  = 16 << 10
)

func NewServer(tokens *auth.Tokens, deps Dependencies, origin string) *http.Server {
	app := &handlers{tokens: tokens, deps: deps, origin: origin}
	mux := http.NewServeMux()
	registerFrontend(mux)
	version := buildinfo.Version()
	registerEndpoint(mux, "/api/v1/health", map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"status": "ok", "version": version, "os": runtime.GOOS, "arch": runtime.GOARCH})
	}})
	registerEndpoint(mux, "/api/v1/auth/exchange", map[string]http.HandlerFunc{"POST": app.exchange})
	registerEndpoint(mux, "/api/v1/auth/session", map[string]http.HandlerFunc{"GET": app.authenticated(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]bool{"authenticated": true})
	})})
	registerEndpoint(mux, "/api/v1/auth/logout", map[string]http.HandlerFunc{"POST": app.authenticated(app.logout)})
	app.registerResources(mux)
	registerEndpoint(mux, "/api/v1/preferences", map[string]http.HandlerFunc{
		"GET": app.authenticated(app.getUI), "PATCH": app.authenticated(app.patchUI),
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "route_not_found", "endpoint not found")
	})

	return &http.Server{
		Addr:              Address,
		Handler:           protect(origin, mux),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// Standard panic logs include request context and stack traces. This
		// service opts out of the net/http error log carrying such context.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

func registerEndpoint(mux *http.ServeMux, pattern string, methods map[string]http.HandlerFunc) {
	if get, ok := methods[http.MethodGet]; ok {
		methods[http.MethodHead] = get
	}
	var allow []string
	for method := range methods {
		allow = append(allow, method)
	}
	slices.Sort(allow)
	allowed := strings.Join(allow, ", ")
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		handler, ok := methods[r.Method]
		if !ok {
			w.Header().Set("Allow", allowed)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		handler(w, r)
	})
}

type handlers struct {
	tokens *auth.Tokens
	deps   Dependencies
	origin string
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error apiError `json:"error"`
	}{Error: apiError{Code: code, Message: message}})
}

func (a *handlers) exchange(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Launch string `json:"launch"`
	}
	if !readJSON(w, r, &input, "launch") {
		return
	}
	token, err := a.tokens.Exchange(input.Launch, sessionBearer(r))
	switch {
	case errors.Is(err, auth.ErrBusy):
		writeError(w, http.StatusTooManyRequests, "authorization_limit", "authorization limit reached")
	case err != nil:
		writeError(w, http.StatusUnauthorized, "invalid_launch", "launch expired or invalid")
	default:
		writeJSON(w, exchangeResponse{SessionToken: token})
	}
}

func (a *handlers) authenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.tokens.Valid(sessionBearer(r)) {
			writeError(w, http.StatusUnauthorized, "authentication_required", "authentication required")
			return
		}
		if r.Header.Get("Origin") != a.origin && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			writeError(w, http.StatusForbidden, "origin_rejected", "same-origin request required")
			return
		}
		next(w, r)
	}
}

func (a *handlers) logout(w http.ResponseWriter, r *http.Request) {
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	a.tokens.Revoke(sessionBearer(r))
	w.WriteHeader(http.StatusNoContent)
}

type exchangeResponse struct {
	SessionToken string `json:"sessionToken"`
}

func sessionBearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok {
		return ""
	}
	return token
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any, fields ...string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBytes)
	body, err := io.ReadAll(r.Body)
	if err == nil {
		if len(body) > 0 && json.Valid(body) {
			// The endpoints accept exactly one object, including {} for logout.
			if body = bytes.TrimSpace(body); body[0] == '{' && onlyFields(body, fields) {
				decoder := json.NewDecoder(bytes.NewReader(body))
				decoder.DisallowUnknownFields()
				if decoder.Decode(dst) == nil {
					return true
				}
			}
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
	} else {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request")
	}
	return false
}

func onlyFields(body []byte, fields []string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(body, &object) != nil {
		return false
	}
	for field := range object {
		if !slices.Contains(fields, field) {
			return false
		}
	}
	return true
}

func protect(origin string, next http.Handler) http.Handler {
	host := strings.TrimPrefix(origin, "http://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; worker-src 'none'; form-action 'none'")
		if !auth.ValidOrigin(origin) || r.Host != host || r.URL.IsAbs() || r.URL.Host != "" {
			writeError(w, http.StatusForbidden, "host_rejected", "unexpected host")
			return
		}
		origins, sites := r.Header.Values("Origin"), r.Header.Values("Sec-Fetch-Site")
		// Browsers classify the private file's redirect as a cross-site
		// navigation. Allow it only for the public landing document.
		landing := r.Method == http.MethodGet && r.URL.Path == "/" && len(origins) == 0 &&
			r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
		if len(origins) > 1 || len(origins) == 1 && origins[0] != origin ||
			len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" && !(landing && sites[0] == "cross-site") {
			writeError(w, http.StatusForbidden, "origin_rejected", "unexpected origin")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			markers := r.Header.Values(RequestHeader)
			if len(origins) != 1 || len(markers) != 1 || markers[0] != "1" || r.Header.Get("Sec-Fetch-Site") == "none" {
				writeError(w, http.StatusForbidden, "csrf_rejected", "same-origin JSON request required")
				return
			}
			contentTypes := r.Header.Values("Content-Type")
			if len(contentTypes) != 1 {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_content_type", "expected application/json")
				return
			}
			mediaType, _, err := mime.ParseMediaType(contentTypes[0])
			if err != nil || mediaType != "application/json" || r.Header.Get("Content-Encoding") != "" {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_content_type", "expected application/json")
				return
			}
			if r.ContentLength > MaxJSONBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

// ScanGate accepts at most one operation and holds its slot until the handler
// returns, even when the request's context has already been canceled.
func ScanGate(next http.Handler) http.Handler {
	slot := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
			next.ServeHTTP(w, r)
		default:
			writeError(w, http.StatusTooManyRequests, "scan_busy", "scan already running")
		}
	})
}
