package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"sshscope/frontend"
)

func registerFrontend(mux *http.ServeMux) {
	built := frontend.Assets()
	index, err := fs.ReadFile(built, "index.html")
	if err != nil {
		panic("missing embedded frontend")
	}
	document := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	}
	for _, route := range []string{"/{$}", "/keys", "/hosts", "/tunnels", "/sources", "/settings"} {
		registerEndpoint(mux, route, map[string]http.HandlerFunc{"GET": document})
	}

	registerEndpoint(mux, "/assets/{name}", map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		var contentType string
		switch path.Ext(name) {
		case ".js":
			contentType = "text/javascript; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		}
		if contentType != "" && !strings.Contains(name, "/") {
			if data, err := fs.ReadFile(built, "assets/"+name); err == nil {
				w.Header().Set("Content-Type", contentType)
				_, _ = w.Write(data)
				return
			}
		}
		writeError(w, http.StatusNotFound, "route_not_found", "endpoint not found")
	}})
}
