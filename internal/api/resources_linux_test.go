package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/auth"
	"sshscope/internal/configparser"
	"sshscope/internal/discovery"
	"sshscope/internal/includeresolver"
	"sshscope/internal/settings"
	"sshscope/internal/sources"
)

func testDependencies(t *testing.T) (*settings.Store, Dependencies, string) {
	t.Helper()
	home := t.TempDir()
	store, err := settings.NewStore(filepath.Join(home, "private", "settings.json"), home)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := settings.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	return store, Dependencies{
		Registry: registry,
		Scan: func(ctx context.Context, active []sources.Source) (discovery.Result, error) {
			return discovery.ScanWithOptions(ctx, active, discovery.Options{HomeDir: home})
		},
	}, home
}

func login(t *testing.T, h http.Handler, tokens *auth.Tokens) (string, string) {
	t.Helper()
	launch := issueLaunch(t, tokens)
	w := call(h, request("POST", "/api/v1/auth/exchange", fmt.Sprintf(`{"launch":%q}`, launch)))
	reply := parseResponse[exchangeResponse](t, w, 200)
	if !tokens.Valid(reply.SessionToken) {
		t.Fatal("could not create test browser session")
	}
	return reply.SessionToken, launch
}

func signedRequest(token string, method, path, body string) *http.Request {
	r := request(method, path, body)
	if method != "GET" && method != "HEAD" {
		r.Header.Set("Origin", Origin)
		r.Header.Set(RequestHeader, "1")
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestSourceCRUDAndPersistence(t *testing.T) {
	store, deps, home := testDependencies(t)
	tokens := auth.New()
	h := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, h, tokens)
	send := func(method, path, body string) *httptest.ResponseRecorder {
		return call(h, signedRequest(session, method, path, body))
	}
	list := parseResponse[listSourcesResponse](t, send("GET", "/api/v1/sources", ""), 200)
	if len(list.Sources) != 1 || list.Sources[0].Path != filepath.Join(home, ".ssh") || !list.Sources[0].IsDefault {
		t.Fatal("default source not reported")
	}
	path := filepath.Join(home, "nonexistent")
	w := send("POST", "/api/v1/sources", fmt.Sprintf(`{"path":%q,"kind":"directory","purpose":"all"}`, path))
	add := parseResponse[mutationResponse](t, w, 201)
	if !add.Applied || !add.Durable || add.Source.Path != path || add.Source.ID == "" {
		t.Fatal("registration did not succeed")
	}
	assertFields(t, marshalObject(t, add.Source), "id", "path", "kind", "purpose", "isDefault", "disabled")
	item := "/api/v1/sources/" + add.Source.ID
	actual := filepath.Join(home, "local-file")
	if err := os.WriteFile(actual, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	update := parseResponse[mutationResponse](t, send("PATCH", item,
		fmt.Sprintf(`{"path":%q,"kind":"file","purpose":"keys","disabled":true}`, actual)), 200)
	if update.Source.ID != add.Source.ID || update.Source.Kind != "file" ||
		update.Source.Purpose != "keys" || update.Source.Path != actual || !update.Source.Disabled {
		t.Fatal("PATCH did not apply atomically with the same ID")
	}
	reopened, err := settings.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.List(); len(got) != 2 || !got[1].Disabled || got[1].ID != add.Source.ID {
		t.Fatal("registry did not persist across reopening")
	}
	if len(reopened.Active()) != 1 {
		t.Fatal("disabled source was included in active list")
	}
	requireError(t, send("POST", "/api/v1/sources", fmt.Sprintf(`{"path":%q,"kind":"file","purpose":"keys"}`, actual)), 409, "duplicate_source")
	remove := parseResponse[mutationResponse](t, send("DELETE", item, "{}"), 200)
	if !remove.Applied || remove.Source != nil {
		t.Fatal("unexpected deletion result")
	}
	if data, err := os.ReadFile(actual); err != nil || string(data) != "synthetic" {
		t.Fatal("deleting registration modified its file")
	}
	requireError(t, send("DELETE", item, "{}"), 404, "source_not_found")
}

func TestConcurrentSourcePatch(t *testing.T) {
	store, deps, home := testDependencies(t)
	source, err := deps.Registry.Register(filepath.Join(home, "missing"), sources.Directory, sources.All, false)
	if err != nil {
		t.Fatal(err)
	}
	tokens := auth.New()
	h := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, h, tokens)
	var workers sync.WaitGroup
	for _, patch := range []string{`{"disabled":true}`, `{"purpose":"configs"}`} {
		workers.Go(func() {
			w := call(h, signedRequest(session, "PATCH", "/api/v1/sources/"+source.ID, patch))
			if w.Code != 200 {
				t.Errorf("PATCH returned %d", w.Code)
			}
		})
	}
	workers.Wait()
	reopened, err := settings.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.List()[1]
	if !got.Disabled || got.Purpose != sources.Configs {
		t.Fatal("a concurrent PATCH overwrote an unrelated field")
	}
}

type durabilityRegistry struct{ Registry }

func (r durabilityRegistry) Register(path string, kind sources.Kind, purpose sources.Purpose, disabled bool) (sources.Source, error) {
	source, err := r.Registry.Register(path, kind, purpose, disabled)
	if err != nil {
		return source, err
	}
	return source, &settings.DurabilityError{Err: errors.New("synthetic internal error")}
}

func TestSourceSaveFailureAndDurabilityWarning(t *testing.T) {
	store, deps, home := testDependencies(t)
	deps.Registry = durabilityRegistry{deps.Registry}
	tokens := auth.New()
	h := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, h, tokens)
	post := func(target string) *httptest.ResponseRecorder {
		return call(h, signedRequest(session, "POST", "/api/v1/sources", fmt.Sprintf(`{"path":%q,"kind":"file","purpose":"keys"}`, target)))
	}
	w := post(filepath.Join(home, "applied"))
	applied := parseResponse[mutationResponse](t, w, 201)
	if !applied.Applied || applied.Durable || applied.Warning.Code != "durability_uncertain" || strings.Contains(w.Body.String(), "internal error") {
		t.Fatal("applied change was not distinguished from failure")
	}
	if err := os.WriteFile(store.Path(), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	requireError(t, post(filepath.Join(home, "aborted")), 500, "save_failed")
	if len(deps.Registry.List()) != 2 {
		t.Fatal("aborted write changed in-memory registry")
	}
	if data, err := os.ReadFile(store.Path()); err != nil || string(data) != "{broken" {
		t.Fatal("invalid settings were overwritten")
	}
}

func TestResourceValidationAndMiddleware(t *testing.T) {
	_, deps, _ := testDependencies(t)
	tokens := auth.New()
	h := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, h, tokens)
	for _, item := range []struct{ method, path string }{
		{"GET", "/api/v1/sources"}, {"POST", "/api/v1/sources"},
		{"PATCH", "/api/v1/sources/default"}, {"DELETE", "/api/v1/sources/default"}, {"POST", "/api/v1/scan"},
	} {
		r := signedRequest("", item.method, item.path, "{}")
		requireError(t, call(h, r), 401, "authentication_required")
		r.AddCookie(&http.Cookie{Name: "__Host-sshscope-session", Value: session})
		requireError(t, call(h, r), 401, "authentication_required")
		r = signedRequest(session, item.method, item.path, "{}")
		r.Host = "foreign.example:8484"
		requireError(t, call(h, r), 403, "host_rejected")
		r = signedRequest(session, item.method, item.path, "{}")
		r.Header.Set("Origin", "null")
		requireError(t, call(h, r), 403, "origin_rejected")
		if item.method == "GET" {
			continue
		}
		r = signedRequest(session, item.method, item.path, "{}")
		r.Header.Del(RequestHeader)
		requireError(t, call(h, r), 403, "csrf_rejected")
		r = signedRequest(session, item.method, item.path, "{}")
		r.Header.Set("Content-Type", "text/plain")
		requireError(t, call(h, r), 415, "unsupported_content_type")
		r = signedRequest(session, item.method, item.path, strings.Repeat(" ", MaxJSONBytes+1))
		requireError(t, call(h, r), 413, "request_too_large")
	}
	for _, body := range []string{
		`{"path":null}`, `{"path":13}`, `{"path":"relative","kind":"file","purpose":"keys"}`,
		`{"path":"/test","kind":"device","purpose":"keys"}`, `{"path":"/test","kind":"file","purpose":"unknown"}`,
		`{"path":"/test","kind":"file","purpose":"keys","surprise":true}`, `{} {}`,
		`{"path":"/x","path":"/y"}`, `{"Path":"/x","kind":"file","purpose":"keys"}`,
	} {
		w := call(h, signedRequest(session, "POST", "/api/v1/sources", body))
		if w.Code != 400 || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("invalid body unexpectedly returned %d", w.Code)
		}
	}
	requireError(t, call(h, signedRequest(session, "PATCH", "/api/v1/sources/default", `{"disabled":null}`)), 400, "invalid_json")
	requireError(t, call(h, signedRequest(session, "PATCH", "/api/v1/sources/default", `{}`)), 400, "invalid_source")
	requireError(t, call(h, signedRequest(session, "POST", "/api/v1/scan", `{"paths":["/outside"]}`)), 400, "invalid_json")
	requireError(t, call(h, signedRequest(session, "POST", "/api/v1/scan", `{"maxBytes":9999999}`)), 400, "invalid_json")
}

func TestScanUsesSnapshotAndHoldsSlotDuringCancellation(t *testing.T) {
	_, deps, _ := testDependencies(t)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	deps.Scan = func(ctx context.Context, active []sources.Source) (discovery.Result, error) {
		if len(active) != 1 || active[0].ID != "default" {
			t.Errorf("unexpected active sources: %d", len(active))
		}
		switch calls.Add(1) {
		case 1:
			close(started)
			<-ctx.Done()
			<-release
			return discovery.Result{
				FilesAttempted: 1,
				Diagnostics:    []discovery.Diagnostic{{Stage: "read", Code: "not_found"}},
			}, ctx.Err()
		case 2:
			return discovery.Result{}, errors.New("synthetic failure path")
		default:
			return discovery.Result{}, nil
		}
	}
	tokens := auth.New()
	h := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, h, tokens)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- call(h, signedRequest(session, "POST", "/api/v1/scan", "{}").WithContext(ctx))
	}()
	<-started
	cancel()
	w := call(h, signedRequest(session, "POST", "/api/v1/scan", "{}"))
	close(release)
	requireError(t, w, 429, "scan_busy")
	completed := parseResponse[struct {
		Summary     scanSummary
		Diagnostics []diagnosticDTO
	}](t, <-done, 200)
	if !completed.Summary.Canceled || !completed.Summary.Truncated || len(completed.Diagnostics) != 1 {
		t.Fatal("canceled partial result not marked")
	}
	requireError(t, call(h, signedRequest(session, "POST", "/api/v1/scan", "{}")), 500, "scan_failed")
	parseResponse[struct{ Summary scanSummary }](t, call(h, signedRequest(session, "POST", "/api/v1/scan", "{}")), 200)
}

func TestScanResponseLimitAndDiagnosticProjection(t *testing.T) {
	result := discovery.Result{
		Diagnostics: []discovery.Diagnostic{{
			Stage: "read", Code: "permission", Message: "private errno and path text",
			Location: discovery.Location{SourceID: "synthetic", Path: "/synthetic/key"},
		}},
	}
	result.Identities = make([]discovery.IdentityBinding, 25_000)
	for i := range result.Identities {
		result.Identities[i] = discovery.IdentityBinding{
			Line: i + 1, Status: discovery.IdentityUnresolved, Argument: "internal-sensitive-identity-argument",
			Condition: includeresolver.Condition{Kind: configparser.Match, Args: []string{"exec", "private command"}},
		}
	}
	w := httptest.NewRecorder()
	writeScan(w, context.Background(), result, false, MaxScanResponseBytes)
	out := parseResponse[struct {
		Summary    scanSummary
		Identities []identityDTO
	}](t, w, 200)
	if !out.Summary.Truncated || !out.Summary.ResponseTruncated || w.Body.Len() > MaxScanResponseBytes ||
		len(out.Identities) == 0 || len(out.Identities) >= len(result.Identities) {
		t.Fatal("result JSON was not bounded with a valid truncated prefix")
	}
	w = httptest.NewRecorder()
	result.Identities = result.Identities[:1]
	writeScan(w, context.Background(), result, false, MaxScanResponseBytes)
	for _, secret := range []string{"private errno", "internal-sensitive", "private command"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("scan exposed internal arguments or diagnostics")
		}
	}
	outWithDiag := parseResponse[struct{ Diagnostics []map[string]json.RawMessage }](t, w, 200)
	assertFields(t, outWithDiag.Diagnostics[0], "stage", "code", "message", "sourceId", "path")
}

// TestScanResponseWalkLimitDiagnosticProjection pins the REST API handling of
// the recursive-discovery traversal limits: every new bound reaches the client
// with its stable stage/code identifier and the generic limit-stage message, so
// the frontend can re-derive a user-understandable reason for an incomplete
// scan. The internal diagnostic text must never leak.
func TestScanResponseWalkLimitDiagnosticProjection(t *testing.T) {
	codes := []string{"depth_limit", "directory_budget", "entry_budget", "scan_directory_budget", "scan_entry_budget"}
	var diagnostics []discovery.Diagnostic
	for _, code := range codes {
		diagnostics = append(diagnostics, discovery.Diagnostic{
			Stage: "limit", Code: code, Message: "internal limit detail that must not leak",
			Location: discovery.Location{SourceID: "synthetic", Path: "/synthetic/.ssh"},
		})
	}
	w := httptest.NewRecorder()
	writeScan(w, context.Background(), discovery.Result{Diagnostics: diagnostics, Truncated: true}, false, MaxScanResponseBytes)

	out := parseResponse[struct {
		Summary     scanSummary
		Diagnostics []diagnosticDTO
	}](t, w, 200)
	if !out.Summary.Truncated || !out.Summary.Partial {
		t.Fatalf("walk-limit diagnostics did not mark the scan partial/truncated: %+v", out.Summary)
	}
	if len(out.Diagnostics) != len(codes) {
		t.Fatalf("projected %d diagnostics, want %d", len(out.Diagnostics), len(codes))
	}
	for i, diagnostic := range out.Diagnostics {
		if diagnostic.Stage != "limit" {
			t.Fatalf("diagnostic %d stage = %q, want limit", i, diagnostic.Stage)
		}
		if diagnostic.Code != codes[i] {
			t.Fatalf("diagnostic %d code = %q, want %q (allowlist regression)", i, diagnostic.Code, codes[i])
		}
		if diagnostic.Message != diagnosticMessages["limit"] {
			t.Fatalf("diagnostic %d message = %q, want the generic stage message", i, diagnostic.Message)
		}
	}
	if strings.Contains(w.Body.String(), "internal limit detail") {
		t.Fatal("scan leaked internal diagnostic text")
	}
}

func requireError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	out := parseResponse[struct{ Error apiError }](t, w, status)
	if out.Error.Code != code || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("expected JSON error %q, got %q", code, out.Error.Code)
	}
}

func parseResponse[T any](t *testing.T, w *httptest.ResponseRecorder, want int) T {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d, want %d", w.Code, want)
	}
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("response was not valid JSON")
	}
	return out
}

func marshalObject(t *testing.T, value any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func assertFields(t *testing.T, got map[string]json.RawMessage, expected ...string) {
	t.Helper()
	var names []string
	for name := range got {
		names = append(names, name)
	}
	slices.Sort(names)
	slices.Sort(expected)
	if !reflect.DeepEqual(names, expected) {
		t.Fatalf("unexpected DTO fields: %v", names)
	}
}

func TestScanHTTPContract(t *testing.T) {
	_, deps, home := testDependencies(t)
	dir := filepath.Join(home, ".ssh")
	conf := filepath.Join(dir, "conf")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "synthetic-private-comment")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "synthetic-unused-comment", []byte("test password"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: pk, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity,
		ValidPrincipals: []string{"synthetic-principal"},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		"identity":          pem.EncodeToMemory(block),
		"identity.pub":      ssh.MarshalAuthorizedKey(pk),
		"locked":            pem.EncodeToMemory(locked),
		"identity-cert.pub": ssh.MarshalAuthorizedKey(cert),
		"config":            []byte("Host first\n  Include conf/child.conf\n  ProxyCommand synthetic-proxy-secret\n  IdentityFile ~/.ssh/identity\n"),
		"conf/child.conf":   []byte("Host second\n  IdentityFile ~/.ssh/identity.pub\nMatch exec \"synthetic-command-secret\"\n  IdentityFile /synthetic-config-secret\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, path), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	off := filepath.Join(home, "disabled-file")
	if err := os.WriteFile(off, ssh.MarshalAuthorizedKey(pk), 0600); err != nil {
		t.Fatal(err)
	}
	disabled, err := deps.Registry.Register(off, sources.File, sources.Keys, false)
	if err != nil {
		t.Fatal(err)
	}
	stored := deps.Registry.(*settings.Registry)
	if err := stored.SetDisabled(disabled.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Registry.Register(filepath.Join(home, "missing"), sources.File, sources.Keys, false); err != nil {
		t.Fatal(err)
	}

	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, launch := login(t, handler, tokens)
	server := httptest.NewServer(handler)
	defer server.Close()
	r, err := http.NewRequest("POST", server.URL+"/api/v1/scan", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = Host
	r.Header.Set("Authorization", "Bearer "+session)
	r.Header.Set("Origin", Origin)
	r.Header.Set(RequestHeader, "1")
	r.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxScanResponseBytes+1))
	if err != nil || len(data) > MaxScanResponseBytes || response.StatusCode != 200 ||
		response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("scan failed on real HTTP server")
	}
	for _, secret := range []string{
		launch, session, off, "PRIVATE KEY", base64.StdEncoding.EncodeToString(block.Bytes), "synthetic-private-comment",
		"synthetic-proxy-secret", "synthetic-command-secret", "synthetic-config-secret", "synthetic-principal",
	} {
		if strings.Contains(string(data), secret) {
			t.Fatal("scan returned disabled data, authorization data, a private key or configuration text")
		}
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	assertFields(t, result, "keys", "certificates", "keyFiles", "configurations", "hosts", "includes", "identities", "diagnostics", "declarations", "summary")
	rows := func(name string, count int) []map[string]json.RawMessage {
		t.Helper()
		var out []map[string]json.RawMessage
		if err := json.Unmarshal(result[name], &out); err != nil || len(out) != count {
			t.Fatalf("unexpected DTO count for %s: %d", name, len(out))
		}
		return out
	}
	assertFields(t, rows("keys", 1)[0], "id", "fingerprint")
	assertFields(t, rows("certificates", 1)[0], "id", "fingerprint")
	files := rows("keyFiles", 4)
	lockedSeen := false
	for _, file := range files {
		allowed := []string{"id", "groupId", "path", "sourceId", "kind", "format", "permissions", "algorithm", "bits", "fingerprint", "fingerprintVerified", "status"}
		if _, ok := file["encrypted"]; ok {
			allowed = append(allowed, "encrypted")
		}
		assertFields(t, file, allowed...)
		if string(file["permissions"]) != `"0600"` {
			t.Fatal("file mode missing from response")
		}
		if string(file["status"]) == `"locked"` {
			lockedSeen = string(file["fingerprintVerified"]) == "false"
		}
	}
	if !lockedSeen {
		t.Fatal("locked key verification status was lost")
	}
	for _, config := range rows("configurations", 2) {
		assertFields(t, config, "id", "path", "sourceId")
	}
	for _, host := range rows("hosts", 2) {
		assertFields(t, host, "configurationId", "line", "alias")
	}
	assertFields(t, rows("includes", 1)[0], "id", "fromConfigurationId", "toConfigurationId", "line", "argumentIndex", "condition", "status")
	identities := rows("identities", 3)
	resolved := 0
	for _, binding := range identities {
		allowed := []string{"configurationId", "line", "condition", "status", "includeIds"}
		if string(binding["status"]) == `"resolved"` {
			resolved++
			allowed = append(allowed, "keyFileId")
		}
		assertFields(t, binding, allowed...)
	}
	var diagnostics []diagnosticDTO
	if err := json.Unmarshal(result["diagnostics"], &diagnostics); err != nil || resolved != 2 {
		t.Fatal("identity links or diagnostics were lost")
	}
	if !slices.ContainsFunc(diagnostics, func(d diagnosticDTO) bool { return d.Code == "not_found" }) {
		t.Fatal("missing source was not reported in the partial result")
	}
}

func TestRegisterDisabledSourceAtomically(t *testing.T) {
	store, deps, home := testDependencies(t)
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, handler, tokens)

	body := `{"path":"~/absent","kind":"file","purpose":"keys","disabled":true}`
	w := call(handler, signedRequest(session, "POST", "/api/v1/sources", body))
	result := parseResponse[mutationResponse](t, w, 201)
	if !result.Applied || !result.Durable || result.Source == nil || !result.Source.Disabled ||
		result.Source.Path != filepath.Join(home, "absent") {
		t.Fatalf("unexpected registration response: %+v", result)
	}

	reopened, err := settings.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.Active()) != 1 || len(reopened.List()) != 2 || !reopened.List()[1].Disabled {
		t.Fatal("the disabled state was not saved with the registration")
	}

	w = call(handler, signedRequest(session, "POST", "/api/v1/sources", `{"path":"~/invalid","kind":"file","purpose":"keys","disabled":null}`))
	requireError(t, w, 400, "invalid_json")
}
