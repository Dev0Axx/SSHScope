package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"sshscope/internal/auth"
	"sshscope/internal/buildinfo"
	"sshscope/internal/sources"
)

func TestProxyJumpForms(t *testing.T) {
	for _, tc := range []struct {
		name, input, status string
		hops                []jumpHopDTO
	}{
		{"underscore alias", "demo_ops-platform_bastion", "valid", []jumpHopDTO{{Host: "demo_ops-platform_bastion"}}},
		{"alias punctuation", "_jump-01.local_lab", "valid", []jumpHopDTO{{Host: "_jump-01.local_lab"}}},
		{"user", "deploy@jump-02.example", "valid", []jumpHopDTO{{User: "deploy", Host: "jump-02.example"}}},
		{"port", "jump_host:2222", "valid", []jumpHopDTO{{Host: "jump_host", Port: 2222}}},
		{"IPv4", "192.0.2.8", "valid", []jumpHopDTO{{Host: "192.0.2.8"}}},
		{"IPv6", "[2001:db8::1]", "valid", []jumpHopDTO{{Host: "2001:db8::1"}}},
		{"IPv6 with port", "ops@[2001:db8::1]:65535", "valid", []jumpHopDTO{{User: "ops", Host: "2001:db8::1", Port: 65535}}},
		{"URI", "ssh://deploy@_jump-01.lab:2200", "valid", []jumpHopDTO{{User: "deploy", Host: "_jump-01.lab", Port: 2200}}},
		{"chain", "one_hop,ssh://ops@[2001:db8::1]:2222,192.0.2.8", "valid", []jumpHopDTO{
			{Host: "one_hop"}, {Host: "2001:db8::1", User: "ops", Port: 2222}, {Host: "192.0.2.8"},
		}},
		{"comment", "jump_host#internal-comment", "valid", []jumpHopDTO{{Host: "jump_host"}}},
		{"omitted port", "jump_host:", "valid", []jumpHopDTO{{Host: "jump_host"}}},
		{"none", "NoNe", "disabled", nil},
		{"named service", "jump:ssh", "unsupported", nil},
		{"encoded URI user", "ssh://%6fps@jump", "unsupported", nil},
		{"URI parameters", "ssh://ops;parameter=private-data@jump", "unsupported", nil},
		{"IPv6 scope", "[fe80::1%enp0s1]", "unsupported", nil},
		{"hop limit", strings.Repeat("jump,", maxJumpHops) + "last", "unsupported", nil},
		{"bad URI encoding", "ssh://%GG@jump", "invalid", nil},
		{"bad URI path", "ssh://jump/private-path", "invalid", nil},
		{"bad URI credentials", "ssh://ops:secret@jump", "invalid", nil},
		{"invalid mixed chain", "jump:ssh,ssh://ops:secret@jump", "invalid", nil},
		{"malformed IPv6", "ops@[2001:db8::1", "invalid", nil},
		{"bare IPv6", "2001:db8::1", "invalid", nil},
		{"empty hop", "jump,,other", "invalid", nil},
		{"zero port", "jump:0", "invalid", nil},
		{"port over range", "jump:65536", "invalid", nil},
		{"option-like host", "-oProxyCommand", "invalid", nil},
		{"command argument", "$(sensitive-command)", "invalid", nil},
		{"HTML", "<script>alert()</script>", "invalid", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hops, status := projectJumps(tc.input)
			if status != tc.status || !reflect.DeepEqual(hops, tc.hops) {
				t.Fatalf("got %s %#v, want %s %#v", status, hops, tc.status, tc.hops)
			}
		})
	}
}

func TestProxyJumpAliasFromConfigThroughHTTP(t *testing.T) {
	_, deps, home := testDependencies(t)
	config := filepath.Join(home, "synthetic-config")
	const fixture = `Host demo_ops-platform_bastion
    HostName 192.0.2.10
    User root
    IdentityFile ~/.ssh/demo-platform
    IdentitiesOnly yes

Host demo_ops-platform_worker
    HostName 192.0.2.20
    User root
    IdentityFile ~/.ssh/demo-platform
    IdentitiesOnly yes
    ProxyJump demo_ops-platform_bastion

Host _dev-01.internal *.example !other
    HostName internal_node-01.lab
    HostName 2001:db8::1
`
	if err := os.WriteFile(config, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Registry.Register(config, sources.File, sources.Configs, false); err != nil {
		t.Fatal(err)
	}
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, handler, tokens)
	w := call(handler, signedRequest(session, http.MethodPost, "/api/v1/scan", "{}"))
	var scan struct {
		Hosts        []hostDTO       `json:"hosts"`
		Declarations []connectionDTO `json:"declarations"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &scan) != nil {
		t.Fatalf("unexpected scan response, HTTP %d", w.Code)
	}
	if len(scan.Hosts) != 3 || scan.Hosts[0].Alias != "demo_ops-platform_bastion" ||
		scan.Hosts[1].Alias != "demo_ops-platform_worker" || scan.Hosts[2].Alias != "_dev-01.internal" {
		t.Fatalf("unexpected Host aliases: %+v", scan.Hosts)
	}
	if len(scan.Declarations) != 7 {
		t.Fatalf("got %d declarations, want 7", len(scan.Declarations))
	}
	jump := scan.Declarations[4]
	if jump.Kind != "proxyjump" || jump.Status != "valid" || jump.Line != 12 ||
		jump.Condition.Kind != "host" || !reflect.DeepEqual(jump.Hops, []jumpHopDTO{{Host: scan.Hosts[0].Alias}}) {
		t.Fatalf("unexpected jump declaration: %+v", jump)
	}
	for i, expected := range []string{"internal_node-01.lab", "2001:db8::1"} {
		if d := scan.Declarations[5+i]; d.Kind != "hostname" || d.Status != "valid" || d.Host != expected {
			t.Fatalf("unexpected HostName declaration: %+v", d)
		}
	}
}

func TestConnectionDeclarationsHTTPContract(t *testing.T) {
	_, deps, home := testDependencies(t)
	config := filepath.Join(home, "synthetic-config")
	const fixture = `User global-user
Host lab *.example !excluded
 HostName first.example
 HostName second.example
 User operator
 Port 2222
 ProxyJump jump-user@jump.example:2201,ssh://[2001:db8::1]
 LocalForward localhost:8080 127.0.0.1:80
 RemoteForward :0 [::1]:1234
 DynamicForward 1080
 RemoteForward 1081
 ProxyJump none
 ProxyCommand do-not-project-proxy-secret
 LocalCommand do-not-project-local-secret
 RemoteCommand do-not-project-remote-secret
 HostName "<img src=x onerror=synthetic-html-secret>"
 User "synthetic-user-secret with spaces"
 Port 65536
 ProxyJump safe-first.example,ssh://secret-user:fixture-password@jump.example
 ProxyJump ssh://ops;parameter=synthetic-uri-parameter-secret@jump.example
 LocalForward /tmp/synthetic-socket-secret localhost:80
 DynamicForward %synthetic-token-secret
 Port "synthetic-unclosed-secret
Match exec "synthetic-match-exec-secret"
 User conditional-user
`
	if err := os.WriteFile(config, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Registry.Register(config, sources.File, sources.Configs, false); err != nil {
		t.Fatal(err)
	}
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, launch := login(t, handler, tokens)
	w := call(handler, signedRequest(session, http.MethodPost, "/api/v1/scan", "{}"))
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected scan status %d", w.Code)
	}
	for _, forbidden := range []string{
		session, launch, "do-not-project", "synthetic-html-secret", "synthetic-user-secret", "fixture-password",
		"safe-first.example", "synthetic-uri-parameter-secret", "synthetic-socket-secret",
		"synthetic-token-secret", "synthetic-unclosed-secret",
		"synthetic-match-exec-secret", "ProxyCommand", "LocalCommand", "RemoteCommand",
	} {
		if bytes.Contains(w.Body.Bytes(), []byte(forbidden)) {
			t.Fatal("a raw directive, credential or fragment of an invalid value was projected")
		}
	}
	var body struct {
		Declarations []json.RawMessage `json:"declarations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	expected := []struct{ kind, status string }{
		{"user", "valid"}, {"hostname", "valid"}, {"hostname", "valid"}, {"user", "valid"}, {"port", "valid"},
		{"proxyjump", "valid"}, {"localforward", "valid"}, {"remoteforward", "valid"}, {"dynamicforward", "valid"},
		{"remoteforward", "valid"}, {"proxyjump", "disabled"}, {"hostname", "invalid"}, {"user", "invalid"},
		{"port", "invalid"}, {"proxyjump", "invalid"}, {"proxyjump", "unsupported"},
		{"localforward", "unsupported"}, {"dynamicforward", "unsupported"},
		{"port", "invalid"}, {"user", "valid"},
	}
	if len(body.Declarations) != len(expected) {
		t.Fatalf("got %d declarations, want %d", len(body.Declarations), len(expected))
	}
	lastLine := 0
	for i, raw := range body.Declarations {
		var dto connectionDTO
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &dto) != nil || json.Unmarshal(raw, &fields) != nil ||
			dto.Kind != expected[i].kind || dto.Status != expected[i].status || dto.Line <= lastLine ||
			dto.ConfigurationID == 0 {
			t.Fatalf("unexpected directive structure at index %d", i)
		}
		lastLine = dto.Line
		keys := []string{"configurationId", "line", "condition", "kind", "status"}
		if dto.Status == "valid" {
			switch dto.Kind {
			case "hostname":
				keys = append(keys, "host")
			case "user":
				keys = append(keys, "user")
			case "port":
				keys = append(keys, "port")
			case "proxyjump":
				keys = append(keys, "hops")
				if len(dto.Hops) != 2 || dto.Hops[0].User != "jump-user" || dto.Hops[0].Port != 2201 ||
					dto.Hops[1].Host != "2001:db8::1" || dto.Hops[1].Port != 0 {
					t.Fatal("unexpected ordered jump DTOs")
				}
			default:
				keys = append(keys, "forward")
				if dto.Forward == nil {
					t.Fatal("missing structured forward")
				}
				if i == 7 && (dto.Forward.Listen.Port != 0 || dto.Forward.Listen.Host == nil || *dto.Forward.Listen.Host != "") {
					t.Fatal("explicit empty bind and zero port must be preserved")
				}
				if i == 8 && (dto.Forward.Listen.Host != nil || dto.Forward.Destination != nil || dto.Forward.Mode != "socks") {
					t.Fatal("omitted addresses must stay omitted")
				}
			}
		}
		assertFields(t, fields, keys...)
		wantCondition := "host"
		if i == 0 {
			wantCondition = "global"
		} else if i == len(expected)-1 {
			wantCondition = "match"
		}
		if dto.Condition.Kind != wantCondition {
			t.Fatalf("unexpected condition at index %d", i)
		}
	}
}

func TestHealthOnlyExposesPublicBuildMetadata(t *testing.T) {
	h := NewServer(auth.New(), Dependencies{}, Origin).Handler
	w := call(h, request(http.MethodGet, "/api/v1/health", ""))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	var got map[string]string
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 4 || got["status"] != "ok" ||
		got["version"] != buildinfo.Version() || got["os"] != runtime.GOOS || got["arch"] != runtime.GOARCH {
		t.Fatal("unexpected health fields")
	}
}

func TestDeclarationsShareScanResponseLimit(t *testing.T) {
	_, deps, home := testDependencies(t)
	config := filepath.Join(home, "synthetic-config")
	if err := os.WriteFile(config, []byte(strings.Repeat("HostName intentionally-long-hostname.example.test\n", 9900)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Registry.Register(config, sources.File, sources.Configs, false); err != nil {
		t.Fatal(err)
	}
	tokens := auth.New()
	handler := NewServer(tokens, deps, Origin).Handler
	session, _ := login(t, handler, tokens)
	w := call(handler, signedRequest(session, http.MethodPost, "/api/v1/scan", "{}"))
	var body struct {
		Declarations []connectionDTO `json:"declarations"`
		Summary      scanSummary     `json:"summary"`
	}
	if w.Code != 200 || w.Body.Len() > MaxScanResponseBytes || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		!body.Summary.ResponseTruncated || !body.Summary.Partial || len(body.Declarations) == 0 || len(body.Declarations) >= 9900 {
		t.Fatal("expected a bounded JSON prefix with complete declarations")
	}
}
