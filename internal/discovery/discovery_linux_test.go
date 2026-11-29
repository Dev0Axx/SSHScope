package discovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
	"sshscope/internal/configparser"
	"sshscope/internal/keyparser"
	"sshscope/internal/sources"
)

func TestScanResources(t *testing.T) {
	dir := t.TempDir()
	extra := t.TempDir()
	outside := t.TempDir()
	key, public := generateKey(t)
	another, anotherPublic := generateKey(t)
	private, err := ssh.MarshalPrivateKey(key, "test comment")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(key, "encrypted comment", []byte("test passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: public, CertType: ssh.UserCert, ValidPrincipals: []string{"test-user"},
		ValidBefore: ssh.CertTimeInfinity,
	}
	signer, err := ssh.NewSignerFromKey(another)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}

	put(t, dir, "id", pem.EncodeToMemory(private))
	put(t, dir, "id.pub", ssh.MarshalAuthorizedKey(anotherPublic))
	put(t, dir, "different-name", ssh.MarshalAuthorizedKey(public))
	put(t, dir, "locked", pem.EncodeToMemory(locked))
	put(t, dir, "broken", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid"))
	put(t, dir, "encrypted-pkcs8", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"))
	put(t, dir, "certificate", ssh.MarshalAuthorizedKey(cert))
	copyPath := put(t, extra, "copy", ssh.MarshalAuthorizedKey(public))
	external := put(t, outside, "external", ssh.MarshalAuthorizedKey(public))
	if err := os.Symlink(external, filepath.Join(dir, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked-source")); err != nil {
		t.Fatal(err)
	}
	config := ("Include " + filepath.Join(outside, "included.conf") + "\n" +
		"User GlobalUser\n" +
		"Host alpha beta *.test !blocked test?\n" +
		"  HostName example.test\n  User Alice\n  Port 2222\n  ProxyJump gateway\n" +
		"  IdentityFile " + external + "\n" +
		"  LocalForward 8080 localhost:80\n  RemoteForward 8081 localhost:81\n  DynamicForward 1080\n" +
		"  Include more/*.conf\n" +
		"  Port \"synthetic-sensitive-config\n" +
		"Match exec \"synthetic-sensitive-command\"\n  User MatchUser\n")
	put(t, dir, "config", []byte(config))
	put(t, outside, "included.conf", []byte("Host never-scanned\n"))
	customConfig := put(t, extra, "work.conf", []byte("Host explicit\n  Port 22\n"))

	copySource := sources.Source{ID: "copy", Path: copyPath, Kind: sources.File, Purpose: sources.Keys}
	result, err := Scan(context.Background(), []sources.Source{
		{ID: "missing", Path: filepath.Join(outside, "missing"), Kind: sources.Directory},
		{ID: "linked", Path: filepath.Join(dir, "linked-source"), Kind: sources.Directory},
		{ID: "main", Path: dir, Kind: sources.Directory, Purpose: sources.All},
		copySource, copySource,
		{ID: "custom-config", Path: customConfig, Purpose: sources.Configs},
	}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Truncated || len(result.Keys) != 4 || len(result.Certificates) != 1 || len(result.Configurations) != 2 {
		t.Fatalf("unexpected result counts: %d keys, %d certificates, %d configs", len(result.Keys), len(result.Certificates), len(result.Configurations))
	}

	fingerprint := ssh.FingerprintSHA256(public)
	group := keyGroup(t, result.Keys, fingerprint)
	if len(group.Files) != 4 {
		t.Fatalf("got %d locations for one key, want 4", len(group.Files))
	}
	wantFiles := map[string]struct {
		kind     classifier.FileType
		status   keyparser.Status
		verified bool
	}{
		"different-name": {classifier.PublicKey, keyparser.Valid, true},
		"id":             {classifier.PrivateKey, keyparser.Valid, true},
		"locked":         {classifier.PrivateKey, keyparser.Locked, false},
		"copy":           {classifier.PublicKey, keyparser.Valid, true},
	}
	for _, file := range group.Files {
		name := filepath.Base(file.Path)
		want, ok := wantFiles[name]
		if !ok || file.Metadata.Type != want.kind || file.Metadata.Status != want.status || file.FingerprintVerified != want.verified {
			t.Errorf("unexpected key file %s", name)
		}
		delete(wantFiles, name)
	}
	if len(wantFiles) != 0 || len(keyGroup(t, result.Keys, ssh.FingerprintSHA256(anotherPublic)).Files) != 1 {
		t.Fatal("same-name keys were merged or locations were lost")
	}
	for _, group := range result.Keys {
		if group.Fingerprint == "" && len(group.Files) != 1 {
			t.Fatal("keys without fingerprints were merged")
		}
	}
	certificate := result.Certificates[0]
	if certificate.Fingerprint != ssh.FingerprintSHA256(cert) || len(certificate.Files) != 1 ||
		certificate.Files[0].Metadata.Fingerprint != fingerprint {
		t.Fatal("certificate was not tracked separately from its key")
	}

	assertConfiguration(t, result.Configurations[0])
	if work := result.Configurations[1]; work.SourceID != "custom-config" ||
		!reflect.DeepEqual(work.Blocks[0].Aliases, []string{"explicit"}) {
		t.Fatal("explicit config source was not parsed")
	}
	for _, want := range []struct{ stage, code string }{
		{"source", "not_found"}, {"source", "symbolic_link"}, {"read", "symbolic_link"},
		{"key", "invalid"}, {"key", "unsupported"}, {"config", "unterminated_quote"},
	} {
		requireDiagnostic(t, result, want.stage, want.code)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, sensitive := range [][]byte{
		[]byte("-----BEGIN"), []byte(base64.StdEncoding.EncodeToString(private.Bytes)),
		[]byte(base64.StdEncoding.EncodeToString(locked.Bytes)), []byte("synthetic-sensitive-"),
	} {
		if bytes.Contains(encoded, sensitive) {
			t.Fatal("result serialization exposed private material or config text")
		}
	}
}

func assertConfiguration(t *testing.T, config Configuration) {
	t.Helper()
	if len(config.Blocks) != 3 {
		t.Fatal("expected global, host, and match blocks")
	}
	global, host, match := config.Blocks[0], config.Blocks[1], config.Blocks[2]
	if global.Kind != configparser.Global || global.Directives[0].Name != "include" ||
		host.Kind != configparser.Host || host.HeaderLine != 3 ||
		!reflect.DeepEqual(host.Aliases, []string{"alpha", "beta"}) ||
		!reflect.DeepEqual(host.Patterns, []string{"alpha", "beta", "*.test", "!blocked", "test?"}) ||
		match.Kind != configparser.Match || !reflect.DeepEqual(match.MatchArgs, []string{"exec", "synthetic-sensitive-command"}) {
		t.Fatal("unexpected config blocks")
	}
	var names []string
	for _, declaration := range host.Directives {
		names = append(names, declaration.Name)
	}
	want := []string{"hostname", "user", "port", "proxyjump", "identityfile", "localforward", "remoteforward", "dynamicforward", "include", "port"}
	if !reflect.DeepEqual(names, want) || host.Directives[0].Line != 4 || !host.Directives[len(host.Directives)-1].Invalid {
		t.Fatal("declarations were lost or reordered")
	}
}

func TestScanLimitsAndPurpose(t *testing.T) {
	dir := t.TempDir()
	config := put(t, dir, "config", []byte("Host test\n"))
	large := put(t, t.TempDir(), "large", []byte(strings.Repeat("a", 80)))
	_, public := generateKey(t)
	key := put(t, dir, "public", ssh.MarshalAuthorizedKey(public))

	tests := []struct {
		name      string
		sources   []sources.Source
		limits    Limits
		attempts  int
		bytes     int64
		configs   int
		keys      int
		limitCode string
	}{
		{"file count", []sources.Source{{Path: dir}}, Limits{MaxFiles: 1}, 1, 10, 1, 0, "file_budget"},
		{"remaining bytes constrain each read", []sources.Source{{Path: large}, {Path: config}}, Limits{MaxBytes: 11}, 2, 10, 1, 0, "byte_budget"},
		{"keys purpose ignores config", []sources.Source{{Path: config, Purpose: sources.Keys}}, Limits{}, 1, 10, 0, 0, ""},
		{"configs purpose ignores keys", []sources.Source{{Path: key, Purpose: sources.Configs}}, Limits{}, 1, int64(len(ssh.MarshalAuthorizedKey(public))), 0, 0, ""},
		{"byte budget reserves growth probe", []sources.Source{{Path: config}}, Limits{MaxBytes: 1}, 0, 0, 0, 0, "byte_budget"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := Scan(context.Background(), tt.sources, tt.limits)
			if err != nil {
				t.Fatal(err)
			}
			if result.FilesAttempted != tt.attempts || result.BytesRead != tt.bytes ||
				len(result.Configurations) != tt.configs || len(result.Keys) != tt.keys ||
				result.Truncated != (tt.limitCode != "") {
				t.Fatal("unexpected discovery limits or source filtering")
			}
			if tt.limitCode != "" {
				requireDiagnostic(t, result, "limit", tt.limitCode)
			}
		})
	}
}

func TestScanCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := Scan(ctx, []sources.Source{{Path: t.TempDir()}}, Limits{})
	if !errors.Is(err, context.Canceled) || result.FilesAttempted != 0 || len(result.Diagnostics) != 0 {
		t.Fatal("canceled scan accessed a source")
	}
}

func generateKey(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return private, sshPublic
}

func put(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func keyGroup(t *testing.T, groups []KeyGroup, fingerprint string) KeyGroup {
	t.Helper()
	for _, group := range groups {
		if group.Fingerprint == fingerprint {
			return group
		}
	}
	t.Fatal("missing fingerprint group")
	return KeyGroup{}
}

func requireDiagnostic(t *testing.T, result Result, stage, code string) {
	t.Helper()
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Stage == stage && diagnostic.Code == code {
			return
		}
	}
	t.Fatalf("missing diagnostic %s/%s", stage, code)
}
