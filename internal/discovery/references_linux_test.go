package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
	"sshscope/internal/configparser"
	"sshscope/internal/includeresolver"
	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

func TestIncludeGraphAndIdentities(t *testing.T) {
	home := t.TempDir()
	sshDir := mkdir(t, home, ".ssh")
	conf := mkdir(t, sshDir, "conf")
	deep := mkdir(t, conf, "deep")
	_, public := generateKey(t)
	key := put(t, sshDir, "key.pub", ssh.MarshalAuthorizedKey(public))
	outside := put(t, t.TempDir(), "key.pub", ssh.MarshalAuthorizedKey(public))
	shared := put(t, deep, "shared", []byte("IdentityFile ~/.ssh/key.pub\n"))
	second := put(t, conf, "20.conf", []byte("Match exec \"never execute\"\n Include conf/deep/shared\n"))
	first := put(t, conf, "10.conf", []byte("Include conf/deep/shared\n"))
	hidden := put(t, conf, ".ignored.conf", []byte("Host should-not-appear\n"))
	loop := put(t, conf, "loop", []byte("Include config\n"))
	root := put(t, sshDir, "config", []byte("Host alpha\n"+
		" Include conf/*.conf conf/loop\n"+
		" IdentityFile ~/.ssh/key.pub\n"+
		" IdentityFile "+key+"\n"+
		" IdentityFile none\n"+
		"Host beta\n"+
		" IdentityFile "+key+"\n"+
		" IdentityFile key.pub\n"+
		" IdentityFile ~/.ssh/undiscovered\n"+
		" IdentityFile "+outside+"\n"+
		" IdentityFile ~/.ssh/%h\n"+
		" Include "+shared+"\n"+
		" Include ~/.ssh/conf/deep/shared\n"+
		" Include ${HOME}/file\n"))
	result, err := ScanWithOptions(context.Background(), []sources.Source{
		{ID: "main", Path: sshDir, Kind: sources.Directory},
	}, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	edges := result.Includes.Edges
	var destinations, statuses []string
	for _, edge := range edges {
		destinations = append(destinations, edge.To)
		statuses = append(statuses, edge.Status)
	}
	if !reflect.DeepEqual(destinations, []string{first, shared, second, shared, loop, root, shared, shared, ""}) ||
		!reflect.DeepEqual(statuses, []string{"resolved", "resolved", "resolved", "resolved", "resolved", "cycle", "resolved", "resolved", "unresolved"}) {
		t.Fatalf("unexpected edge order or statuses: %v, %v", destinations, statuses)
	}
	if edges[0].From != root || edges[0].Line != 2 || edges[0].ArgumentIndex != 1 ||
		edges[0].Condition.Kind != configparser.Host || !reflect.DeepEqual(edges[0].Condition.Args, []string{"alpha"}) ||
		edges[3].From != second || edges[3].ParentID != 3 || edges[3].Condition.Kind != configparser.Match ||
		edges[4].ArgumentIndex != 2 || edges[5].ParentID != 5 {
		t.Fatal("Include source, position or conditional lineage was lost")
	}
	if len(result.Configurations) != 5 || len(result.Keys) != 1 ||
		!strings.HasSuffix(edges[3].To, "/conf/deep/shared") {
		t.Fatal("configurations were duplicated or paths used an incorrect base")
	}
	for _, cfg := range result.Configurations {
		if cfg.Path == hidden {
			t.Fatal("glob unexpectedly matched a hidden file")
		}
	}

	var rootStatuses []IdentityStatus
	resolved := 0
	for _, binding := range result.Identities {
		if binding.Location.Path == root {
			rootStatuses = append(rootStatuses, binding.Status)
		}
		if binding.Status == IdentityResolved {
			resolved++
			if binding.Path != key || len(binding.Keys) != 1 || binding.Keys[0].Type != classifier.PublicKey {
				t.Fatal("identity did not match its discovered public location")
			}
		}
		if binding.Location.Path == shared && !reflect.DeepEqual(binding.IncludeOccurrences, []int{2, 4, 7, 8}) {
			t.Fatal("repeated inclusion contexts were lost")
		}
	}
	if !reflect.DeepEqual(rootStatuses, []IdentityStatus{
		IdentityResolved, IdentityResolved, IdentityDisabled, IdentityResolved,
		IdentityUnresolved, IdentityNotDiscovered, IdentityOutsideSource, IdentityUnresolved,
	}) || resolved != 4 || len(result.Identities) != 9 {
		t.Fatalf("unexpected identity statuses: %v", rootStatuses)
	}
}

func TestIncludeFailuresAndScope(t *testing.T) {
	home := t.TempDir()
	conf := mkdir(t, home, "configs")
	external := put(t, t.TempDir(), "outside", []byte("Host outside\n"))
	locked := put(t, conf, "unreadable", []byte("Host hidden\n"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(conf, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(external), filepath.Join(conf, "dir-alias")); err != nil {
		t.Fatal(err)
	}
	valid := put(t, conf, "valid", []byte("Host valid\n"))
	root := put(t, conf, "config", []byte("Include "+filepath.Join(conf, "missing")+" "+external+
		" "+filepath.Join(conf, "alias")+" "+filepath.Join(conf, "dir-alias", "*")+
		" "+locked+" "+valid+"\n"))
	result, err := ScanWithOptions(context.Background(), []sources.Source{
		{Path: root, Kind: sources.File},
		{Path: conf, Kind: sources.Directory},
	}, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, edge := range result.Includes.Edges {
		got = append(got, edge.Status)
	}
	access := "permission"
	if os.Geteuid() == 0 {
		access = "resolved"
	}
	if !reflect.DeepEqual(got, []string{"not_found", "outside_source", "symbolic_link", "symbolic_link", access, "resolved"}) {
		t.Fatalf("unexpected include errors: %v", got)
	}
	if result.Includes.Edges[5].To != valid {
		t.Fatal("scan did not continue after an Include failure")
	}
}

func TestIncludeLimitsAndCancellation(t *testing.T) {
	home := t.TempDir()
	conf := mkdir(t, home, ".ssh")
	nested := mkdir(t, conf, "conf")
	put(t, nested, "last", []byte("Host last\n"))
	put(t, nested, "middle", []byte("Include conf/last\n"))
	root := put(t, conf, "config", []byte("Include conf/middle\n"))
	registered := []sources.Source{{Path: conf, Kind: sources.Directory}}
	// Recursive discovery reads the nested files directly. They are not named
	// config and hold no key material, so the All-purpose source rejects them
	// as configurations; the Include loader still needs their content and
	// re-reads them through the shared budget. Only config itself survives the
	// direct pass, which is why the resolver cases below see one extra attempt.
	tests := []struct {
		name      string
		limits    Limits
		include   includeresolver.Limits
		code      string
		attempted int
	}{
		{"depth", Limits{}, includeresolver.Limits{MaxDepth: 1}, "depth_limit", 4},
		{"edge count", Limits{}, includeresolver.Limits{MaxIncludes: 1}, "include_budget", 4},
		{"candidate count", Limits{}, includeresolver.Limits{MaxCandidates: 1}, "candidate_limit", 4},
		{"shared files", Limits{MaxFiles: 3}, includeresolver.Limits{}, "scan_budget", 3},
		{"shared bytes", Limits{MaxBytes: int64(len("Host last\n") + len("Include conf/last\n") + len("Include conf/middle\n") + 2)}, includeresolver.Limits{}, "too_large", 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ScanWithOptions(context.Background(), registered, Options{HomeDir: home, Limits: tt.limits, IncludeLimits: tt.include})
			if err != nil {
				t.Fatal(err)
			}
			stage := "include"
			if tt.code == "include_budget" {
				stage = "limit"
			}
			requireDiagnostic(t, result, stage, tt.code)
			if !result.Truncated || result.FilesAttempted != tt.attempted ||
				(tt.limits.MaxBytes > 0 && result.BytesRead > tt.limits.MaxBytes) {
				t.Fatalf("unexpected budget result: %d attempts, %d bytes", result.FilesAttempted, result.BytesRead)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	resolverRoot := includeresolver.Document{Path: root, Includes: []includeresolver.Directive{
		{Line: 1, Args: []string{"conf/middle", "conf/last"}},
	}}
	calls := 0
	graph, err := includeresolver.Resolve(ctx, []includeresolver.Document{resolverRoot},
		[]safereader.Source{{Path: conf, Kind: safereader.Directory}}, home, includeresolver.Limits{}, func(target includeresolver.Target) (includeresolver.Document, error) {
			calls++
			cancel()
			return includeresolver.Document{Path: target.Path}, nil
		})
	if !errors.Is(err, context.Canceled) || calls != 1 || len(graph.Visits) != 1 {
		t.Fatal("resolver continued after context cancellation")
	}
}

func mkdir(t *testing.T, parent, name string) string {
	t.Helper()
	path := filepath.Join(parent, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGlobWithOnlyRegisteredFileMatches(t *testing.T) {
	parent := t.TempDir()
	registered := put(t, parent, "b.conf", []byte("Host registered\n"))
	put(t, parent, "a.conf", []byte("Host unregistered\n"))
	root := put(t, t.TempDir(), "config", []byte("Include "+filepath.Join(parent, "[ab].conf")+"\n"))
	result, err := ScanWithOptions(context.Background(), []sources.Source{
		{Path: root, Kind: sources.File},
		{Path: registered, Kind: sources.File},
	}, Options{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Includes.Edges) != 1 || result.Includes.Edges[0].To != registered ||
		result.Includes.Edges[0].Status != "resolved" || len(result.Configurations) != 2 {
		t.Fatal("glob did not limit matching to registered files")
	}
}
