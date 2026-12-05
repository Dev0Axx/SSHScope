package discovery

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/configparser"
	"sshscope/internal/includeresolver"
	"sshscope/internal/sources"
)

func TestConfigurationBudgets(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	nested := mkdir(t, root, "nested")
	put(t, root, "config", []byte("Include nested/part-one nested/part-two\n"+strings.Repeat("IdentityFile none\n", 9999)))
	put(t, nested, "part-one", []byte(strings.Repeat("IdentityFile none\n", 10_000)))
	put(t, nested, "part-two", []byte(strings.Repeat("IdentityFile none\n", 10_000)))
	result, err := ScanWithOptions(context.Background(), []sources.Source{{Path: root, Kind: sources.Directory}}, Options{HomeDir: home})
	if err != nil || !result.Truncated || len(result.Configurations) != 3 || len(result.Identities) != MaxScanLines-1 {
		t.Fatalf("line budget did not include nested files: identities=%d error=%v", len(result.Identities), err)
	}
	requireDiagnostic(t, result, "limit", string(configparser.LineLimit))
}

func TestDiagnosticBudget(t *testing.T) {
	root := t.TempDir()
	put(t, root, "config", []byte(strings.Repeat("Port\n", 2000)+"Host retained\n"))
	result, err := Scan(context.Background(), []sources.Source{{Path: root}}, Limits{})
	if err != nil || !result.Truncated || len(result.Diagnostics) != configparser.MaxDiagnostics ||
		len(result.Configurations[0].Blocks) != 2 {
		t.Fatalf("diagnostics exceeded the limit or truncated valid parsing: %v", err)
	}
	requireDiagnostic(t, result, "limit", "diagnostic_budget")
}

func TestOverlappingRegistrationsAndHashPaths(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	dir := mkdir(t, root, "part")
	config := put(t, root, "config", []byte("Include p*/*.conf # ignored\nInclude part/host#one.conf\n"))
	child := put(t, dir, "host#one.conf", []byte("Host one\n IdentityFile ~/.ssh/id#one.pub # ignored\n"))
	_, public := generateKey(t)
	key := put(t, root, "id#one.pub", ssh.MarshalAuthorizedKey(public))
	registered := []sources.Source{
		{ID: "root", Path: root, Kind: sources.Directory, Purpose: sources.All},
		{ID: "configs", Path: dir, Kind: sources.Directory, Purpose: sources.Configs},
		{ID: "key", Path: key, Kind: sources.File, Purpose: sources.Keys},
		{ID: "exact config", Path: config, Kind: sources.File, Purpose: sources.Configs},
	}
	result, err := ScanWithOptions(context.Background(), registered, Options{HomeDir: home,
		IncludeLimits: includeresolver.Limits{MaxCandidates: 7}})
	// Recursive discovery reports directory structure through the walk itself:
	// directory entries no longer become read candidates of their own.
	if err != nil || result.Truncated || result.FilesAttempted != 3 || len(result.Configurations) != 2 ||
		len(result.Keys) != 1 || len(result.Keys[0].Files) != 1 || len(result.Keys[0].Files[0].Origins) != 2 ||
		len(result.Identities) != 1 || result.Identities[0].Status != IdentityResolved {
		t.Fatalf("overlap produced duplicate work, lost provenance or failed to bind: %v (files=%d)", err, result.FilesAttempted)
	}
	edges := result.Includes.Edges
	if len(edges) != 2 || edges[0].To != child || edges[1].To != child || len(result.Identities[0].IncludeOccurrences) != 3 ||
		len(result.Configurations[1].Origins) != 2 {
		t.Fatal("overlapping glob lost repeated edges or source origins")
	}
}

func TestSourceBudget(t *testing.T) {
	root := t.TempDir()
	var registered []sources.Source
	for i := range MaxSources + 1 {
		registered = append(registered, sources.Source{Path: filepath.Join(root, fmt.Sprint(i)), Kind: sources.File})
	}
	result, err := Scan(context.Background(), registered, Limits{})
	if err != nil || !result.Truncated || len(result.Diagnostics) != MaxSources+1 {
		t.Fatalf("source cap was not applied: %v", err)
	}
	requireDiagnostic(t, result, "limit", "source_budget")
}

func BenchmarkDiscoveryConfigLimits(b *testing.B) {
	for _, fixture := range []struct {
		name, data string
		files      int
	}{
		{"line_limit", strings.Repeat("\n", 1<<20), 1},
		{"many_declarations", strings.Repeat("IdentityFile none\n", 10_000), 1},
		{"diagnostic_limit", strings.Repeat("Port\n", 10_000), 1},
		{"scan_line_limit", strings.Repeat("IdentityFile none\n", 10_000), 3},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			home := b.TempDir()
			var registered []sources.Source
			for i := range fixture.files {
				path := filepath.Join(home, fmt.Sprintf("config-%d", i))
				writeBenchmarkFile(b, path, []byte(fixture.data))
				registered = append(registered, sources.Source{Path: path, Kind: sources.File, Purpose: sources.Configs})
			}
			options := Options{HomeDir: home}
			b.ReportAllocs()
			for b.Loop() {
				result, err := ScanWithOptions(b.Context(), registered, options)
				if err != nil || len(result.Configurations) != fixture.files || len(result.Diagnostics) > configparser.MaxDiagnostics {
					b.Fatal("unexpected bounded scan")
				}
			}
		})
	}
}
