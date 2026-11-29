package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"sshscope/internal/sources"
)

func TestDirectoriesSkippedWithoutHidingScanFailures(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "conf")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "config"), "Include "+child+"/*.conf\n")
	write(filepath.Join(child, "lab.conf"), "Host lab\n")
	registered := []sources.Source{{ID: "registered", Path: root, Kind: sources.Directory}}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: root})
	if err != nil || result.Truncated || len(result.Diagnostics) > 0 || len(result.Configurations) != 2 ||
		len(result.Includes.Edges) != 1 || result.Includes.Edges[0].Status != "resolved" {
		t.Fatalf("expected a complete nested scan: %+v, %v", result.Diagnostics, err)
	}
	if err := os.Symlink(child, filepath.Join(root, "untrusted")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "config"), "Include "+child+"/missing.conf\n")
	registered = append(registered, sources.Source{ID: "invalid-file", Path: child, Kind: sources.File})
	result, err = ScanWithOptions(t.Context(), registered, Options{HomeDir: root})
	seen := map[string]bool{}
	for _, d := range result.Diagnostics {
		seen[d.Code] = true
	}
	if err != nil || !seen["symbolic_link"] || !seen["unsupported_type"] || !seen["not_found"] {
		t.Fatalf("expected remaining safety diagnostics: %+v, %v", result.Diagnostics, err)
	}
}
