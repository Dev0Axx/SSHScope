package discovery

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

func mkdirAll(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecursiveDiscoveryNestedKeysAndConfigs(t *testing.T) {
	home := t.TempDir()
	sshDir := mkdir(t, home, ".ssh")
	keys := mkdir(t, sshDir, "keys")
	deep := mkdirAll(t, filepath.Join(keys, "a", "b"))
	confDir := mkdir(t, sshDir, "conf.d")

	rootPrivate, rootPublic := generateKey(t)
	rootData, err := ssh.MarshalPrivateKey(rootPrivate, "root")
	if err != nil {
		t.Fatal(err)
	}
	put(t, sshDir, "id_root", pem.EncodeToMemory(rootData))
	put(t, sshDir, "id_root.pub", ssh.MarshalAuthorizedKey(rootPublic))

	nestedPrivate, nestedPublic := generateKey(t)
	nestedData, err := ssh.MarshalPrivateKey(nestedPrivate, "nested")
	if err != nil {
		t.Fatal(err)
	}
	put(t, keys, "id_nested", pem.EncodeToMemory(nestedData))
	put(t, keys, "id_nested.pub", ssh.MarshalAuthorizedKey(nestedPublic))

	deepPrivate, deepPublic := generateKey(t)
	deepData, err := ssh.MarshalPrivateKey(deepPrivate, "deep")
	if err != nil {
		t.Fatal(err)
	}
	put(t, deep, "id_deep", pem.EncodeToMemory(deepData))
	put(t, deep, "id_deep.pub", ssh.MarshalAuthorizedKey(deepPublic))

	put(t, sshDir, "config", []byte("Host main\n"))
	put(t, confDir, "config", []byte("Host nested\n"))

	result, err := ScanWithOptions(t.Context(),
		[]sources.Source{{ID: "main", Path: sshDir, Kind: sources.Directory}},
		Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("unexpected scan failures: %v, %+v", err, result.Diagnostics)
	}
	if result.FilesAttempted != 8 || len(result.Configurations) != 2 {
		t.Fatalf("expected every nested resource once: attempted=%d configurations=%d",
			result.FilesAttempted, len(result.Configurations))
	}
	// A nested private key and its public pair group by fingerprint.
	group := keyGroup(t, result.Keys, ssh.FingerprintSHA256(nestedPublic))
	if len(group.Files) != 2 {
		t.Fatalf("nested key pair did not group: %+v", group.Files)
	}
	kinds := make(map[string]classifier.FileType)
	for _, file := range group.Files {
		kinds[filepath.Base(file.Path)] = file.Metadata.Type
		if len(file.Origins) != 1 || file.Origins[0].SourceID != "main" {
			t.Fatalf("nested key lost its provenance: %+v", file.Origins)
		}
	}
	if kinds["id_nested"] != classifier.PrivateKey || kinds["id_nested.pub"] != classifier.PublicKey {
		t.Fatalf("nested key files were not classified: %v", kinds)
	}
	if len(result.Keys) != 3 {
		t.Fatalf("expected three key groups, got %d", len(result.Keys))
	}
}

func TestRecursiveDiscoveryIdentityResolvesNestedKey(t *testing.T) {
	home := t.TempDir()
	sshDir := mkdir(t, home, ".ssh")
	keys := mkdir(t, sshDir, "keys")
	private, public := generateKey(t)
	data, err := ssh.MarshalPrivateKey(private, "nested")
	if err != nil {
		t.Fatal(err)
	}
	put(t, keys, "id_nested", pem.EncodeToMemory(data))
	put(t, keys, "id_nested.pub", ssh.MarshalAuthorizedKey(public))
	put(t, sshDir, "config", []byte("Host nested\n"+
		" IdentityFile ~/.ssh/keys/id_nested\n"+
		" IdentityFile ~/.ssh/keys/id_nested.pub\n"+
		" IdentityFile ~/.ssh/keys/missing\n"+
		" IdentityFile "+filepath.Join(home, "outside")+"\n"))

	result, err := ScanWithOptions(t.Context(),
		[]sources.Source{{Path: sshDir, Kind: sources.Directory}},
		Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("unexpected scan failures: %v, %+v", err, result.Diagnostics)
	}
	if len(result.Identities) != 4 {
		t.Fatalf("expected four identity bindings, got %d", len(result.Identities))
	}
	bindings := []IdentityStatus{
		IdentityResolved, IdentityResolved, IdentityNotDiscovered, IdentityOutsideSource,
	}
	for i, binding := range result.Identities {
		if binding.Status != bindings[i] {
			t.Fatalf("binding %d (%s): got %s, want %s", i, binding.Argument, binding.Status, bindings[i])
		}
	}
	if result.Identities[0].Path != filepath.Join(keys, "id_nested") ||
		len(result.Identities[0].Keys) != 1 ||
		result.Identities[0].Keys[0].Type != classifier.PrivateKey ||
		result.Identities[0].Keys[0].Fingerprint != ssh.FingerprintSHA256(public) {
		t.Fatalf("nested private identity did not bind: %+v", result.Identities[0])
	}
	if result.Identities[1].Path != filepath.Join(keys, "id_nested.pub") ||
		len(result.Identities[1].Keys) != 1 ||
		result.Identities[1].Keys[0].Type != classifier.PublicKey {
		t.Fatalf("nested public identity did not bind: %+v", result.Identities[1])
	}
}

func TestRecursiveDiscoveryIncludeReusesNestedConfiguration(t *testing.T) {
	home := t.TempDir()
	sshDir := mkdir(t, home, ".ssh")
	confDir := mkdir(t, sshDir, "conf.d")
	nested := put(t, confDir, "config", []byte("Host lab\n"))
	put(t, sshDir, "config", []byte("Include conf.d/config\n"))

	result, err := ScanWithOptions(t.Context(),
		[]sources.Source{{Path: sshDir, Kind: sources.Directory}},
		Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("unexpected scan failures: %v, %+v", err, result.Diagnostics)
	}
	if len(result.Includes.Edges) != 1 || result.Includes.Edges[0].Status != "resolved" ||
		result.Includes.Edges[0].To != nested {
		t.Fatalf("nested Include was not resolved: %+v", result.Includes.Edges)
	}
	if len(result.Configurations) != 2 {
		t.Fatalf("expected root and nested configurations, got %d", len(result.Configurations))
	}
	// The walk discovered the nested configuration and the Include loader
	// reused it from the shared cache instead of reading it a second time.
	if result.FilesAttempted != 2 {
		t.Fatalf("nested configuration was read %d times", result.FilesAttempted)
	}
}

func TestRecursiveDiscoveryWalkLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		root := t.TempDir()
		parent := root
		for i := range safereader.DefaultWalkDepth {
			parent = mkdirAll(t, filepath.Join(parent, fmt.Sprintf("d%02d", i+1)))
		}
		put(t, parent, "deep.txt", []byte("Host deep\n"))

		result, err := ScanWithOptions(t.Context(),
			[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
		if err != nil || !result.Truncated || result.FilesAttempted != 0 || len(result.Configurations) != 0 {
			t.Fatalf("depth limit did not stop the walk: %v, %+v", err, result)
		}
		requireDiagnostic(t, result, "limit", "depth_limit")
	})

	t.Run("directories", func(t *testing.T) {
		root := t.TempDir()
		for i := range 65 {
			dir := mkdirAll(t, filepath.Join(root, fmt.Sprintf("d%02d", i)))
			put(t, dir, "f", []byte("x"))
		}
		// The root plus 62 nested listings fill the default directory budget;
		// the remaining two directories stay hidden.
		result, err := ScanWithOptions(t.Context(),
			[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
		if err != nil || !result.Truncated || result.FilesAttempted != 63 {
			t.Fatalf("directory budget did not bound the walk: %v, attempted=%d", err, result.FilesAttempted)
		}
		requireDiagnostic(t, result, "limit", "directory_budget")
	})

	t.Run("entries", func(t *testing.T) {
		root := t.TempDir()
		for i := range 1025 {
			put(t, root, fmt.Sprintf("f%04d", i), []byte("x"))
		}
		// The entry probe sees one entry beyond the budget and stops the walk;
		// the discovered candidates then exhaust the file budget on top.
		result, err := ScanWithOptions(t.Context(),
			[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
		if err != nil || !result.Truncated || result.FilesAttempted != 256 {
			t.Fatalf("entry budget did not bound the walk: %v, attempted=%d", err, result.FilesAttempted)
		}
		requireDiagnostic(t, result, "limit", "entry_budget")
		requireDiagnostic(t, result, "limit", "file_budget")
	})
}

func TestRecursiveDiscoveryLockedNestedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	root := t.TempDir()
	put(t, root, "config", []byte("Host aaa\n"))
	locked := mkdirAll(t, filepath.Join(root, "locked"))
	put(t, locked, "secret", []byte("Host hidden\n"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	result, err := ScanWithOptions(t.Context(),
		[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
	if err != nil || result.Truncated {
		t.Fatalf("a locked subdirectory must not fail the whole scan: %v", err)
	}
	// The walk reports the listing failure while still surfacing the sibling
	// file discovered before it.
	requireDiagnostic(t, result, "source", "permission")
	if len(result.Configurations) != 1 || result.FilesAttempted != 1 {
		t.Fatalf("scan did not continue past the locked directory: %+v", result)
	}
}

func TestRecursiveDiscoverySymlinkNotFollowed(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	_, public := generateKey(t)
	put(t, outside, "id_outside.pub", ssh.MarshalAuthorizedKey(public))
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	put(t, root, "config", []byte("Host x\n"))

	result, err := ScanWithOptions(t.Context(),
		[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
	if err != nil || result.Truncated {
		t.Fatalf("unexpected scan failure: %v", err)
	}
	if len(result.Keys) != 0 {
		t.Fatal("the walk followed a symbolic link out of the source")
	}
	// The link stays a candidate and the read stage reports it.
	requireDiagnostic(t, result, "read", "symbolic_link")
	if result.FilesAttempted != 2 {
		t.Fatalf("expected the link and the config to be attempted, got %d", result.FilesAttempted)
	}
}

func TestRecursiveDiscoveryCancellation(t *testing.T) {
	root := t.TempDir()
	nested := mkdirAll(t, filepath.Join(root, "a", "b"))
	put(t, nested, "config", []byte("Host x\n"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := ScanWithOptions(ctx,
		[]sources.Source{{Path: root, Kind: sources.Directory}}, Options{})
	if !errors.Is(err, context.Canceled) || result.FilesAttempted != 0 ||
		len(result.Diagnostics) != 0 || len(result.Configurations) != 0 {
		t.Fatalf("canceled scan accessed a nested source: %v, %+v", err, result)
	}
}

// TestRecursiveDiscoveryCachedListingNotRecharged pins that identical
// directory enumerations are shared between registrations: five
// registrations of one 64-listing tree charge the shared scan budget for a
// single walk (64 directory charges against the 256 cap), not five times.
// A re-charged cache would push the total past 256 and trip the shared
// directory budget.
func TestRecursiveDiscoveryCachedListingNotRecharged(t *testing.T) {
	root := t.TempDir()
	for i := range 63 {
		mkdirAll(t, filepath.Join(root, fmt.Sprintf("d%02d", i)))
	}
	var registered []sources.Source
	for i := range 5 {
		registered = append(registered, sources.Source{
			ID: fmt.Sprintf("s%d", i), Path: root, Kind: sources.Directory,
		})
	}

	result, err := ScanWithOptions(t.Context(), registered, Options{})
	if err != nil || result.Truncated || result.FilesAttempted != 0 || len(result.Diagnostics) != 0 {
		t.Fatalf("cached listing re-charged the scan budget: %v, %+v", err, result)
	}
}

// TestRecursiveDiscoveryScanDirectoryBudgetAcrossSources pins that the
// scan-wide directory budget accumulates across independent sources and is
// never reset between them. Sixty-four sources of five listings each would
// need 320 directory charges, so the 256th charge stops the walk of the 52nd
// source and every later source is skipped without charging anything. The
// shared bound is reported once even though many sources hit it, and the
// per-source budgets stay far away.
func TestRecursiveDiscoveryScanDirectoryBudgetAcrossSources(t *testing.T) {
	var registered []sources.Source
	for i := range 64 {
		root := t.TempDir()
		for j := range 4 {
			mkdirAll(t, filepath.Join(root, fmt.Sprintf("d%d", j)))
		}
		registered = append(registered, sources.Source{
			ID: fmt.Sprintf("s%02d", i), Path: root, Kind: sources.Directory,
		})
	}

	result, err := ScanWithOptions(t.Context(), registered, Options{})
	if err != nil || !result.Truncated || result.FilesAttempted != 0 {
		t.Fatalf("scan budget did not bound the walk: %v, %+v", err, result)
	}
	if len(result.Diagnostics) != 1 {
		t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
	}
	diagnostic := result.Diagnostics[0]
	if diagnostic.Stage != "limit" || diagnostic.Code != "scan_directory_budget" {
		t.Fatalf("got diagnostic %s/%s, want limit/scan_directory_budget",
			diagnostic.Stage, diagnostic.Code)
	}
}

// TestRecursiveDiscoveryScanEntryBudgetAcrossSources pins that the scan-wide
// entry budget also accumulates across independent sources and that probe
// entries count: eight sources of 600 entries each need 4800 inspected names,
// so the shared budget stops the 7th source mid-listing and skips the 8th.
// The per-source entry budget (1024) never binds on any single source.
func TestRecursiveDiscoveryScanEntryBudgetAcrossSources(t *testing.T) {
	var registered []sources.Source
	for i := range 8 {
		root := t.TempDir()
		for j := range 600 {
			put(t, root, fmt.Sprintf("f%03d", j), []byte("x"))
		}
		registered = append(registered, sources.Source{
			ID: fmt.Sprintf("s%d", i), Path: root, Kind: sources.Directory,
		})
	}

	result, err := ScanWithOptions(t.Context(), registered, Options{})
	if err != nil || !result.Truncated || result.FilesAttempted != 256 {
		t.Fatalf("scan budget did not bound the walk: %v, attempted=%d", err, result.FilesAttempted)
	}
	requireDiagnostic(t, result, "limit", "scan_entry_budget")
	// The file budget fires independently: the first source alone offers 600
	// candidates against the 256-candidate cap.
	requireDiagnostic(t, result, "limit", "file_budget")
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "entry_budget" || diagnostic.Code == "directory_budget" {
			t.Fatalf("per-source limit reported: %+v", result.Diagnostics)
		}
	}
}
