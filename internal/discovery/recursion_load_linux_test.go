package discovery

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

// writeKeyPair generates one synthetic Ed25519 pair and writes it as <name> and
// <name>.pub under dir. Every load scenario uses freshly generated keys so no
// fixture can collide with real key material.
func writeKeyPair(t *testing.T, dir, name string) ssh.PublicKey {
	t.Helper()
	private, public := generateKey(t)
	data, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, name, pem.EncodeToMemory(data))
	put(t, dir, name+".pub", ssh.MarshalAuthorizedKey(public))
	return public
}

// buildFlatPairs creates a flat .ssh directory with pairs key pairs and a config
// declaring one host per pair whose IdentityFile points at that pair's private
// key. It returns the source root and the number of files written.
func buildFlatPairs(t *testing.T, home string, pairs int) (string, int) {
	t.Helper()
	root := mkdir(t, home, ".ssh")
	for i := range pairs {
		writeKeyPair(t, root, fmt.Sprintf("id_%03d", i))
	}
	var config strings.Builder
	for i := range pairs {
		fmt.Fprintf(&config, "Host host-%03d\n  HostName host-%03d.example.test\n  IdentityFile ~/.ssh/id_%03d\n", i, i, i)
	}
	put(t, root, "config", []byte(config.String()))
	return root, 2*pairs + 1
}

// TestRecursiveDiscoveryFlatScale pins discovery correctness as the flat key
// population grows to the candidate budget. Both the walk and the read stage
// must stay within limits without truncating a realistic tree.
func TestRecursiveDiscoveryFlatScale(t *testing.T) {
	for _, pairs := range []int{5, 25, 50, 100} {
		t.Run(fmt.Sprintf("pairs_%03d", pairs), func(t *testing.T) {
			home := t.TempDir()
			root, files := buildFlatPairs(t, home, pairs)
			registered := []sources.Source{{ID: "flat", Path: root, Kind: sources.Directory}}

			result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
			if err != nil {
				t.Fatal(err)
			}
			if result.Truncated {
				t.Fatalf("%d pairs truncated unexpectedly: %+v", pairs, result.Diagnostics)
			}
			if len(result.Diagnostics) != 0 {
				t.Fatalf("%d pairs produced diagnostics: %+v", pairs, result.Diagnostics)
			}
			if result.FilesAttempted != files {
				t.Fatalf("attempted %d files, want %d", result.FilesAttempted, files)
			}
			if len(result.Keys) != pairs {
				t.Fatalf("got %d key groups, want %d", len(result.Keys), pairs)
			}
			for _, group := range result.Keys {
				if len(group.Files) != 2 {
					t.Fatalf("key group %s has %d files, want a private/public pair", group.Fingerprint, len(group.Files))
				}
			}
			if len(result.Configurations) != 1 {
				t.Fatalf("got %d configurations, want 1", len(result.Configurations))
			}
			// Every IdentityFile declaration must bind to its key group.
			resolved := 0
			for _, binding := range result.Identities {
				if binding.Status == IdentityResolved {
					resolved++
				}
			}
			if resolved != pairs {
				t.Fatalf("resolved %d identities, want %d", resolved, pairs)
			}
		})
	}
}

// TestRecursiveDiscoveryDeepTree spreads keys and configurations across a depth
// 3-5 tree. The walk must surface every nested resource and group pairs by
// fingerprint exactly as it does for a flat tree.
func TestRecursiveDiscoveryDeepTree(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	// Levels: root/l1/l2/l3 and root/l1/l2/l3/l4, plus a depth-5 branch.
	branches := []string{
		filepath.Join(root, "l1"),
		filepath.Join(root, "l1", "l2"),
		filepath.Join(root, "l1", "l2", "l3"),
		filepath.Join(root, "l1", "l2", "l3", "l4"),
		filepath.Join(root, "work", "projects", "alpha", "keys"),
	}
	var wantFiles int
	for _, dir := range branches {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeKeyPair(t, dir, fmt.Sprintf("id_%s", filepath.Base(dir)))
		put(t, dir, "config", []byte("Host "+filepath.Base(dir)+"\n"))
		wantFiles += 3 // private, public, config
	}
	put(t, root, "config", []byte("Include l1/l2/config\n"))
	wantFiles++

	registered := []sources.Source{{ID: "deep", Path: root, Kind: sources.Directory}}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil || result.Truncated {
		t.Fatalf("deep tree scan failed: %v, %+v", err, result.Diagnostics)
	}
	if result.FilesAttempted != wantFiles {
		t.Fatalf("attempted %d files, want %d", result.FilesAttempted, wantFiles)
	}
	// Five nested key pairs plus none at the root: six groups total (the root
	// config holds no key material).
	if len(result.Keys) != len(branches) {
		t.Fatalf("got %d key groups, want %d", len(result.Keys), len(branches))
	}
	for _, group := range result.Keys {
		if len(group.Files) != 2 {
			t.Fatalf("nested key group %s did not pair private/public: %d files", group.Fingerprint, len(group.Files))
		}
		for _, file := range group.Files {
			if !strings.Contains(file.Path, string(filepath.Separator)) || filepath.Dir(file.Path) == root {
				t.Fatalf("nested key was not discovered below the root: %s", file.Path)
			}
		}
	}
	// The root config plus five nested configs.
	if len(result.Configurations) != 1+len(branches) {
		t.Fatalf("got %d configurations, want %d", len(result.Configurations), 1+len(branches))
	}
}

// TestRecursiveDiscoveryMaxDepthReadsBoundary confirms the depth-16 boundary:
// a file exactly at the cap is discovered and read, one level beyond is hidden
// and raises the depth_limit diagnostic.
func TestRecursiveDiscoveryMaxDepthReadsBoundary(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	// d01..d16 is a 16-deep chain. A file inside d15 sits at component depth 16
	// (discovered); a file inside d16 sits at depth 17 (beyond the cap).
	parent := root
	for i := range safereader.DefaultWalkDepth {
		parent = mkdirAll(t, filepath.Join(parent, fmt.Sprintf("d%02d", i+1)))
	}
	// Configurations are recognised by the canonical "config" name, so both
	// boundary files use that name in their respective directories.
	atCap := filepath.Dir(parent) // d15
	beyond := parent              // d16
	put(t, atCap, "config", []byte("Host atCap\n"))
	put(t, beyond, "config", []byte("Host beyond\n"))

	registered := []sources.Source{{ID: "deep", Path: root, Kind: sources.Directory}}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Truncated {
		t.Fatal("depth boundary did not set Truncated")
	}
	requireDiagnostic(t, result, "limit", "depth_limit")
	if len(result.Configurations) != 1 {
		t.Fatalf("got %d configurations, want only the depth-16 file", len(result.Configurations))
	}
	if result.Configurations[0].Path != filepath.Join(atCap, "config") {
		t.Fatalf("discovered %s, want the depth-16 config", result.Configurations[0].Path)
	}
}

// TestRecursiveDiscoveryEmptyDirectories verifies that many empty directories
// consume the directory budget without producing candidates, and that crossing
// the per-source directory cap raises directory_budget.
func TestRecursiveDiscoveryEmptyDirectories(t *testing.T) {
	t.Run("within budget", func(t *testing.T) {
		home := t.TempDir()
		root := mkdir(t, home, ".ssh")
		// 40 empty dirs plus the root stay under the 64-directory per-source cap.
		for i := range 40 {
			mkdirAll(t, filepath.Join(root, fmt.Sprintf("empty_%02d", i)))
		}
		writeKeyPair(t, root, "id_key")
		put(t, root, "config", []byte("Host only\n"))

		registered := []sources.Source{{ID: "empty", Path: root, Kind: sources.Directory}}
		result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
		if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
			t.Fatalf("empty directories disturbed the scan: %v, %+v", err, result.Diagnostics)
		}
		if len(result.Keys) != 1 || len(result.Configurations) != 1 {
			t.Fatalf("unexpected results: keys=%d configs=%d", len(result.Keys), len(result.Configurations))
		}
	})

	t.Run("over budget", func(t *testing.T) {
		home := t.TempDir()
		root := mkdir(t, home, ".ssh")
		// 70 empty dirs exceed the 64-directory per-source cap (root + 63).
		for i := range 70 {
			mkdirAll(t, filepath.Join(root, fmt.Sprintf("empty_%03d", i)))
		}
		writeKeyPair(t, root, "id_key")

		registered := []sources.Source{{ID: "empty", Path: root, Kind: sources.Directory}}
		result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		if !result.Truncated {
			t.Fatal("directory budget overflow did not set Truncated")
		}
		requireDiagnostic(t, result, "limit", "directory_budget")
	})
}

// TestRecursiveDiscoveryManyForeignFiles fills a source with ordinary non-SSH
// files. They become read candidates but classify as unknown and are rejected
// for an all-purpose source, so the scan stays complete and yields no keys.
func TestRecursiveDiscoveryManyForeignFiles(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	const foreign = 120
	for i := range foreign {
		put(t, root, fmt.Sprintf("note_%03d.txt", i), []byte("plain text "+strings.Repeat("x", 32)+"\n"))
	}
	put(t, root, "config", []byte("Host only\n"))

	registered := []sources.Source{{ID: "foreign", Path: root, Kind: sources.Directory}}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("foreign files disturbed the scan: %v, %+v", err, result.Diagnostics)
	}
	if len(result.Keys) != 0 || len(result.Certificates) != 0 {
		t.Fatalf("foreign files produced key material: keys=%d certs=%d", len(result.Keys), len(result.Certificates))
	}
	if len(result.Configurations) != 1 {
		t.Fatalf("got %d configurations, want only the real config", len(result.Configurations))
	}
	// Every discovered file (foreign + config) was attempted exactly once.
	if result.FilesAttempted != foreign+1 {
		t.Fatalf("attempted %d files, want %d", result.FilesAttempted, foreign+1)
	}
}

// TestRecursiveDiscoveryIndependentSources registers several disjoint sources and
// confirms each is traversed while the shared scan budget accumulates across
// them without resetting.
func TestRecursiveDiscoveryIndependentSources(t *testing.T) {
	home := t.TempDir()
	var registered []sources.Source
	var wantKeys int
	for i := range 4 {
		root := mkdirAll(t, filepath.Join(home, fmt.Sprintf("src_%d", i)))
		for j := range 5 {
			writeKeyPair(t, root, fmt.Sprintf("id_%d_%d", i, j))
		}
		put(t, root, "config", []byte("Host s\n"))
		registered = append(registered, sources.Source{ID: fmt.Sprintf("s%d", i), Path: root, Kind: sources.Directory})
		wantKeys += 5
	}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("independent sources disturbed the scan: %v, %+v", err, result.Diagnostics)
	}
	if len(result.Keys) != wantKeys {
		t.Fatalf("got %d key groups, want %d", len(result.Keys), wantKeys)
	}
	// Provenance must attribute each key to its own source.
	seen := map[string]bool{}
	for _, group := range result.Keys {
		for _, file := range group.Files {
			if len(file.Origins) == 0 {
				t.Fatal("key file lost its origin")
			}
			seen[file.Origins[0].SourceID] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("expected all four source IDs in provenance, got %v", seen)
	}
}

// TestRecursiveDiscoveryOverlappingSources registers a parent directory and a
// child inside it. The shared path deduplication must read each file once while
// preserving provenance from both registrations.
func TestRecursiveDiscoveryOverlappingSources(t *testing.T) {
	home := t.TempDir()
	parent := mkdirAll(t, filepath.Join(home, "parent"))
	child := mkdirAll(t, filepath.Join(parent, "child"))
	writeKeyPair(t, parent, "id_parent")
	writeKeyPair(t, child, "id_child")
	put(t, parent, "config", []byte("Host parent\n"))

	registered := []sources.Source{
		{ID: "parent", Path: parent, Kind: sources.Directory},
		{ID: "child", Path: child, Kind: sources.Directory},
	}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil || result.Truncated || len(result.Diagnostics) != 0 {
		t.Fatalf("overlapping sources disturbed the scan: %v, %+v", err, result.Diagnostics)
	}
	// id_parent is seen once (parent source); id_child is seen by both sources
	// but read once, with two origins.
	if result.FilesAttempted != 5 {
		t.Fatalf("attempted %d files, want 5 (deduplicated reads)", result.FilesAttempted)
	}
	childGroup := keyGroup(t, result.Keys, ssh.FingerprintSHA256(publicOf(t, filepath.Join(child, "id_child.pub"))))
	if len(childGroup.Files) != 2 {
		t.Fatalf("child key pair not grouped: %d files", len(childGroup.Files))
	}
	for _, file := range childGroup.Files {
		if len(file.Origins) != 2 {
			t.Fatalf("child key %s has %d origins, want provenance from both sources", file.Path, len(file.Origins))
		}
	}
}

// publicOf reads a synthetic public key file back into an ssh.PublicKey so a test
// can compute the expected fingerprint without threading it through the fixture.
func publicOf(t *testing.T, path string) ssh.PublicKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestRecursiveDiscoveryManySymlinks fills a source with symbolic links of every
// shape. The walk must not follow any of them; each stays a candidate that the
// read stage rejects, and no link exposes content from outside the source.
func TestRecursiveDiscoveryManySymlinks(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	outside := mkdirAll(t, filepath.Join(home, "outside"))
	writeKeyPair(t, outside, "id_secret")
	put(t, outside, "config", []byte("Host secret\n"))

	const links = 60
	for i := range links {
		var target string
		switch i % 3 {
		case 0:
			target = outside // directory link
		case 1:
			target = filepath.Join(outside, "id_secret") // file link
		case 2:
			target = filepath.Join(root, fmt.Sprintf("target_%d", i)) // dangling link
		}
		if err := os.Symlink(target, filepath.Join(root, fmt.Sprintf("link_%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	// A self-referential link must terminate the walk.
	if err := os.Symlink(root, filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	put(t, root, "config", []byte("Host only\n"))

	registered := []sources.Source{{ID: "links", Path: root, Kind: sources.Directory}}
	result, err := ScanWithOptions(t.Context(), registered, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	// No key or configuration may come from the outside directory.
	for _, group := range result.Keys {
		for _, file := range group.Files {
			if strings.HasPrefix(file.Path, outside) {
				t.Fatalf("walk followed a symlink out of the source: %s", file.Path)
			}
		}
	}
	if len(result.Configurations) != 1 || result.Configurations[0].Path != filepath.Join(root, "config") {
		t.Fatalf("symlinks leaked external configuration: %+v", result.Configurations)
	}
	// The read stage reports every rejected link.
	var symbolic int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "symbolic_link" {
			symbolic++
		}
	}
	if symbolic == 0 {
		t.Fatalf("no symbolic_link diagnostics for %d links: %+v", links, result.Diagnostics)
	}
}

// errCountingContext is a context whose Err reports cancellation once more than
// limit calls have been made. It lets a test cancel a scan at a deterministic
// point in its syscall sequence instead of racing a wall-clock timer.
type errCountingContext struct {
	context.Context
	calls int
	limit int // cancel after this many nil results; <= 0 never cancels
}

func (c *errCountingContext) Err() error {
	c.calls++
	if c.limit > 0 && c.calls > c.limit {
		return context.Canceled
	}
	return nil
}
func (c *errCountingContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *errCountingContext) Done() <-chan struct{}       { return nil }
func (c *errCountingContext) Value(any) any               { return nil }

// TestRecursiveDiscoveryCancelsLargeScan calibrates the number of context checks
// a full scan performs, then re-runs the same fixture cancelling partway. The
// scan must stop with the context error and a partial result rather than
// completing or hanging.
func TestRecursiveDiscoveryCancelsLargeScan(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	// A wide tree keeps the scan well above a handful of context checks while
	// staying under the 256-candidate budget so the calibration run is complete.
	nested := mkdirAll(t, filepath.Join(root, "a", "b"))
	for i := range 100 {
		dir := root
		if i%3 == 0 {
			dir = nested
		} else if i%3 == 1 {
			dir = mkdirAll(t, filepath.Join(root, fmt.Sprintf("x%02d", i%9)))
		}
		writeKeyPair(t, dir, fmt.Sprintf("id_%03d", i))
	}
	put(t, root, "config", []byte("Host top\n"))
	registered := []sources.Source{{ID: "wide", Path: root, Kind: sources.Directory}}
	options := Options{HomeDir: home}

	// Calibrate: count the context checks a complete scan performs.
	probe := &errCountingContext{Context: context.Background()}
	full, err := ScanWithOptions(probe, registered, options)
	if err != nil || full.Truncated {
		t.Fatalf("calibration scan failed: %v, %+v", err, full.Diagnostics)
	}
	if probe.calls < 50 {
		t.Fatalf("fixture only made %d context checks; too small to cancel meaningfully", probe.calls)
	}

	// Cancel at 40% of the way through the same deterministic sequence.
	ctx := &errCountingContext{Context: context.Background(), limit: probe.calls * 2 / 5}
	result, err := ScanWithOptions(ctx, registered, options)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("scan ignored cancellation: err=%v", err)
	}
	if result.FilesAttempted >= full.FilesAttempted {
		t.Fatalf("canceled scan attempted %d files, full scan attempted %d; no partial progress recorded",
			result.FilesAttempted, full.FilesAttempted)
	}
}

// TestRecursiveDiscoveryRepeatedScanStable runs many scans over one fixture and
// checks that file descriptors, goroutines and live heap do not accumulate. This
// guards against descriptor, goroutine or memory leaks in the walk and read path.
func TestRecursiveDiscoveryRepeatedScanStable(t *testing.T) {
	home := t.TempDir()
	root := mkdir(t, home, ".ssh")
	nested := mkdirAll(t, filepath.Join(root, "keys", "work"))
	for i := range 40 {
		dir := root
		if i%2 == 0 {
			dir = nested
		}
		writeKeyPair(t, dir, fmt.Sprintf("id_%03d", i))
	}
	put(t, nested, "config", []byte("Host nested\n"))
	put(t, root, "config", []byte("Include keys/work/config\nHost top\n"))
	registered := []sources.Source{{ID: "stable", Path: root, Kind: sources.Directory}}
	options := Options{HomeDir: home}

	// Warm up so lazy runtime structures are allocated before the baseline.
	for range 5 {
		if _, err := ScanWithOptions(t.Context(), registered, options); err != nil {
			t.Fatal(err)
		}
	}

	fdsBefore := openDescriptors(t)
	goroutinesBefore := runtime.NumGoroutine()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	const scans = 300
	for range scans {
		result, err := ScanWithOptions(t.Context(), registered, options)
		if err != nil || result.Truncated {
			t.Fatalf("repeat scan %d failed: %v, %+v", scans, err, result.Diagnostics)
		}
		// Drop the result so its memory is reclaimable; only a leak would retain it.
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	if fdsAfter := openDescriptors(t); fdsAfter > fdsBefore+2 {
		t.Fatalf("descriptor leak across %d scans: %d before, %d after", scans, fdsBefore, fdsAfter)
	}
	if goroutines := runtime.NumGoroutine(); goroutines > goroutinesBefore+2 {
		t.Fatalf("goroutine leak across %d scans: %d before, %d after", scans, goroutinesBefore, goroutines)
	}
	// Live heap may drift with the GC, but a leak would grow without bound. Allow
	// a generous margin while still catching retention of per-scan results.
	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if growth > 4<<20 {
		t.Fatalf("live heap grew %d bytes across %d scans (before=%d after=%d)",
			growth, scans, before.HeapAlloc, after.HeapAlloc)
	}
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}
