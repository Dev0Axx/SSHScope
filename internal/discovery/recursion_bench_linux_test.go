package discovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/sources"
)

// BenchmarkRecursiveDiscoveryWalk measures discovery cost across the tree shapes
// recursive traversal introduces. Each fixture is validated once before the
// measured loop so the timing reflects a complete, correct scan. These isolate
// the walk and read cost of nested, wide, deep and link-heavy sources; the key
// population scaling lives in BenchmarkDiscovery.
func BenchmarkRecursiveDiscoveryWalk(b *testing.B) {
	benchmarks := []struct {
		name   string
		build  func(b *testing.B) (home string, registered []sources.Source)
		verify func(b *testing.B, result Result)
	}{
		{"flat_100", buildBenchFlat100, verifyBenchFlat100},
		{"deep_5", buildBenchDeep5, verifyBenchDeep5},
		{"wide_240", buildBenchWide, verifyBenchWide},
		{"many_directories", buildBenchManyDirs, verifyBenchManyDirs},
		{"maximum_depth", buildBenchMaxDepth, verifyBenchMaxDepth},
		{"symlinks", buildBenchSymlinks, verifyBenchSymlinks},
		{"foreign_files", buildBenchForeign, verifyBenchForeign},
	}
	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			home, registered := bm.build(b)
			options := Options{HomeDir: home}
			ctx := b.Context()
			result, err := ScanWithOptions(ctx, registered, options)
			if err != nil {
				b.Fatal(err)
			}
			bm.verify(b, result)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := ScanWithOptions(ctx, registered, options); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchRoot(b *testing.B, home string) string {
	b.Helper()
	root := filepath.Join(home, ".ssh")
	if err := os.Mkdir(root, 0o700); err != nil {
		b.Fatal(err)
	}
	return root
}

// benchKeyPair writes one synthetic Ed25519 pair (private PEM plus public line).
func benchKeyPair(b *testing.B, dir, name string) {
	b.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		b.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		b.Fatal(err)
	}
	writeBenchmarkFile(b, filepath.Join(dir, name), pem.EncodeToMemory(block))
	writeBenchmarkFile(b, filepath.Join(dir, name+".pub"), ssh.MarshalAuthorizedKey(sshPublic))
}

func buildBenchFlat100(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	var config strings.Builder
	for i := range 100 {
		benchKeyPair(b, root, fmt.Sprintf("id_%03d", i))
		fmt.Fprintf(&config, "Host host-%03d\n  HostName host-%03d.example.test\n  IdentityFile ~/.ssh/id_%03d\n", i, i, i)
	}
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte(config.String()))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchFlat100(b *testing.B, result Result) {
	b.Helper()
	if result.Truncated || len(result.Keys) != 100 || len(result.Configurations) != 1 ||
		result.FilesAttempted != 201 || len(result.Diagnostics) != 0 {
		b.Fatalf("flat fixture unhealthy: keys=%d configs=%d attempted=%d truncated=%v diags=%d",
			len(result.Keys), len(result.Configurations), result.FilesAttempted, result.Truncated, len(result.Diagnostics))
	}
}

func buildBenchDeep5(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	dir := root
	for i := range 5 {
		dir = filepath.Join(dir, fmt.Sprintf("level_%d", i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
		benchKeyPair(b, dir, fmt.Sprintf("id_level_%d", i))
		writeBenchmarkFile(b, filepath.Join(dir, "config"), []byte(fmt.Sprintf("Host level_%d\n", i)))
	}
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Host top\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchDeep5(b *testing.B, result Result) {
	b.Helper()
	if result.Truncated || len(result.Keys) != 5 || len(result.Configurations) != 6 ||
		result.FilesAttempted != 16 || len(result.Diagnostics) != 0 {
		b.Fatalf("deep fixture unhealthy: keys=%d configs=%d attempted=%d truncated=%v diags=%d",
			len(result.Keys), len(result.Configurations), result.FilesAttempted, result.Truncated, len(result.Diagnostics))
	}
}

func buildBenchWide(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	for i := range 240 {
		benchKeyPair(b, root, fmt.Sprintf("id_%03d", i))
	}
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Host top\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchWide(b *testing.B, result Result) {
	b.Helper()
	// 240 pairs = 481 files; the 256-candidate budget caps attempts, so the scan
	// must stay bounded and report truncation.
	if result.FilesAttempted != 256 || !result.Truncated {
		b.Fatalf("wide fixture unhealthy: attempted=%d truncated=%v", result.FilesAttempted, result.Truncated)
	}
}

func buildBenchManyDirs(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	for i := range 60 {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("d%02d", i)), 0o700); err != nil {
			b.Fatal(err)
		}
	}
	benchKeyPair(b, root, "id_leaf")
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Host top\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchManyDirs(b *testing.B, result Result) {
	b.Helper()
	if result.Truncated || len(result.Keys) != 1 || len(result.Configurations) != 1 ||
		len(result.Diagnostics) != 0 {
		b.Fatalf("many-directories fixture unhealthy: keys=%d configs=%d truncated=%v diags=%d",
			len(result.Keys), len(result.Configurations), result.Truncated, len(result.Diagnostics))
	}
}

func buildBenchMaxDepth(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	dir := root
	for range 15 {
		dir = filepath.Join(dir, "chain")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
	}
	benchKeyPair(b, dir, "id_deep")
	writeBenchmarkFile(b, filepath.Join(dir, "config"), []byte("Host deep\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchMaxDepth(b *testing.B, result Result) {
	b.Helper()
	if result.Truncated || len(result.Keys) != 1 || len(result.Configurations) != 1 ||
		len(result.Diagnostics) != 0 {
		b.Fatalf("max-depth fixture unhealthy: keys=%d configs=%d truncated=%v diags=%d",
			len(result.Keys), len(result.Configurations), result.Truncated, len(result.Diagnostics))
	}
}

func buildBenchSymlinks(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	outside := filepath.Join(home, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		b.Fatal(err)
	}
	benchKeyPair(b, outside, "id_secret")
	for i := range 200 {
		target := outside
		if i%2 == 0 {
			target = filepath.Join(outside, "id_secret")
		}
		if err := os.Symlink(target, filepath.Join(root, fmt.Sprintf("link_%03d", i))); err != nil {
			b.Fatal(err)
		}
	}
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Host top\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchSymlinks(b *testing.B, result Result) {
	b.Helper()
	if len(result.Keys) != 0 || len(result.Configurations) != 1 || result.FilesAttempted != 201 {
		b.Fatalf("symlink fixture unhealthy: keys=%d configs=%d attempted=%d",
			len(result.Keys), len(result.Configurations), result.FilesAttempted)
	}
	var symbolic int
	for _, d := range result.Diagnostics {
		if d.Code == "symbolic_link" {
			symbolic++
		}
	}
	if symbolic != 200 {
		b.Fatalf("symlink fixture reported %d symbolic_link diagnostics, want 200", symbolic)
	}
}

func buildBenchForeign(b *testing.B) (string, []sources.Source) {
	home := b.TempDir()
	root := benchRoot(b, home)
	payload := []byte("plain text payload for foreign file classification\n")
	for i := range 240 {
		writeBenchmarkFile(b, filepath.Join(root, fmt.Sprintf("note_%03d.txt", i)), payload)
	}
	writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Host top\n"))
	return home, []sources.Source{{ID: "bench", Path: root, Kind: sources.Directory}}
}

func verifyBenchForeign(b *testing.B, result Result) {
	b.Helper()
	if result.Truncated || len(result.Keys) != 0 || len(result.Configurations) != 1 ||
		result.FilesAttempted != 241 || len(result.Diagnostics) != 0 {
		b.Fatalf("foreign fixture unhealthy: keys=%d configs=%d attempted=%d truncated=%v diags=%d",
			len(result.Keys), len(result.Configurations), result.FilesAttempted, result.Truncated, len(result.Diagnostics))
	}
}
