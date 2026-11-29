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

func BenchmarkDiscovery(b *testing.B) {
	for _, fixture := range []struct {
		pairs int
		hosts int
	}{
		{5, 10}, {25, 50}, {50, 100},
	} {
		b.Run(fmt.Sprintf("pairs_%02d_hosts_%02d", fixture.pairs, fixture.hosts), func(b *testing.B) {
			home := b.TempDir()
			root := filepath.Join(home, ".ssh")
			if err := os.Mkdir(root, 0o700); err != nil {
				b.Fatal(err)
			}

			for i := range fixture.pairs {
				public, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					b.Fatal(err)
				}
				block, err := ssh.MarshalPrivateKey(private, "")
				if err != nil {
					b.Fatal(err)
				}
				pub, err := ssh.NewPublicKey(public)
				if err != nil {
					b.Fatal(err)
				}
				path := filepath.Join(root, fmt.Sprintf("id_%03d", i))
				writeBenchmarkFile(b, path, pem.EncodeToMemory(block))
				writeBenchmarkFile(b, path+".pub", ssh.MarshalAuthorizedKey(pub))
			}

			var declarations strings.Builder
			for i := range fixture.hosts {
				fmt.Fprintf(&declarations, "Host host-%03d\n  HostName host-%03d.example.test\n  User benchmark\n  Port 22\n  IdentityFile ~/.ssh/id_%03d\n", i, i, i%fixture.pairs)
			}
			configs, includes := 1, 0
			if fixture.hosts == 100 {
				dir := filepath.Join(root, "conf")
				if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o700); err != nil {
					b.Fatal(err)
				}
				writeBenchmarkFile(b, filepath.Join(root, "config"), []byte("Include conf/base.conf\n"))
				writeBenchmarkFile(b, filepath.Join(dir, "base.conf"), []byte("Include conf/nested/*.conf\n"))
				writeBenchmarkFile(b, filepath.Join(dir, "nested", "hosts.conf"), []byte(declarations.String()))
				configs, includes = 3, 2
			} else {
				writeBenchmarkFile(b, filepath.Join(root, "config"), []byte(declarations.String()))
			}

			registered := []sources.Source{{ID: "benchmark", Path: root, Kind: sources.Directory}}
			options := Options{HomeDir: home}
			ctx := b.Context()
			result, err := ScanWithOptions(ctx, registered, options)
			if err != nil || result.Truncated || len(result.Keys) != fixture.pairs ||
				len(result.Configurations) != configs || len(result.Includes.Edges) != includes ||
				len(result.Identities) != fixture.hosts {
				b.Fatalf("unexpected fixture result: keys=%d configs=%d includes=%d identities=%d truncated=%v error=%v",
					len(result.Keys), len(result.Configurations), len(result.Includes.Edges), len(result.Identities), result.Truncated, err)
			}
			for _, binding := range result.Identities {
				if binding.Status != IdentityResolved {
					b.Fatal("fixture identity did not resolve")
				}
			}

			b.ReportAllocs()
			for b.Loop() {
				result, err := ScanWithOptions(ctx, registered, options)
				if err != nil || result.Truncated {
					b.Fatalf("incomplete scan: %v", err)
				}
			}
		})
	}
}

func writeBenchmarkFile(b *testing.B, path string, content []byte) {
	b.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		b.Fatal(err)
	}
}
