package includeresolver

import (
	"path/filepath"
	"strings"

	"sshscope/internal/safereader"
)

// Target is a lexical match within a registration. All I/O must still pass
// through safereader, which enforces scope for the actual filesystem objects.
type Target struct {
	Path     string
	Source   safereader.Source
	Relative string
}

func Find(scopes []safereader.Source, path string) (Target, bool) {
	var best Target
	for _, source := range scopes {
		root := filepath.Clean(source.Path)
		switch source.Kind {
		case safereader.SingleFile:
			if root == path {
				return Target{Path: path, Source: source}, true
			}
		case safereader.Directory:
			relative, err := filepath.Rel(root, path)
			if err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, "../") &&
				(best.Source.Path == "" || len(root) > len(filepath.Clean(best.Source.Path))) {
				best = Target{Path: path, Source: source, Relative: relative}
			}
		}
	}
	return best, best.Source.Path != ""
}

// ExpandPath expands only the current user's home. For Include, a relative
// argument is interpreted under home/.ssh. IdentityFile has no such base.
func ExpandPath(argument, home string, include bool) (string, bool) {
	if argument == "" || len(argument) >= 4096 || strings.ContainsAny(argument, "\x00$%") ||
		strings.HasSuffix(argument, "/") || filepath.Base(argument) == "." || hasParent(argument) {
		return "", false
	}
	if filepath.IsAbs(argument) {
		return filepath.Clean(argument), true
	}
	if !filepath.IsAbs(home) || len(home)+len(argument) >= 4090 || hasParent(home) || strings.ContainsRune(home, 0) {
		return "", false
	}
	if include {
		home = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(home)
	}
	if suffix, ok := strings.CutPrefix(argument, "~/"); ok {
		return filepath.Join(home, suffix), true
	}
	if include && !strings.HasPrefix(argument, "~") {
		return filepath.Join(home, ".ssh", argument), true
	}
	return "", false
}

func hasParent(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// UsableScope validates the lexical portion before scope matching. The reader
// checks the filesystem portion when accessing the registration.
func UsableScope(source safereader.Source) bool {
	return filepath.IsAbs(source.Path) && !hasParent(source.Path) && !strings.ContainsRune(source.Path, 0)
}
