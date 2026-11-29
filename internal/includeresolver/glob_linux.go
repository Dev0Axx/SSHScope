package includeresolver

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"sshscope/internal/safereader"
)

type failure struct {
	path string
	code string
}

func (w *walker) expand(pattern string) ([]Target, []failure) {
	if !hasGlob(pattern) {
		if !w.charge(1) {
			return nil, []failure{{pattern, "candidate_limit"}}
		}
		if target, ok := Find(w.scopes, pattern); ok {
			return []Target{target}, nil
		}
		return nil, []failure{{pattern, "outside_source"}}
	}

	parts := components(pattern)
	for _, part := range parts {
		if _, err := filepath.Match(part, ""); err != nil {
			return nil, []failure{{pattern, "invalid_glob"}}
		}
	}
	matches := make(map[string]struct{})
	visited := make(map[string]bool)
	var failures []failure
	inScope := false
	for _, scope := range w.scopes {
		if w.ctx.Err() != nil {
			return nil, nil
		}
		root := filepath.Clean(scope.Path)
		prefix := components(root)
		if len(prefix) > len(parts) || !matchesPrefix(parts, prefix) {
			continue
		}
		if scope.Kind == safereader.SingleFile && len(prefix) == len(parts) {
			inScope = true
			if _, seen := matches[root]; !seen && !w.charge(1) {
				return nil, []failure{{pattern, "candidate_limit"}}
			}
			matches[root] = struct{}{}
		}
		if scope.Kind == safereader.Directory && len(prefix) < len(parts) {
			inScope = true
			if !w.walkGlob(scope, ".", parts[len(prefix):], matches, visited, &failures) {
				return nil, []failure{{pattern, "candidate_limit"}}
			}
		}
	}

	var paths []string
	for path := range matches {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	targets := make([]Target, 0, len(paths))
	for _, path := range paths {
		if target, ok := Find(w.scopes, path); ok {
			targets = append(targets, target)
		}
	}
	if !inScope {
		failures = append(failures, failure{pattern, "outside_source"})
	} else if len(targets) == 0 && len(failures) == 0 {
		failures = append(failures, failure{pattern, "no_match"})
	}
	return targets, failures
}

func (w *walker) walkGlob(scope safereader.Source, relative string, parts []string, matches map[string]struct{}, visited map[string]bool, failures *[]failure) bool {
	if w.ctx.Err() != nil {
		return true
	}
	if len(parts) == 0 {
		matches[filepath.Join(scope.Path, relative)] = struct{}{}
		return true
	}
	if len(parts) > 1 && !hasGlob(parts[0]) {
		return w.walkGlob(scope, filepath.Join(relative, parts[0]), parts[1:], matches, visited, failures)
	}

	directory := filepath.Join(scope.Path, relative)
	if visited[directory] {
		return true
	}
	if !w.charge(1) {
		return false
	}
	names, err := safereader.EnumerateAt(scope, relative, w.limits.MaxCandidates-w.checked+1)
	if !w.charge(len(names)) {
		return false
	}
	if err != nil {
		var safe *safereader.Error
		if !errors.As(err, &safe) || (safe.Kind != safereader.NotFound && safe.Kind != safereader.UnsupportedType) {
			*failures = append(*failures, failure{filepath.Join(scope.Path, relative), ErrorCode(err)})
		}
		return true
	}
	visited[directory] = true
	slices.Sort(names)
	for _, name := range names {
		if matchComponent(parts[0], name) && !w.walkGlob(scope, filepath.Join(relative, name), parts[1:], matches, visited, failures) {
			return false
		}
	}
	return true
}

func (w *walker) charge(count int) bool {
	if count > w.limits.MaxCandidates-w.checked {
		w.checked = w.limits.MaxCandidates
		w.graph.LimitHit = true
		return false
	}
	w.checked += count
	return true
}

func hasGlob(part string) bool {
	return strings.ContainsAny(part, "*?[\\")
}

func components(path string) []string {
	if path == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

func matchesPrefix(pattern, prefix []string) bool {
	for i, part := range prefix {
		if !matchComponent(pattern[i], part) {
			return false
		}
	}
	return true
}

func matchComponent(pattern, name string) bool {
	if strings.HasPrefix(name, ".") && !strings.HasPrefix(pattern, ".") && !strings.HasPrefix(pattern, `\.`) {
		return false
	}
	matched, _ := filepath.Match(pattern, name)
	return matched
}
