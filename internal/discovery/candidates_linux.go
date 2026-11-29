package discovery

import (
	"errors"
	"path/filepath"

	"sshscope/internal/safereader"
	"sshscope/internal/scanner"
	"sshscope/internal/sources"
)

type route struct {
	origin   Origin
	source   safereader.Source
	relative string
}

type candidate struct {
	path   string
	routes []route
}

type listing struct {
	source safereader.Source
	names  []string
	err    error
}

func (s *scanState) scanCandidates(registered []sources.Source) error {
	var candidates []candidate
	index := make(map[string]int)
	listings := make(map[sources.Source]listing)
	seen := make(map[sources.Source]bool)
	fileLimit := false
	for _, registration := range registered {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if seen[registration] {
			continue
		}
		seen[registration] = true
		loc := Location{SourceID: registration.ID, Path: registration.Path}
		switch registration.Purpose {
		case "", sources.All, sources.Keys, sources.Configs:
		default:
			s.addDiagnostic(loc, "source", "invalid_purpose", 0, "Unknown SSH source purpose")
			continue
		}

		// Preserve failures for each registration while sharing identical
		// directory enumerations. Keep invalid paths unmodified for validation.
		listKey := sources.Source{Path: registration.Path, Kind: registration.Kind}
		list, ok := listings[listKey]
		if !ok {
			list.source, list.names, list.err = scanner.Candidates(registration, s.limits.MaxFiles+1)
			listings[listKey] = list
		}
		if registration.Kind == "" {
			s.registerScope(registration, list.source)
		}
		if list.err != nil {
			s.addFileError(loc, "source", list.err)
		}

		for _, name := range list.names {
			if err := s.ctx.Err(); err != nil {
				return err
			}
			path := filepath.Join(registration.Path, name)
			pos, known := index[path]
			if !known {
				if len(candidates) >= s.limits.MaxFiles {
					if !fileLimit {
						s.result.Truncated = true
						s.addDiagnostic(loc, "limit", "file_budget", 0, "Discovery file limit reached")
						fileLimit = true
					}
					continue
				}
				pos = len(candidates)
				index[path] = pos
				candidates = append(candidates, candidate{path: path})
			}
			c := &candidates[pos]
			c.routes = append(c.routes, route{
				origin: originOf(registration),
				source: list.source, relative: name,
			})
		}
	}

	for _, c := range candidates {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		for i, path := range c.routes {
			duplicateRoute := false
			for _, earlier := range c.routes[:i] {
				if earlier.source == path.source && earlier.relative == path.relative {
					duplicateRoute = true
					break
				}
			}
			if duplicateRoute {
				continue
			}
			loc := Location{SourceID: path.origin.SourceID, Path: c.path}
			if s.outOfBudget(loc) {
				return nil
			}
			file, err := s.read(loc, path.source, path.relative)
			if s.ctx.Err() != nil {
				clear(file.Content)
				return s.ctx.Err()
			}
			if err != nil {
				if !errors.Is(err, safereader.ErrChildDirectory) {
					s.addFileError(loc, "read", err)
				}
				continue
			}
			var origins []Origin
			for _, registeredPath := range c.routes {
				found := false
				for _, origin := range origins {
					if origin == registeredPath.origin {
						found = true
						break
					}
				}
				if !found {
					origins = append(origins, registeredPath.origin)
				}
			}
			s.process(loc, origins, file.Permissions, file.Content)
			clear(file.Content)
			break
		}
	}
	return nil
}
