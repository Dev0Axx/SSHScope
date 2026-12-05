package discovery

import (
	"errors"
	"path/filepath"

	"sshscope/internal/safereader"
	"sshscope/internal/scanner"
	"sshscope/internal/sources"
)

// walkLimits bounds each recursive source traversal. The safereader defaults
// bound the listing and type-checking work per source; candidate reads stay
// charged against the MaxFiles and MaxBytes budgets. The scan-wide budget
// accumulates across sources and is never reset between them; cached listings
// skip the walk and therefore never re-charge it.
var walkLimits = safereader.WalkLimits{}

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
	result safereader.WalkResult
	err    error
}

func (s *scanState) scanCandidates(registered []sources.Source) error {
	var candidates []candidate
	index := make(map[string]int)
	listings := make(map[sources.Source]listing)
	seen := make(map[sources.Source]bool)
	walkBudget := safereader.NewWalkBudget()
	fileLimit := false
	depthReported, directoryReported, entryReported := false, false, false
	scanDirectoryReported, scanEntryReported := false, false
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
			list.source, list.result, list.err = scanner.Candidates(s.ctx, registration, walkLimits, walkBudget)
			listings[listKey] = list
		}
		if registration.Kind == "" {
			s.registerScope(registration, list.source)
		}
		if list.err != nil {
			if err := s.ctx.Err(); err != nil {
				return err
			}
			s.addFileError(loc, "source", list.err)
		}
		s.reportWalkLimit(loc, list.result.DepthLimit, &depthReported,
			"depth_limit", "Source directory depth limit reached")
		s.reportWalkLimit(loc, list.result.DirectoryLimit, &directoryReported,
			"directory_budget", "Source directory budget reached")
		s.reportWalkLimit(loc, list.result.EntryLimit, &entryReported,
			"entry_budget", "Source entry budget reached")
		s.reportWalkLimit(loc, list.result.ScanDirectoryLimit, &scanDirectoryReported,
			"scan_directory_budget", "Scan directory budget reached")
		s.reportWalkLimit(loc, list.result.ScanEntryLimit, &scanEntryReported,
			"scan_entry_budget", "Scan entry budget reached")

		for _, name := range list.result.Files {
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

// reportWalkLimit records a traversal bound reached during a source walk. Each
// bound is reported once per scan, mirroring the file budget marker.
func (s *scanState) reportWalkLimit(location Location, hit bool, reported *bool, code, message string) {
	if !hit || *reported {
		return
	}
	*reported = true
	s.result.Truncated = true
	s.addDiagnostic(location, "limit", code, 0, message)
}
