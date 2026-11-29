package discovery

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"sshscope/internal/classifier"
	"sshscope/internal/configparser"
	"sshscope/internal/includeresolver"
	"sshscope/internal/keyparser"
	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

type IdentityStatus string

const (
	IdentityResolved      IdentityStatus = "resolved"
	IdentityNotDiscovered IdentityStatus = "not_discovered"
	IdentityOutsideSource IdentityStatus = "outside_source"
	IdentityUnresolved    IdentityStatus = "unresolved"
	IdentityDisabled      IdentityStatus = "disabled"
)

type IdentityKey struct {
	Location
	Type        classifier.FileType
	Fingerprint string
	Status      keyparser.Status
}

type IdentityBinding struct {
	Location
	Line               int
	IncludeOccurrences []int // Include edge IDs. Zero denotes a root configuration.
	Condition          includeresolver.Condition
	Argument           string
	Path               string
	Status             IdentityStatus
	Keys               []IdentityKey
}

func (s *scanState) registerScope(registration sources.Source, scope safereader.Source) {
	if scope.Kind == 0 || !includeresolver.UsableScope(scope) {
		return
	}
	switch registration.Purpose {
	case "", sources.All, sources.Configs:
		if len(s.includeOrigins[scope]) == 0 {
			s.includeScopes = append(s.includeScopes, scope)
		}
		origin := originOf(registration)
		if !slices.Contains(s.includeOrigins[scope], origin) {
			s.includeOrigins[scope] = append(s.includeOrigins[scope], origin)
		}
	case sources.Keys:
	default:
		return
	}
	if !s.seenScopes[scope] {
		s.scopes = append(s.scopes, scope)
		s.seenScopes[scope] = true
	}
}

func (s *scanState) resolveReferences(ctx context.Context, home string, limits includeresolver.Limits) error {
	var roots []includeresolver.Document
	documents := make(map[string]includeresolver.Document)
	for _, config := range s.result.Configurations {
		if err := ctx.Err(); err != nil {
			return err
		}
		doc := includeDocument(ctx, config)
		roots = append(roots, doc)
		documents[doc.Path] = doc
	}
	failed := make(map[string]error)
	load := func(target includeresolver.Target) (includeresolver.Document, error) {
		if doc, ok := documents[target.Path]; ok {
			config := &s.result.Configurations[s.configIndex[target.Path]]
			config.Origins = s.addIncludeOrigins(target, config.Origins)
			return doc, nil
		}
		if err := failed[target.Path]; err != nil {
			return includeresolver.Document{}, err
		}
		doc, err := s.loadInclude(ctx, target)
		if err != nil {
			failed[target.Path] = err
			return doc, err
		}
		documents[target.Path] = doc
		return doc, nil
	}

	graph, err := includeresolver.Resolve(ctx, roots, s.includeScopes, home, limits, load)
	s.result.Includes = graph
	for _, edge := range graph.Edges {
		if edge.Status != "resolved" {
			config := s.result.Configurations[s.configIndex[edge.From]]
			s.addDiagnostic(config.Location, "include", edge.Status, edge.Line, "Include could not be resolved")
		}
	}
	if graph.LimitHit {
		s.result.Truncated = true
		s.addDiagnostic(Location{}, "limit", "include_budget", 0, "Include resolution limit reached")
	}
	s.bindIdentities(ctx, home, graph.Visits)
	if err != nil {
		return err
	}
	return ctx.Err()
}

func (s *scanState) loadInclude(ctx context.Context, target includeresolver.Target) (includeresolver.Document, error) {
	location := Location{SourceID: s.includeOrigins[target.Source][0].SourceID, Path: target.Path}
	if s.outOfBudget(location) {
		return includeresolver.Document{}, includeresolver.ResolutionError("scan_budget")
	}
	file, err := s.read(location, target.Source, target.Relative)
	if err != nil {
		return includeresolver.Document{}, err
	}
	defer clear(file.Content)
	if err := ctx.Err(); err != nil {
		return includeresolver.Document{}, err
	}
	kind := classifier.Classify(filepath.Base(target.Path), file.Content).Type
	if kind != classifier.SSHConfig && kind != classifier.Unknown {
		return includeresolver.Document{}, includeresolver.ResolutionError("not_config")
	}
	s.addConfiguration(location, s.addIncludeOrigins(target, nil), file.Content)
	pos, ok := s.configIndex[target.Path]
	if !ok {
		return includeresolver.Document{}, includeresolver.ResolutionError("resource_budget")
	}
	return includeDocument(ctx, s.result.Configurations[pos]), ctx.Err()
}

func originOf(registration sources.Source) Origin {
	return Origin{SourceID: registration.ID, SourcePath: registration.Path, Purpose: registration.Purpose}
}

func (s *scanState) addIncludeOrigins(target includeresolver.Target, origins []Origin) []Origin {
	appendScope := func(scope safereader.Source) {
		for _, origin := range s.includeOrigins[scope] {
			if !slices.Contains(origins, origin) {
				origins = append(origins, origin)
			}
		}
	}
	appendScope(target.Source)
	for _, scope := range s.includeScopes {
		if _, ok := includeresolver.Find([]safereader.Source{scope}, target.Path); ok {
			appendScope(scope)
		}
	}
	return origins
}

func includeDocument(ctx context.Context, config Configuration) includeresolver.Document {
	doc := includeresolver.Document{Path: filepath.Clean(config.Path)}
	for _, block := range config.Blocks {
		for _, directive := range block.Directives {
			if ctx.Err() != nil {
				return doc
			}
			if directive.Name == "include" {
				doc.Includes = append(doc.Includes, includeresolver.Directive{
					Line: directive.Line, Args: directive.Args, Condition: conditionOf(block),
				})
			}
		}
	}
	return doc
}

func conditionOf(block ConfigBlock) includeresolver.Condition {
	args := block.Patterns
	if block.Kind == configparser.Match {
		args = block.MatchArgs
	}
	return includeresolver.Condition{Kind: block.Kind, Line: block.HeaderLine, Args: args}
}

func (s *scanState) bindIdentities(ctx context.Context, home string, visits []includeresolver.Visit) {
	byPath := make(map[string][]IdentityKey)
	for _, group := range s.result.Keys {
		for _, file := range group.Files {
			path := filepath.Clean(file.Path)
			byPath[path] = append(byPath[path], IdentityKey{
				Location: file.Location, Type: file.Metadata.Type,
				Fingerprint: file.Metadata.Fingerprint, Status: file.Metadata.Status,
			})
		}
	}
	occurrences := make(map[string][]int)
	var paths []string
	for _, visit := range visits {
		if _, seen := occurrences[visit.Path]; !seen {
			paths = append(paths, visit.Path)
		}
		occurrences[visit.Path] = append(occurrences[visit.Path], visit.EdgeID)
	}
	for _, path := range paths {
		if ctx.Err() != nil {
			return
		}
		config := s.result.Configurations[s.configIndex[path]]
		for _, block := range config.Blocks {
			for _, directive := range block.Directives {
				if ctx.Err() != nil {
					return
				}
				if directive.Name != "identityfile" {
					continue
				}
				binding := IdentityBinding{
					Location: config.Location, Line: directive.Line, IncludeOccurrences: occurrences[path], Condition: conditionOf(block),
					Status: IdentityUnresolved,
				}
				if len(directive.Args) == 1 {
					binding.Argument = directive.Args[0]
					binding.resolve(home, s.scopes, byPath)
				}
				if binding.Status == IdentityUnresolved {
					s.addDiagnostic(config.Location, "identity", "unresolved", directive.Line, "IdentityFile path requires additional context or is unsupported")
				}
				s.result.Identities = append(s.result.Identities, binding)
			}
		}
	}
}

func (b *IdentityBinding) resolve(home string, scopes []safereader.Source, keys map[string][]IdentityKey) {
	if strings.EqualFold(b.Argument, "none") {
		b.Status = IdentityDisabled
		return
	}
	path, ok := includeresolver.ExpandPath(b.Argument, home, false)
	if !ok {
		return
	}
	b.Path = path
	if b.Keys = keys[path]; len(b.Keys) != 0 {
		b.Status = IdentityResolved
	} else if _, inside := includeresolver.Find(scopes, path); inside {
		b.Status = IdentityNotDiscovered
	} else {
		b.Status = IdentityOutsideSource
	}
}
