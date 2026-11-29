// Package includeresolver builds a static OpenSSH Include graph on Linux.
package includeresolver

import (
	"context"
	"errors"
	"math"

	"sshscope/internal/configparser"
	"sshscope/internal/safereader"
)

type Limits struct {
	MaxDepth      int
	MaxIncludes   int
	MaxCandidates int
}

func (l Limits) Valid() bool {
	return l.MaxDepth >= 0 && l.MaxIncludes >= 0 && l.MaxCandidates >= 0 && l.MaxCandidates < math.MaxInt
}

type Condition struct {
	Kind configparser.BlockKind
	Line int
	Args []string
}

type Directive struct {
	Line      int
	Args      []string
	Condition Condition
}

type Document struct {
	Path     string
	Includes []Directive
}

type Edge struct {
	ParentID      int // One-based index of the Include that reached From, or zero for a root.
	From          string
	To            string
	Line          int
	ArgumentIndex int // One-based argument position.
	Condition     Condition
	Status        string
}

type Visit struct {
	Path   string
	EdgeID int // Zero for an independently discovered root.
}

type Graph struct {
	Edges    []Edge
	Visits   []Visit
	LimitHit bool
}

// Loader reads a target through the caller's shared scan budget and may reuse a
// document already obtained through safereader in this scan.
type Loader func(Target) (Document, error)

type ResolutionError string

func (e ResolutionError) Error() string { return string(e) }

type walker struct {
	ctx     context.Context
	home    string
	scopes  []safereader.Source
	limits  Limits
	load    Loader
	graph   Graph
	active  map[string]bool
	checked int
}

func Resolve(ctx context.Context, roots []Document, scopes []safereader.Source, home string, limits Limits, load Loader) (Graph, error) {
	if !limits.Valid() {
		return Graph{}, errors.New("invalid Include limits")
	}
	if limits.MaxDepth == 0 {
		limits.MaxDepth = 16
	}
	if limits.MaxIncludes == 0 {
		limits.MaxIncludes = 256
	}
	if limits.MaxCandidates == 0 {
		limits.MaxCandidates = 1024
	}
	limits.MaxDepth = min(limits.MaxDepth, 16)
	limits.MaxIncludes = min(limits.MaxIncludes, 256)
	limits.MaxCandidates = min(limits.MaxCandidates, 1024)
	w := walker{ctx: ctx, home: home, scopes: scopes, limits: limits, load: load, active: make(map[string]bool)}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return w.graph, err
		}
		w.visit(root, 0, 0)
	}
	return w.graph, ctx.Err()
}

func (w *walker) visit(doc Document, parentID, depth int) {
	if w.ctx.Err() != nil {
		return
	}
	w.graph.Visits = append(w.graph.Visits, Visit{Path: doc.Path, EdgeID: parentID})
	w.active[doc.Path] = true
	defer delete(w.active, doc.Path)

	for _, directive := range doc.Includes {
		for i, argument := range directive.Args {
			if w.ctx.Err() != nil || !w.room() {
				return
			}
			edge := Edge{ParentID: parentID, From: doc.Path, Line: directive.Line, ArgumentIndex: i + 1, Condition: directive.Condition}
			if depth >= w.limits.MaxDepth {
				w.graph.LimitHit = true
				w.add(edge, "depth_limit")
				continue
			}

			path, ok := ExpandPath(argument, w.home, true)
			if !ok {
				w.add(edge, "unresolved")
				continue
			}
			targets, failures := w.expand(path)
			for _, failure := range failures {
				if w.ctx.Err() != nil || !w.room() {
					return
				}
				failed := edge
				failed.To = failure.path
				w.add(failed, failure.code)
			}
			for _, target := range targets {
				if w.ctx.Err() != nil || !w.room() {
					return
				}
				edge.To = target.Path
				if w.active[target.Path] {
					w.add(edge, "cycle")
					continue
				}
				child, err := w.load(target)
				if err != nil {
					w.add(edge, ErrorCode(err))
					continue
				}
				id := w.add(edge, "resolved")
				w.visit(child, id, depth+1)
			}
		}
	}
}

func (w *walker) room() bool {
	if len(w.graph.Edges) >= w.limits.MaxIncludes {
		w.graph.LimitHit = true
		return false
	}
	return true
}

func (w *walker) add(edge Edge, status string) int {
	edge.Status = status
	w.graph.Edges = append(w.graph.Edges, edge)
	return len(w.graph.Edges)
}

func ErrorCode(err error) string {
	var resolution ResolutionError
	if errors.As(err, &resolution) {
		return string(resolution)
	}
	var safe *safereader.Error
	if errors.As(err, &safe) {
		return string(safe.Kind)
	}
	return "read_failure"
}
