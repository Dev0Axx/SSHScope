package scanner

import (
	"context"

	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

// Candidates enumerates a registered source without opening any file contents.
// Directory sources are traversed recursively within the walk limits and the
// optional shared scan budget, in deterministic pre-order; file sources yield
// one empty relative path without charging the budget. The result reports the
// discovered entries and the traversal bounds reached.
func Candidates(ctx context.Context, source sources.Source, limits safereader.WalkLimits, budget *safereader.WalkBudget) (safereader.Source, safereader.WalkResult, error) {
	root := safereader.Source{Path: source.Path}
	switch source.Kind {
	case sources.Directory:
		root.Kind = safereader.Directory
	case sources.File:
		root.Kind = safereader.SingleFile
	case "": // Legacy registrations provide only a path.
	default:
		return root, safereader.WalkResult{}, &safereader.Error{Kind: safereader.InvalidArgument, Op: "validate registered source kind"}
	}
	kind, result, err := safereader.Walk(ctx, root, limits, budget)
	if kind != 0 {
		root.Kind = kind
	}
	return root, result, err
}
