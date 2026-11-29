package scanner

import (
	"slices"

	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

// Candidates enumerates a registered source without opening any file contents.
func Candidates(source sources.Source, limit int) (safereader.Source, []string, error) {
	root := safereader.Source{Path: source.Path}
	switch source.Kind {
	case sources.Directory:
		root.Kind = safereader.Directory
	case sources.File:
		root.Kind = safereader.SingleFile
	case "": // Legacy registrations provide only a path.
	default:
		return root, nil, &safereader.Error{Kind: safereader.InvalidArgument, Op: "validate registered source kind"}
	}
	kind, names, err := safereader.Enumerate(root, limit)
	if kind != 0 {
		root.Kind = kind
	}
	slices.Sort(names)
	return root, names, err
}
