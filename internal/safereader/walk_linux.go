package safereader

import (
	"context"
	"math"
	"slices"

	"golang.org/x/sys/unix"
)

// Traversal bounds for recursive source walks. Zero WalkLimits fields select
// these defaults. They bound the listing and type-checking work of one walk;
// content reads stay charged against the caller's own budgets.
const (
	// DefaultWalkDepth caps discovered file paths at 16 components below the
	// source root, matching the Include resolution depth protocol.
	DefaultWalkDepth = 16
	// DefaultWalkDirectories caps the directories listed per walk, including
	// the root. Realistic SSH trees are shallow, so 64 listings bound the
	// descent work independently of the depth cap.
	DefaultWalkDirectories = 64
	// DefaultWalkEntries caps the directory entries inspected per walk. It is
	// four times the discovery candidate cap: entries beyond candidate capacity
	// only feed directory structure and limit flags, so inspecting at most 1024
	// entries bounds getdents and openat2 work per source with headroom for
	// realistic trees.
	DefaultWalkEntries = 1024
)

// Scan-wide traversal bounds shared by every source walk of one scan. They
// bound the combined listing and type-checking work independently of the
// per-source WalkLimits: four times the per-source directory and entry budgets.
const (
	// DefaultScanWalkDirectories caps the directories listed across all walks
	// of one scan, including every source root.
	DefaultScanWalkDirectories = 256
	// DefaultScanWalkEntries caps the directory entries inspected across all
	// walks of one scan, counting probe entries.
	DefaultScanWalkEntries = 4096
)

// WalkBudget accumulates the directory and entry work of every walk that
// shares it, typically one walk per registered source of a single scan. A nil
// *WalkBudget imposes no shared limits. Zero Max fields select the defaults on
// first use; negative fields are invalid. The counters never reset between
// walks, so a caller that caches a walk result and skips the walk does not
// re-charge the budget, while overlapping sources each pay for their own
// traversal. The probe entry that proves truncation counts against the shared
// entry budget like any inspected entry.
type WalkBudget struct {
	MaxDirectories int
	MaxEntries     int

	directories    int
	entries        int
	directoryLimit bool
	entryLimit     bool
}

// NewWalkBudget returns a scan-wide budget with the default limits.
func NewWalkBudget() *WalkBudget {
	return &WalkBudget{MaxDirectories: DefaultScanWalkDirectories, MaxEntries: DefaultScanWalkEntries}
}

// WalkLimits bounds a recursive walk. Negative fields and MaxEntries at
// math.MaxInt are invalid; zero fields select the defaults. MaxDepth above
// DefaultWalkDepth is capped to it.
type WalkLimits struct {
	MaxDepth       int
	MaxDirectories int
	MaxEntries     int
}

func (l WalkLimits) normalized() (WalkLimits, error) {
	if l.MaxDepth < 0 || l.MaxDirectories < 0 || l.MaxEntries < 0 || l.MaxEntries == math.MaxInt {
		return WalkLimits{}, &Error{Kind: InvalidArgument, Op: "validate walk limits"}
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = DefaultWalkDepth
	}
	if l.MaxDirectories == 0 {
		l.MaxDirectories = DefaultWalkDirectories
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = DefaultWalkEntries
	}
	l.MaxDepth = min(l.MaxDepth, DefaultWalkDepth)
	return l, nil
}

// WalkResult reports the non-directory entries a walk discovered, in
// deterministic pre-order (entries of each directory sorted by name), as
// source-root-relative paths, plus flags for the traversal bounds that stopped
// it early. EntryLimit and DirectoryLimit mean the per-source budget ran out;
// ScanEntryLimit and ScanDirectoryLimit mean the shared WalkBudget ran out.
// In every case the walk stopped before inspecting the rest of the tree, which
// may therefore be incomplete. When a single listing exceeds the remaining
// budget, the lexicographically smallest entries of the inspected window are
// kept.
type WalkResult struct {
	Files              []string
	DepthLimit         bool
	DirectoryLimit     bool
	EntryLimit         bool
	ScanDirectoryLimit bool
	ScanEntryLimit     bool
}

// Walk safely traverses a registered source and reports relative paths to its
// non-directory entries. A SingleFile source yields one empty relative path
// without charging the shared budget. Directory traversal never follows
// symbolic links, never crosses mount points, and stays within the per-source
// limits and the optional shared WalkBudget, so descriptors and memory remain
// bounded. Entries that cannot be opened or typed during the walk remain in
// the result: the read stage revalidates every path and reports the
// authoritative error. A directory listing failure returns the partially
// collected paths together with the error, mirroring Enumerate.
//
// Descent is anchored to the descriptors opened during this walk: a directory
// renamed elsewhere mid-walk is still traversed through its open descriptor,
// but every reported path is re-resolved from the registered source at read
// time, so a moved directory contributes candidates that reads reject rather
// than content from outside the source.
func Walk(ctx context.Context, source Source, limits WalkLimits, budget *WalkBudget) (SourceKind, WalkResult, error) {
	limits, err := limits.normalized()
	if err != nil {
		return 0, WalkResult{}, err
	}
	if budget != nil && (budget.MaxDirectories < 0 || budget.MaxEntries < 0) {
		return 0, WalkResult{}, &Error{Kind: InvalidArgument, Op: "validate walk budget"}
	}
	if budget != nil {
		if budget.MaxDirectories == 0 {
			budget.MaxDirectories = DefaultScanWalkDirectories
		}
		if budget.MaxEntries == 0 {
			budget.MaxEntries = DefaultScanWalkEntries
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, WalkResult{}, err
	}
	if err := validateSourcePath(source.Path); err != nil {
		return 0, WalkResult{}, err
	}
	fd, stat, err := openSource(source.Path)
	if err != nil {
		return 0, WalkResult{}, err
	}
	defer unix.Close(fd)

	var kind SourceKind
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		kind = SingleFile
	case unix.S_IFDIR:
		kind = Directory
	default:
		return 0, WalkResult{}, &Error{Kind: UnsupportedType, Op: "check source type"}
	}
	if source.Kind != 0 && source.Kind != kind {
		return 0, WalkResult{}, &Error{Kind: UnsupportedType, Op: "check registered source type"}
	}
	if kind == SingleFile {
		return kind, WalkResult{Files: []string{""}}, nil
	}

	w := walkState{ctx: ctx, limits: limits, budget: budget}
	err = w.walkDirectory(fd, &stat, 0, "")
	return kind, w.result, err
}

type walkState struct {
	ctx         context.Context
	limits      WalkLimits
	budget      *WalkBudget
	result      WalkResult
	directories int
	entries     int
}

// scanDirectoryFull reports whether the shared budget already ran out, either
// from an earlier charge or from an earlier walk that was stopped by it.
func (w *walkState) scanDirectoryFull() bool {
	return w.budget != nil && (w.budget.directoryLimit || w.budget.directories >= w.budget.MaxDirectories)
}

// scanEntryFull reports whether the shared entry budget already ran out. Once
// it has, walks charge nothing at all: no directory is listed and no probe is
// issued, so an exhausted budget never grows with extra registrations.
func (w *walkState) scanEntryFull() bool {
	return w.budget != nil && (w.budget.entryLimit || w.budget.entries >= w.budget.MaxEntries)
}

// walkDirectory lists one directory at the given depth and descends into its
// child directories. The fd stays open for the whole traversal of this
// directory; the stat must describe that same directory.
func (w *walkState) walkDirectory(fd int, stat *unix.Stat_t, depth int, prefix string) error {
	if w.result.EntryLimit || w.result.ScanEntryLimit {
		return nil
	}
	if w.scanEntryFull() {
		w.result.ScanEntryLimit = true
		return nil
	}
	if w.scanDirectoryFull() {
		w.result.ScanDirectoryLimit = true
		return nil
	}
	if w.directories >= w.limits.MaxDirectories {
		w.result.DirectoryLimit = true
		return nil
	}
	w.directories++
	if w.budget != nil {
		w.budget.directories++
		if w.budget.directories >= w.budget.MaxDirectories {
			w.budget.directoryLimit = true
		}
	}
	names, listErr := w.listNames(fd, stat)
	if listErr != nil {
		// Keep the partially listed entries as candidates; the read stage
		// reports the authoritative error for this directory.
		w.addFiles(prefix, names)
		return listErr
	}
	for _, name := range names {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		relative := name
		if prefix != "" {
			relative = prefix + "/" + name
		}
		entryFD, err := openPath(fd, name, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
		if err != nil {
			// Symbolic links, cross-device entries and entries removed after
			// listing stay candidates; the read stage revalidates and reports.
			w.result.Files = append(w.result.Files, relative)
			continue
		}
		var entryStat unix.Stat_t
		fstatErr := unix.Fstat(entryFD, &entryStat)
		if fstatErr == nil && entryStat.Mode&unix.S_IFMT == unix.S_IFDIR {
			if depth+1 >= w.limits.MaxDepth {
				w.result.DepthLimit = true
				unix.Close(entryFD)
				continue
			}
			err = w.walkDirectory(entryFD, &entryStat, depth+1, relative)
			unix.Close(entryFD)
			if err != nil {
				return err
			}
			continue
		}
		// Regular files and special entries alike become candidates: opening
		// their content is the read stage's job, and it rechecks the type.
		w.result.Files = append(w.result.Files, relative)
		unix.Close(entryFD)
	}
	return nil
}

// listNames inspects one directory within the per-source and shared entry
// budgets. It probes one entry beyond the binding budget so a directory that
// exactly fills the budget is not mistaken for a truncated one. Names come
// back sorted; when a listing exceeds the binding budget the walk keeps the
// lexicographically smallest entries of the inspected window and flags the
// truncation, because reading the whole directory would defeat the bounded
// memory guarantee. The probe entry counts against both budgets.
func (w *walkState) listNames(fd int, stat *unix.Stat_t) ([]string, error) {
	sourceRemaining := w.limits.MaxEntries - w.entries
	if sourceRemaining <= 0 {
		w.result.EntryLimit = true
		return nil, nil
	}
	remaining := sourceRemaining
	scanBinding := false
	if w.budget != nil {
		if w.scanEntryFull() {
			w.result.ScanEntryLimit = true
			return nil, nil
		}
		if scanRemaining := w.budget.MaxEntries - w.budget.entries; scanRemaining <= remaining {
			remaining = scanRemaining
			scanBinding = true
		}
	}
	names, err := directoryNames(fd, stat, remaining+1)
	slices.Sort(names)
	if err != nil {
		return names, err
	}
	if len(names) > remaining {
		if remaining == sourceRemaining {
			w.result.EntryLimit = true
			w.entries = w.limits.MaxEntries
		}
		if w.budget != nil {
			w.budget.entries += remaining + 1
			if scanBinding {
				w.budget.entryLimit = true
				w.result.ScanEntryLimit = true
			}
		}
		return names[:remaining], nil
	}
	w.entries += len(names)
	if w.budget != nil {
		w.budget.entries += len(names)
	}
	return names, nil
}

func (w *walkState) addFiles(prefix string, names []string) {
	for _, name := range names {
		relative := name
		if prefix != "" {
			relative = prefix + "/" + name
		}
		w.result.Files = append(w.result.Files, relative)
	}
}
