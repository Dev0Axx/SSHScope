package safereader

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mkdirAll(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWalkSingleFileSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	writeTestFile(t, path, "Host x\n", 0o600)

	// A registered file never walks: it yields one empty relative path, with
	// and without a declared source kind.
	for _, kind := range []SourceKind{0, SingleFile} {
		gotKind, result, err := Walk(t.Context(), Source{Path: path, Kind: kind}, WalkLimits{}, nil)
		if err != nil || gotKind != SingleFile || !reflect.DeepEqual(result.Files, []string{""}) ||
			result.DepthLimit || result.DirectoryLimit || result.EntryLimit {
			t.Fatalf("file source kind %d: unexpected walk result: %+v, %v", kind, result, err)
		}
	}
}

func TestWalkNestedPreOrder(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a.txt"), "a", 0o600)
	// Create the branches out of alphabetical order: the walk must sort each
	// directory itself and descend in deterministic pre-order.
	mkdirAll(t, filepath.Join(dir, "z", "inner"))
	mkdirAll(t, filepath.Join(dir, "m", "inner"))
	mkdirAll(t, filepath.Join(dir, "empty"))
	mkdirAll(t, filepath.Join(dir, "sub", "deep"))
	writeTestFile(t, filepath.Join(dir, "z", "z.txt"), "z", 0o600)
	writeTestFile(t, filepath.Join(dir, "z", "inner", "z2.txt"), "z2", 0o600)
	writeTestFile(t, filepath.Join(dir, "m", "m.txt"), "m", 0o600)
	writeTestFile(t, filepath.Join(dir, "m", "inner", "m2.txt"), "m2", 0o600)
	writeTestFile(t, filepath.Join(dir, "sub", "deep", "c.txt"), "c", 0o600)

	// Empty directories contribute no candidates; the "empty" branch above
	// must not appear in the result.
	want := []string{"a.txt", "m/inner/m2.txt", "m/m.txt", "sub/deep/c.txt", "z/inner/z2.txt", "z/z.txt"}
	for _, kind := range []SourceKind{0, Directory} {
		gotKind, result, err := Walk(t.Context(), Source{Path: dir, Kind: kind}, WalkLimits{}, nil)
		if err != nil || gotKind != Directory || !reflect.DeepEqual(result.Files, want) ||
			result.DepthLimit || result.DirectoryLimit || result.EntryLimit {
			t.Fatalf("directory source kind %d: got %v, want %v (%+v, %v)", kind, result.Files, want, result, err)
		}
	}
}

func TestWalkDepthLimit(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "f1.txt"), "f1", 0o600)
	d1 := mkdirAll(t, filepath.Join(dir, "d1"))
	writeTestFile(t, filepath.Join(d1, "f2.txt"), "f2", 0o600)
	d2 := mkdirAll(t, filepath.Join(d1, "d2"))
	writeTestFile(t, filepath.Join(d2, "f3.txt"), "f3", 0o600)
	d3 := mkdirAll(t, filepath.Join(d2, "d3"))
	writeTestFile(t, filepath.Join(d3, "f4.txt"), "f4", 0o600)

	// MaxDepth 2 discovers files up to two components below the root. The
	// directory d2 at depth 2 stops the descent and raises the depth flag.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxDepth: 2}, nil)
	if err != nil || !result.DepthLimit || result.DirectoryLimit || result.EntryLimit ||
		!reflect.DeepEqual(result.Files, []string{"d1/f2.txt", "f1.txt"}) {
		t.Fatalf("unexpected depth-limited walk: %v, %+v", err, result)
	}
}

func TestWalkDepthCappedAtDefault(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "f0.txt"), "f0", 0o600)
	parent := dir
	for i := range DefaultWalkDepth {
		parent = mkdirAll(t, filepath.Join(parent, fmt.Sprintf("d%02d", i+1)))
	}
	// The file sits inside d16 at component depth 17: beyond the default cap.
	writeTestFile(t, filepath.Join(parent, "deep.txt"), "deep", 0o600)
	// A file at depth 16 inside d15 remains discoverable.
	writeTestFile(t, filepath.Join(filepath.Dir(parent), "f16.txt"), "f16", 0o600)

	// MaxDepth above the default is capped: the deep file must stay hidden.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxDepth: 100}, nil)
	deep := filepath.Join("d01", "d02", "d03", "d04", "d05", "d06", "d07", "d08",
		"d09", "d10", "d11", "d12", "d13", "d14", "d15", "f16.txt")
	if err != nil || !result.DepthLimit ||
		!reflect.DeepEqual(result.Files, []string{deep, "f0.txt"}) {
		t.Fatalf("default depth cap was not applied: %v, %+v", err, result)
	}
}

func TestWalkDirectoryBudget(t *testing.T) {
	dir := t.TempDir()
	d1 := mkdirAll(t, filepath.Join(dir, "d1"))
	writeTestFile(t, filepath.Join(d1, "f.txt"), "f", 0o600)
	d2 := mkdirAll(t, filepath.Join(dir, "d2"))
	writeTestFile(t, filepath.Join(d2, "g.txt"), "g", 0o600)

	// The root counts as one listed directory. With a budget of 2 the walk
	// lists the root and d1, then stops before d2.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxDirectories: 2}, nil)
	if err != nil || !result.DirectoryLimit || result.DepthLimit || result.EntryLimit ||
		!reflect.DeepEqual(result.Files, []string{"d1/f.txt"}) {
		t.Fatalf("unexpected directory budget result: %v, %+v", err, result)
	}

	// A budget of 1 lists only the root: no nested file is discovered.
	_, result, err = Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxDirectories: 1}, nil)
	if err != nil || !result.DirectoryLimit || len(result.Files) != 0 {
		t.Fatalf("root-only budget result: %v, %+v", err, result)
	}
}

func TestWalkEntryBudget(t *testing.T) {
	t.Run("truncated", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"a", "b", "c", "d"} {
			writeTestFile(t, filepath.Join(dir, name), name, 0o600)
		}
		// The probe inspects one entry beyond the budget, so the fourth entry
		// proves truncation without misreporting an exact fit.
		_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxEntries: 3}, nil)
		if err != nil || !result.EntryLimit || result.DepthLimit || result.DirectoryLimit ||
			!reflect.DeepEqual(result.Files, []string{"a", "b", "c"}) {
			t.Fatalf("unexpected entry budget result: %v, %+v", err, result)
		}
	})

	t.Run("exact fit", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"a", "b", "c", "d"} {
			writeTestFile(t, filepath.Join(dir, name), name, 0o600)
		}
		_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxEntries: 4}, nil)
		if err != nil || result.EntryLimit ||
			!reflect.DeepEqual(result.Files, []string{"a", "b", "c", "d"}) {
			t.Fatalf("exact budget fit reported truncation: %v, %+v", err, result)
		}
	})

	t.Run("across directories", func(t *testing.T) {
		dir := t.TempDir()
		d1 := mkdirAll(t, filepath.Join(dir, "dir1"))
		writeTestFile(t, filepath.Join(d1, "x"), "x", 0o600)
		writeTestFile(t, filepath.Join(d1, "y"), "y", 0o600)
		d2 := mkdirAll(t, filepath.Join(dir, "dir2"))
		writeTestFile(t, filepath.Join(d2, "z"), "z", 0o600)
		// Two entries are spent listing the root, two fill dir1; dir2 has no
		// budget left and its entry stays hidden.
		_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{MaxEntries: 4}, nil)
		if err != nil || !result.EntryLimit ||
			!reflect.DeepEqual(result.Files, []string{"dir1/x", "dir1/y"}) {
			t.Fatalf("cross-directory entry budget result: %v, %+v", err, result)
		}
	})
}

func TestWalkSymlinksNotFollowed(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "outside.txt"), "outside", 0o600)
	sub := mkdirAll(t, filepath.Join(dir, "sub"))
	writeTestFile(t, filepath.Join(sub, "inside.txt"), "inside", 0o600)
	writeTestFile(t, filepath.Join(dir, "real.txt"), "real", 0o600)
	link(t, outside, filepath.Join(dir, "link"))
	link(t, sub, filepath.Join(dir, "inner-link"))

	// Symbolic links remain candidates for the read stage to reject; the walk
	// never descends into them and never sees the external content.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	want := []string{"inner-link", "link", "real.txt", "sub/inside.txt"}
	if err != nil || !reflect.DeepEqual(result.Files, want) ||
		result.DepthLimit || result.DirectoryLimit || result.EntryLimit {
		t.Fatalf("unexpected symlink walk result: %v, %+v", err, result)
	}
}

func TestWalkCyclicSymlinks(t *testing.T) {
	dir := t.TempDir()
	loop := mkdirAll(t, filepath.Join(dir, "loop"))
	writeTestFile(t, filepath.Join(loop, "file.txt"), "file", 0o600)
	link(t, loop, filepath.Join(loop, "inner")) // points at the parent directory
	link(t, dir, filepath.Join(dir, "self"))    // points at the source root

	// Cycles terminate: every link fails the no-symlink resolution and stays a
	// candidate, so no directory is ever revisited.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	want := []string{"loop/file.txt", "loop/inner", "self"}
	if err != nil || !reflect.DeepEqual(result.Files, want) {
		t.Fatalf("unexpected cyclic symlink result: %v, %+v", err, result)
	}
}

func TestWalkSpecialEntriesStayCandidates(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "f.txt"), "f", 0o600)
	if err := unix.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A FIFO passes the O_PATH type check but is not a directory, so it joins
	// the candidate list; the walk never connects to it for reading.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	if err != nil || !reflect.DeepEqual(result.Files, []string{"f.txt", "pipe"}) {
		t.Fatalf("unexpected special entry result: %v, %+v", err, result)
	}
}

func TestWalkLockedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "afile.txt"), "a", 0o600)
	locked := mkdirAll(t, filepath.Join(dir, "locked"))
	writeTestFile(t, filepath.Join(locked, "secret.txt"), "secret", 0o600)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	// The O_PATH type check succeeds for the locked directory, but listing it
	// fails: the walk keeps the earlier candidates and reports the error.
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	requireKind(t, err, Permission)
	if !reflect.DeepEqual(result.Files, []string{"afile.txt"}) ||
		result.DepthLimit || result.DirectoryLimit || result.EntryLimit {
		t.Fatalf("unexpected partial result: %+v", result)
	}
}

// countingContext cancels once Err has been called more than limit times.
type countingContext struct {
	context.Context
	calls int
	limit int
}

func (c *countingContext) Err() error {
	c.calls++
	if c.calls > c.limit {
		return context.Canceled
	}
	return nil
}

func (c *countingContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *countingContext) Done() <-chan struct{}       { return nil }
func (c *countingContext) Value(any) any               { return nil }

func TestWalkCancellation(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		writeTestFile(t, filepath.Join(dir, name), name, 0o600)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	kind, result, err := Walk(ctx, Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	if !errors.Is(err, context.Canceled) || kind != 0 || result.Files != nil {
		t.Fatalf("canceled walk accessed a source: kind=%d, %+v, %v", kind, result, err)
	}

	// The walk polls the context per entry: the first two files survive, then
	// the cancellation stops the traversal.
	_, result, err = Walk(&countingContext{limit: 3}, Source{Path: dir, Kind: Directory}, WalkLimits{}, nil)
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(result.Files, []string{"a", "b"}) {
		t.Fatalf("mid-walk cancellation result: %+v, %v", result, err)
	}
}

func TestWalkInvalidLimits(t *testing.T) {
	dir := t.TempDir()
	tests := []WalkLimits{
		{MaxDepth: -1},
		{MaxDirectories: -1},
		{MaxEntries: -1},
		{MaxEntries: math.MaxInt},
	}
	for _, limits := range tests {
		_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, limits, nil)
		requireKind(t, err, InvalidArgument)
		if result.Files != nil || result.DepthLimit || result.DirectoryLimit || result.EntryLimit {
			t.Fatalf("invalid limits %+v produced a result: %+v", limits, result)
		}
	}
}

func TestWalkSourceValidation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config")
	writeTestFile(t, file, "Host x\n", 0o600)
	fifo := filepath.Join(dir, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		source Source
		kind   ErrorKind
	}{
		{"file registered as directory", Source{Path: file, Kind: Directory}, UnsupportedType},
		{"directory registered as file", Source{Path: dir, Kind: SingleFile}, UnsupportedType},
		{"fifo source", Source{Path: fifo}, UnsupportedType},
		{"relative source path", Source{Path: "relative/dir", Kind: Directory}, InvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, result, err := Walk(t.Context(), tt.source, WalkLimits{}, nil)
			requireKind(t, err, tt.kind)
			if result.Files != nil {
				t.Fatal("rejected source produced candidates")
			}
		})
	}
}

func TestWalkDoesNotLeakDescriptors(t *testing.T) {
	dir := t.TempDir()
	sub := mkdirAll(t, filepath.Join(dir, "sub", "deep"))
	writeTestFile(t, filepath.Join(dir, "a.txt"), "a", 0o600)
	writeTestFile(t, filepath.Join(sub, "b.txt"), "b", 0o600)
	link(t, dir, filepath.Join(dir, "self"))

	before := descriptorCount(t)
	for range 3 {
		if _, _, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if after := descriptorCount(t); after != before {
		t.Fatalf("walk leaked descriptors: %d before, %d after", before, after)
	}
}

// TestWalkMovedDirectoryRejectsAtReadTime pins the boundary guarantee for a
// directory renamed outside the registered root mid-walk. The walk anchors
// descent to open descriptors, so it may still report paths inside the moved
// directory, but every read re-resolves from the registered root and must
// reject those candidates instead of returning content from the new location.
func TestWalkMovedDirectoryRejectsAtReadTime(t *testing.T) {
	root := mkdirAll(t, filepath.Join(t.TempDir(), "root"))
	moved := mkdirAll(t, filepath.Join(t.TempDir(), "moved"))
	nested := mkdirAll(t, filepath.Join(root, "sub"))
	writeTestFile(t, filepath.Join(nested, "config"), "Host nested\n", 0o600)

	source := Source{Path: root, Kind: Directory}
	// Phase 1: the subdirectory is listed and descended into while it still
	// lives inside the root, so the walk legitimately discovers nested/config.
	if _, result, err := Walk(t.Context(), source, WalkLimits{}, nil); err != nil {
		t.Fatal(err)
	} else if !slices.Contains(result.Files, "sub/config") {
		t.Fatalf("expected nested candidate before the move, got %v", result.Files)
	}

	// Phase 2: rename the whole subtree outside the root after the listing was
	// cached. The renamed tree still contains the file; only re-resolution can
	// keep it out of the read result.
	if err := os.Rename(nested, filepath.Join(moved, "sub")); err != nil {
		t.Fatal(err)
	}

	_, err := Read(source, "sub/config", 64*1024)
	requireKind(t, err, NotFound)

	// A fresh walk of the root never sees the moved subtree again.
	_, result, err := Walk(t.Context(), source, WalkLimits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range result.Files {
		if name == "sub/config" {
			t.Fatalf("fresh walk discovered moved entry: %v", result.Files)
		}
	}

	// Sanity: the file really exists at the new location, so the read rejection
	// above comes from the registered-root boundary, not from a deletion.
	movedSource := Source{Path: moved, Kind: Directory}
	file, err := Read(movedSource, "sub/config", 64*1024)
	if err != nil {
		t.Fatalf("moved file unreadable at its new location: %v", err)
	} else if string(file.Content) != "Host nested\n" {
		t.Fatalf("unexpected moved content: %q", file.Content)
	}
}

// TestWalkSymlinkSubstitutionRejectsAtReadTime pins the boundary guarantee for
// the enumeration-to-read gap the recursive walk introduces. The walk reports
// candidates in one phase and the read stage re-resolves them in a later phase,
// so a regular file discovered by the walk can be replaced by a symbolic link
// before it is read. The read re-resolves from the registered root with
// no-symlink resolution, so it must reject the substituted candidate instead of
// returning content from outside the source. This is the deterministic
// counterpart to the concurrent TestConcurrentSymlinkReplacement.
func TestWalkSymlinkSubstitutionRejectsAtReadTime(t *testing.T) {
	root := mkdirAll(t, filepath.Join(t.TempDir(), "root"))
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "secret"), "outside-secret", 0o600)
	writeTestFile(t, filepath.Join(root, "target"), "inside", 0o600)

	source := Source{Path: root, Kind: Directory}
	// Phase 1: the walk discovers target as a regular candidate.
	if _, result, err := Walk(t.Context(), source, WalkLimits{}, nil); err != nil {
		t.Fatal(err)
	} else if !slices.Contains(result.Files, "target") {
		t.Fatalf("expected target candidate before substitution, got %v", result.Files)
	}

	// Phase 2: substitute the discovered file with a symlink pointing outside
	// the source after enumeration. Only read-stage re-resolution can stop it.
	if err := os.Remove(filepath.Join(root, "target")); err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(outside, "secret"), filepath.Join(root, "target"))

	// The read stage must reject the substituted candidate, never the target.
	_, err := Read(source, "target", 64*1024)
	requireKind(t, err, SymbolicLink)

	// Sanity: the outside file is readable from its own registered source, so
	// the rejection above comes from the source boundary, not a missing file.
	outsideSource := Source{Path: outside, Kind: Directory}
	file, err := Read(outsideSource, "secret", 64*1024)
	if err != nil {
		t.Fatalf("outside file unreadable at its own source: %v", err)
	} else if string(file.Content) != "outside-secret" {
		t.Fatalf("unexpected outside content: %q", file.Content)
	}
}

// TestWalkBudgetSharedAcrossSources pins that counters accumulate across walks
// and never reset between them, that probe entries count, and that cached or
// file sources do not re-charge or bypass the budget.
func TestWalkBudgetSharedAcrossSources(t *testing.T) {
	dir := t.TempDir()
	// Two disjoint directory trees, each filling one listing exactly.
	first := mkdirAll(t, filepath.Join(dir, "first"))
	second := mkdirAll(t, filepath.Join(dir, "second"))
	for i := range 5 {
		writeTestFile(t, filepath.Join(first, fmt.Sprintf("a%d", i)), "Host a\n", 0o600)
		writeTestFile(t, filepath.Join(second, fmt.Sprintf("b%d", i)), "Host b\n", 0o600)
	}

	budget := &WalkBudget{MaxDirectories: 4, MaxEntries: 8}
	limits := WalkLimits{MaxEntries: 5}

	// First walk spends 1 directory and 5 entries of the shared budget.
	_, firstResult, err := Walk(t.Context(), Source{Path: first, Kind: Directory}, limits, budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstResult.Files) != 5 || firstResult.ScanDirectoryLimit || firstResult.ScanEntryLimit {
		t.Fatalf("unexpected first walk result: %+v", firstResult)
	}
	if budget.directories != 1 || budget.entries != 5 {
		t.Fatalf("unexpected budget counters after first walk: %+v", budget)
	}

	// A file source never walks, so it must not touch the budget.
	if _, _, err := Walk(t.Context(), Source{Path: filepath.Join(first, "a0"), Kind: SingleFile}, WalkLimits{}, budget); err != nil {
		t.Fatal(err)
	}
	if budget.directories != 1 || budget.entries != 5 {
		t.Fatalf("file walk charged the budget: %+v", budget)
	}

	// Second walk: per-source budget is full, but the shared budget now binds.
	// The probe entry counts too, so the listing reads 4 names (3 kept + 1
	// probe) and exhausts the shared entry budget.
	_, secondResult, err := Walk(t.Context(), Source{Path: second, Kind: Directory}, limits, budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(secondResult.Files) != 3 {
		t.Fatalf("expected 3 files within the shared budget, got %v", secondResult.Files)
	}
	if !secondResult.ScanEntryLimit || secondResult.EntryLimit {
		t.Fatalf("expected shared entry limit only: %+v", secondResult)
	}
	// The probe entry counts too: 5 charged by the first walk plus 4 by the
	// truncated second listing.
	if budget.entries != 9 || !budget.entryLimit {
		t.Fatalf("unexpected budget counters after second walk: %+v", budget)
	}

	// Third walk: the shared budget is already exhausted, so nothing is
	// inspected at all.
	_, thirdResult, err := Walk(t.Context(), Source{Path: second, Kind: Directory}, WalkLimits{}, budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(thirdResult.Files) != 0 || !thirdResult.ScanEntryLimit {
		t.Fatalf("expected skipped walk within exhausted budget: %+v", thirdResult)
	}
	if budget.entries != 9 || budget.directories != 2 {
		t.Fatalf("skipped walk changed the budget: %+v", budget)
	}
}

// TestWalkBudgetDirectoryLimit pins that the shared directory cap stops
// descent independently of the per-source limits.
func TestWalkBudgetDirectoryLimit(t *testing.T) {
	dir := t.TempDir()
	inner := mkdirAll(t, filepath.Join(dir, "inner"))
	writeTestFile(t, filepath.Join(inner, "deep"), "Host deep\n", 0o600)
	writeTestFile(t, filepath.Join(dir, "top"), "Host top\n", 0o600)

	budget := &WalkBudget{MaxDirectories: 1, MaxEntries: 100}
	_, result, err := Walk(t.Context(), Source{Path: dir, Kind: Directory}, WalkLimits{}, budget)
	if err != nil {
		t.Fatal(err)
	}
	if !result.ScanDirectoryLimit || result.DirectoryLimit {
		t.Fatalf("expected scan directory limit only: %+v", result)
	}
	// The root listing happened; the child directory was not descended into.
	if !slices.Contains(result.Files, "top") || slices.Contains(result.Files, filepath.Join("inner", "deep")) {
		t.Fatalf("unexpected files: %v", result.Files)
	}
	// The root listing was charged; reaching the cap flags the budget as
	// exhausted so later walks skip work entirely.
	if budget.directories != 1 || !budget.directoryLimit {
		t.Fatalf("unexpected directory counters: %+v", budget)
	}
}
