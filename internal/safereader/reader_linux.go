// Package safereader reads regular files from registered Linux sources.
package safereader

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const DefaultMaxBytes = 1 << 20

type SourceKind uint8

const (
	Directory SourceKind = iota + 1
	SingleFile
)

// Source is a trusted registration. Path must be absolute and contain no
// parent-directory components. Kind declares the scope independently of disk state.
type Source struct {
	Path string
	Kind SourceKind
}

type File struct {
	Content     []byte
	Size        int64
	Permissions os.FileMode
	ModTime     time.Time
}

type ErrorKind string

const (
	OutsideSource   ErrorKind = "outside_source"
	SymbolicLink    ErrorKind = "symbolic_link"
	UnsupportedType ErrorKind = "unsupported_type"
	TooLarge        ErrorKind = "too_large"
	NotFound        ErrorKind = "not_found"
	Permission      ErrorKind = "permission"
	Unsupported     ErrorKind = "unsupported"
	ReadFailure     ErrorKind = "read_failure"
	InvalidArgument ErrorKind = "invalid_argument"
)

// ErrChildDirectory marks a securely opened directory inside a directory source.
// The error category stays UnsupportedType for callers expecting a file.
var ErrChildDirectory = errors.New("target is a child directory")

// Error carries the operation, its category and an optional underlying error.
type Error struct {
	Kind ErrorKind
	Op   string
	Err  error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Op + ": " + string(e.Kind) + ": " + e.Err.Error()
	}
	return e.Op + ": " + string(e.Kind)
}

func (e *Error) Unwrap() error { return e.Err }

// Read reads relativePath under a registered Directory. For a SingleFile
// registration relativePath must be empty. Zero maxBytes selects DefaultMaxBytes.
func Read(source Source, relativePath string, maxBytes int64) (File, error) {
	file, _, err := ReadMeasured(source, relativePath, maxBytes)
	return file, err
}

// ReadMeasured also reports bytes consumed, including on a failed read.
func ReadMeasured(source Source, relativePath string, maxBytes int64) (File, int64, error) {
	var consumed int64
	file, err := read(source, relativePath, maxBytes, &consumed)
	return file, consumed, err
}

func read(source Source, relativePath string, maxBytes int64, consumed *int64) (File, error) {
	if err := validate(source, relativePath, maxBytes); err != nil {
		return File{}, err
	}
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}

	root, stat, err := openSource(source.Path)
	if err != nil {
		return File{}, err
	}
	defer unix.Close(root)

	target := root
	if source.Kind == Directory {
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
			return File{}, &Error{Kind: UnsupportedType, Op: "check source directory"}
		}
		target, err = openPath(root, relativePath, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
		if err != nil {
			return File{}, openError("open file within source with openat2", err)
		}
		defer unix.Close(target)
		if err := unix.Fstat(target, &stat); err != nil {
			return File{}, readError("stat target", err)
		}
	}

	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		problem := &Error{Kind: UnsupportedType, Op: "check regular file"}
		if source.Kind == Directory && stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			problem.Err = ErrChildDirectory
		}
		return File{}, problem
	}
	if stat.Size > maxBytes {
		return File{}, &Error{Kind: TooLarge, Op: "check file size"}
	}

	file, err := reopen(target, &stat)
	if err != nil {
		return File{}, err
	}
	defer file.Close()

	content, n, err := readLimited(file, maxBytes)
	*consumed = n
	if err != nil {
		return File{}, err
	}
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return File{}, readError("stat file after read", err)
	}
	if stat.Size > maxBytes {
		return File{}, &Error{Kind: TooLarge, Op: "check file size after read"}
	}
	return File{
		Content:     content,
		Size:        stat.Size,
		Permissions: os.FileMode(stat.Mode & 0o777),
		ModTime:     time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec),
	}, nil
}

func validate(source Source, relativePath string, maxBytes int64) error {
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return &Error{Kind: InvalidArgument, Op: "validate read limit"}
	}
	if err := validateSourcePath(source.Path); err != nil {
		return err
	}

	switch source.Kind {
	case SingleFile:
		if relativePath != "" {
			return &Error{Kind: OutsideSource, Op: "validate file source request"}
		}
	case Directory:
		if relativePath == "" || filepath.IsAbs(relativePath) || hasParentComponent(relativePath) {
			return &Error{Kind: OutsideSource, Op: "validate relative path"}
		}
		if strings.ContainsRune(relativePath, 0) {
			return &Error{Kind: InvalidArgument, Op: "validate relative path"}
		}
	default:
		return &Error{Kind: InvalidArgument, Op: "validate source kind"}
	}
	return nil
}

func validateSourcePath(path string) error {
	if !filepath.IsAbs(path) || hasParentComponent(path) || strings.ContainsRune(path, 0) {
		return &Error{Kind: InvalidArgument, Op: "validate registered source path"}
	}
	return nil
}

func hasParentComponent(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func openSource(path string) (int, unix.Stat_t, error) {
	var stat unix.Stat_t
	fd, err := openPath(unix.AT_FDCWD, path, 0)
	if err != nil {
		return -1, stat, openError("open source with openat2 (Linux 5.6+)", err)
	}
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return -1, stat, readError("stat source", err)
	}
	return fd, stat, nil
}

func openPath(dir int, path string, resolve uint64) (int, error) {
	return unix.Openat2(dir, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: resolve | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
}

// reopen follows only the kernel's descriptor link. The caller keeps pathFD
// alive for this entire operation, so its descriptor number cannot be reused.
func reopen(pathFD int, expected *unix.Stat_t) (*os.File, error) {
	procFD, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil, &Error{Kind: Unsupported, Op: "open required procfs descriptor directory", Err: err}
		}
		return nil, readError("open procfs descriptor directory", err)
	}
	defer unix.Close(procFD)

	var fs unix.Statfs_t
	if err := unix.Fstatfs(procFD, &fs); err != nil {
		return nil, readError("verify procfs", err)
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, &Error{Kind: Unsupported, Op: "verify required procfs"}
	}

	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK
	expectedType := expected.Mode & unix.S_IFMT
	switch expectedType {
	case unix.S_IFDIR:
		flags |= unix.O_DIRECTORY
	case unix.S_IFREG:
	default:
		return nil, &Error{Kind: UnsupportedType, Op: "check descriptor type"}
	}
	fd, err := unix.Openat(procFD, strconv.Itoa(pathFD), flags, 0)
	if err != nil {
		return nil, readError("reopen checked descriptor", err)
	}
	var actual unix.Stat_t
	if err := unix.Fstat(fd, &actual); err != nil {
		unix.Close(fd)
		return nil, readError("verify reopened descriptor", err)
	}
	if actual.Mode&unix.S_IFMT != expectedType || actual.Dev != expected.Dev || actual.Ino != expected.Ino {
		unix.Close(fd)
		return nil, &Error{Kind: ReadFailure, Op: "verify reopened file identity"}
	}
	return os.NewFile(uintptr(fd), "registered SSH file"), nil
}

func readLimited(reader io.Reader, maxBytes int64) ([]byte, int64, error) {
	limited := &io.LimitedReader{R: reader, N: maxBytes + 1}
	content, err := io.ReadAll(limited)
	consumed := maxBytes + 1 - limited.N
	if err != nil {
		return nil, consumed, readError("read file", err)
	}
	if int64(len(content)) > maxBytes {
		return nil, consumed, &Error{Kind: TooLarge, Op: "enforce read limit"}
	}
	return content, consumed, nil
}

func openError(op string, err error) error {
	switch {
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.E2BIG):
		return &Error{Kind: Unsupported, Op: op, Err: err}
	case errors.Is(err, unix.EXDEV):
		return &Error{Kind: OutsideSource, Op: op, Err: err}
	case errors.Is(err, unix.ELOOP):
		return &Error{Kind: SymbolicLink, Op: op, Err: err}
	default:
		return readError(op, err)
	}
}

func readError(op string, err error) error {
	kind := ReadFailure
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		kind = NotFound
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		kind = Permission
	}
	return &Error{Kind: kind, Op: op, Err: err}
}
