package safereader

import (
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// Enumerate safely obtains up to limit immediate entry names. A zero source
// kind infers the kind from the opened object for older registrations.
func Enumerate(source Source, limit int) (SourceKind, []string, error) {
	if limit <= 0 {
		return 0, nil, &Error{Kind: InvalidArgument, Op: "validate enumeration limit"}
	}
	if err := validateSourcePath(source.Path); err != nil {
		return 0, nil, err
	}
	fd, stat, err := openSource(source.Path)
	if err != nil {
		return 0, nil, err
	}
	defer unix.Close(fd)

	var kind SourceKind
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		kind = SingleFile
	case unix.S_IFDIR:
		kind = Directory
	default:
		return 0, nil, &Error{Kind: UnsupportedType, Op: "check source type"}
	}
	if source.Kind != 0 && source.Kind != kind {
		return 0, nil, &Error{Kind: UnsupportedType, Op: "check registered source type"}
	}
	if kind == SingleFile {
		return kind, []string{""}, nil
	}

	names, err := directoryNames(fd, &stat, limit)
	return kind, names, err
}

// EnumerateAt lists a directory within a registered directory source.
func EnumerateAt(source Source, relative string, limit int) ([]string, error) {
	if source.Kind != Directory || limit <= 0 {
		return nil, &Error{Kind: InvalidArgument, Op: "validate directory enumeration"}
	}
	if relative == "." {
		_, names, err := Enumerate(source, limit)
		return names, err
	}
	if err := validate(source, relative, 0); err != nil {
		return nil, err
	}
	root, stat, err := openSource(source.Path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, &Error{Kind: UnsupportedType, Op: "check source directory"}
	}
	fd, err := openPath(root, relative, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return nil, openError("open directory within source with openat2", err)
	}
	defer unix.Close(fd)
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, readError("stat directory", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, &Error{Kind: UnsupportedType, Op: "check directory type"}
	}
	return directoryNames(fd, &stat, limit)
}

func directoryNames(fd int, stat *unix.Stat_t, limit int) ([]string, error) {
	dir, err := reopen(fd, stat)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return names, readError("enumerate source directory", err)
	}
	return names, nil
}
