// Package discovery inventories SSH resources in registered Linux sources.
package discovery

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"

	"sshscope/internal/classifier"
	"sshscope/internal/configparser"
	"sshscope/internal/includeresolver"
	"sshscope/internal/keyparser"
	"sshscope/internal/safereader"
	"sshscope/internal/sources"
)

const (
	DefaultMaxFiles  = 256
	DefaultMaxBytes  = 8 << 20
	MaxSources       = sources.MaxSources
	MaxScanLines     = 25_000
	MaxScanArguments = 50_000
	MaxResources     = 256
)

type Limits struct {
	MaxFiles int   // Candidate attempts, including rejected entries.
	MaxBytes int64 // Total content bytes read, including discarded bytes.
}

type Options struct {
	Limits        Limits
	HomeDir       string // Defaults to the current user's home.
	IncludeLimits includeresolver.Limits
}

type Location struct {
	SourceID string
	Path     string
}

type Origin struct {
	SourceID   string
	SourcePath string
	Purpose    sources.Purpose
}

type KeyFile struct {
	Location
	Origins     []Origin
	Permissions os.FileMode
	Metadata    keyparser.Metadata
	// FingerprintVerified indicates that the parser could verify the key
	// material used for grouping. A locked key may have only a claimed match.
	FingerprintVerified bool
}

type KeyGroup struct {
	Fingerprint string
	Files       []KeyFile
}

type Diagnostic struct {
	Location
	Stage   string
	Code    string
	Line    int
	Message string
}

type Result struct {
	Keys           []KeyGroup
	Certificates   []KeyGroup
	Configurations []Configuration       `json:"-"`
	Includes       includeresolver.Graph `json:"-"`
	Identities     []IdentityBinding     `json:"-"`
	Diagnostics    []Diagnostic
	FilesAttempted int
	BytesRead      int64
	Truncated      bool
}

type scanState struct {
	ctx                context.Context
	linesRead          int
	argumentsRead      int
	resources          int
	diagnosticsLimited bool
	result             Result
	keys               map[string]int
	certificates       map[string]int
	limits             Limits
	configIndex        map[string]int
	scopes             []safereader.Source
	seenScopes         map[safereader.Source]bool
	includeScopes      []safereader.Source
	includeOrigins     map[safereader.Source][]Origin
}

// Scan processes registered sources in order. File and source failures become
// diagnostics. Cancellation returns the partial result and the context error.
func Scan(ctx context.Context, registered []sources.Source, limits Limits) (Result, error) {
	return ScanWithOptions(ctx, registered, Options{Limits: limits})
}

// ScanWithOptions allows callers to set the home directory and Include bounds.
func ScanWithOptions(ctx context.Context, registered []sources.Source, options Options) (Result, error) {
	limits := options.Limits
	if !options.IncludeLimits.Valid() {
		return Result{}, errors.New("invalid Include limits")
	}
	if limits.MaxFiles < 0 || limits.MaxFiles == math.MaxInt || limits.MaxBytes < 0 {
		return Result{}, errors.New("invalid discovery limits")
	}
	if limits.MaxFiles == 0 {
		limits.MaxFiles = DefaultMaxFiles
	}
	limits.MaxFiles = min(limits.MaxFiles, DefaultMaxFiles)
	if limits.MaxBytes == 0 {
		limits.MaxBytes = DefaultMaxBytes
	}
	state := scanState{
		ctx: ctx, limits: limits, keys: make(map[string]int), certificates: make(map[string]int),
		configIndex: make(map[string]int), seenScopes: make(map[safereader.Source]bool),
		includeOrigins: make(map[safereader.Source][]Origin),
	}
	if len(registered) > MaxSources {
		registered = registered[:MaxSources]
		state.result.Truncated = true
		state.addDiagnostic(Location{}, "limit", "source_budget", 0, "Discovery source limit reached")
	}

	for _, source := range registered {
		if err := ctx.Err(); err != nil {
			return state.result, err
		}
		switch source.Kind {
		case sources.Directory:
			state.registerScope(source, safereader.Source{Path: source.Path, Kind: safereader.Directory})
		case sources.File:
			state.registerScope(source, safereader.Source{Path: source.Path, Kind: safereader.SingleFile})
		}
	}
	if err := state.scanCandidates(registered); err != nil {
		return state.result, err
	}
	if err := ctx.Err(); err != nil {
		return state.result, err
	}
	home := options.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	err := state.resolveReferences(ctx, home, options.IncludeLimits)
	return state.result, err
}

// read must be called after outOfBudget. It charges even an unsuccessful read.
func (s *scanState) read(location Location, source safereader.Source, relative string) (safereader.File, error) {
	// Reserve the safe reader's one-byte growth probe within the shared budget.
	remaining := s.limits.MaxBytes - s.result.BytesRead - 1
	limit := min(int64(safereader.DefaultMaxBytes), remaining)
	s.result.FilesAttempted++
	file, consumed, err := safereader.ReadMeasured(source, relative, limit)
	s.result.BytesRead += consumed
	var readErr *safereader.Error
	if limit == remaining && errors.As(err, &readErr) && readErr.Kind == safereader.TooLarge {
		s.result.Truncated = true
		s.addDiagnostic(location, "limit", "byte_budget", 0, "File exceeds remaining discovery byte budget")
	}
	return file, err
}

func (s *scanState) outOfBudget(location Location) bool {
	switch {
	case s.result.FilesAttempted >= s.limits.MaxFiles:
		s.addDiagnostic(location, "limit", "file_budget", 0, "Discovery file limit reached")
	case s.limits.MaxBytes-s.result.BytesRead <= 1:
		s.addDiagnostic(location, "limit", "byte_budget", 0, "Discovery byte limit reached")
	default:
		return false
	}
	s.result.Truncated = true
	return true
}

func (s *scanState) process(location Location, origins []Origin, permissions os.FileMode, content []byte) {
	kind := classifier.Classify(filepath.Base(location.Path), content)
	for i, origin := range origins {
		accepted := false
		switch kind.Type {
		case classifier.PrivateKey, classifier.PublicKey, classifier.Certificate:
			accepted = origin.Purpose != sources.Configs
		case classifier.SSHConfig:
			accepted = origin.Purpose != sources.Keys
		case classifier.Unknown:
			accepted = origin.Purpose == sources.Configs
		}
		if accepted {
			origins[i], origins[0] = origins[0], origins[i]
			location.SourceID = origins[0].SourceID
			if kind.Type == classifier.PrivateKey || kind.Type == classifier.PublicKey || kind.Type == classifier.Certificate {
				if s.allowResource(location) {
					s.addKey(location, origins, permissions, keyparser.Parse(content))
				}
			} else {
				s.addConfiguration(location, origins, content)
			}
			return
		}
	}
}

func (s *scanState) allowResource(location Location) bool {
	if s.resources < MaxResources {
		s.resources++
		return true
	}
	s.result.Truncated = true
	s.addDiagnostic(location, "limit", "resource_budget", 0, "Discovery result limit reached")
	return false
}

func (s *scanState) addKey(location Location, origins []Origin, permissions os.FileMode, metadata keyparser.Metadata) {
	switch metadata.Status {
	case keyparser.Invalid, keyparser.Unsupported:
		s.addDiagnostic(location, "key", string(metadata.Status), 0, "Key metadata is unavailable")
	}
	file := KeyFile{Location: location, Origins: origins, Permissions: permissions, Metadata: metadata, FingerprintVerified: metadata.Status == keyparser.Valid}
	if metadata.Type == classifier.Certificate {
		appendKey(&s.result.Certificates, s.certificates, metadata.CertificateFingerprint, file)
		return
	}
	appendKey(&s.result.Keys, s.keys, metadata.Fingerprint, file)
}

func appendKey(groups *[]KeyGroup, index map[string]int, fingerprint string, file KeyFile) {
	if pos, ok := index[fingerprint]; ok && fingerprint != "" {
		(*groups)[pos].Files = append((*groups)[pos].Files, file)
		return
	}
	if fingerprint != "" {
		index[fingerprint] = len(*groups)
	}
	*groups = append(*groups, KeyGroup{Fingerprint: fingerprint, Files: []KeyFile{file}})
}

func (s *scanState) addFileError(location Location, stage string, err error) {
	var typed *safereader.Error
	if errors.As(err, &typed) {
		s.addDiagnostic(location, stage, string(typed.Kind), 0, typed.Error())
		return
	}
	s.addDiagnostic(location, stage, "read_failure", 0, "Could not access SSH source or file")
}

func (s *scanState) addDiagnostic(location Location, stage, code string, line int, message string) {
	messageRecord := Diagnostic{Location: location, Stage: stage, Code: code, Line: line, Message: message}
	if len(s.result.Diagnostics) < configparser.MaxDiagnostics && !s.diagnosticsLimited {
		s.result.Diagnostics = append(s.result.Diagnostics, messageRecord)
		return
	}
	s.limitDiagnostics()
	if stage != "limit" {
		return
	}
	// Keep a distinct limit indication even when ordinary diagnostics filled
	// the cap. Replace at most one ordinary message per distinct limit.
	replace := -1
	for i, record := range s.result.Diagnostics {
		if record.Stage != "limit" {
			replace = i
		} else if record.Code == code {
			return
		}
	}
	if replace >= 0 {
		s.result.Diagnostics[replace] = messageRecord
	}
}

// Preserve an explicit overflow marker within the diagnostic budget.
func (s *scanState) limitDiagnostics() {
	if s.diagnosticsLimited {
		return
	}
	s.diagnosticsLimited = true
	s.result.Truncated = true
	marker := Diagnostic{Stage: "limit", Code: "diagnostic_budget", Message: "Discovery diagnostic limit reached"}
	if len(s.result.Diagnostics) == configparser.MaxDiagnostics {
		s.result.Diagnostics[len(s.result.Diagnostics)-1] = marker
	} else {
		s.result.Diagnostics = append(s.result.Diagnostics, marker)
	}
}
