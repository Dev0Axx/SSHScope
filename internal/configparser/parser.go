// Package configparser parses a single OpenSSH client configuration as data.
package configparser

import (
	"bytes"
	"context"
	"strings"
)

const (
	MaxLines       = 10_000
	MaxLineBytes   = 16 << 10
	MaxDiagnostics = 256
	MaxArguments   = 25_000
)

type BlockKind string

const (
	Global BlockKind = "global"
	Host   BlockKind = "host"
	Match  BlockKind = "match"
)

type LineKind string

const (
	BlankLine     LineKind = "blank"
	CommentLine   LineKind = "comment"
	DirectiveLine LineKind = "directive"
	InvalidLine   LineKind = "invalid"
)

type DiagnosticCode string

const (
	InvalidKeyword    DiagnosticCode = "invalid_keyword"
	MissingValue      DiagnosticCode = "missing_value"
	ExtraEquals       DiagnosticCode = "extra_equals"
	UnterminatedQuote DiagnosticCode = "unterminated_quote"
	NullByte          DiagnosticCode = "null_byte"
	LineLimit         DiagnosticCode = "config_line_budget"
	LineTooLong       DiagnosticCode = "config_line_too_long"
	ArgumentLimit     DiagnosticCode = "config_argument_budget"
)

type Diagnostic struct {
	Line    int
	Code    DiagnosticCode
	Message string
}

type Directive struct {
	Keyword string   // Original spelling.
	Name    string   // Lowercase for comparisons.
	Args    []string // Lexical arguments, with quoting removed and no expansions.
}

type Line struct {
	Number    int
	Kind      LineKind
	Raw       string // Original bytes except the line ending.
	Ending    string // LF, CRLF, or empty for an unterminated last line.
	Directive *Directive
}

type Block struct {
	Kind  BlockKind
	Lines []Line // The first line of a Host or Match block is its header.
}

type Config struct {
	Blocks             []Block
	Diagnostics        []Diagnostic
	LinesRead          int
	ArgumentsRead      int
	Limit              *Diagnostic
	DiagnosticsLimited bool
}

// Parse preserves physical lines in order and recovers from errors at the next
// line. Each Host or Match header begins a block, even if its arguments are
// malformed. Global lines precede the first such header.
func Parse(content []byte) Config {
	config, _ := ParseBounded(context.Background(), content, MaxLines, MaxDiagnostics, MaxArguments)
	return config
}

// ParseBounded retains at most the supplied number of lines and diagnostics.
// A zero budget permits no records. A line longer than MaxLineBytes stops parsing
// so later directives cannot inherit an incorrect Host or Match context.
func ParseBounded(ctx context.Context, content []byte, lineBudget, diagnosticBudget, argumentBudget int) (Config, error) {
	var config Config
	lineBudget = min(lineBudget, MaxLines)
	diagnosticBudget = min(diagnosticBudget, MaxDiagnostics)
	argumentBudget = min(argumentBudget, MaxArguments)
	for len(content) > 0 {
		if err := ctx.Err(); err != nil {
			return config, err
		}
		number := config.LinesRead + 1
		if config.LinesRead >= lineBudget {
			config.Limit = &Diagnostic{number, LineLimit, "Configuration line budget reached"}
			break
		}
		end := bytes.IndexByte(content[:min(len(content), MaxLineBytes+2)], '\n')
		raw, ending := content, ""
		if end >= 0 {
			raw, content, ending = content[:end], content[end+1:], "\n"
			if len(raw) > 0 && raw[len(raw)-1] == '\r' {
				raw, ending = raw[:len(raw)-1], "\r\n"
			}
		} else {
			content = nil
		}
		config.LinesRead++
		if len(raw) > MaxLineBytes {
			config.Limit = &Diagnostic{number, LineTooLong, "Configuration line exceeds 16 KiB"}
			break
		}
		line := Line{Number: number, Raw: string(raw), Ending: ending}

		code := parseLine(&line, argumentBudget-config.ArgumentsRead)
		if code == ArgumentLimit {
			config.Limit = &Diagnostic{number, ArgumentLimit, "Configuration argument budget reached"}
			break
		}
		if line.Directive != nil {
			config.ArgumentsRead += len(line.Directive.Args)
		}
		if code != "" {
			if len(config.Diagnostics) < diagnosticBudget {
				config.Diagnostics = append(config.Diagnostics, Diagnostic{number, code, diagnosticMessage(code)})
			} else {
				config.DiagnosticsLimited = true
			}
		}

		switch {
		case line.Directive != nil && line.Directive.Name == "host":
			config.Blocks = append(config.Blocks, Block{Kind: Host})
		case line.Directive != nil && line.Directive.Name == "match":
			config.Blocks = append(config.Blocks, Block{Kind: Match})
		case len(config.Blocks) == 0:
			config.Blocks = append(config.Blocks, Block{Kind: Global})
		}
		block := &config.Blocks[len(config.Blocks)-1]
		block.Lines = append(block.Lines, line)
	}
	return config, ctx.Err()
}

func parseLine(line *Line, remainingArgs int) DiagnosticCode {
	text := trimLeadingSpace(line.Raw)
	switch {
	case text == "":
		line.Kind = BlankLine
		return ""
	case text[0] == '#':
		line.Kind = CommentLine
		return ""
	}

	line.Kind = InvalidLine
	end := strings.IndexAny(text, " \t=#")
	if end == -1 {
		end = len(text)
	}
	keyword := text[:end]
	if keyword == "" || strings.ContainsAny(keyword, "\"'\\\x00\r") {
		return InvalidKeyword
	}

	line.Directive = &Directive{Keyword: keyword, Name: strings.ToLower(keyword)}
	if strings.ContainsRune(text, 0) {
		return NullByte
	}

	value := trimLeadingSpace(text[end:])
	if after, ok := strings.CutPrefix(value, "="); ok {
		value = trimLeadingSpace(after)
		if strings.HasPrefix(value, "=") {
			return ExtraEquals
		}
	}

	args, code := splitArgs(value, remainingArgs)
	if code != "" {
		return code
	}
	if len(args) == 0 {
		return MissingValue
	}
	line.Directive.Args = args
	line.Kind = DirectiveLine
	return ""
}

func diagnosticMessage(code DiagnosticCode) string {
	switch code {
	case InvalidKeyword:
		return "Invalid directive name"
	case MissingValue:
		return "Expected a directive argument"
	case ExtraEquals:
		return "Expected a single equals separator"
	case UnterminatedQuote:
		return "Unterminated quoted argument"
	case NullByte:
		return "Unexpected NUL byte"
	default:
		return "Invalid configuration syntax"
	}
}
