package configparser

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParserLimits(t *testing.T) {
	t.Run("physical lines", func(t *testing.T) {
		got := Parse([]byte(strings.Repeat("\n", MaxLines+10)))
		if got.LinesRead != MaxLines || len(got.Blocks[0].Lines) != MaxLines || got.Limit == nil || got.Limit.Code != LineLimit ||
			got.Limit.Line != MaxLines+1 {
			t.Fatal("physical line limit was not enforced")
		}
	})
	t.Run("line length with CRLF", func(t *testing.T) {
		content := strings.Repeat(" ", MaxLineBytes) + "\r\n" +
			strings.Repeat(" ", MaxLineBytes+1) + "\nHost skipped\n"
		got := Parse([]byte(content))
		if got.LinesRead != 2 || len(got.Blocks[0].Lines) != 1 || got.Limit == nil || got.Limit.Code != LineTooLong {
			t.Fatal("line width limit did not preserve the bounded prefix")
		}
	})
	t.Run("diagnostics", func(t *testing.T) {
		got := Parse([]byte(strings.Repeat("Port\n", MaxDiagnostics+100) + "Host retained\n"))
		if len(got.Diagnostics) != MaxDiagnostics || !got.DiagnosticsLimited || len(got.Blocks) != 2 {
			t.Fatal("diagnostic cap discarded the valid tail")
		}
	})
	t.Run("arguments", func(t *testing.T) {
		got := Parse([]byte(strings.Repeat("Include a b c d\n", MaxLines)))
		if got.ArgumentsRead > MaxArguments || got.Limit == nil || got.Limit.Code != ArgumentLimit {
			t.Fatal("argument storage exceeded its budget")
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := ParseBounded(ctx, []byte("Host a\n"), MaxLines, MaxDiagnostics, MaxArguments)
		if !errors.Is(err, context.Canceled) || got.LinesRead != 0 {
			t.Fatal("parser processed canceled input")
		}
	})
}

func TestHashInOpenSSHArguments(t *testing.T) {
	got := Parse([]byte("Include conf#one \"conf#two and more\" # ignored\nIdentityFile key#name # ignored\n"))
	lines := got.Blocks[0].Lines
	if strings.Join(lines[0].Directive.Args, "|") != "conf#one|conf#two and more" ||
		strings.Join(lines[1].Directive.Args, "|") != "key#name" {
		t.Fatal("hash handling differs from OpenSSH token boundaries")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("Host example\n Include foo#bar # comment\n"))
	f.Add([]byte("Match exec \"true\"\nIdentityFile a\r\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16<<10 {
			t.Skip()
		}
		got, err := ParseBounded(context.Background(), input, 64, 8, 128)
		if err != nil || got.LinesRead > 64 || got.ArgumentsRead > 128 || len(got.Diagnostics) > 8 {
			t.Fatal("parser exceeded bounded fuzz limits")
		}
	})
}
