package configparser

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   []Block
	}{
		{name: "empty"},
		{
			name:   "blank and comment lines",
			source: "\r\n \t# original comment\r\n\t \n",
			want: []Block{{Kind: Global, Lines: []Line{
				{Number: 1, Kind: BlankLine, Ending: "\r\n"},
				{Number: 2, Kind: CommentLine, Raw: " \t# original comment", Ending: "\r\n"},
				{Number: 3, Kind: BlankLine, Raw: "\t ", Ending: "\n"},
			}}},
		},
		{
			name: "global and host blocks in source order",
			source: "User GlobalUser\r\n" +
				"Include \"conf dir/*.conf\" ~/conf/%h\r\n" +
				"hOsT alpha beta *.test !disabled.test 192.0.2.?\n" +
				"  IdentityFile first\n" +
				"  IdentityFile second\n" +
				"  LocalForward 9000 localhost:90\n" +
				"  LocalForward 9001 localhost:91\n" +
				"  Include ${CONFIG_DIR}/*.conf\n" +
				"\n" +
				"Host fallback\n" +
				"  ProxyJump gateway",
			want: []Block{
				{Kind: Global, Lines: []Line{
					directiveLine(1, "User GlobalUser", "\r\n", "User", "user", "GlobalUser"),
					directiveLine(2, "Include \"conf dir/*.conf\" ~/conf/%h", "\r\n", "Include", "include", "conf dir/*.conf", "~/conf/%h"),
				}},
				{Kind: Host, Lines: []Line{
					directiveLine(3, "hOsT alpha beta *.test !disabled.test 192.0.2.?", "\n", "hOsT", "host", "alpha", "beta", "*.test", "!disabled.test", "192.0.2.?"),
					directiveLine(4, "  IdentityFile first", "\n", "IdentityFile", "identityfile", "first"),
					directiveLine(5, "  IdentityFile second", "\n", "IdentityFile", "identityfile", "second"),
					directiveLine(6, "  LocalForward 9000 localhost:90", "\n", "LocalForward", "localforward", "9000", "localhost:90"),
					directiveLine(7, "  LocalForward 9001 localhost:91", "\n", "LocalForward", "localforward", "9001", "localhost:91"),
					directiveLine(8, "  Include ${CONFIG_DIR}/*.conf", "\n", "Include", "include", "${CONFIG_DIR}/*.conf"),
					{Number: 9, Kind: BlankLine, Ending: "\n"},
				}},
				{Kind: Host, Lines: []Line{
					directiveLine(10, "Host fallback", "\n", "Host", "host", "fallback"),
					directiveLine(11, "  ProxyJump gateway", "", "ProxyJump", "proxyjump", "gateway"),
				}},
			},
		},
		{
			name: "match and command text",
			source: "Match exec \"check-example --host %h\" !host blocked\n" +
				"  ProxyCommand proxy-example %h %p\n" +
				"  LocalCommand local-example \"# literal\"\n" +
				"  RemoteCommand remote-example --option=value\n" +
				"Match all\n" +
				"  Include match.conf\n" +
				"Host fallback",
			want: []Block{
				{Kind: Match, Lines: []Line{
					directiveLine(1, "Match exec \"check-example --host %h\" !host blocked", "\n", "Match", "match", "exec", "check-example --host %h", "!host", "blocked"),
					directiveLine(2, "  ProxyCommand proxy-example %h %p", "\n", "ProxyCommand", "proxycommand", "proxy-example", "%h", "%p"),
					directiveLine(3, "  LocalCommand local-example \"# literal\"", "\n", "LocalCommand", "localcommand", "local-example", "# literal"),
					directiveLine(4, "  RemoteCommand remote-example --option=value", "\n", "RemoteCommand", "remotecommand", "remote-example", "--option=value"),
				}},
				{Kind: Match, Lines: []Line{
					directiveLine(5, "Match all", "\n", "Match", "match", "all"),
					directiveLine(6, "  Include match.conf", "\n", "Include", "include", "match.conf"),
				}},
				{Kind: Host, Lines: []Line{
					directiveLine(7, "Host fallback", "", "Host", "host", "fallback"),
				}},
			},
		},
		{
			name: "separators quotes and unknown directives",
			source: "\tPort=22\n" +
				"User \t =\t Alice \t # inline\n" +
				"FutureOption\t\"a b#c\" '\"x\"' bare\\ word \"\" key=value\n" +
				`IdentityFile "dir\\name\"quote" # comment` + "\n" +
				"HostName Sample# comment",
			want: []Block{{Kind: Global, Lines: []Line{
				directiveLine(1, "\tPort=22", "\n", "Port", "port", "22"),
				directiveLine(2, "User \t =\t Alice \t # inline", "\n", "User", "user", "Alice"),
				directiveLine(3, "FutureOption\t\"a b#c\" '\"x\"' bare\\ word \"\" key=value", "\n", "FutureOption", "futureoption", "a b#c", "\"x\"", "bare word", "", "key=value"),
				directiveLine(4, `IdentityFile "dir\\name\"quote" # comment`, "\n", "IdentityFile", "identityfile", `dir\name"quote`),
				directiveLine(5, "HostName Sample# comment", "", "HostName", "hostname", "Sample#", "comment"),
			}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := []byte(tt.source)
			got := Parse(input)
			clear(input) // Results own an independent copy of the original text.
			if len(got.Diagnostics) > 0 {
				t.Fatalf("unexpected diagnostics: %+v", got.Diagnostics)
			}
			if !reflect.DeepEqual(got.Blocks, tt.want) {
				t.Fatalf("got blocks: %+v\nwant: %+v", got.Blocks, tt.want)
			}
			assertSource(t, got, tt.source)
		})
	}
}

func TestParseDiagnosticsAndRecovery(t *testing.T) {
	tests := []struct {
		name string
		line string
		code DiagnosticCode
		kind BlockKind
	}{
		{"missing keyword", "=synthetic-secret", InvalidKeyword, Host},
		{"quoted keyword", "\"synthetic-secret\" value", InvalidKeyword, Host},
		{"missing value", "Port # synthetic-secret", MissingValue, Host},
		{"extra equals", "User = = synthetic-secret", ExtraEquals, Host},
		{"unterminated quote", "RemoteCommand \"synthetic-secret", UnterminatedQuote, Host},
		{"null byte", "User synthetic-secret\x00", NullByte, Host},
		{"empty Match header", "Match # synthetic-secret", MissingValue, Match},
		{"damaged Host header", "HOST \"synthetic-secret", UnterminatedQuote, Host},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := "Host before\n" + tt.line + "\r\n  User after"
			got := Parse([]byte(input))
			if len(got.Diagnostics) != 1 {
				t.Fatalf("got %d diagnostics, want 1", len(got.Diagnostics))
			}
			diagnostic := got.Diagnostics[0]
			if diagnostic.Line != 2 || diagnostic.Code != tt.code || diagnostic.Message == "" ||
				strings.Contains(diagnostic.Message, "synthetic-secret") {
				t.Fatal("diagnostic has an incorrect position, code, or message")
			}
			last := got.Blocks[len(got.Blocks)-1]
			if last.Kind != tt.kind || len(last.Lines) < 2 ||
				last.Lines[len(last.Lines)-2].Kind != InvalidLine ||
				!reflect.DeepEqual(last.Lines[len(last.Lines)-1], directiveLine(3, "  User after", "", "User", "user", "after")) {
				t.Fatal("parser did not recover at the next line")
			}
			wantBlocks := 1
			if strings.HasPrefix(tt.line, "Match ") || strings.HasPrefix(tt.line, "HOST ") {
				wantBlocks = 2
			}
			if len(got.Blocks) != wantBlocks {
				t.Fatalf("got %d blocks, want %d", len(got.Blocks), wantBlocks)
			}
			assertSource(t, got, input)
		})
	}
}

func directiveLine(number int, raw, ending, keyword, name string, args ...string) Line {
	return Line{
		Number: number, Kind: DirectiveLine, Raw: raw, Ending: ending,
		Directive: &Directive{Keyword: keyword, Name: name, Args: args},
	}
}

func assertSource(t *testing.T, config Config, want string) {
	t.Helper()
	var source strings.Builder
	for _, block := range config.Blocks {
		for _, line := range block.Lines {
			source.WriteString(line.Raw)
			source.WriteString(line.Ending)
		}
	}
	if source.String() != want {
		t.Fatal("parsed lines do not preserve the original source")
	}
}
