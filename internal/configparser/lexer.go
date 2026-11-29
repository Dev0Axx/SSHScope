package configparser

import "strings"

func trimLeadingSpace(text string) string {
	return strings.TrimLeft(text, " \t")
}

func splitArgs(text string, limit int) ([]string, DiagnosticCode) {
	var args []string
	for text = trimLeadingSpace(text); text != "" && text[0] != '#'; text = trimLeadingSpace(text) {
		if len(args) >= limit {
			return nil, ArgumentLimit
		}
		arg, rest, ok := readArg(text)
		if !ok {
			return nil, UnterminatedQuote
		}
		args = append(args, arg)
		text = rest
	}
	return args, ""
}

func readArg(text string) (string, string, bool) {
	var value strings.Builder
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && i+1 < len(text) && escapable(text[i+1], quote):
			i++
			value.WriteByte(text[i])
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote == 0 && (c == ' ' || c == '\t'):
			return value.String(), text[i:], true
		default:
			value.WriteByte(c)
		}
	}
	return value.String(), "", quote == 0
}

func escapable(c, quote byte) bool {
	return c == '\\' || c == '\'' || c == '"' || (quote == 0 && c == ' ')
}
