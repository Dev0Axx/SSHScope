package discovery

import (
	"path/filepath"
	"strings"

	"sshscope/internal/configparser"
)

type Configuration struct {
	Location
	Origins []Origin
	Blocks  []ConfigBlock
}

type ConfigBlock struct {
	Kind       configparser.BlockKind
	HeaderLine int
	MatchArgs  []string
	Patterns   []string
	Aliases    []string
	Directives []Declaration
}

type Declaration struct {
	Line    int
	Name    string
	Args    []string
	Invalid bool
}

func (s *scanState) addConfiguration(location Location, origins []Origin, content []byte) {
	path := filepath.Clean(location.Path)
	if _, exists := s.configIndex[path]; exists {
		return
	}
	if !s.allowResource(location) {
		return
	}
	s.configIndex[path] = len(s.result.Configurations)
	result := Configuration{Location: location, Origins: origins}
	parsed, _ := configparser.ParseBounded(s.ctx, content, MaxScanLines-s.linesRead,
		configparser.MaxDiagnostics-len(s.result.Diagnostics), MaxScanArguments-s.argumentsRead)
	s.linesRead += parsed.LinesRead
	s.argumentsRead += parsed.ArgumentsRead
	if parsed.Limit != nil {
		s.result.Truncated = true
		s.addDiagnostic(location, "limit", string(parsed.Limit.Code), parsed.Limit.Line, parsed.Limit.Message)
	}
	for _, diagnostic := range parsed.Diagnostics {
		s.addDiagnostic(location, "config", string(diagnostic.Code), diagnostic.Line, diagnostic.Message)
	}

	if parsed.DiagnosticsLimited {
		s.limitDiagnostics()
	}
	for _, parsedBlock := range parsed.Blocks {
		if s.ctx.Err() != nil {
			break
		}
		block := ConfigBlock{Kind: parsedBlock.Kind}
		lines := parsedBlock.Lines
		if parsedBlock.Kind != configparser.Global {
			header := lines[0]
			block.HeaderLine = header.Number
			if header.Kind == configparser.DirectiveLine {
				if parsedBlock.Kind == configparser.Host {
					block.Patterns = header.Directive.Args
					for _, pattern := range block.Patterns {
						if pattern != "" && !strings.HasPrefix(pattern, "!") && !strings.ContainsAny(pattern, "*? \t\r\n") {
							block.Aliases = append(block.Aliases, pattern)
						}
					}
				} else {
					block.MatchArgs = header.Directive.Args
				}
			}
			lines = lines[1:]
		}
		for _, line := range lines {
			if s.ctx.Err() != nil {
				break
			}
			if line.Directive == nil {
				continue
			}
			switch line.Directive.Name {
			case "proxyjump", "hostname", "user", "port", "localforward", "remoteforward", "dynamicforward":
				block.Directives = append(block.Directives, Declaration{
					Line: line.Number, Name: line.Directive.Name, Args: line.Directive.Args,
					Invalid: line.Kind != configparser.DirectiveLine,
				})
			case "identityfile", "include", "clearallforwardings", "exitonforwardfailure", "gatewayports":
				if line.Kind == configparser.DirectiveLine {
					block.Directives = append(block.Directives, Declaration{
						Line: line.Number, Name: line.Directive.Name, Args: line.Directive.Args,
					})
				}
			}
		}
		result.Blocks = append(result.Blocks, block)
	}
	s.result.Configurations = append(s.result.Configurations, result)
}
