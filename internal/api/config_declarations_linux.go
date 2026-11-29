package api

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"sshscope/internal/discovery"
)

const maxJumpHops = 16

type connectionDTO struct {
	ConfigurationID int          `json:"configurationId"`
	Line            int          `json:"line"`
	Condition       conditionDTO `json:"condition"`
	Kind            string       `json:"kind"`
	Status          string       `json:"status"`
	Host            string       `json:"host,omitempty"`
	User            string       `json:"user,omitempty"`
	Port            uint16       `json:"port,omitempty"`
	Hops            []jumpHopDTO `json:"hops,omitempty"`
	Forward         *forwardDTO  `json:"forward,omitempty"`
}

type jumpHopDTO struct {
	Host string `json:"host"`
	User string `json:"user,omitempty"`
	Port uint16 `json:"port,omitempty"`
}

type endpointDTO struct {
	Host *string `json:"host,omitempty"`
	Port uint16  `json:"port"`
}

type forwardDTO struct {
	Mode        string       `json:"mode"`
	Listen      endpointDTO  `json:"listen"`
	Destination *endpointDTO `json:"destination,omitempty"`
}

func projectDeclaration(id int, condition conditionDTO, declaration discovery.Declaration) (connectionDTO, bool) {
	dto := connectionDTO{
		ConfigurationID: id, Line: declaration.Line, Condition: condition,
		Kind: declaration.Name, Status: "invalid",
	}
	switch dto.Kind {
	case "hostname", "user", "port", "proxyjump", "localforward", "remoteforward", "dynamicforward":
	default:
		return connectionDTO{}, false
	}
	if declaration.Invalid || len(declaration.Args) == 0 || len(declaration.Args) > 2 {
		return dto, true
	}
	if dto.Kind == "proxyjump" {
		if len(declaration.Args) == 1 {
			dto.Hops, dto.Status = projectJumps(declaration.Args[0])
		}
		return dto, true
	}
	for _, arg := range declaration.Args {
		if strings.ContainsAny(arg, "%$") {
			dto.Status = "unsupported"
			return dto, true
		}
	}
	arg := declaration.Args[0]
	switch dto.Kind {
	case "localforward", "remoteforward", "dynamicforward":
		dto.Forward, dto.Status = projectForward(dto.Kind, declaration.Args)
	default:
		if len(declaration.Args) != 1 {
			return dto, true
		}
		switch dto.Kind {
		case "hostname":
			dto.Status = sshDestinationStatus(arg)
			if dto.Status == "valid" {
				dto.Host = arg
			}
		case "user":
			if safeUser(arg) {
				dto.User, dto.Status = arg, "valid"
			}
		case "port":
			if port, ok := decimalPort(arg, false); ok {
				dto.Port, dto.Status = port, "valid"
			}
		}
	}
	return dto, true
}

func projectJumps(input string) ([]jumpHopDTO, string) {
	input, _, _ = strings.Cut(input, "#") // OpenSSH treats the remainder as a comment for ProxyJump.
	input = strings.Trim(input, " \t")
	if strings.EqualFold(input, "none") {
		return nil, "disabled"
	}
	if strings.Count(input, ",")+1 > maxJumpHops {
		return nil, "unsupported"
	}
	hops := make([]jumpHopDTO, 0, 1+strings.Count(input, ","))
	status := "valid"
	for hop := range strings.SplitSeq(input, ",") {
		value, hopStatus := projectJump(hop)
		if hopStatus == "invalid" {
			return nil, "invalid"
		}
		if hopStatus == "unsupported" {
			status = hopStatus
		}
		hops = append(hops, value)
	}
	if status != "valid" {
		return nil, status
	}
	return hops, status
}

func projectJump(input string) (jumpHopDTO, string) {
	destination, uri := strings.CutPrefix(input, "ssh://")
	if uri {
		destination = strings.TrimSuffix(destination, "/")
	}
	var user string
	unsupportedUser := false
	if at := strings.LastIndexByte(destination, '@'); at >= 0 {
		user, destination = destination[:at], destination[at+1:]
		if uri {
			// URI parameters and percent-encoded users are never projected.
			name, _, parameters := strings.Cut(user, ";")
			decoded, err := url.PathUnescape(name)
			if err != nil || !safeUser(decoded) || strings.ContainsAny(user, ":@/?") {
				return jumpHopDTO{}, "invalid"
			}
			unsupportedUser = parameters || name != decoded
		} else if !safeUser(user) {
			return jumpHopDTO{}, "invalid"
		}
	}
	host, portText, hasPort := strings.Cut(destination, ":")
	if bracketed, ok := strings.CutPrefix(destination, "["); ok {
		address, rest, closed := strings.Cut(bracketed, "]")
		ip, err := netip.ParseAddr(address)
		if !closed || err != nil || !ip.Is6() {
			return jumpHopDTO{}, "invalid"
		}
		host, portText, hasPort = address, "", false
		if rest != "" {
			portText, hasPort = strings.CutPrefix(rest, ":")
			if !hasPort {
				return jumpHopDTO{}, "invalid"
			}
		}
	}
	status := sshDestinationStatus(host)
	if status == "invalid" || (uri && strings.HasPrefix(host, ".")) {
		return jumpHopDTO{}, "invalid"
	}
	var port uint16
	if hasPort && (portText != "" || uri) {
		number, err := strconv.ParseUint(strings.TrimPrefix(portText, "+"), 10, 16)
		if err == nil && number != 0 {
			port = uint16(number)
		} else if len(portText) > 0 && asciiLetter(portText[0]) && safeAlias(portText) {
			// OpenSSH can consult the system TCP service database.
			status = "unsupported"
		} else {
			return jumpHopDTO{}, "invalid"
		}
	}
	if unsupportedUser || status == "unsupported" {
		return jumpHopDTO{}, "unsupported"
	}
	return jumpHopDTO{Host: host, User: user, Port: port}, "valid"
}

// SSH destinations can be local names or Host aliases, not just DNS names.
// Only bounded ASCII literals and unscoped IP addresses are safe to project.
func sshDestinationStatus(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "unsupported"
		}
		return "valid"
	}
	if host == "" || strings.HasPrefix(host, "-") {
		return "invalid"
	}
	if safeAlias(host) {
		return "valid"
	}
	for i := range len(host) {
		c := host[i]
		if c <= ' ' || c == 127 || strings.ContainsRune("\x22'\x60$\\;&<>|(){},:/@[]?#", rune(c)) {
			return "invalid"
		}
	}
	return "unsupported"
}

func projectForward(kind string, args []string) (*forwardDTO, string) {
	if (kind == "localforward" && len(args) != 2) || (kind == "dynamicforward" && len(args) != 1) {
		return nil, "invalid"
	}
	for _, arg := range args {
		if strings.Contains(arg, "/") || strings.HasPrefix(arg, "~") {
			return nil, "unsupported"
		}
	}
	listen, ok := forwardEndpoint(args[0], true, kind == "remoteforward")
	if !ok {
		return nil, "invalid"
	}
	if len(args) == 1 {
		return &forwardDTO{Mode: "socks", Listen: listen}, "valid"
	}
	destination, ok := forwardEndpoint(args[1], false, false)
	if !ok {
		return nil, "invalid"
	}
	return &forwardDTO{Mode: "tcp", Listen: listen, Destination: &destination}, "valid"
}

func forwardEndpoint(input string, listen, zero bool) (endpointDTO, bool) {
	if listen && !strings.Contains(input, ":") {
		port, ok := decimalPort(input, zero)
		return endpointDTO{Port: port}, ok
	}
	host, text, err := net.SplitHostPort(input)
	if err != nil || !(safeDNSOrIP(host) || listen && (host == "*" || host == "")) {
		return endpointDTO{}, false
	}
	port, ok := decimalPort(text, zero)
	return endpointDTO{Host: &host, Port: port}, ok
}

func decimalPort(input string, zero bool) (uint16, bool) {
	if len(input) == 0 || len(input) > 5 {
		return 0, false
	}
	for _, c := range input {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	port, err := strconv.ParseUint(input, 10, 16)
	return uint16(port), err == nil && (zero || port != 0)
}

func safeDNSOrIP(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return true
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || !asciiAlnum(label[0]) || !asciiAlnum(label[len(label)-1]) {
			return false
		}
		for i := range len(label) {
			if !asciiAlnum(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

func safeUser(user string) bool {
	if len(user) == 0 || len(user) > 64 || !(asciiAlnum(user[0]) || user[0] == '_') {
		return false
	}
	for i := range len(user) {
		c := user[i]
		if !asciiAlnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func asciiAlnum(c byte) bool {
	return c >= '0' && c <= '9' || asciiLetter(c)
}

func asciiLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
