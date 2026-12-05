package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"unicode/utf8"

	"sshscope/internal/discovery"
	"sshscope/internal/includeresolver"
)

const (
	MaxScanResponseBytes = 1 << 20
	scanEnvelopeReserve  = 512 // field names, empty arrays, counters and flags
)

type keyGroupDTO struct {
	ID          int    `json:"id"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type keyFileDTO struct {
	ID                  int    `json:"id"`
	GroupID             int    `json:"groupId"`
	Path                string `json:"path,omitempty"`
	SourceID            string `json:"sourceId,omitempty"`
	Kind                string `json:"kind"`
	Format              string `json:"format,omitempty"`
	Permissions         string `json:"permissions"`
	Algorithm           string `json:"algorithm,omitempty"`
	Bits                int    `json:"bits,omitempty"`
	Fingerprint         string `json:"fingerprint,omitempty"`
	FingerprintVerified bool   `json:"fingerprintVerified"`
	Status              string `json:"status"`
	Encrypted           *bool  `json:"encrypted,omitempty"`
}

type configurationDTO struct {
	ID       int    `json:"id"`
	Path     string `json:"path,omitempty"`
	SourceID string `json:"sourceId,omitempty"`
}

type hostDTO struct {
	ConfigurationID int    `json:"configurationId"`
	Line            int    `json:"line"`
	Alias           string `json:"alias"`
}

type conditionDTO struct {
	Kind string `json:"kind"`
	Line int    `json:"line,omitempty"`
}

type includeDTO struct {
	ID        int          `json:"id"`
	Parent    int          `json:"parentId,omitempty"`
	From      int          `json:"fromConfigurationId"`
	To        int          `json:"toConfigurationId,omitempty"`
	Line      int          `json:"line"`
	Argument  int          `json:"argumentIndex"`
	Condition conditionDTO `json:"condition"`
	Status    string       `json:"status"`
}

type identityDTO struct {
	ConfigurationID int          `json:"configurationId"`
	Line            int          `json:"line"`
	Condition       conditionDTO `json:"condition"`
	Status          string       `json:"status"`
	IncludeIDs      []int        `json:"includeIds"`
	KeyFileID       int          `json:"keyFileId,omitempty"`
}

type diagnosticDTO struct {
	Stage    string `json:"stage"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	SourceID string `json:"sourceId,omitempty"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
}

type scanSummary struct {
	FilesAttempted    int   `json:"filesAttempted"`
	BytesRead         int64 `json:"bytesRead"`
	Partial           bool  `json:"partial"`
	Truncated         bool  `json:"truncated"`
	Canceled          bool  `json:"canceled"`
	ResponseTruncated bool  `json:"responseTruncated"`
}

// scanProjection only encodes one bounded DTO at a time. Its buffer contains a
// valid prefix with complete items, leaving room for all closing fields.
type scanProjection struct {
	buf       bytes.Buffer
	limit     int
	ctx       context.Context
	truncated bool
	first     bool
}

func (p *scanProjection) section(name string, project func()) {
	if p.buf.Len() > 1 {
		p.buf.WriteByte(',')
	}
	p.buf.WriteByte('"')
	p.buf.WriteString(name)
	p.buf.WriteString("\":[")
	p.first = true
	if !p.truncated {
		project()
	}
	p.buf.WriteByte(']')
}

func (p *scanProjection) item(dto any) bool {
	if p.ctx.Err() != nil {
		p.truncated = true
		return false
	}
	data, err := json.Marshal(dto)
	if err != nil || p.buf.Len()+len(data)+1 > p.limit-scanEnvelopeReserve {
		p.truncated = true
		return false
	}
	if !p.first {
		p.buf.WriteByte(',')
	}
	p.first = false
	p.buf.Write(data)
	return true
}

func writeScan(w http.ResponseWriter, ctx context.Context, result discovery.Result, canceled bool, limit int) {
	// Discovery may have returned usable work along with its cancellation.
	// Encode that work within the same byte budget even if delivery fails.
	if canceled {
		ctx = context.WithoutCancel(ctx)
	}
	p := scanProjection{limit: limit, ctx: ctx}
	p.buf.WriteByte('{')

	projectGroups := func(groups []discovery.KeyGroup, offset int) {
		for i, group := range groups {
			if !p.item(keyGroupDTO{ID: offset + i + 1, Fingerprint: group.Fingerprint}) {
				return
			}
		}
	}
	p.section("keys", func() { projectGroups(result.Keys, 0) })
	p.section("certificates", func() { projectGroups(result.Certificates, len(result.Keys)) })
	keyIDs := make(map[string]int)
	p.section("keyFiles", func() {
		id := 0
		for offset, groups := range [][]discovery.KeyGroup{result.Keys, result.Certificates} {
			for n, group := range groups {
				groupID := n + 1
				if offset == 1 {
					groupID += len(result.Keys)
				}
				for _, file := range group.Files {
					id++
					m := file.Metadata
					if !p.item(keyFileDTO{
						ID: id, GroupID: groupID, Path: boundedPath(file.Path), SourceID: boundedID(file.SourceID),
						Kind: string(m.Type), Format: string(m.KeyFormat), Permissions: fmt.Sprintf("%04o", file.Permissions.Perm()),
						Algorithm: m.Algorithm, Bits: m.Bits, Fingerprint: m.Fingerprint,
						FingerprintVerified: file.FingerprintVerified, Status: string(m.Status), Encrypted: m.Encrypted,
					}) {
						return
					}
					if offset == 0 {
						keyIDs[file.Path] = id
					}
				}
			}
		}
	})

	configIDs := make(map[string]int)
	p.section("configurations", func() {
		for i, config := range result.Configurations {
			id := i + 1
			if !p.item(configurationDTO{ID: id, Path: boundedPath(config.Path), SourceID: boundedID(config.SourceID)}) {
				return
			}
			configIDs[config.Path] = id
		}
	})
	p.section("hosts", func() {
		for i, config := range result.Configurations {
			for _, block := range config.Blocks {
				for _, alias := range block.Aliases {
					if safeAlias(alias) && !p.item(hostDTO{ConfigurationID: i + 1, Line: block.HeaderLine, Alias: alias}) {
						return
					}
				}
			}
		}
	})
	p.section("includes", func() {
		for i, edge := range result.Includes.Edges {
			to := 0
			if edge.Status == "resolved" || edge.Status == "cycle" {
				to = configIDs[edge.To]
			}
			if !p.item(includeDTO{
				ID: i + 1, Parent: edge.ParentID, From: configIDs[edge.From], To: to, Line: edge.Line,
				Argument: edge.ArgumentIndex, Condition: projectCondition(edge.Condition), Status: diagnosticCode(edge.Status),
			}) {
				return
			}
		}
	})
	p.section("identities", func() {
		for _, binding := range result.Identities {
			keyID := 0
			if binding.Status == discovery.IdentityResolved {
				keyID = keyIDs[binding.Path]
			}
			includes := binding.IncludeOccurrences
			if len(includes) == 0 {
				includes = []int{}
			}
			if !p.item(identityDTO{
				ConfigurationID: configIDs[binding.Location.Path], Line: binding.Line, Condition: projectCondition(binding.Condition),
				Status: diagnosticCode(string(binding.Status)), IncludeIDs: includes, KeyFileID: keyID,
			}) {
				return
			}
		}
	})
	p.section("diagnostics", func() {
		for _, diagnostic := range result.Diagnostics {
			stage := diagnosticStage(diagnostic.Stage)
			if !p.item(diagnosticDTO{
				Stage: stage, Code: diagnosticCode(diagnostic.Code), Message: diagnosticMessages[stage],
				Path: boundedPath(diagnostic.Path), SourceID: boundedID(diagnostic.SourceID), Line: diagnostic.Line,
			}) {
				return
			}
		}
	})
	p.section("declarations", func() {
		for i, config := range result.Configurations {
			for _, block := range config.Blocks {
				condition := projectCondition(includeresolver.Condition{Kind: block.Kind, Line: block.HeaderLine})
				for _, declaration := range block.Directives {
					if dto, ok := projectDeclaration(i+1, condition, declaration); ok && !p.item(dto) {
						return
					}
				}
			}
		}
	})
	canceled = canceled || ctx.Err() != nil
	data, _ := json.Marshal(scanSummary{
		FilesAttempted: result.FilesAttempted, BytesRead: result.BytesRead,
		Partial:   result.Truncated || canceled || p.truncated || len(result.Diagnostics) != 0,
		Truncated: result.Truncated || canceled || p.truncated, Canceled: canceled, ResponseTruncated: p.truncated,
	})
	p.buf.WriteString(",\"summary\":")
	p.buf.Write(data)
	p.buf.WriteByte('}')
	if p.buf.Len() > limit {
		writeError(w, http.StatusInternalServerError, "response_too_large", "could not encode scan result")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(p.buf.Bytes())
}

var diagnosticMessages = map[string]string{
	"source":   "source could not be processed",
	"read":     "file could not be read",
	"key":      "key metadata is unavailable",
	"config":   "configuration has a syntax problem",
	"include":  "include could not be resolved",
	"identity": "identity could not be linked",
	"limit":    "discovery limit reached",
	"scan":     "resource could not be processed",
}

func projectCondition(condition includeresolver.Condition) conditionDTO {
	switch condition.Kind {
	case "host", "match":
		return conditionDTO{Kind: string(condition.Kind), Line: condition.Line}
	default:
		return conditionDTO{Kind: "global"}
	}
}

func boundedPath(path string) string {
	if len(path) > 4096 || !utf8.ValidString(path) {
		return ""
	}
	return path
}

func boundedID(id string) string {
	if len(id) > 128 || !utf8.ValidString(id) {
		return ""
	}
	return id
}

func safeAlias(alias string) bool {
	if len(alias) == 0 || len(alias) > 253 {
		return false
	}
	for _, c := range alias {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func diagnosticStage(stage string) string {
	switch stage {
	case "source", "read", "key", "config", "include", "identity", "limit":
		return stage
	default:
		return "scan"
	}
}

func diagnosticCode(code string) string {
	switch code {
	case "resolved", "cycle", "unresolved", "not_discovered", "disabled", "no_match", "not_config",
		"outside_source", "symbolic_link", "unsupported_type", "permission", "not_found",
		"too_large", "unsupported", "read_failure", "invalid_argument", "invalid_purpose", "invalid",
		"candidate_limit", "depth_limit", "invalid_glob", "invalid_keyword", "missing_value",
		"extra_equals", "unterminated_quote", "null_byte", "config_line_budget", "config_line_too_long",
		"config_argument_budget", "scan_budget", "source_budget", "file_budget", "byte_budget",
		"resource_budget", "diagnostic_budget", "include_budget", "directory_budget", "entry_budget",
		"scan_directory_budget", "scan_entry_budget":
		return code
	default:
		return "scan_diagnostic"
	}
}
