// Package buildinfo defines the version displayed by both the CLI and HTTP API.
package buildinfo

import "runtime/debug"

// Override at build time using -X sshscope/internal/buildinfo.version=...
var version = "dev"

func Version() string {
	if version == "dev" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
	}
	return version
}
