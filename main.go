package main

import (
	"runtime/debug"

	"github.com/net2share/sshtun-user/cmd"
)

// version and buildTime are set by the release build (-ldflags -X). Other
// builds take what Go records in the binary: the module version, and for a
// build from a git checkout the time of the commit built.
var (
	version   string
	buildTime string
)

func main() {
	cmd.SetVersionInfo(versionInfo(version, buildTime, debug.ReadBuildInfo))
	cmd.Execute()
}

// versionInfo fills in a version or build time the build did not set from
// the build info read returns.
func versionInfo(version, buildTime string, read func() (*debug.BuildInfo, bool)) (string, string) {
	if info, ok := read(); ok {
		if version == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		for _, s := range info.Settings {
			if buildTime == "" && s.Key == "vcs.time" {
				buildTime = s.Value
			}
		}
	}
	if version == "" {
		version = "dev"
	}
	if buildTime == "" {
		buildTime = "unknown"
	}
	return version, buildTime
}
