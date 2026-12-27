package version

import (
	"fmt"
	"runtime/debug"
)

// Release builds set these values with linker flags.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && Version == "dev" {
		fromBuildInfo(info)
	}
}

// fromBuildInfo covers "go install" and local builds, which have no linker flags.
func fromBuildInfo(info *debug.BuildInfo) {
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = info.Main.Version
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			Commit = setting.Value
		case "vcs.time":
			Date = setting.Value
		}
	}
}

func String() string {
	return fmt.Sprintf("kubehunt version %s (commit: %s, built: %s)", Version, Commit, Date)
}
