package version

import (
	"runtime/debug"
	"testing"
)

func TestBuildInfoCoversBuildsWithoutLinkerFlags(t *testing.T) {
	version, commit, date := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = version, commit, date })
	Version, Commit, Date = "dev", "unknown", "unknown"

	fromBuildInfo(&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}})
	if Version != "dev" || Commit != "unknown" {
		t.Errorf("a local build without VCS data reports %s", String())
	}
	fromBuildInfo(&debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}, Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.time", Value: "now"}}})
	if want := "kubehunt version v1.2.3 (commit: abc, built: now)"; String() != want {
		t.Errorf("String() = %q, want %q", String(), want)
	}
}
