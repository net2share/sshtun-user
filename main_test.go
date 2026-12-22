package main

import (
	"runtime/debug"
	"testing"
)

func TestVersionInfo(t *testing.T) {
	recorded := func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: "v0.3.7-0.20261222153506-69fc419a1b2c"},
			Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "69fc419"}, {Key: "vcs.time", Value: "2026-12-22T15:35:06Z"}},
		}, true
	}
	devel := func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true
	}
	none := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name, version, buildTime string
		read                     func() (*debug.BuildInfo, bool)
		wantVersion, wantTime    string
	}{
		{"release build", "v0.3.7", "2026-12-23T10:00:00Z", recorded, "v0.3.7", "2026-12-23T10:00:00Z"},
		{"local build", "", "", recorded, "v0.3.7-0.20261222153506-69fc419a1b2c", "2026-12-22T15:35:06Z"},
		{"no version recorded", "", "", devel, "dev", "unknown"},
		{"no build info", "", "", none, "dev", "unknown"},
	}
	for _, tt := range tests {
		v, bt := versionInfo(tt.version, tt.buildTime, tt.read)
		if v != tt.wantVersion || bt != tt.wantTime {
			t.Errorf("%s: got %q, %q; want %q, %q", tt.name, v, bt, tt.wantVersion, tt.wantTime)
		}
	}
}
