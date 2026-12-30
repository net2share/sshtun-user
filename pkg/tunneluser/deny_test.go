package tunneluser

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDenyFilesKeepOtherLines(t *testing.T) {
	defer func(old []string) { denyFiles = old }(denyFiles)
	for name, tt := range map[string]struct{ admins, added, removed string }{
		"lines":             {"# nobody runs jobs here\n\nguest\ntunnel-10\n\n", "tunnel-1\n", ""},
		"no newline at end": {"# nobody runs jobs here\nguest", "\ntunnel-1\n", "\n"},
		"empty":             {"", "tunnel-1\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			denyFiles = []string{filepath.Join(dir, "cron.deny"), filepath.Join(dir, "at.deny")}
			for _, f := range denyFiles {
				if err := os.WriteFile(f, []byte(tt.admins), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			check := func(when, want string) {
				t.Helper()
				for _, f := range denyFiles {
					if got, err := os.ReadFile(f); err != nil || string(got) != want {
						t.Errorf("%s, %s: %q, %v, want %q", when, filepath.Base(f), got, err, want)
					}
				}
			}
			blockScheduledTasks("tunnel-1")
			blockScheduledTasks("tunnel-1")
			check("added", tt.admins+tt.added)
			removeFromDenyFiles("tunnel-1")
			check("removed", tt.admins+tt.removed)
		})
	}
}

// A new deny file must not let users in who may not use cron or at without one.
func TestDenyFilesCreated(t *testing.T) {
	defer func(files []string, version string) { denyFiles, debianVersion = files, version }(denyFiles, debianVersion)
	for name, want := range map[string][]string{"debian": {"cron.deny"}, "other": nil} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			denyFiles = []string{filepath.Join(dir, "cron.deny"), filepath.Join(dir, "at.deny")}
			debianVersion = filepath.Join(t.TempDir(), "debian_version")
			if name == "debian" {
				if err := os.WriteFile(debianVersion, []byte("13.2\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			defer syscall.Umask(syscall.Umask(0o077))
			check := func(when, content string, want ...string) {
				t.Helper()
				files, err := filepath.Glob(filepath.Join(dir, "*"))
				if err != nil || len(files) != len(want) {
					t.Fatalf("%s: files %v, %v, want %v", when, files, err, want)
				}
				for i, f := range files {
					if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o644 {
						t.Errorf("%s, %s: mode %v, %v", when, f, fi.Mode(), err)
					}
					if got, err := os.ReadFile(f); err != nil || string(got) != content || filepath.Base(f) != want[i] {
						t.Errorf("%s, %s: %q, %v, want %q in %s", when, f, got, err, content, want[i])
					}
				}
			}
			blockScheduledTasks("tunnel-1")
			blockScheduledTasks("tunnel-2")
			check("added", denyFileMarker+"tunnel-1\ntunnel-2\n", want...)
			removeFromDenyFiles("tunnel-1")
			check("one removed", denyFileMarker+"tunnel-2\n", want...)
			removeFromDenyFiles("tunnel-2")
			check("both removed", "")
		})
	}
}
