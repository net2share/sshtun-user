package tunneluser

import (
	"os"
	"path/filepath"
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
