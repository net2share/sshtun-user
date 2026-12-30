package sshdconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshot(t *testing.T) {
	dir := t.TempDir()
	main, added := filepath.Join(dir, "main"), filepath.Join(dir, "added")
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(main, "Port 22\n")
	restore, err := snapshot(main, added, filepath.Join(dir, "never"))
	if err != nil {
		t.Fatal(err)
	}
	write(main, "Include x\nPort 22\n")
	write(added, "x")
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(main); string(got) != "Port 22\n" {
		t.Errorf("main is %q", got)
	}
	if fi, err := os.Stat(main); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("mode changed: %v %v", fi, err)
	}
	if _, err := os.Stat(added); !os.IsNotExist(err) {
		t.Errorf("the added file is still there: %v", err)
	}
	if _, err := snapshot(dir); err == nil {
		t.Error("an unreadable file is not an error")
	}
}

// With ssh.socket on Ubuntu 24.04, /run/sshd is missing until somebody connects.
func TestConfigurePrivsepDir(t *testing.T) {
	const needs = `[ -d "${log_config%/*/*}/run" ] || { echo "Missing privilege separation directory: ${log_config%/*/*}/run" >&2; exit 255; }; `
	for name, missing := range map[string]string{"missing": "run", "another is missing": "other"} {
		t.Run(name, func(t *testing.T) {
			fakeServer(t, "-t) "+needs+";; -T) "+needs+"echo kexalgorithms "+ours+";; ", "")
			defer func(old string) { privsepDir = old }(privsepDir)
			privsepDir = filepath.Join(filepath.Dir(MainConfig), missing)
			if missing == "run" {
				if _, err := effectiveConfig(); err != nil {
					t.Error("sshd -T:", err)
				}
				if err := os.Remove(privsepDir); err != nil {
					t.Fatal(err)
				}
			}
			err := Configure()
			info, statErr := os.Stat(privsepDir)
			if missing == "run" {
				if err != nil || statErr != nil || !info.IsDir() {
					t.Errorf("error %v, directory %v, %v", err, info, statErr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "invalid sshd config: Missing privilege separation directory") || statErr == nil {
				t.Errorf("error %v, directory %v", err, info)
			}
		})
	}
}
