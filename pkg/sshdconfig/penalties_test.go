package sshdconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePenalties(t *testing.T) {
	const on = "persourcepenalties crash:90 authfail:5 noauth:1 max:600 min:15\n"
	tests := []struct {
		name   string
		config string
		on     bool
		exempt string
	}{
		{"older than 9.8", "port 22\npersourcemaxstartups none\npersourcenetblocksize 32:128\n", false, "none"},
		{"default", "port 22\npersourcepenaltyexemptlist none\n" + on, true, "none"},
		{"penalties off", "persourcepenaltyexemptlist none\npersourcepenalties no\n", false, "none"},
		{"admin's list", "persourcepenaltyexemptlist 192.0.2.0/24\n" + on, true, "192.0.2.0/24"},
	}
	for _, tt := range tests {
		if on, exempt := parsePenalties(tt.config); on != tt.on || exempt != tt.exempt {
			t.Errorf("%s: got %v, %q, want %v, %q", tt.name, on, exempt, tt.on, tt.exempt)
		}
	}
}

func TestExemptsLoopback(t *testing.T) {
	for list, want := range map[string]bool{
		loopback:                true,
		"192.0.2.7,127.0.0.0/8": true,
		"0.0.0.0/0,::/0":        true,
		"10.127.0.1":            false,
		"192.0.2.0/24,::1":      false,
	} {
		if got := exemptsLoopback(list); got != want {
			t.Errorf("%s: got %v", list, got)
		}
	}
}

// fakeSystemctl puts a systemctl in PATH that runs script, and returns a
// function that reads its calls.
func fakeSystemctl(t *testing.T, script string) (calls func() string) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script = "#!/bin/sh\necho \"$@\" >>" + log + "\n" + script
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return func() string {
		data, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}

// A failed reload must not lead to a restart, which would stop sshd.
func TestReloadRunningKeepsSSHDRunning(t *testing.T) {
	calls := fakeSystemctl(t, `[ "$1" = is-active ]`)
	if err := reloadRunning(); err == nil {
		t.Error("the failed reload is not an error")
	}
	if c := calls(); !strings.Contains(c, "reload ssh\n") || strings.Contains(c, "start") || strings.Contains(c, "stop") {
		t.Errorf("systemctl was called with:\n%s", c)
	}
}

func TestReloadRunningStartsEndedSSHD(t *testing.T) {
	calls := fakeSystemctl(t, `case "$1" in
is-active) [ ! -e "$0.ended" ] ;;
reload) : >"$0.ended"; exit 1 ;;
esac`)
	if err := reloadRunning(); err != nil {
		t.Error(err)
	}
	if c := calls(); !strings.Contains(c, "\nstart sshd\n") {
		t.Errorf("systemctl was called with:\n%s", c)
	}
}

// If sshd does not reload with a new drop-in, a note takes its place, and
// sshd is started again.
func TestLoadDropInPutsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99.conf")
	if err := os.WriteFile(path, []byte("Setting x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	calls := fakeSystemctl(t, `case "$1" in
is-active) [ ! -e "$0.ended" ] ;;
reload) : >"$0.ended"; exit 1 ;;
start) while read -r line; do case "$line" in Setting*) exit 1 ;; esac; done <`+path+` ;;
esac`)
	err := loadDropIn(path, "# refused\n")
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "# refused\n" {
		t.Errorf("the drop-in is %q", data)
	}
	if c := calls(); !strings.HasSuffix(c, "\nstart sshd\n") {
		t.Errorf("systemctl was called with:\n%s", c)
	}
}
