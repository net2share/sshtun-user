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

// A failed reload must not lead to a restart, which would stop sshd.
func TestLoadExemptionOnlyReloads(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$@\" >>" + log + "\n[ \"$1\" = is-active ]\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err := loadExemption(); err == nil {
		t.Error("the failed reload is not an error")
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(calls)); got != "is-active --quiet sshd\nreload sshd" {
		t.Errorf("systemctl was called with:\n%s", got)
	}
}
