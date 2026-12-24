package sshdconfig

import "testing"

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
