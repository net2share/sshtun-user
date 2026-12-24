package sshdconfig

import "testing"

func TestNeedsExemption(t *testing.T) {
	const on = "persourcepenalties crash:90 authfail:5 noauth:1 max:600 min:15\n"
	tests := []struct {
		name   string
		config string
		want   bool
	}{
		{"older than 9.8", "port 22\npersourcemaxstartups none\npersourcenetblocksize 32:128\n", false},
		{"default", "port 22\npersourcepenaltyexemptlist none\n" + on, true},
		{"penalties off", "persourcepenaltyexemptlist none\npersourcepenalties no\n", false},
		{"admin's list", "persourcepenaltyexemptlist 192.0.2.0/24\n" + on, false},
	}
	for _, tt := range tests {
		if got := needsExemption(tt.config); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
