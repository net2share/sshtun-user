package fail2ban

import (
	"slices"
	"strings"
	"testing"
)

func TestJail(t *testing.T) {
	for _, hasLog := range []bool{true, false} {
		for _, action := range []string{"", "nftables-multiport"} {
			got := jail(hasLog, action)
			if strings.Contains(got, "= auto") || got == brokenJail {
				t.Errorf("jail(%v, %q) uses 'auto'", hasLog, action)
			}
			if strings.Contains(got, "\nsshd_backend = systemd\n") == hasLog {
				t.Errorf("jail(%v, %q): wrong backend:\n%s", hasLog, action, got)
			}
			if strings.Contains(got, "\nbanaction = ") != (action != "") {
				t.Errorf("jail(%v, %q): wrong banaction:\n%s", hasLog, action, got)
			}
		}
	}
}

func TestPickBanaction(t *testing.T) {
	line := func(action string) string {
		return "['set', 'sshd', 'addaction', 'iptables-multiport']\n['set', 'sshtunnel', 'addaction', '" + action + "']\n"
	}
	tests := []struct {
		name, action string
		tools        []string
		want         string
		wantErr      bool
	}{
		{"default works", "iptables-multiport", []string{"iptables", "nft"}, "", false},
		{"iptables missing", "iptables-multiport", []string{"nft"}, "nftables-multiport", false},
		{"nft missing", "nftables", []string{"iptables"}, "iptables-multiport", false},
		{"firewalld not running", "firewallcmd-rich-rules", []string{"nft"}, "nftables-multiport", false},
		{"not a firewall action", "cloudflare", nil, "", false},
		{"no tool", "nftables", nil, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pickBanaction(line(tt.action), func(tool string) bool { return slices.Contains(tt.tools, tool) })
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("got %q, %v; want %q, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
