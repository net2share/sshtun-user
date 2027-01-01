package sshdconfig

import (
	"os"
	"strings"
	"testing"
)

func TestRestrict(t *testing.T) {
	for _, tt := range []struct {
		name, sshd   string
		old          string // the drop-in before; "" for none
		unconfigured bool
		want         string
		wrote, fails bool
	}{
		{name: "writes", want: restrictConfigContent, wrote: true},
		{name: "kept", old: "# mine\n", want: "# mine\n"},
		{name: "not configured", unconfigured: true},
		{name: "refused", sshd: "-t) [ ! -e ${log_config%-log.conf}-restrict.conf ];; ", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeServer(t, tt.sshd, "")
			if tt.old != "" {
				if err := os.WriteFile(RestrictConfig, []byte(tt.old), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.unconfigured {
				os.Remove(BaseConfig)
			}
			if wrote, err := Restrict(); wrote != tt.wrote || (err != nil) != tt.fails {
				t.Errorf("got %v, %v", wrote, err)
			}
			if got := content(RestrictConfig); got != tt.want {
				t.Errorf("drop-in:\n%s", got)
			}
			if got := content(log); strings.Contains(got, "reload") {
				t.Errorf("sshd was reloaded: %s", got)
			}
		})
	}
	// For both groups, and after their own files: sshd takes the first value,
	// so what the admin sets there wins.
	if !strings.Contains(restrictConfigContent, "\nMatch Group sshtunnel-password,sshtunnel-key\n") {
		t.Errorf("the drop-in is for other groups:\n%s", restrictConfigContent)
	}
	for _, path := range []string{PasswordAuthConfig, KeyAuthConfig, BaseConfig} {
		if path >= RestrictConfig {
			t.Errorf("sshd reads %s before %s", RestrictConfig, path)
		}
	}
}
