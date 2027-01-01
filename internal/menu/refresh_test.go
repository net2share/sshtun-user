package menu

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/net2share/sshtun-user/pkg/fail2ban"
	"github.com/net2share/sshtun-user/pkg/sshdconfig"
)

// output returns what f prints.
func output(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	done := make(chan string)
	go func() {
		out, _ := io.ReadAll(r)
		done <- string(out)
	}()
	f()
	w.Close()
	return <-done
}

// TestRefreshLog runs a refresh with fake sshd, systemctl and fail2ban-client
// commands. sshd's messages must go only if fail2ban does not need them.
func TestRefreshLog(t *testing.T) {
	const oldJail = "old"
	defer func(wait time.Duration) { fail2ban.CheckWait = wait }(fail2ban.CheckWait)
	fail2ban.CheckWait = 0
	tests := []struct {
		name     string
		jail     string // "" for none, oldJail for v0.3.11's, else as it is
		fail2ban string // what fail2ban-client does, by $1; "" if not installed
		dropIn   string // the log drop-in before; "" for none
		noPAM    bool   // sshd does not use it
		quiet    bool   // not configure --refresh
		hidden   bool
		warning  bool
		wantErr  bool
	}{
		{name: "no fail2ban", hidden: true},
		{name: "v0.3.11", jail: oldJail, fail2ban: "reload) if [ -e $log_config ]; then echo hidden too early >&2; exit 1; fi;; ", hidden: true},
		{name: "v0.3.11, PAM jail fails", jail: oldJail, fail2ban: "status) [ $2 = sshtunnel ];; ", wantErr: true},
		{name: "v0.3.11, PAM jail fails, quiet", jail: oldJail, fail2ban: "status) [ $2 = sshtunnel ];; ", quiet: true, warning: true},
		{name: "edited jail", jail: "[sshtunnel]\n", fail2ban: "status) [ $2 = sshtunnel ];; ", warning: true},
		{name: "edited jail, quiet", jail: "[sshtunnel]\n", fail2ban: "status) [ $2 = sshtunnel ];; ", quiet: true},
		{name: "the distribution's jail", fail2ban: "status) false;; ", warning: true},
		{name: "a PAM jail elsewhere", fail2ban: "status) true;; ", hidden: true},
		{name: "no PAM", noPAM: true, warning: true},
		{name: "fail2ban added later", fail2ban: "status) false;; ", dropIn: "LogLevel FATAL\n", hidden: true, warning: true},
		{name: "fail2ban added later, quiet", fail2ban: "status) false;; ", dropIn: "LogLevel FATAL\n", quiet: true, hidden: true},
		{name: "undone by the admin", fail2ban: "status) false;; ", dropIn: "# mine\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, path := range []*string{&sshdconfig.MainConfig, &sshdconfig.DropInDir, &sshdconfig.BaseConfig, &sshdconfig.PasswordAuthConfig, &sshdconfig.KeyAuthConfig, &sshdconfig.RestrictConfig, &sshdconfig.LogConfig, &sshdconfig.PenaltyConfig, &fail2ban.JailConfigPath} {
				old := *path
				t.Cleanup(func() { *path = old })
				*path = filepath.Join(dir, old)
			}
			write := func(path, content string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0755); err != nil {
					t.Fatal(err)
				}
			}
			script := func(name, body string) {
				write(filepath.Join(dir, "bin", name), "#!/bin/sh\nlog_config="+sshdconfig.LogConfig+"\ncase $1 in "+body+"esac\n")
			}
			t.Setenv("PATH", filepath.Join(dir, "bin"))
			write(sshdconfig.BaseConfig, "")
			usePAM := "yes"
			if tt.noPAM {
				usePAM = "no"
			}
			script("sshd", "-T) echo usepam "+usePAM+"; echo listenaddress 0.0.0.0:22;; ")
			script("systemctl", "is-active) case $3 in *.socket) false;; esac;; ")
			if tt.jail == oldJail {
				script("fail2ban-client", "")
				output(t, func() {
					if err := fail2ban.SetupWithFeedback(nil); err != nil {
						t.Fatal(err)
					}
				})
				jail, err := os.ReadFile(fail2ban.JailConfigPath)
				if err != nil {
					t.Fatal(err)
				}
				old, _, found := strings.Cut(string(jail), "\n[sshtunnel-pam]\n")
				if !found {
					t.Fatalf("no PAM jail:\n%s", jail)
				}
				write(fail2ban.JailConfigPath, old)
			} else if tt.jail != "" {
				write(fail2ban.JailConfigPath, tt.jail)
			}
			os.Remove(filepath.Join(dir, "bin", "fail2ban-client"))
			if tt.fail2ban != "" {
				script("fail2ban-client", tt.fail2ban)
			}
			if tt.dropIn != "" {
				write(sshdconfig.LogConfig, tt.dropIn)
			}

			var err error
			out := output(t, func() { err = EnsureCurrent(!tt.quiet) })
			if (err != nil) != tt.wantErr {
				t.Errorf("error %v", err)
			}
			dropIn, _ := os.ReadFile(sshdconfig.LogConfig)
			if hidden := strings.Contains(string(dropIn), "LogLevel FATAL"); hidden != tt.hidden {
				t.Errorf("hidden: %v\n%s", hidden, out)
			}
			warned := strings.Contains(out, "sshd still logs the sites") || strings.Contains(out, "fail2ban does not count") || strings.Contains(out, "could not update the fail2ban jail")
			if warned != tt.warning {
				t.Errorf("warning: %v\n%s", warned, out)
			}
			if tt.dropIn != "" && string(dropIn) != tt.dropIn {
				t.Errorf("the admin's drop-in changed:\n%s", dropIn)
			}

			// A server set up just now has it hidden already.
			write(sshdconfig.LogConfig, "LogLevel FATAL\n")
			uncounted := strings.Contains(output(t, WarnUncounted), "does not count")
			if uncounted == fail2ban.CountsPAM() {
				t.Errorf("WarnUncounted: %v", uncounted)
			}
		})
	}
}

// A server that an older version configured gets the new key exchanges, and sshd
// reads them at once.
func TestRefreshKex(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []*string{&sshdconfig.MainConfig, &sshdconfig.DropInDir, &sshdconfig.BaseConfig, &sshdconfig.PasswordAuthConfig, &sshdconfig.KeyAuthConfig, &sshdconfig.RestrictConfig, &sshdconfig.LogConfig, &sshdconfig.PenaltyConfig, &fail2ban.JailConfigPath} {
		old := *path
		t.Cleanup(func() { *path = old })
		*path = filepath.Join(dir, old)
	}
	log := filepath.Join(dir, "log")
	for path, content := range map[string]string{
		sshdconfig.BaseConfig:               "",
		sshdconfig.LogConfig:                "# mine\n",
		filepath.Join(dir, "bin/sshd"):      "#!/bin/sh\n[ $1 = -t ] && [ -e " + dir + "/broken ] && exit 1\ncase \"$*\" in *-diffie*) echo kexalgorithms mlkem768x25519-sha256,curve25519-sha256;; *) echo kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org;; esac\n",
		filepath.Join(dir, "bin/systemctl"): "#!/bin/sh\necho \"$*\" >> " + log + "\ncase $1,$3 in is-active,*.socket) false;; esac\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(dir, "bin"))
	refresh := func(explicit bool) (out string, reloaded bool, err error) {
		before, _ := os.ReadFile(log)
		out = output(t, func() { err = EnsureCurrent(explicit) })
		after, _ := os.ReadFile(log)
		return out, strings.Contains(string(after[len(before):]), "reload "), err
	}
	if _, _, err := refresh(false); err != nil { // writes the key group's drop-in
		t.Fatal(err)
	}
	const old = "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org\n"
	write := func(path string) {
		if err := os.WriteFile(path, []byte(old), 0644); err != nil {
			t.Fatal(err)
		}
	}

	write(sshdconfig.BaseConfig)
	if out, reloaded, err := refresh(false); err != nil || !reloaded || !strings.Contains(out, "post-quantum") {
		t.Errorf("reloaded %v, error %v:\n%s", reloaded, err, out)
	}
	if out, reloaded, err := refresh(false); err != nil || reloaded || out != "" {
		t.Errorf("second time: reloaded %v, error %v:\n%s", reloaded, err, out)
	}

	// The limits of tunnel users come back if they are gone, and stay as the
	// admin has changed them.
	if err := os.Remove(sshdconfig.RestrictConfig); err != nil {
		t.Fatal(err)
	}
	if out, reloaded, err := refresh(false); err != nil || !reloaded || !strings.Contains(out, "Added "+sshdconfig.RestrictConfig) {
		t.Errorf("limits: reloaded %v, error %v:\n%s", reloaded, err, out)
	}
	if err := os.WriteFile(sshdconfig.RestrictConfig, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if out, reloaded, err := refresh(false); err != nil || reloaded || out != "" {
		t.Errorf("emptied limits: reloaded %v, error %v:\n%s", reloaded, err, out)
	}

	// If sshd refuses its config, users can still be managed.
	write(sshdconfig.BaseConfig)
	write(filepath.Join(dir, "broken"))
	if out, reloaded, err := refresh(false); err != nil || reloaded || !strings.Contains(out, "invalid sshd config") {
		t.Errorf("broken: reloaded %v, error %v:\n%s", reloaded, err, out)
	}
	if _, _, err := refresh(true); err == nil {
		t.Error("broken, explicit: no error")
	}
}
