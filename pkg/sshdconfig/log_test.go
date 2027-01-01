package sshdconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeServer sets up a configured server in a temporary directory. sshd and
// systemctl are shell scripts; systemctl's arguments go to the returned log.
// ssh.socket is active if there is a file systemctl.socket beside systemctl.
func fakeServer(t *testing.T, sshd, systemctl string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "log")
	for _, path := range []*string{&MainConfig, &DropInDir, &BaseConfig, &PasswordAuthConfig, &KeyAuthConfig, &RestrictConfig, &LogConfig, &PenaltyConfig, &fipsEnabled} {
		old := *path
		t.Cleanup(func() { *path = old })
		*path = filepath.Join(dir, strings.TrimPrefix(old, "/etc/ssh"))
	}
	if err := os.Mkdir(DropInDir, 0755); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		MainConfig:                              "Include /etc/ssh/sshd_config.d/*.conf\n",
		BaseConfig:                              baseConfigContent,
		filepath.Join(dir, "bin", "sshd"):       "#!/bin/sh\nlog_config=" + LogConfig + "\ncase $1 in " + sshd + "esac\n",
		filepath.Join(dir, "bin", "systemctl"):  "#!/bin/sh\nPATH=$PATH:/usr/bin:/bin\necho \"$*\" >> " + log + "\n[ \"$*\" != \"is-active --quiet ssh.socket\" ] || exec [ -e $0.socket ]\n[ \"$*\" != \"is-active --quiet sshd.socket\" ] || exit 1\nlog_config=" + LogConfig + "\ncase $1 in " + systemctl + "esac\n",
		filepath.Join(dir, "bin", "ssh-keygen"): "#!/bin/sh\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(dir, "bin"))
	return log
}

func content(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func TestHideDestinations(t *testing.T) {
	const pam = "-T) echo port 22; echo usepam yes;; "
	tests := []struct {
		name            string
		sshd, systemctl string
		old             string // the drop-in before; "" for none
		unconfigured    bool
		want            string
		hidden, note    bool
		wantErr         bool
		reloaded        bool
	}{
		{name: "hides", sshd: pam, want: logConfigContent, hidden: true, reloaded: true},
		{name: "kept", sshd: pam, old: "# mine\n", want: "# mine\n"},
		{name: "not configured", sshd: pam, unconfigured: true},
		{name: "no PAM", sshd: "-T) echo usepam no;; ", note: true},
		{name: "PAM turned off later", sshd: "-T) echo usepam no;; ", old: logConfigContent, want: logConfigContent, note: true},
		{name: "commented out", sshd: "-T) echo usepam no;; ", old: strings.ReplaceAll(logConfigContent, "\n", "\n#"), want: strings.ReplaceAll(logConfigContent, "\n", "\n#")},
		{name: "config unreadable", sshd: "-T) exit 1;; ", wantErr: true},
		{name: "invalid", sshd: pam + "-t) [ ! -e $log_config ];; ", wantErr: true},
		{name: "started again by a connection", sshd: pam, systemctl: "reload) echo 2 > $log_config.pid; false;; show) [ $2 != --property=MainPID ] || cat $log_config.pid 2>/dev/null || echo 1;; ", want: logConfigContent, hidden: true, reloaded: true},
		{name: "reload refused, same process", sshd: pam, systemctl: "reload) false;; show) [ $2 != --property=MainPID ] || echo 1;; ", want: logConfigRefused, wantErr: true, reloaded: true},
		{name: "reload refused", sshd: pam, systemctl: "reload) false;; ", want: logConfigRefused, wantErr: true, reloaded: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeServer(t, tt.sshd, tt.systemctl)
			if tt.old != "" {
				if err := os.WriteFile(LogConfig, []byte(tt.old), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.unconfigured {
				os.Remove(BaseConfig)
			}
			if got, want := LogsDestinations(), tt.old == "" && !tt.unconfigured; got != want {
				t.Errorf("LogsDestinations: %v", got)
			}
			hidden, note, err := HideDestinations()
			if hidden != tt.hidden || (note != "") != tt.note || (err != nil) != tt.wantErr {
				t.Errorf("got %v, %q, %v", hidden, note, err)
			}
			if got := content(LogConfig); got != tt.want {
				t.Errorf("drop-in:\n%s", got)
			}
			if HidesDestinations() != (tt.want == logConfigContent) {
				t.Errorf("HidesDestinations: %v", HidesDestinations())
			}
			if strings.Contains(content(log), "reload") != tt.reloaded {
				t.Errorf("systemctl calls:\n%s", content(log))
			}
		})
	}
	// Both groups, and no level that still logs the sites.
	if !strings.HasSuffix(logConfigContent, "\nMatch Group sshtunnel-password,sshtunnel-key\n    LogLevel FATAL\n") {
		t.Errorf("the drop-in changed:\n%s", logConfigContent)
	}
}

func TestConfigureAndRemove(t *testing.T) {
	fakeServer(t, "-T) echo usepam yes; echo persourcepenalties yes; [ ! -e ${log_config%-log.conf}-penalties.conf ] || echo persourcepenaltyexemptlist 127.0.0.1;; ", "")
	if err := Configure(); err != nil {
		t.Fatal(err)
	}
	if content(LogConfig) != logConfigContent || content(PenaltyConfig) != penaltyConfigContent || content(RestrictConfig) != restrictConfigContent {
		t.Error("Configure did not write all drop-ins")
	}
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	if files, _ := os.ReadDir(DropInDir); len(files) != 0 {
		t.Errorf("Remove left %v", files)
	}
}

// Where neither the log setting nor the exemption applies, Configure reloads
// sshd itself.
func TestConfigureReloads(t *testing.T) {
	log := fakeServer(t, "-T) echo usepam no;; ", "")
	if err := Configure(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content(log), "reload") || !LogsDestinations() {
		t.Errorf("calls:\n%s", content(log))
	}
}

// If Configure fails, nothing it wrote stays.
func TestFailedConfigure(t *testing.T) {
	fakeServer(t, "-t) echo bad; exit 1;; ", "")
	os.Remove(BaseConfig)
	if err := Configure(); err == nil {
		t.Error("an invalid config is not an error")
	}
	if files, _ := os.ReadDir(DropInDir); len(files) != 0 {
		t.Errorf("Configure left %v", files)
	}
}
