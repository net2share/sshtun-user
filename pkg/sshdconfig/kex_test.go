package sshdconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The lists are those of real systems, from sshd -T. If a list would be empty,
// it prints the defaults.
const (
	ours       = "curve25519-sha256,curve25519-sha256@libssh.org"
	debian13   = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + ours
	ubuntu2404 = "sntrup761x25519-sha512@openssh.com," + ours
	policy     = ours + ",ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
	fips       = "ecdh-sha2-nistp256,ecdh-sha2-nistp384,diffie-hellman-group16-sha512"
	fipsPQ     = "mlkem768nistp256-sha256,mlkem1024nistp384-sha384"
)

func kexServer(t *testing.T, now, then, check string) {
	t.Helper()
	fakeServer(t, `-T) case "$*" in *"-o KexAlgorithms -diffie-hellman-*,ecdh-*"*) echo kexalgorithms `+then+`;; *) echo kexalgorithms `+now+`;; esac;; -t) `+check+`;; `, "")
}

func TestRefreshKex(t *testing.T) {
	const before = "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org" // what v0.3.13 wrote
	const after = "KexAlgorithms -diffie-hellman-*,ecdh-*"
	if !strings.Contains(baseConfigContent, "\n"+before+"\n") {
		t.Fatal("Configure writes another line")
	}
	edited := strings.Replace(baseConfigContent, "MaxAuthTries 3", "MaxAuthTries 6", 1)
	for name, tt := range map[string]struct {
		file, now, then string
		check           string // what sshd -t does
		changed         bool
		wantErr         bool
	}{
		"Debian 13":              {file: baseConfigContent, now: ours, then: debian13, changed: true},
		"Ubuntu 24.04":           {file: baseConfigContent, now: ours, then: ubuntu2404, changed: true},
		"edited elsewhere":       {file: edited, now: ours, then: debian13, changed: true},
		"twice":                  {file: before + "\n" + before + "\n", now: ours, then: debian13, changed: true},
		"no post-quantum ones":   {file: baseConfigContent, now: ours, then: ours},
		"FIPS mode":              {file: baseConfigContent, now: ours, then: fips},
		"FIPS mode, no curve":    {file: baseConfigContent, now: ours, then: fipsPQ},
		"the crypto policy wins": {file: baseConfigContent, now: policy, then: debian13},
		"edited line":            {file: "KexAlgorithms curve25519-sha256\n", now: "curve25519-sha256", then: debian13},
		"line turned off":        {file: "#" + before + "\n", now: ours, then: debian13},
		"done":                   {file: after + "\n", now: debian13, then: debian13},
		"emptied":                {now: policy, then: debian13},
		"invalid config":         {file: baseConfigContent, now: "x; exit 1", then: debian13},
		"refused by sshd":        {file: baseConfigContent, now: ours, then: debian13, check: "exit 1", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			kexServer(t, tt.now, tt.then, tt.check)
			// A link and the mode stay as they are.
			target := filepath.Join(t.TempDir(), "base")
			if err := os.WriteFile(target, []byte(tt.file), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(BaseConfig, BaseConfig+".away"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, BaseConfig); err != nil {
				t.Fatal(err)
			}
			changed, err := RefreshKex()
			if changed != tt.changed || (err != nil) != tt.wantErr {
				t.Errorf("changed %v, error %v", changed, err)
			}
			want := tt.file
			if tt.changed {
				want = strings.ReplaceAll(want, before, after)
			}
			if got := content(target); got != want {
				t.Errorf("the file is now:\n%s", got)
			}
			if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0600 {
				t.Errorf("mode: %v, %v", info.Mode(), err)
			}
			if info, err := os.Lstat(BaseConfig); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Errorf("no link any more: %v", err)
			}
		})
	}
	t.Run("not configured", func(t *testing.T) {
		kexServer(t, ours, debian13, "")
		if err := os.Rename(BaseConfig, BaseConfig+".away"); err != nil {
			t.Fatal(err)
		}
		if changed, err := RefreshKex(); changed || err != nil {
			t.Errorf("changed %v, error %v", changed, err)
		}
	})
}

func TestConfigureKex(t *testing.T) {
	for name, tt := range map[string]struct{ then, want string }{
		"Debian 13": {debian13, "KexAlgorithms -diffie-hellman-*,ecdh-*"},
		"FIPS mode": {fips, "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org"},
	} {
		t.Run(name, func(t *testing.T) {
			kexServer(t, ours, tt.then, "")
			if err := Configure(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(content(BaseConfig), "\n"+tt.want+"\n") {
				t.Error(content(BaseConfig))
			}
		})
	}
}
