package sshdconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigureFIPS(t *testing.T) {
	const kex = "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org\n"
	const chacha20 = "chacha20-poly1305@openssh.com,"
	const macs = "\nMACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com"
	for _, s := range []string{kex, chacha20, macs + "\n"} {
		if strings.Count(baseConfigContent, s) != 1 {
			t.Fatalf("Configure does not write %q", s)
		}
	}
	if fipsEnabled != "/proc/sys/crypto/fips_enabled" {
		t.Fatal("not the kernel's file:", fipsEnabled)
	}
	inFIPS := strings.Replace(baseConfigContent, chacha20, "", 1)
	inFIPS = strings.Replace(inFIPS, kex, "# Set up in FIPS mode, so without KexAlgorithms and chacha20, and with more MACs\n", 1)
	inFIPS = strings.Replace(inFIPS, macs, macs+",hmac-sha2-256,hmac-sha2-512", 1)
	for name, tt := range map[string]struct {
		enabled string // "" for no file, as without support in the kernel
		want    string
	}{
		"on":         {"1\n", inFIPS},
		"off":        {"0\n", baseConfigContent},
		"no support": {"", baseConfigContent},
	} {
		t.Run(name, func(t *testing.T) {
			// What sshd reads, not only what is there in the end.
			read := filepath.Join(t.TempDir(), "read")
			const base = "${log_config%-log.conf}-base.conf"
			fakeServer(t, "-T) echo kexalgorithms "+ours+";; ", `reload) while read -r line; do echo "$line"; done < `+base+" >> "+read+";; ")
			if tt.enabled != "" {
				if err := os.MkdirAll(filepath.Dir(fipsEnabled), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(fipsEnabled, []byte(tt.enabled), 0644); err != nil {
					t.Fatal(err)
				}
			}
			out, err := os.Create(filepath.Join(t.TempDir(), "out"))
			if err != nil {
				t.Fatal(err)
			}
			defer func(old *os.File) { os.Stdout = old }(os.Stdout)
			os.Stdout = out
			if err := Configure(); err != nil {
				t.Fatal(err)
			}
			if got := content(BaseConfig); got != tt.want {
				t.Errorf("the file is now:\n%s", got)
			}
			if got := content(read); got != tt.want {
				t.Errorf("sshd read:\n%s", got)
			}
			if got := strings.Contains(content(out.Name()), "FIPS mode"); got != (tt.want == inFIPS) {
				t.Errorf("printed:\n%s", content(out.Name()))
			}
			// A later refresh leaves it as it is.
			if changed, err := RefreshKex(); changed || err != nil || content(BaseConfig) != tt.want {
				t.Errorf("refresh: changed %v, error %v", changed, err)
			}
		})
	}
}

func TestKeyWarning(t *testing.T) {
	defer func(old string) { fipsEnabled = old }(fipsEnabled)
	fipsEnabled = filepath.Join(t.TempDir(), "fips")
	for _, enabled := range []string{"0\n", "1\n"} {
		if err := os.WriteFile(fipsEnabled, []byte(enabled), 0644); err != nil {
			t.Fatal(err)
		}
		for key, refused := range map[string]bool{"ssh-ed25519 AAAA": true, "ssh-rsa AAAA": false, "ecdsa-sha2-nistp256 AAAA": false} {
			if got := KeyWarning(key); (got != "") != (refused && enabled == "1\n") {
				t.Errorf("FIPS mode %q, %s: %q", enabled, key, got)
			}
		}
	}
}

// RHEL generates no ed25519 host key in FIPS mode, and its ssh-keygen refuses to.
func TestEnsureHostKeys(t *testing.T) {
	for enabled, want := range map[string]string{"0": "rsa ecdsa ed25519 ", "1": "rsa ecdsa "} {
		t.Run(enabled, func(t *testing.T) {
			fakeServer(t, "", "")
			dir := filepath.Dir(MainConfig)
			fipsEnabled = filepath.Join(dir, "fips")
			for path, content := range map[string]string{
				fipsEnabled:                             enabled + "\n",
				filepath.Join(dir, "bin", "ssh-keygen"): "#!/bin/sh\nprintf '%s ' \"$2\" >> " + filepath.Join(dir, "types") + "\n",
			} {
				if err := os.WriteFile(path, []byte(content), 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := EnsureHostKeys(); err != nil {
				t.Error(err)
			}
			if got := content(filepath.Join(dir, "types")); got != want {
				t.Errorf("generated %q, want %q", got, want)
			}
		})
	}
}
