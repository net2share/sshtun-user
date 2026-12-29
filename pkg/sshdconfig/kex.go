package sshdconfig

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	// kexLine names what every version of OpenSSH has. In FIPS mode, sshd may not
	// be able to use it.
	kexLine = "KexAlgorithms " + curve25519 + "," + curve25519 + "@libssh.org"

	// pqKexLine takes the weak key exchanges out of sshd's defaults. It does not
	// name the post-quantum ones: they differ between versions, and sshd does
	// not start with a name that it does not know.
	pqKexLine = "KexAlgorithms -diffie-hellman-*,ecdh-*"

	curve25519 = "curve25519-sha256"
)

// RefreshKex lets sshd offer its post-quantum key exchanges, if it has any: it
// replaces kexLine in the base drop-in with pqKexLine. It leaves an edited line
// alone, and also ours if another setting decides, such as the crypto policy of
// RHEL. It reports whether it replaced the line, and does not reload sshd. It
// does nothing on a server that is not configured.
func RefreshKex() (bool, error) {
	if !IsConfigured() {
		return false, nil
	}
	path, err := filepath.EvalSymlinks(BaseConfig)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(old), "\n")
	if !slices.Contains(lines, kexLine) || !pqKexWorks() {
		return false, nil
	}
	for i, line := range lines {
		if line == kexLine {
			lines[i] = pqKexLine
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	write := func(data []byte) error {
		if err := writeAtomic(path, data); err != nil {
			return err
		}
		owner := info.Sys().(*syscall.Stat_t)
		return errors.Join(os.Chown(path, int(owner.Uid), int(owner.Gid)), os.Chmod(path, info.Mode().Perm()))
	}
	if err := write([]byte(strings.Join(lines, "\n"))); err != nil {
		return false, err
	}
	if err := CheckConfig(); err != nil {
		return false, errors.Join(err, write(old))
	}
	return true, nil
}

// pqKexWorks reports whether kexLine is in effect, and pqKexLine would add
// post-quantum key exchanges and keep curve25519. sshd -t cannot tell: in FIPS
// mode, pqKexLine takes out all that sshd has, which it accepts, and then
// nobody can log in. An invalid config is for Reload to report.
func pqKexWorks() bool {
	now, err := keyExchanges()
	if err != nil || "KexAlgorithms "+strings.Join(now, ",") != kexLine {
		return false
	}
	then, err := keyExchanges(pqKexLine)
	return err == nil && slices.Contains(then, curve25519) &&
		slices.ContainsFunc(then, func(name string) bool {
			return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
		})
}

// keyExchanges returns those that sshd would offer with these options.
func keyExchanges(options ...string) ([]string, error) {
	config, err := effectiveConfig(options...)
	for line := range strings.Lines(config) {
		if list, ok := strings.CutPrefix(strings.TrimSpace(line), "kexalgorithms "); ok {
			return strings.Split(list, ","), nil
		}
	}
	return nil, err
}
