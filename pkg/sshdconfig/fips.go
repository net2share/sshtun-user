package sshdconfig

import (
	"os"
	"strings"
)

// fipsEnabled holds 1 if the kernel is in FIPS mode. Only tests change it.
var fipsEnabled = "/proc/sys/crypto/fips_enabled"

func fipsMode() bool {
	data, err := os.ReadFile(fipsEnabled)
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

// KeyWarning says so if a user may not be able to log in with a public key: in
// FIPS mode, sshd of RHEL refuses ed25519 keys.
func KeyWarning(publicKey string) string {
	if !strings.HasPrefix(publicKey, "ssh-ed25519 ") || !fipsMode() {
		return ""
	}
	return "this server is in FIPS mode, where sshd may refuse ssh-ed25519 keys. If the login fails, use an ecdsa-sha2-nistp256 or RSA key"
}

// baseConfig returns the content of the base drop-in. In FIPS mode, sshd may not
// be able to use curve25519 and chacha20 (RHEL 9 and 10), but offers them if the
// config names them, and then nobody can log in: the connection ends during the
// key exchange. Neither sshd -t nor sshd -T tells. So the content does not name
// them then. It leaves the key exchange to sshd, since what is allowed differs
// between versions. chacha20 needs no MAC, so clients without it may need one
// that they know, such as Dropbear.
func baseConfig(fips bool) string {
	if !fips {
		return baseConfigContent
	}
	return strings.NewReplacer(
		kexLine, "# Set up in FIPS mode, so without KexAlgorithms and chacha20, and with more MACs",
		"\nCiphers chacha20-poly1305@openssh.com,", "\nCiphers ",
		",hmac-sha2-512-etm@openssh.com\n", ",hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512\n",
	).Replace(baseConfigContent)
}
