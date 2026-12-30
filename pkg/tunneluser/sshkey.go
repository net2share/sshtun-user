package tunneluser

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"golang.org/x/crypto/ssh"
)

const (
	// AuthorizedKeysDir is where SSH keys are stored for tunnel users.
	AuthorizedKeysDir = "/etc/ssh/authorized_keys.d"
)

// ValidatePublicKey checks that key is one SSH public key, without options.
func ValidatePublicKey(key string) error {
	// Match common SSH public key formats
	pattern := `^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp\d+|ssh-dss) `
	matched, err := regexp.MatchString(pattern, key)
	if err != nil {
		return fmt.Errorf("failed to validate key: %w", err)
	}
	if !matched {
		return fmt.Errorf("invalid public key format")
	}
	if strings.ContainsAny(key, "\r\n\x00") {
		return fmt.Errorf("invalid public key: it must be a single line")
	}
	if fields := strings.Fields(key); fields[0] == "ssh-dss" {
		// x/crypto cannot parse these; sshd still can, where allowed to.
		prefix := binary.BigEndian.AppendUint32(nil, uint32(len(fields[0])))
		prefix = append(prefix, fields[0]...)
		if len(fields) < 2 {
			return fmt.Errorf("invalid public key: the key itself is missing")
		}
		if blob, err := base64.StdEncoding.DecodeString(fields[1]); err != nil || !bytes.HasPrefix(blob, prefix) {
			return fmt.Errorf("invalid public key: not an %s key", fields[0])
		}
		return nil
	}
	_, _, options, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	if len(options) > 0 { // such as the type pasted twice
		return fmt.Errorf("invalid public key: unexpected %q before the key", strings.Join(options, ","))
	}
	return nil
}

// SetupSSHKey configures an SSH public key for a tunnel user.
func SetupSSHKey(username, publicKey string) error {
	publicKey = strings.TrimSpace(publicKey)
	if err := ValidatePublicKey(publicKey); err != nil {
		return err
	}
	if err := sshdconfig.CheckKeyLogin(); err != nil {
		return err
	}

	// Create authorized_keys.d directory
	if err := os.MkdirAll(AuthorizedKeysDir, 0755); err != nil {
		return fmt.Errorf("failed to create authorized_keys.d: %w", err)
	}

	authKeysFile := filepath.Join(AuthorizedKeysDir, username)

	// Write the public key with restrictions
	// "restrict" enables all restrictions, "port-forwarding" re-enables just that
	content := fmt.Sprintf("restrict,port-forwarding %s\n", publicKey)
	if err := os.WriteFile(authKeysFile, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write authorized_keys file: %w", err)
	}

	// Set ownership to root
	if err := exec.Command("chown", "root:root", authKeysFile).Run(); err != nil {
		return fmt.Errorf("failed to set ownership: %w", err)
	}

	if err := allowKeyLogin(username); err != nil {
		return err
	}

	fmt.Printf("SSH public key configured at: %s\n", authKeysFile)
	if warning := sshdconfig.KeyWarning(publicKey); warning != "" {
		fmt.Printf("Warning: %s\n", warning)
	}
	return nil
}

// allowKeyLogin replaces the password field "!" that versions before v0.3.6
// gave key users. sshd reads it as a locked account when UsePAM is no.
func allowKeyLogin(username string) error {
	out, err := exec.Command("getent", "shadow", username).Output()
	if err != nil {
		return fmt.Errorf("failed to read the password field of %s: %w", username, err)
	}
	if f := strings.Split(string(out), ":"); len(f) < 2 || f[1] != "!" {
		return nil
	}
	if err := exec.Command("usermod", "--password", noPassword, username).Run(); err != nil {
		return fmt.Errorf("failed to allow key logins for %s: %w", username, err)
	}
	return nil
}
