package tunneluser

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCheckNewUsername(t *testing.T) {
	for _, name := range []string{"alice", "Bob_1", "a.b", "user-2", "x$"} {
		if err := checkNewUsername(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", "-x", ".", "..", ".x", "../../tmp/x", "a/b", "a:b", "a b", "a\nb", "a\x00"} {
		if checkNewUsername(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	for _, p := range []string{"simple", "with space:and;$ymbols", "\u067e\u0633\u0648\u0631\u062f", "tab\tinside", strings.Repeat("x", 1024)} {
		if err := checkPassword(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"x\nroot:new", "x\r", "a\x00", "", strings.Repeat("x", 1025)} {
		if checkPassword(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestValidatePublicKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	dsa := "ssh-dss " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x07ssh-dss and its numbers"))
	for _, k := range []string{dsa, dsa + " old", key + "\tcomment", key, key + " alice@laptop", key + " a comment with spaces"} {
		if err := ValidatePublicKey(k); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	for _, k := range []string{"", "ssh-ed25519 notakey", key[:len(key)-8], key + "\n" + key, "restrict " + key, "ssh-ed25519 " + key, "ssh-dss ", "ssh-dss " + strings.Fields(key)[1], "command=\"x\" " + key} {
		if ValidatePublicKey(k) == nil {
			t.Errorf("%q accepted", k)
		}
	}
}

// Create must refuse these before it changes anything: these errors come
// first, not those of the commands it would run.
func TestCreateChecksFirst(t *testing.T) {
	for _, tt := range []struct {
		cfg  Config
		want string
	}{
		{Config{Username: "../x", AuthMode: AuthModePassword, Password: "p"}, "name"},
		{Config{Username: "root", AuthMode: AuthModePassword, Password: "p"}, "not a tunnel user"},
		{Config{Username: "tunnel-test-user", AuthMode: AuthModePassword, Password: "p\nroot:p"}, "line break"},
		{Config{Username: "tunnel-test-user", AuthMode: AuthModePassword}, "password is empty"},
		{Config{Username: "tunnel-test-user", AuthMode: AuthModeKey, PublicKey: "x"}, "public key"},
	} {
		if err := Create(&tt.cfg); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: error %v, want %q", tt.cfg, err, tt.want)
		}
	}
	if err := SetPassword("tunnel-test-user", "p\nroot:p"); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Errorf("SetPassword: %v", err)
	}
}
