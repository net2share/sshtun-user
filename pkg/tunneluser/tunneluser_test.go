package tunneluser

import (
	"crypto/ed25519"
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
	for _, p := range []string{"simple", "with space:and;$ymbols", "\u067e\u0633\u0648\u0631\u062f"} {
		if err := checkPassword(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"x\nroot:new", "x\r", "\t", "a\x00"} {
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
	for _, k := range []string{key, key + " alice@laptop", key + " a comment with spaces"} {
		if err := ValidatePublicKey(k); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	for _, k := range []string{"", "ssh-ed25519 notakey", key[:len(key)-8], key + "\n" + key, "restrict " + key, "command=\"x\" " + key} {
		if ValidatePublicKey(k) == nil {
			t.Errorf("%q accepted", k)
		}
	}
}
