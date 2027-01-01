package tunneluser

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestForeign(t *testing.T) {
	oldLine, oldGIDs, oldList, oldDelete := passwdLine, tunnelGIDs, listAll, deleteOne
	t.Cleanup(func() { passwdLine, tunnelGIDs, listAll, deleteOne = oldLine, oldGIDs, oldList, oldDelete })
	tunnelGIDs = func() []string { return []string{"1001", "1002"} }
	lines := map[string]string{
		"con1":  strings.TrimSpace(con1),
		"shell": "shell:x:998:1002:SSH tunnel only (password):/nonexistent:/bin/bash", // still from here
		"ali":   "ali:x:997:1001:Ali, from work:/nonexistent:/usr/sbin/nologin",       // another comment
		"admin": "admin:x:1000:1000:Admin:/home/admin:/bin/bash",
		"www":   "www:x:33:33:www:/var/www:/usr/sbin/nologin",
		"plain": "plain:x:1000:1000::/home/plain:/bin/sh",
		"prim":  "prim:x:1001:1002::/home/prim:/bin/bash",
		"nohom": "nohom:x:996:996::/nonexistent:/usr/sbin/nologin",
		"gone":  "", // only the groups have it
	}
	passwdLine = func(username string) string { return lines[username] }
	var users []UserInfo
	for _, name := range []string{"con1", "admin", "gone", "www", "shell", "plain", "ali", "prim", "nohom"} {
		users = append(users, UserInfo{Username: name})
	}
	foreign := []string{"admin", "www", "plain", "prim", "nohom"}
	if got := Foreign(users); !slices.Equal(got, foreign) {
		t.Errorf("got %v", got)
	}
	var tried []string
	listAll = func() ([]UserInfo, error) { return users, nil }
	deleteOne = func(name string) error {
		tried = append(tried, name)
		if name == "shell" {
			return errors.New("busy")
		}
		return nil
	}
	deleted, err := DeleteAllUsers()
	if !slices.Equal(tried, []string{"con1", "gone", "shell", "ali"}) || !slices.Equal(deleted, []string{"con1", "gone", "ali"}) || err == nil || !strings.Contains(err.Error(), "shell: busy") {
		t.Errorf("tried to delete %v, deleted %v, error %v", tried, deleted, err)
	}
	if err := CheckUninstall(users); err == nil || !strings.Contains(err.Error(), strings.Join(foreign, ", ")) {
		t.Errorf("a complete uninstall: %v", err)
	}
	if err := CheckUninstall(users[:1]); err != nil {
		t.Errorf("only users from here: %v", err)
	}
}

// getent takes a name of digits for a user ID.
func TestAccountWithNameOfDigits(t *testing.T) {
	dir := t.TempDir()
	old := passwdFile
	t.Cleanup(func() { passwdFile = old })
	passwdFile = filepath.Join(dir, "passwd")
	const digits, other = "0999:x:1001:997:" + accountComment + ":/nonexistent:/usr/sbin/nologin", "ldap:x:5000:5000::/home/ldap:/bin/bash"
	for path, content := range map[string]string{
		passwdFile:                   "root:x:0:0:root:/root:/bin/bash\n09:x:7:7::/:/bin/sh\n" + digits + "\n",
		filepath.Join(dir, "getent"): "#!/bin/sh\ncase $2 in nobody-here) exit 2;; ldap) echo '" + other + "';; *) echo 'anna:x:999:997::/home/anna:/bin/bash';; esac\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	for name, want := range map[string]string{"0999": digits, "999": "", "ldap": other, "nobody-here": ""} {
		if got := accountLine(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if err := CheckDelete("0999"); err != nil {
		t.Error(err)
	}
	if err := CheckDelete("ldap"); err == nil || !strings.Contains(err.Error(), "'sshtun-user delete ldap --force'") {
		t.Errorf("an account of someone else: %v", err)
	}
}
