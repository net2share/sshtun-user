package sshdconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshot(t *testing.T) {
	dir := t.TempDir()
	main, added := filepath.Join(dir, "main"), filepath.Join(dir, "added")
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(main, "Port 22\n")
	restore, err := snapshot(main, added, filepath.Join(dir, "never"))
	if err != nil {
		t.Fatal(err)
	}
	write(main, "Include x\nPort 22\n")
	write(added, "x")
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(main); string(got) != "Port 22\n" {
		t.Errorf("main is %q", got)
	}
	if fi, err := os.Stat(main); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("mode changed: %v %v", fi, err)
	}
	if _, err := os.Stat(added); !os.IsNotExist(err) {
		t.Errorf("the added file is still there: %v", err)
	}
	if _, err := snapshot(dir); err == nil {
		t.Error("an unreadable file is not an error")
	}
}
