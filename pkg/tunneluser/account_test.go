package tunneluser

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const con1 = "con1:x:999:1002:SSH tunnel only (key):/nonexistent:/usr/sbin/nologin\n"

func TestTunnelOnlyUID(t *testing.T) {
	for passwd, want := range map[string]string{
		con1: "999",
		"con1:x:999:1002:SSH tunnel only (password):/nonexistent:/bin/false": "999",
		"con1:x:999:1002:SSH tunnel only (key):/nonexistent:/bin/bash\n":     "", // was given a shell
		"con1:x:0:0:SSH tunnel only (key):/nonexistent:/usr/sbin/nologin\n":  "",
		"admin:x:1000:1000:Admin:/home/admin:/bin/bash\n":                    "", // must not be logged out
		"www:x:33:33:www:/var/www:/usr/sbin/nologin\n":                       "", // nor a service be stopped
		"": "",
	} {
		if got := tunnelOnlyUID(passwd); got != want {
			t.Errorf("%q: got %q, want %q", passwd, got, want)
		}
	}
}

// fakeProc makes processesOf read a directory of the test. The returned
// function adds a process.
func fakeProc(t *testing.T) func(pid, root, uids, title string) {
	procDir = t.TempDir()
	t.Cleanup(func() { procDir = "/proc" })
	return func(pid, root, uids, title string) {
		dir := filepath.Join(procDir, pid)
		for _, err := range []error{
			os.Mkdir(dir, 0o755),
			os.WriteFile(filepath.Join(dir, "status"), fmt.Appendf(nil, "Name:\tx\nUid:\t%s\nGid:\t999\t999\t999\t999\n", uids), 0o644),
			os.WriteFile(filepath.Join(dir, "cmdline"), []byte(title+"\x00\x00\x00"), 0o644),
			os.Symlink(root, filepath.Join(dir, "root")),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestProcessesOf(t *testing.T) {
	add := fakeProc(t)
	user, root, container := "999\t999\t999\t999", "0\t0\t0\t0", t.TempDir()
	add("10", "/", user, "sshd-session: con1")
	add("11", "/", "0\t0\t999\t0", "x")
	add("12", "/", root, "sshd-session: con1 [priv]")
	add("13", "/", root, "sshd: con1 [priv]")
	add("20", "/", "9990\t9990\t9990\t9990", "x")
	add("21", "/", root, "sshd: con10 [priv]")
	add("22", "/", root, "sshd: root [priv]")
	add("23", "/", root, "vi sshd: con1 [priv]")
	add("24", "/", root, "sshd: con1")
	add("25", "/", "1000\t1000\t1000\t1000", "sshd: con1 [priv]") // anyone can take this title
	add("26", container, user, "postgres")
	add("27", container, root, "sshd: con1 [priv]")
	add("28", filepath.Join(container, "gone"), user, "x") // ended in between
	add("self", "/", user, "x")

	got := processesOf("999", "con1")
	slices.Sort(got)
	if !slices.Equal(got, []int{10, 11, 12, 13}) {
		t.Errorf("got %v, want [10 11 12 13]", got)
	}
}

// fakeUserdel refuses like userdel while the user has a process, and ends
// processes that get a signal, except the very first time.
func fakeUserdel(t *testing.T, onSuccess func()) *[]syscall.Signal {
	oldKill, oldUserdel := kill, userdel
	t.Cleanup(func() { kill, userdel = oldKill, oldUserdel })
	var signals []syscall.Signal
	kill = func(pid int, sig syscall.Signal) error {
		signals = append(signals, sig)
		if len(signals) == 1 {
			return nil // still busy when userdel runs
		}
		return os.Rename(filepath.Join(procDir, fmt.Sprint(pid)), filepath.Join(procDir, fmt.Sprintf("ended-%d", pid)))
	}
	userdel = func(string) (string, error) {
		if len(processesOf("999", "")) > 0 {
			return "userdel: user con1 is currently used by process 10", exec.Command("sh", "-c", "exit 8").Run()
		}
		onSuccess()
		return "", nil
	}
	return &signals
}

func TestDeleteAccountEndsConnections(t *testing.T) {
	add := fakeProc(t)
	add("10", "/", "999\t999\t999\t999", "sshd: con1")
	signals := fakeUserdel(t, func() {
		add("11", "/", "0\t0\t0\t0", "sshd: con1 [priv]") // a login that was under way
	})
	if err := deleteAccount("con1", con1); err != nil {
		t.Fatal(err)
	}
	if left := processesOf("999", "con1"); len(left) > 0 || !slices.Equal(*signals, []syscall.Signal{syscall.SIGTERM, syscall.SIGTERM, syscall.SIGTERM}) {
		t.Errorf("left: %v, signals: %v", left, *signals)
	}
}

func TestDeleteAccountLeavesOthersRunning(t *testing.T) {
	add := fakeProc(t)
	add("10", "/", "999\t999\t999\t999", "bash")
	signals := fakeUserdel(t, func() { t.Error("deleted") })
	err := deleteAccount("con1", "con1:x:999:999:Admin:/home/admin:/bin/bash\n")
	if err == nil || !strings.Contains(err.Error(), "used by process 10") || !strings.Contains(err.Error(), "not a tunnel-only account") || len(*signals) > 0 {
		t.Errorf("error: %v, signals: %v", err, *signals)
	}
}

// Without CAP_SYS_PTRACE, as in Docker and Podman, root cannot look at the root
// directory of a user's processes.
func TestProcessesOfWithoutPtrace(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	add := fakeProc(t)
	locked := t.TempDir()
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	const mounts = "21 20 0:20 / / rw - overlay overlay rw\n"
	for pid, p := range map[string]struct{ uids, title, mounts string }{
		"self": {"0\t0\t0\t0", "sshtun-user", mounts},
		"10":   {"999\t999\t999\t999", "sshd: con1", mounts},
		"11":   {"0\t0\t0\t0", "sshd: con1 [priv]", mounts},
		"20":   {"999\t999\t999\t999", "postgres", "31 30 0:30 / / rw - overlay overlay rw\n"}, // in another container
		"21":   {"999\t999\t999\t999", "x", ""},                                                // in a chroot
	} {
		add(pid, filepath.Join(locked, "root"), p.uids, p.title)
		if err := os.WriteFile(filepath.Join(procDir, pid, "mountinfo"), []byte(p.mounts), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := processesOf("999", "con1")
	slices.Sort(got)
	if !slices.Equal(got, []int{10, 11}) {
		t.Errorf("got %v, want [10 11]", got)
	}

	// Two files that cannot be read are not the same mounts.
	if err := os.WriteFile(filepath.Join(procDir, "self", "mountinfo"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := processesOf("999", "con1"); len(got) > 0 {
		t.Errorf("without our own mounts: got %v, want none", got)
	}
}

// In a container without CAP_KILL, the account is deleted, and what is left is
// not kept secret.
func TestDeleteAccountCannotEnd(t *testing.T) {
	fakeProc(t)("10", "/", "999\t999\t999\t999", "sshd: con1")
	fakeUserdel(t, func() {})
	defer func(old time.Duration) { endTimeout = old }(endTimeout)
	endTimeout = 100 * time.Millisecond
	kill = func(int, syscall.Signal) error { return syscall.EPERM }
	userdel = func(string) (string, error) { return "", nil }
	for _, want := range []string{"Warning: open connections of con1 could not be ended", ""} {
		out := captureOutput(t, func() {
			if err := deleteAccount("con1", con1); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(out, want) || want == "" && out != "" {
			t.Errorf("said %q, want %q", out, want)
		}
		if err := os.Rename(filepath.Join(procDir, "10"), filepath.Join(procDir, "ended")); want != "" && err != nil {
			t.Fatal(err)
		}
	}
}

func captureOutput(t *testing.T, f func()) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func(old *os.File) { os.Stdout = old }(os.Stdout)
	os.Stdout = file
	f()
	file.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
