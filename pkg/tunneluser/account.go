package tunneluser

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// userdelBusy is userdel's exit status for a user with a running process.
const userdelBusy = 8

// Seams for tests.
var (
	procDir = "/proc"
	kill    = syscall.Kill
	// endTimeout is how long processes that come back or do not end are signalled.
	endTimeout = 6 * time.Second
	userdel    = func(username string) (string, error) {
		out, err := exec.Command("userdel", username).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
)

// deleteAccount deletes the system user and ends its connections. userdel
// refuses while the user has a process, such as sshd's for an open tunnel, so
// those of a tunnel-only account end first. A client may reconnect in between,
// so it tries for some seconds. passwd is the user's line there.
func deleteAccount(username, passwd string) error {
	uid := tunnelOnlyUID(passwd)
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		endProcesses(uid, username, start)
		out, err := userdel(username)
		if err == nil {
			break
		}
		var exit *exec.ExitError
		if uid != "" && errors.As(err, &exit) && exit.ExitCode() == userdelBusy && time.Since(start) < endTimeout {
			continue
		}
		if out != "" {
			err = errors.New(out)
		}
		if uid == "" {
			err = fmt.Errorf("%w. It is not a tunnel-only account, so it was not disconnected. To keep it, take it out of the groups %s and %s", err, GroupPasswordAuth, GroupKeyAuth)
		}
		return err
	}
	// A login that sshd accepted just before has the account's data already.
	for start := time.Now(); endProcesses(uid, username, start); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > endTimeout { // such as in a container without CAP_KILL
			fmt.Printf("Warning: open connections of %s could not be ended. Restart this server or container to end them\n", username)
			break
		}
	}
	return nil
}

// endProcesses signals the user's processes and says whether there were any.
// Those that still run 3 seconds after start are killed.
func endProcesses(uid, username string, start time.Time) bool {
	if uid == "" {
		return false
	}
	sig := syscall.SIGTERM
	if time.Since(start) > 3*time.Second {
		sig = syscall.SIGKILL
	}
	pids := processesOf(uid, username)
	for _, pid := range pids {
		_ = kill(pid, sig)
	}
	return len(pids) > 0
}

// tunnelOnlyUID returns the user's ID if its line in passwd is that of an
// account made by Create, and "" for others: someone can have put their own
// account, or that of a service, in a tunnel group too.
func tunnelOnlyUID(passwd string) string {
	f := strings.Split(strings.TrimSpace(passwd), ":")
	if len(f) != 7 || f[2] == "0" || !strings.HasPrefix(f[4], accountComment) || !slices.Contains([]string{"nologin", "false"}, filepath.Base(f[6])) {
		return ""
	}
	return f[2]
}

// processesOf returns the processes of a user by the same rule as userdel: one
// with another root directory belongs to a container, whose users can have the
// same IDs. It also returns those with which sshd logs the user in. They run as
// root, and have the name in their title from the first request on.
func processesOf(uid, username string) []int {
	entries, _ := os.ReadDir(procDir)
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(procDir, e.Name())
		if !hasOurRoot(dir) {
			continue
		}
		ids := processUIDs(dir)
		if slices.Contains(ids, uid) || !slices.ContainsFunc(ids, func(id string) bool { return id != "0" }) && isLogin(dir, username) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// hasOurRoot reports whether a process has the same root directory as this one.
// Docker and Podman do not let root look at that of other users' processes and of
// sshd, unless the container has CAP_SYS_PTRACE. What is mounted there, and the
// IDs of these mounts, can always be read.
func hasOurRoot(dir string) bool {
	theirs, err := os.Stat(filepath.Join(dir, "root"))
	if errors.Is(err, os.ErrPermission) {
		ours, _ := os.ReadFile(filepath.Join(procDir, "self", "mountinfo"))
		theirs, _ := os.ReadFile(filepath.Join(dir, "mountinfo"))
		return len(ours) > 0 && bytes.Equal(ours, theirs)
	}
	root, rootErr := os.Stat("/")
	return err == nil && rootErr == nil && os.SameFile(root, theirs)
}

// processUIDs returns the real, effective, saved and file system user ID.
func processUIDs(dir string) []string {
	status, _ := os.ReadFile(filepath.Join(dir, "status"))
	for line := range bytes.Lines(status) {
		if ids, ok := strings.CutPrefix(string(line), "Uid:"); ok {
			return strings.Fields(ids)
		}
	}
	return nil
}

func isLogin(dir, username string) bool {
	title, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	name, ok := strings.CutSuffix(strings.TrimRight(string(title), "\x00 "), " [priv]")
	return ok && (name == "sshd: "+username || name == "sshd-session: "+username) // the latter since OpenSSH 9.8
}

// OutliveConnection keeps the program and the commands it starts running if
// the terminal goes away: whoever deletes a user may be connected through that
// user's tunnel. After the returned function was called, the program ends with
// its terminal again, at once if that is gone already.
func OutliveConnection() (release func()) {
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	had := hasTerminal()
	return func() {
		hangup := make(chan os.Signal, 1)
		signal.Notify(hangup, syscall.SIGHUP) // Reset would leave it ignored
		go func() {
			<-hangup
			os.Exit(1)
		}()
		if had && !hasTerminal() {
			os.Exit(1)
		}
	}
}

func hasTerminal() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
}
