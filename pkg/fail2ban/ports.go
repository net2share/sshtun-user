package fail2ban

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// defaultPort is the jail's port setting for sshd on port 22 only.
const defaultPort = "ssh"

// sshPort returns the jail's port setting for the ports sshd listens on: its
// own, and those of the systemd socket that starts it. It returns "" if it
// cannot find out.
func sshPort() string {
	var listen []string
	if out, err := run("sshd", "-T"); err == nil {
		listen = sshdListen(out)
	}
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		if _, err := run("systemctl", "is-active", "--quiet", unit); err != nil {
			continue
		}
		if out, err := run("systemctl", "show", "--property=Listen", "--value", unit); err == nil {
			for _, line := range strings.Split(out, "\n") {
				addr, _, _ := strings.Cut(line, " ") // "[::]:22 (Stream)"
				listen = append(listen, addr)
			}
		}
	}
	return portSetting(listen)
}

// sshdListen returns the listen addresses in the output of 'sshd -T'. Its
// port lines are left out: they say 22 also where every ListenAddress has a
// port of its own.
func sshdListen(config string) []string {
	var listen []string
	for _, line := range strings.Split(config, "\n") {
		if addr, ok := strings.CutPrefix(line, "listenaddress "); ok {
			addr, _, _ = strings.Cut(addr, " ") // "... rdomain x"
			listen = append(listen, addr)
		}
	}
	return listen
}

func portSetting(listen []string) string {
	var ports []int
	for _, addr := range listen {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			continue // a socket path, or a listener for vsock
		}
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			ports = append(ports, n)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) == 1 && ports[0] == 22 {
		return defaultPort
	}
	var s []string
	for _, p := range ports {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ",")
}

var portLine = regexp.MustCompile(`(?m)^port = (.*)$`)

// uneditedPort returns the port setting of a jail that is exactly as
// sshtun-user v0.3.8 or later wrote it.
func uneditedPort(content string) (string, bool) {
	m := portLine.FindStringSubmatch(content)
	if m == nil {
		return "", false
	}
	for _, journal := range []bool{false, true} {
		for _, banaction := range []string{"", "nftables-multiport", "iptables-multiport"} {
			if content == jail(m[1], journal, banaction) {
				return m[1], true
			}
		}
	}
	return "", false
}
