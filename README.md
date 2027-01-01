# SSH Tunnel Users

Create restricted SSH users that can only open tunnels (SOCKS proxy, local port forwarding). The program is called `sshtun-user`.

## Features

- Creates system users with no shell access, no home directory
- Configures sshd with hardened settings, most of them for all logins of the server
- Supports both password and SSH key authentication
- Auto-generates secure passwords in interactive mode
- Installs and configures fail2ban for brute-force protection
- Blocks cron/at access for tunnel users
- Users can only create `-L` (local) and `-D` (SOCKS) tunnels, not `-R` (remote)
- Interactive menu for easy management
- Full user lifecycle: create, update, list, delete
- Clean uninstall of users and configuration

## Installation

[DNSTM](https://github.com/net2share/dnstm) installs `sshtun-user` and keeps it up to date. There, open it with `sudo dnstm ssh-users`.

### Quick Install (from releases)

```bash
curl -sSL https://raw.githubusercontent.com/net2share/sshtun-user/main/install.sh | sudo bash
```

### Build from Source

```bash
go build -o sshtun-user .
sudo mv sshtun-user /usr/local/bin/
```

## Usage

### Interactive Menu

Run without arguments to get an interactive menu:

```bash
sudo sshtun-user
```

The menu provides options to:
1. Create tunnel user
2. Update tunnel user
3. List tunnel users
4. Delete tunnel user
5. Configure sshd hardening
6. Uninstall

**Note:** Run "Configure sshd hardening" (option 5) first before creating users.

### CLI Commands

```bash
# Apply sshd hardening (run this first)
sudo sshtun-user configure

# Create a new tunnel user (interactive)
sudo sshtun-user create myuser

# Update an existing user (interactive)
sudo sshtun-user update myuser

# List all tunnel users
sudo sshtun-user list          # without a terminal: one "name<TAB>mode" line per user

# Delete a tunnel user (ends its open connections)
sudo sshtun-user delete myuser

# Uninstall - delete all users
sudo sshtun-user uninstall users

# Uninstall - remove configuration only (requires no users)
sudo sshtun-user uninstall config

# Uninstall - complete (users + configuration)
sudo sshtun-user uninstall all
```

### Non-Interactive Mode

```bash
# Create user with password (warning: visible in process list)
sudo sshtun-user create myuser --insecure-password "mypassword"

# Create user with SSH public key
sudo sshtun-user create myuser --pubkey "ssh-ed25519 AAAA..."

# Update user password
sudo sshtun-user update myuser --insecure-password "newpassword"

# Update user SSH key
sudo sshtun-user update myuser --pubkey "ssh-ed25519 AAAA..."

# Skip fail2ban during configure
sudo sshtun-user configure --no-fail2ban

# After upgrading: bring the sshd configuration and users up to this version
sudo sshtun-user configure --refresh
```

### Options

| Option                       | Description                                    |
| ---------------------------- | ---------------------------------------------- |
| `--insecure-password <pass>` | Set password (visible in the process list and the history, and in the log if you use `sudo`) |
| `--pubkey <key>`             | Set SSH public key for key-based auth          |
| `--no-fail2ban`              | Skip fail2ban installation/configuration       |
| `--refresh`                  | `configure` only: update a configured server   |
| `--version`, `-v`            | Show version                                   |
| `--help`, `-h`               | Show help                                      |

## Client Usage

After creating a tunnel user, clients can connect:

```bash
# SOCKS proxy on local port 1080
ssh -D 1080 -N tunneluser@server

# Local port forwarding
ssh -L 8080:internal-host:80 -N tunneluser@server
```

For key-based auth, add `-i <private_key>`. If the server is in FIPS mode, use an `ecdsa-sha2-nistp256` or RSA key: sshd may refuse ed25519 keys there.

## What Gets Configured

### SSHD Hardening (`/etc/ssh/sshd_config.d/99-tunnel-*.conf`)

The settings in `99-tunnel-base.conf` apply to every SSH login of the server, also to yours, unless a file that sshd reads earlier sets them: the algorithms, at most 3 attempts and 15 seconds to log in, and no X11, agent or Unix socket forwarding. No shell, no terminal and no remote forwarding are only for tunnel users.

- Modern crypto algorithms only: curve25519 and, where OpenSSH has them (8.9 and newer), post-quantum key exchanges; chacha20-poly1305, aes-gcm and aes-ctr. On RHEL and its relatives, the system's crypto policy decides instead. If the server is in FIPS mode during setup, sshd keeps its own key exchanges, chacha20-poly1305 is left out, and `hmac-sha2-256` and `-512` are added; a missing ed25519 host key is then not generated. Before you switch a configured server to FIPS mode, take `KexAlgorithms` and chacha20-poly1305 out of `99-tunnel-base.conf`: with them, nobody may be able to log in
- Connection rate limiting and keepalive
- Disabled: X11 forwarding, agent forwarding, remote forwarding, PTY
- ForceCommand prevents shell access
- Verbose logging for audit trails, but not of the sites that tunnel users visit (`99-tunnel-log.conf`)
- Key users can log in with their key only: no password, no keyboard-interactive
- On OpenSSH 9.8 and newer, logins from the server itself (`127.0.0.1`, `::1`) are exempt from login penalties (`99-tunnel-penalties.conf`)

Upgrading with `install.sh` runs `configure --refresh`, and so do user changes and opening the menu. The refresh:
- **Rewrites the key group's drop-in** (`99-tunnel-key.conf`) if an older version wrote it. Once rewritten, the file is yours to edit; removing its `# sshtun-user key config` line makes the next refresh rewrite it again. The password drop-in is left as it is.
- **Lets sshd offer its post-quantum key exchanges**, if it has any: replaces the `KexAlgorithms` line that versions up to v0.3.13 wrote to the base drop-in (`99-tunnel-base.conf`). An edited line and the rest of the file are left as they are, and so is the line if a setting read earlier decides, such as the crypto policy of RHEL. To keep curve25519 alone, swap the two names in it: `KexAlgorithms curve25519-sha256@libssh.org,curve25519-sha256`.
- **Adds the exemption from login penalties** if it is missing and you have not turned penalties off or set `PerSourcePenaltyExemptList` yourself.
- **Adds the log setting for tunnel users** (`99-tunnel-log.conf`) if it is missing, and the fail2ban jail it needs. It does not add the log setting, and says so, where fail2ban would then miss their wrong passwords (you edited our jail, set something for `[sshtunnel]` or a default `ignorecommand` in another file, or use only a jail of your own), or where sshd does not use PAM. Sessions that are open are logged as before until they reconnect.
- **Moves users** that older versions left in both groups to the group of their last mode switch.

sshd is reloaded only if its config passes `sshd -t`. If an older key drop-in has no `AuthorizedKeysFile` line and can't be refreshed, users can't be given key authentication until it is.

#### Login penalties

OpenSSH 9.8 and newer refuses an address for a while after failed logins. Users of a tunnel on the same server (such as a DNS tunnel) all connect from `127.0.0.1`, so a few wrong passwords of one would lock out all of them. The exemption prevents that, but failed logins through such a tunnel are then not slowed down, so use strong passwords or keys. sshd uses only the first `PerSourcePenaltyExemptList` it reads, so add further addresses to the one in `99-tunnel-penalties.conf`. To undo the exemption, empty that file and reload sshd; a deleted file is created again. If sshd does not reload with the exemption, it is taken out again, and the file says how to retry.

#### Log of tunnel users

For each connection through a tunnel that fails, sshd would log the site, next to the user's name. It has no finer setting for this than `LogLevel FATAL`, which also hides its messages about their failed logins, so jails and other tools that read only those, such as fail2ban's own `[sshd]` jail, no longer see them. A `LogLevel` you set for these users earlier in sshd's config takes precedence. The journal still shows, under the same process ID, the address a user connected from and when they logged in and out, and PAM logs wrong passwords. To get sshd's messages back, empty `99-tunnel-log.conf` and reload sshd; a deleted file is created again.

### User Groups

- `sshtunnel-password`: Users with password authentication
- `sshtunnel-key`: Users with SSH key authentication

Tunnel users are detected by their membership in these groups.

### Additional Restrictions

- Users are added to `/etc/cron.deny` and `/etc/at.deny` to prevent scheduled tasks. A missing file is created only where everybody may use cron without it (Debian, Ubuntu and their relatives), and deleted with the last user. Elsewhere, and for `at`, only root may schedule tasks without the file. If you install `at` or `cron` later, users created before are not in its deny file; without a shell, they cannot use it either
- Users are created as system users with `/usr/sbin/nologin` shell

### fail2ban (`/etc/fail2ban/jail.d/sshtunnel.conf`)

- Bans IPs after 5 failed attempts in 10 minutes
- 1-hour ban, doubling for repeat offenders (max 1 week)
- Reads the systemd journal, and uses nftables or iptables, whichever is installed, if the default ban action's tool is missing
- Setup fails with a warning if a jail does not become active

There are two jails, since sshd itself logs nothing about failed logins of tunnel users: `sshtunnel` counts sshd's messages, and `sshtunnel-pam` PAM's. PAM logs a connection once, however many passwords it tries (at most 3). If you edited the file, or use a jail of your own, add this to it, with your ports and limits, and the `banaction` line of `[sshtunnel]` if it has one. Then run `fail2ban-client reload` and `sshtun-user configure --refresh`:

```ini
[sshtunnel-pam]
enabled = true
port = ssh
filter = pam-generic[_ttys_re=ssh]
journalmatch = SYSLOG_FACILITY=10
ignorecommand = g=$(id -nG -- "<F-USER>") && ! echo "$g" | grep -qwE "sshtunnel-(password|key)"
backend = systemd
```

The `ignorecommand` leaves other users to the jail that counts sshd's messages. It replaces a default one of yours; exempt addresses with `ignoreip` instead. Settings of yours for `[sshtunnel]` in a `.local` file do not apply to `[sshtunnel-pam]`.

The jails cover the ports sshd listens on when they are set up. After changing sshd's port, run `sshtun-user configure --refresh`; it leaves an edited file alone. fail2ban ignores the server's own addresses, so logins that arrive through a tunnel on the same server (such as a DNS tunnel) are not banned. If the tunnel ends on another server, all its users come from the address of that server: add it to `ignoreip` under `[DEFAULT]` in `/etc/fail2ban/jail.local`, or a few wrong passwords of one user lock out all of them. With OpenSSH 9.8 or newer, also add it to `PerSourcePenaltyExemptList` in `99-tunnel-penalties.conf`; an older sshd does not start with that line. Failed logins through that tunnel are then not slowed down, so use keys or strong passwords.

Up to v0.3.7 the generated jail never worked. `sshtun-user configure --refresh`, the menu, and creating or updating a user replace it if it was not edited. If fail2ban is neither running nor enabled at boot, it stays off, and they say how to turn it on.

## Uninstall

The uninstall command provides options to clean up:

```bash
# Delete all tunnel users only
sudo sshtun-user uninstall users

# Remove configuration only (groups, sshd config) - requires no users
sudo sshtun-user uninstall config

# Complete uninstall (users + sshd config + groups)
sudo sshtun-user uninstall all
```

Or use the interactive menu for guided uninstall with confirmation prompts.

Only accounts that sshtun-user created are deleted this way. If you put another account in a tunnel group, such as your own, `uninstall users` leaves it alone, and `uninstall all` stops before it changes anything: take the account out of the group first (`gpasswd -d NAME sshtunnel-key`, or `usermod -g OTHER_GROUP NAME` if it is the account's primary group).

## What Tunnel Users Can Reach

Local forwarding (`-L`, `-D`) reaches everything the server itself can reach, including services on its own `127.0.0.1` and private network. Give those services a login, or block the tunnel groups with a firewall rule. For example, for a service on port 8080:

```bash
for g in sshtunnel-password sshtunnel-key; do
  sudo iptables -I OUTPUT -o lo -p tcp --dport 8080 -m owner --gid-owner "$g" -j REJECT
  sudo ip6tables -I OUTPUT -o lo -p tcp --dport 8080 -m owner --gid-owner "$g" -j REJECT
done
```

These rules are gone after a reboot unless you save them, for example with `iptables-persistent`.

## Supported Distributions

Needs systemd, and OpenSSH 8.2 or newer with `/etc/ssh/sshd_config` in place.

- Fedora, and version 9 or newer of RHEL, CentOS Stream, Rocky, Alma and Oracle Linux (dnf)
- Debian, Ubuntu, Linux Mint, Pop!\_OS (apt)
- Arch, Manjaro, EndeavourOS (pacman)
- openSUSE Leap, SLES (zypper)

## License

[MIT](LICENSE)
