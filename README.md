# SSH Tunnel Users

[فارسی](docs/fa/README.md)

`sshtun-user` creates SSH accounts on a Linux server that can only open tunnels. Such a user has no shell, no terminal and no files: the account is good for a SOCKS proxy or for forwarding a local port, for example to give other people a way to the internet through your server.

It also hardens the SSH server and sets up fail2ban against password guessing.

## Before you start

**The setup changes SSH for all logins of the server, also yours.**

- **Keep your session open** until a new login works.
- **At most 3 attempts to log in.** An SSH agent with many keys can use them up before the right one. Then log in with `ssh -o IdentitiesOnly=yes -i KEYFILE …`.
- **fail2ban bans an address after 5 failed logins in 10 minutes,** for an hour or longer. This also counts for your own logins and for root.
- **Some things no longer work for anybody:** X11, agent and Unix socket forwarding, and SSH programs that know only old encryption. Ports that somebody forwards with `-R` can be reached only from the server itself.
- **Never put your own account or root into the groups `sshtunnel-password` and `sshtunnel-key`.** It would lose its shell, and maybe every way to log in.

More is in [What gets configured](#what-gets-configured).

**Tunnel users can reach everything that the server can reach,** also services on its `127.0.0.1` and in its private network, see [What tunnel users can reach](#what-tunnel-users-can-reach).

## Install

If you use [DNSTM](https://github.com/net2share/dnstm#readme), you have it already: run `sudo dnstm ssh-users`. DNSTM also keeps it up to date.

Without DNSTM:

```sh
curl -sSL https://raw.githubusercontent.com/net2share/sshtun-user/main/install.sh | sudo bash
```

It needs systemd, OpenSSH 8.2 or newer, and the file `/etc/ssh/sshd_config`, see [Supported systems](#supported-systems).

## Create the first user

```sh
sudo sshtun-user
```

1. Choose "Configure sshd hardening". It asks whether you want that, and whether to turn on fail2ban if it is not installed yet. The cursor stands on "No" both times, so choose "Yes".
2. Open a second terminal, and check that you can still log in to the server. **If not,** do not close the first one, and run `sudo sshtun-user uninstall config` there. It removes these settings again. If a login still fails, look at the line `Include` at the top of `/etc/ssh/sshd_config`: if the program has added it, the other files in `/etc/ssh/sshd_config.d` count since then, too.
3. Choose "Create tunnel user". You can log the user in with a password or with an SSH key. If you leave the password empty, you get a random one.

Later, the same menu changes, lists and deletes users.

## Connect

On your computer, with the name of the user and the address of the server:

```sh
# A SOCKS5 proxy on 127.0.0.1, port 1080
ssh -N -D 127.0.0.1:1080 USER@SERVER

# Or one port: 127.0.0.1:8080 leads to port 80 of intern.example
ssh -N -L 127.0.0.1:8080:intern.example:80 USER@SERVER
```

After the login, it prints nothing and keeps running. Without `-N`, it ends at once, because the user has no shell. For a user with a key, add `-i KEYFILE`.

Through a DNS tunnel, see [A tunnel for browsers](https://net2share.com/dnstm/client/#a-tunnel-for-browsers) in the docs of DNSTM.

## Commands

**These commands do not ask whether you are sure.** Only the menu does.

```sh
sudo sshtun-user configure              # Set up sshd and fail2ban. Changes all logins, see above
sudo sshtun-user create anna            # Asks for a password or a key
sudo sshtun-user update anna            # A new password or key
sudo sshtun-user list                   # All tunnel users
sudo sshtun-user delete anna            # Delete the account, and end its connections
```

`delete NAME` deletes only accounts that `sshtun-user` has created. With `--force`, it also deletes another account that is in one of the two tunnel groups. Its home folder stays.

### In scripts

```sh
sudo sshtun-user configure
sudo sshtun-user create anna --pubkey "ssh-ed25519 AAAA..."
sudo sshtun-user list                   # Without a terminal: one line "name<TAB>mode" for each user
```

| Flag | For | What it does |
| --- | --- | --- |
| `--pubkey KEY` | `create`, `update` | The user logs in with this SSH key only. One key for each user, and a new one takes the place of the old one. Security keys (`sk-…`) and options before the key do not work |
| `--insecure-password PASSWORD` | `create`, `update` | The user logs in with this password. Other users of the server can see it in the list of processes, your shell saves it in its history, and `sudo` writes it to the log. So prefer a key |
| `--force` | `delete` | Also delete an account that `sshtun-user` did not create |
| `--no-fail2ban` | `configure`, `create` | Leave fail2ban alone. Then check that something else counts the wrong passwords of tunnel users, because [sshd does not log them](#log-of-tunnel-users) |
| `--refresh` | `configure` | Bring a server that is set up already to the state of this version, see [Updates](#updates) |
| `--version`, `-v` | | Show the version |

Use only one of `--pubkey` and `--insecure-password`. Both together are an error.

## What tunnel users can reach

With `-L` and `-D`, tunnel users connect from the server. So they reach what the server reaches: its own `127.0.0.1`, its private network, and its own SSH port. Give services there a login. And let root and the other accounts of the server log in with a key only: passwords that somebody tries through a tunnel are not slowed down.

You can also block single services with the firewall. This blocks port 8080 of the server itself for tunnel users:

```sh
for g in sshtunnel-password sshtunnel-key; do
  sudo iptables -I OUTPUT -o lo -p tcp --dport 8080 -m owner --gid-owner "$g" -j REJECT
  sudo ip6tables -I OUTPUT -o lo -p tcp --dport 8080 -m owner --gid-owner "$g" -j REJECT
done
```

These rules are gone after a restart unless you save them, for example with `iptables-persistent`. They do not protect other machines in your network.

## Uninstall

If you use DNSTM, do this first, and uninstall DNSTM after that. Uninstalling DNSTM removes the program `sshtun-user`, but leaves the users and the SSH settings.

In the menu, choose Uninstall. Or use one of these commands, which do not ask:

```sh
sudo sshtun-user uninstall all       # Users and settings
sudo sshtun-user uninstall config    # The settings, if there are no users
sudo sshtun-user uninstall users     # Only the users
```

- **Removed with the settings:** the files `99-tunnel-*.conf`, also with your changes in them, the jail of fail2ban, and the two groups.
- **What stays:** the program itself (remove it with `sudo rm /usr/local/bin/sshtun-user`), fail2ban, the `Include` line in `sshd_config`, host keys that were missing before, and firewall rules of your own.
- **Accounts that `sshtun-user` did not create** are not deleted here. If one is in a tunnel group, `uninstall config` and `uninstall all` stop before they change anything. Take it out of the group first: `sudo gpasswd -d NAME sshtunnel-key`, or `sshtunnel-password`. If it is the primary group of the account, use `sudo usermod -g OTHER_GROUP NAME`.

---

The rest of this page is for people who want to know the details.

## What gets configured

### sshd

The settings are in `/etc/ssh/sshd_config.d/99-tunnel-*.conf`. If a file that sshd reads earlier has the same setting, that one counts. For tunnel users, a setting in a `Match` block wins over one for all logins, no matter which of them sshd reads first. If `sshd_config` does not read this folder yet, `configure` adds an `Include` line, which also turns on other files in it. It makes host keys that are missing, and reloads sshd only if `sshd -t` finds no mistake.

**For all logins** (`99-tunnel-base.conf`):

- **Encryption:** only modern methods. Key exchange with curve25519 and, from OpenSSH 8.9 on, post-quantum methods; chacha20-poly1305, aes-gcm and aes-ctr; only `-etm` MACs. On RHEL and its relatives, the crypto policy of the system decides instead.
- **Limits:** 3 attempts and 15 seconds to log in, 10 sessions for each connection. If 50 or more connections are waiting to log in, sshd refuses some new ones. A connection that does not answer for 90 seconds ends.
- **Off:** X11, agent and Unix socket forwarding, `ssh -w`, and empty passwords. Ports that somebody forwards with `-R` listen only on `127.0.0.1`. On Fedora, RHEL and its relatives, a file of the system can leave X11 on for normal logins.
- **Messages:** `LogLevel VERBOSE`, and no message of the day and no "last login" from sshd.
- **Others:** compression on, no DNS lookups of the clients, and no marks for the kind of traffic (`IPQoS`).

**Only for tunnel users** (`99-tunnel-password.conf`, `99-tunnel-key.conf` and `99-tunnel-restrict.conf`):

- No shell, no terminal, no commands, and no `-R`.
- No X11, agent or Unix socket forwarding, and no `ssh -w`.
- 3 sessions for each connection.
- Users with a key can log in only with the key, and users with a password only with the password.

The accounts are system users with the shell `/usr/sbin/nologin`. Their keys are in `/etc/ssh/authorized_keys.d/`. They also cannot run anything with `cron` or `at`, and are added to `/etc/cron.deny` and `/etc/at.deny` where these files are in use.

### Groups

Users are in the group `sshtunnel-password` or `sshtunnel-key`. Every account in one of these groups is treated as a tunnel user.

### fail2ban

`configure` installs fail2ban and turns it on. The settings are in `/etc/fail2ban/jail.d/sshtunnel.conf`:

- A ban after 5 failed logins in 10 minutes, for an hour. The next ones are longer, up to a week.
- They are for the ports on which sshd listens when you run `configure`. After a change of the port, run `sudo sshtun-user configure --refresh`. If you have edited the file, change the port there yourself.
- There are two jails: `sshtunnel` reads the messages of sshd, and `sshtunnel-pam` those of PAM, because sshd does not log the failed logins of tunnel users.
- If you turn fail2ban off later, an update leaves it off.

**If fail2ban could not be installed,** you get a warning, and nothing protects the server against password guessing. Install fail2ban yourself, on RHEL and its relatives from EPEL. Then, before you create users, run `sudo sshtun-user uninstall config` and `sudo sshtun-user configure`.

**Logins through a tunnel are not banned:** fail2ban ignores the addresses of the server itself, and all users of a DNS tunnel on this server come from `127.0.0.1`. So give tunnel users strong passwords or keys.

**If the tunnel ends on another server,** all its users come from the address of that server, and a few wrong passwords of one user lock out all of them. To prevent that:

1. Add the address to `ignoreip` below `[DEFAULT]` in `/etc/fail2ban/jail.local`.
2. With OpenSSH 9.8 or newer, also add it to `PerSourcePenaltyExemptList` in `99-tunnel-penalties.conf`. An older sshd does not start with this line.
3. Run `sudo fail2ban-client reload`.
4. Run `sudo sshtun-user configure --refresh`. It checks the settings of sshd before it loads them.

Failed logins through that tunnel are then not slowed down, so use keys or strong passwords.

**If you have edited `sshtunnel.conf`, or use a jail of your own,** add this part to it, with your ports and limits, and the `banaction` line of `[sshtunnel]` if it has one. Then run `sudo fail2ban-client reload` and `sudo sshtun-user configure --refresh`:

```ini
[sshtunnel-pam]
enabled = true
port = ssh
filter = pam-generic[_ttys_re=ssh]
journalmatch = SYSLOG_FACILITY=10
ignorecommand = g=$(id -nG -- "<F-USER>") && ! echo "$g" | grep -qwE "sshtunnel-(password|key)"
backend = systemd
```

The `ignorecommand` leaves other users to the jail that reads the messages of sshd. An `ignorecommand` of your own in `[DEFAULT]` does not count for this jail: exempt addresses with `ignoreip` instead. Settings of yours for `[sshtunnel]` in a `.local` file do not count for `[sshtunnel-pam]`.

### Login penalties

OpenSSH 9.8 and newer refuses an address for a while after failed logins. All users of a tunnel on this server come from `127.0.0.1`, so a few wrong passwords of one of them would lock out all the others. So `99-tunnel-penalties.conf` exempts logins from the server itself.

- sshd uses only the first `PerSourcePenaltyExemptList` that it reads. So add other addresses to the one in this file.
- To turn the exemption off, empty the file and run `sudo sshtun-user configure --refresh`. If you delete it, it comes back.

### Log of tunnel users

sshd would write each site that a tunnel user cannot reach into the log, next to the name of the user. `99-tunnel-log.conf` prevents that with `LogLevel FATAL` for tunnel users. sshd has no finer setting, so its messages about their failed logins are gone as well, and other tools that read only those no longer see them, such as the jail `[sshd]` of fail2ban.

The log still shows from which address a user connects, and when they log in and out. Wrong passwords are in the messages of PAM. To get all messages of sshd back, empty the file and run `sudo sshtun-user configure --refresh`. If you delete it, it comes back.

### Updates

`install.sh`, an update of DNSTM, the menu, `create` and `update` bring the settings of an older version up to date. `sudo sshtun-user configure --refresh` does it by hand. All of them can change the files above and reload sshd without asking.

Your changes stay, with these exceptions:

- **The line `KexAlgorithms`** of older versions is replaced, so that sshd offers its post-quantum methods. To use curve25519 alone, write `KexAlgorithms curve25519-sha256@libssh.org,curve25519-sha256` into `99-tunnel-base.conf`, with the two names in this order.
- **`99-tunnel-key.conf`** is written again if it is from an older version, or if the line `# sshtun-user key config: 2` is missing.

An update adds `99-tunnel-restrict.conf` if it is missing. What you have set yourself in `99-tunnel-password.conf` or `99-tunnel-key.conf` counts before it. To turn it off, empty the file and run `sudo sshtun-user configure --refresh`. If you delete it, it comes back.

An update does not add `99-tunnel-log.conf` if fail2ban would then miss the wrong passwords of tunnel users, for example because you have edited the jail, or if sshd does not use PAM. `sudo sshtun-user configure --refresh` then says so.

### FIPS mode

- **Before you switch a server that is set up already to FIPS mode,** take the line `KexAlgorithms` and the name `chacha20-poly1305@openssh.com` out of `99-tunnel-base.conf`. Otherwise, nobody may be able to log in any more.
- If the server is in FIPS mode when you run `configure`, `sshtun-user` leaves both out itself, and adds `hmac-sha2-256` and `hmac-sha2-512`.
- Users need a key of the type `ecdsa-sha2-nistp256` or RSA, because sshd may refuse ed25519 there.

## Supported systems

- Debian, Ubuntu, Linux Mint, Pop!\_OS
- Fedora, and from version 9 on RHEL, CentOS Stream, Rocky, Alma and Oracle Linux
- Arch, Manjaro, EndeavourOS
- openSUSE Leap, SLES

On amd64, arm64, armv7 and 386.

## Build from source

You need Go 1.26 or later.

```sh
git clone https://github.com/net2share/sshtun-user.git
cd sshtun-user
go build -o sshtun-user .
sudo install -m 755 sshtun-user /usr/local/bin/
```

## License

[MIT](LICENSE)
