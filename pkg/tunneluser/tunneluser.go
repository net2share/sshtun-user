// Package tunneluser provides functions for creating and managing SSH tunnel users.
package tunneluser

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/net2share/sshtun-user/pkg/sshdconfig"
)

// AuthMode represents the authentication method for a tunnel user.
type AuthMode string

const (
	AuthModePassword AuthMode = "password"
	AuthModeKey      AuthMode = "key"
)

// Group names for tunnel users.
const (
	GroupPasswordAuth = "sshtunnel-password"
	GroupKeyAuth      = "sshtunnel-key"
)

// noPassword is the password field of key users. No password matches it, and
// unlike useradd's "!" sshd does not read it as a locked account, which it
// refuses even for key logins when UsePAM is no.
const noPassword = "*"

// Config holds the configuration for creating a tunnel user.
type Config struct {
	Username  string
	AuthMode  AuthMode
	Password  string // For password auth
	PublicKey string // For key auth
}

// EnsureGroups creates the tunnel user groups if they don't exist.
func EnsureGroups() error {
	for _, group := range []string{GroupPasswordAuth, GroupKeyAuth} {
		if _, err := user.LookupGroup(group); err != nil {
			cmd := exec.Command("groupadd", group)
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("failed to create group %s: %w", group, err)
			}
		}
	}
	return nil
}

// Exists checks if a user already exists.
func Exists(username string) bool {
	_, err := user.Lookup(username)
	return err == nil
}

// CheckNewUsername refuses names that are unsafe as a file name or a line in
// the files this package writes. useradd has its own, stricter rules.
func CheckNewUsername(name string) error {
	if name == "" {
		return fmt.Errorf("username is required")
	}
	if strings.HasPrefix(name, "-") || strings.HasPrefix(name, ".") || strings.ContainsFunc(name, func(r rune) bool {
		return r == '/' || r == ':' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("invalid username %q: it cannot start with '-' or '.', or contain '/', ':' or whitespace", name)
	}
	return nil
}

// Create creates a new tunnel user with the specified configuration, or
// changes an existing tunnel user to it.
func Create(cfg *Config) error {
	// Everything is checked before the user exists, rather than leaving one
	// half-created.
	if err := CheckNewUsername(cfg.Username); err != nil {
		return err
	}
	if Exists(cfg.Username) && !IsTunnelUser(cfg.Username) {
		return fmt.Errorf("user '%s' already exists and is not a tunnel user", cfg.Username)
	}
	if cfg.AuthMode == AuthModeKey {
		if err := ValidatePublicKey(strings.TrimSpace(cfg.PublicKey)); err != nil {
			return err
		}
	} else if err := CheckPassword(strings.TrimSuffix(cfg.Password, "\n")); err != nil {
		return err
	}

	// Ensure groups exist
	if err := EnsureGroups(); err != nil {
		return err
	}

	// Determine which group to use
	userGroup := GroupPasswordAuth
	if cfg.AuthMode == AuthModeKey {
		userGroup = GroupKeyAuth
		if err := sshdconfig.CheckKeyLogin(); err != nil {
			return err
		}
	}

	if Exists(cfg.Username) {
		// User exists, update group membership
		fmt.Printf("User '%s' already exists, updating group to %s...\n", cfg.Username, userGroup)
		if err := setTunnelGroup(cfg.Username, userGroup); err != nil {
			return err
		}
	} else {
		// Create new user
		cmd := exec.Command("useradd",
			"--system",
			"--shell", "/usr/sbin/nologin",
			"--no-create-home",
			"--home-dir", noHome,
			"--gid", userGroup,
			"--password", noPassword,
			"--comment", fmt.Sprintf(accountComment+" (%s)", cfg.AuthMode),
			cfg.Username,
		)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("failed to create user: %w", err)
		}
		fmt.Printf("User '%s' created\n", cfg.Username)
	}

	// Configure authentication
	if cfg.AuthMode == AuthModeKey {
		if err := SetupSSHKey(cfg.Username, cfg.PublicKey); err != nil {
			return err
		}
	} else {
		if err := SetPassword(cfg.Username, cfg.Password); err != nil {
			return err
		}
	}

	// Block cron/at access
	blockScheduledTasks(cfg.Username)

	fmt.Printf("\nUser '%s' configured for tunnel-only access (%s auth)\n", cfg.Username, cfg.AuthMode)
	return nil
}

// The accounts that Create makes have a comment that begins like this, and
// this home directory.
const (
	accountComment = "SSH tunnel only"
	noHome         = "/nonexistent"
)

// denyFiles list the users who may not use cron and at.
var denyFiles = []string{"/etc/cron.deny", "/etc/at.deny"}

// debianVersion exists on Debian and its relatives. Only tests change it.
var debianVersion = "/etc/debian_version"

// denyFileMarker is the first line of a deny file that this package created. An
// empty one without it is the admin's or the distribution's.
const denyFileMarker = "# Created by sshtun-user, which deletes this file when no other line is left\n"

// openWithout reports whether everybody may use cron or at if the deny file is
// missing. That is so for Debian's cron. For at, and for cron elsewhere, only
// root may, so a new file would let everybody else in. An at.deny of ours would
// also stop a later installation of Debian's at package with a question.
func openWithout(denyFile string) bool {
	_, err := os.Stat(debianVersion)
	return err == nil && filepath.Base(denyFile) == "cron.deny"
}

// blockScheduledTasks adds the user to cron.deny and at.deny.
func blockScheduledTasks(username string) {
	for _, denyFile := range denyFiles {
		if _, err := os.Stat(denyFile); os.IsNotExist(err) && openWithout(denyFile) {
			if os.WriteFile(denyFile, []byte(denyFileMarker), 0644) == nil {
				_ = os.Chmod(denyFile, 0644) // crontab reads it without root's rights, whatever the umask
			}
		}

		// Check if user is already in deny file
		data, err := os.ReadFile(denyFile)
		if err != nil {
			continue
		}

		if slices.Contains(strings.Split(string(data), "\n"), username) {
			continue
		}
		line := username + "\n"
		if len(data) > 0 && !strings.HasSuffix(string(data), "\n") {
			line = "\n" + line // not onto the admin's last line
		}
		if f, err := os.OpenFile(denyFile, os.O_APPEND|os.O_WRONLY, 0644); err == nil {
			f.WriteString(line)
			f.Close()
		}
	}
}

// SwitchAuthMode changes a user's authentication mode by moving it to the
// mode's group. A user switched to key mode loses its password.
func SwitchAuthMode(username string, newMode AuthMode) error {
	if err := setTunnelGroup(username, groupFor(newMode)); err != nil {
		return err
	}
	if newMode == AuthModeKey {
		// The same state as a user created in key mode.
		if out, err := exec.Command("usermod", "-p", noPassword, username).CombinedOutput(); err != nil {
			return fmt.Errorf("failed to remove the password of %s: %w: %s", username, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func groupFor(mode AuthMode) string {
	if mode == AuthModeKey {
		return GroupKeyAuth
	}
	return GroupPasswordAuth
}

// setTunnelGroup leaves the user in group and in no other tunnel group. sshd
// applies the key group's rules to any member of it, so a user must never be
// in both. A user whose primary group is a tunnel group gets group as its
// primary group.
func setTunnelGroup(username, group string) error {
	for _, g := range []string{GroupPasswordAuth, GroupKeyAuth} {
		exec.Command("gpasswd", "-d", username, g).Run() // not a supplementary member: nothing to do
	}
	inPassword, _ := isPrimaryGroup(username, GroupPasswordAuth)
	inKey, _ := isPrimaryGroup(username, GroupKeyAuth)
	args := []string{"-aG", group, username}
	if inPassword || inKey {
		args = []string{"-g", group, username}
	}
	if out, err := exec.Command("usermod", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to add %s to group %s: %w: %s", username, group, err, strings.TrimSpace(string(out)))
	}
	other := GroupKeyAuth
	if group == GroupKeyAuth {
		other = GroupPasswordAuth
	}
	inGroup, _ := isInGroup(username, group)
	inOther, _ := isInGroup(username, other)
	if !inGroup || inOther {
		return fmt.Errorf("%s should be in %s only, but its groups did not change as expected", username, group)
	}
	return nil
}

// RepairMixedUsers fixes users that older versions left in both tunnel groups
// when switching their mode: such a user keeps only the group of its last
// switch (its supplementary one) and so gets the mode it was switched to. It
// returns the users repaired and their modes.
func RepairMixedUsers() ([]UserInfo, error) {
	var repaired []UserInfo
	var errs []error
	for _, primary := range []string{GroupPasswordAuth, GroupKeyAuth} {
		other, mode := GroupKeyAuth, AuthModeKey
		if primary == GroupKeyAuth {
			other, mode = GroupPasswordAuth, AuthModePassword
		}
		owners, _ := getUsersWithPrimaryGroup(primary)
		members, _ := getGroupMembers(other)
		for _, u := range owners {
			if !slices.Contains(members, u) {
				continue
			}
			if err := SwitchAuthMode(u, mode); err != nil {
				errs = append(errs, err)
				continue
			}
			repaired = append(repaired, UserInfo{Username: u, AuthMode: mode})
		}
	}
	return repaired, errors.Join(errs...)
}
