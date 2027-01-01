package tunneluser

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
)

// Seams for tests.
var (
	listAll    = List
	deleteOne  = Delete
	passwdLine = accountLine
	tunnelGIDs = func() (gids []string) {
		for _, group := range []string{GroupPasswordAuth, GroupKeyAuth} {
			if g, err := user.LookupGroup(group); err == nil {
				gids = append(gids, g.Gid)
			}
		}
		return gids
	}
)

var passwdFile = "/etc/passwd" // replaced in tests

// accountLine returns the account's line in passwd, or "". getent alone takes a
// name of digits for a user ID, and finds nothing, or the account of another.
func accountLine(username string) string {
	data, _ := os.ReadFile(passwdFile)
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, username+":") {
			return strings.TrimSpace(line)
		}
	}
	line, _ := exec.Command("getent", "passwd", username).Output() // such as from LDAP
	if !strings.HasPrefix(string(line), username+":") {
		return ""
	}
	return strings.TrimSpace(string(line))
}

// Foreign returns those of the tunnel users whose account Create did not make:
// someone can have put their own account, or that of a service, in a tunnel
// group. A name that only the groups still have is no account.
func Foreign(users []UserInfo) []string {
	var foreign []string
	gids := tunnelGIDs()
	for _, u := range users {
		line := passwdLine(u.Username)
		if line == "" && !Exists(u.Username) {
			continue
		}
		if !madeByCreate(line, gids) {
			foreign = append(foreign, u.Username)
		}
	}
	return foreign
}

// madeByCreate reports whether an account, by its line in passwd, is one that
// Create made, in any version. The comment may have been changed since.
func madeByCreate(line string, tunnelGIDs []string) bool {
	f := strings.Split(line, ":")
	return len(f) == 7 && (strings.HasPrefix(f[4], accountComment) || f[5] == noHome && slices.Contains(tunnelGIDs, f[3]))
}

// howToKeep says what to do with accounts that Create did not make.
const howToKeep = "Take them out of the groups " + GroupPasswordAuth + " and " + GroupKeyAuth + " to end their tunnel access, or delete a whole account (its home folder stays): 'sshtun-user delete NAME --force'"

// KeptText says why the accounts that Foreign returned are not deleted, and
// what to do.
func KeptText(foreign []string) string {
	return fmt.Sprintf("Not deleted, because sshtun-user did not create them: %s. %s", strings.Join(foreign, ", "), howToKeep)
}

// CheckDelete returns an error for an account that Create did not make.
func CheckDelete(username string) error {
	if len(Foreign([]UserInfo{{Username: username}})) == 0 {
		return nil
	}
	return fmt.Errorf("sshtun-user did not create the account '%[1]s', so it was not deleted. To end only its tunnel access, take it out of the groups %[2]s and %[3]s. To delete the whole account (its home folder stays): 'sshtun-user delete %[1]s --force'", username, GroupPasswordAuth, GroupKeyAuth)
}

// DeleteAllUsers deletes the tunnel users (members of tunnel groups), except
// those that Foreign returns. Returns the list of deleted usernames and any
// error.
func DeleteAllUsers() ([]string, error) {
	users, err := listAll()
	if err != nil {
		return nil, fmt.Errorf("failed to list users: %w", err)
	}

	if len(users) == 0 {
		return nil, nil
	}

	var deleted []string
	var failed []string

	foreign := Foreign(users)
	for _, u := range users {
		if slices.Contains(foreign, u.Username) {
			continue
		}
		if err := deleteOne(u.Username); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", u.Username, err))
		} else {
			deleted = append(deleted, u.Username)
		}
	}

	if len(failed) > 0 {
		return deleted, fmt.Errorf("some users could not be deleted:\n%s", strings.Join(failed, "\n"))
	}

	return deleted, nil
}

// CheckUninstall refuses to remove the configuration, before anything changed,
// while other accounts are in the tunnel groups: the sshd configuration that
// restricts them would go, and so give them more access than they have.
func CheckUninstall(users []UserInfo) error {
	foreign := Foreign(users)
	if len(foreign) == 0 {
		return nil
	}
	return fmt.Errorf("sshtun-user did not create these members of the tunnel groups: %s. The uninstall would end their restrictions, so nothing was changed. %s", strings.Join(foreign, ", "), howToKeep)
}

// StopUninstall returns why a complete uninstall must stop after DeleteAllUsers
// failed, or nil if no user is left: without the sshd configuration, those that
// are left could log in unrestricted.
func StopUninstall(err error) error {
	if left, _ := GroupsHaveUsers(); !left {
		return nil
	}
	return fmt.Errorf("%w\nThe sshd configuration stays, because it restricts the users that are left", err)
}

// GroupsHaveUsers checks if the tunnel groups have any members.
// This checks both supplementary group membership and users with primary group.
func GroupsHaveUsers() (bool, error) {
	for _, group := range []string{GroupPasswordAuth, GroupKeyAuth} {
		// Check supplementary group members
		members, err := getGroupMembers(group)
		if err == nil && len(members) > 0 {
			return true, nil
		}

		// Check users with this as primary group
		primaryUsers, err := getUsersWithPrimaryGroup(group)
		if err == nil && len(primaryUsers) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// DeleteGroups deletes the tunnel groups.
// Returns error if groups still have members.
func DeleteGroups() error {
	hasUsers, err := GroupsHaveUsers()
	if err != nil {
		return err
	}
	if hasUsers {
		return fmt.Errorf("cannot delete groups: tunnel users still exist. Delete users first")
	}

	for _, group := range []string{GroupPasswordAuth, GroupKeyAuth} {
		// Check if group exists before trying to delete
		if _, err := exec.Command("getent", "group", group).Output(); err != nil {
			continue // Group doesn't exist
		}

		cmd := exec.Command("groupdel", group)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("failed to delete group %s: %w", group, err)
		}
	}

	return nil
}

// CleanupAuthorizedKeysDir removes the authorized_keys.d directory if empty,
// or removes only the files for deleted users.
func CleanupAuthorizedKeysDir() error {
	// Check if directory exists
	if _, err := os.Stat(AuthorizedKeysDir); os.IsNotExist(err) {
		return nil
	}

	// Read directory contents
	entries, err := os.ReadDir(AuthorizedKeysDir)
	if err != nil {
		return fmt.Errorf("failed to read authorized_keys.d: %w", err)
	}

	// If empty, remove the directory
	if len(entries) == 0 {
		return os.Remove(AuthorizedKeysDir)
	}

	// Otherwise, just remove files for users that no longer exist
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		username := entry.Name()
		if !Exists(username) {
			os.Remove(filepath.Join(AuthorizedKeysDir, username))
		}
	}

	// Check again if directory is now empty
	entries, _ = os.ReadDir(AuthorizedKeysDir)
	if len(entries) == 0 {
		return os.Remove(AuthorizedKeysDir)
	}

	return nil
}
