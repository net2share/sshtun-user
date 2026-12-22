package menu

import (
	"errors"
	"fmt"

	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
)

// EnsureCurrent brings a configured server up to this version: the key
// group's sshd drop-in, and users that older versions left in both tunnel
// groups when switching their mode. It runs before users are created or
// changed, so a key user never depends on an outdated drop-in. explicit
// (configure --refresh) also reloads sshd when nothing changed, and says so
// when everything is current. sshd is reloaded only with a valid config. It
// does nothing on a server that is not configured.
func EnsureCurrent(explicit bool) error {
	if !sshdconfig.IsConfigured() {
		if explicit {
			fmt.Println("sshd is not configured by sshtun-user: nothing to refresh")
		}
		return nil
	}
	var errs []error
	changed, err := sshdconfig.RefreshKeyConfig()
	switch {
	case err != nil:
		errs = append(errs, err)
	case changed || explicit:
		if changed {
			fmt.Printf("Updated %s\n", sshdconfig.KeyAuthConfig)
		} else if err := sshdconfig.CheckConfig(); err != nil {
			errs = append(errs, fmt.Errorf("sshd was not reloaded: %w", err))
			break
		}
		if err := sshdconfig.Reload(); err != nil {
			errs = append(errs, fmt.Errorf("sshd was not reloaded: %w", err))
		}
	}
	// Users' groups do not depend on sshd's config.
	repaired, err := tunneluser.RepairMixedUsers()
	for _, u := range repaired {
		fmt.Printf("User '%s' was in both tunnel groups; now %s authentication only\n", u.Username, u.AuthMode)
	}
	errs = append(errs, err)
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if explicit && !changed && len(repaired) == 0 {
		fmt.Println("Already up to date")
	}
	return nil
}
