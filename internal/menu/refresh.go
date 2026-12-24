package menu

import (
	"errors"
	"fmt"

	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/fail2ban"
	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
)

// EnsureCurrent brings a configured server up to this version: the key
// group's sshd drop-in, the exemption of loopback from login penalties, and
// users that older versions left in both tunnel groups when switching their
// mode. It runs before users are created or changed, so a key user never
// depends on an outdated drop-in. explicit (configure --refresh) also reloads
// sshd when nothing changed, and says so when everything is current. sshd is
// reloaded only with a valid config. It also repairs the broken fail2ban jail
// of older versions. A failure there or with the exemption is an error only
// if explicit, as users can be managed without them. It does nothing on a
// server that is not configured.
func EnsureCurrent(explicit bool) error {
	if !sshdconfig.IsConfigured() {
		if explicit {
			fmt.Println("sshd is not configured by sshtun-user: nothing to refresh")
		}
		return nil
	}
	var errs []error
	changed, keyErr := sshdconfig.RefreshKeyConfig()
	if keyErr != nil {
		errs = append(errs, keyErr)
	} else {
		if changed {
			fmt.Printf("Updated %s\n", sshdconfig.KeyAuthConfig)
		}
		exempted, note, err := sshdconfig.ExemptLoopback()
		if err != nil && !explicit {
			tui.PrintWarning("sshd: " + err.Error())
		} else {
			errs = append(errs, err)
		}
		if note != "" && explicit {
			tui.PrintWarning("sshd: " + note)
		}
		switch {
		case exempted:
			changed = true
			if err := sshdconfig.ReloadExempted(); err != nil {
				errs = append(errs, err)
			} else {
				fmt.Printf("Added %s: failed logins of one tunnel user no longer lock out the others\n", sshdconfig.PenaltyConfig)
			}
		case changed || explicit:
			errs = append(errs, sshdconfig.Reload())
		}
	}
	// Users' groups do not depend on sshd's config.
	repaired, err := tunneluser.RepairMixedUsers()
	for _, u := range repaired {
		fmt.Printf("User '%s' was in both tunnel groups; now %s authentication only\n", u.Username, u.AuthMode)
	}
	errs = append(errs, err)
	jailReported, err := fail2ban.Repair()
	if err != nil && !explicit {
		tui.PrintWarning("fail2ban: " + err.Error())
	} else {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if explicit && !changed && len(repaired) == 0 && !jailReported {
		fmt.Println("Already up to date")
	}
	return nil
}
