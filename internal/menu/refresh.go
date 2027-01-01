package menu

import (
	"errors"
	"fmt"

	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/fail2ban"
	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
)

// WarnUncounted says so if fail2ban does not count wrong passwords of tunnel
// users where sshd does not log them.
func WarnUncounted() {
	if sshdconfig.HidesDestinations() && !fail2ban.CountsPAM() {
		tui.PrintWarning("fail2ban does not count wrong passwords of tunnel users. To ban for them, " + fail2ban.CountPAMAdvice())
	}
}

// EnsureCurrent brings a configured server up to this version: the key
// group's sshd drop-in, the one with the limits of tunnel users, the key
// exchanges in the base drop-in, the exemption of loopback from login
// penalties, the drop-in that keeps users' sites out of the log, and users that older
// versions left in both tunnel groups when switching their mode. It runs before
// users are created or changed, so a key user never depends on an outdated
// drop-in. explicit (configure --refresh) also reloads sshd when nothing
// changed, and says so when everything is current. sshd is reloaded only with
// a valid config. It also repairs the broken fail2ban jail of older versions. A
// failure there, with the limits, the key exchanges, the exemption or the log is an error only if
// explicit, as users can be managed without them. It does nothing on a server
// that is not configured.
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
		restricted, err := sshdconfig.Restrict()
		if err != nil && !explicit {
			tui.PrintWarning("sshd: " + err.Error())
		} else {
			errs = append(errs, err)
		}
		if restricted {
			changed = true
			fmt.Printf("Added %s: forwarding of Unix sockets, agents and X11, and ssh -w are off for tunnel users, also if this server allows them elsewhere (for open connections, once they reconnect). To allow one, set it in 99-tunnel-password.conf or 99-tunnel-key.conf\n", sshdconfig.RestrictConfig)
		}
		kex, err := sshdconfig.RefreshKex()
		if err != nil && !explicit {
			tui.PrintWarning("sshd: " + err.Error())
		} else {
			errs = append(errs, err)
		}
		if kex {
			changed = true
			fmt.Printf("Updated %s: sshd can now offer post-quantum key exchanges too\n", sshdconfig.BaseConfig)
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
			fmt.Printf("Added %s: failed logins of one tunnel user no longer lock out the others\n", sshdconfig.PenaltyConfig)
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
	jailReported, jailErr := fail2ban.Repair()
	if jailErr != nil && !explicit {
		tui.PrintWarning("fail2ban: " + jailErr.Error())
	} else {
		errs = append(errs, jailErr)
	}
	switch {
	case keyErr != nil: // sshd refuses its config
	case fail2ban.CountsPAM():
		hidden, note, err := sshdconfig.HideDestinations()
		if err != nil && !explicit {
			tui.PrintWarning("sshd: " + err.Error())
		} else {
			errs = append(errs, err)
		}
		if note != "" && explicit {
			tui.PrintWarning(note)
		}
		if hidden {
			changed = true
			fmt.Printf("Added %s: sshd no longer logs the sites that tunnel users fail to reach, nor their failed logins (for open sessions, once they reconnect). PAM still logs the failed logins, but fail2ban jails and other tools that read only sshd's messages no longer see them\n", sshdconfig.LogConfig)
		}
	case explicit && jailErr == nil && sshdconfig.LogsDestinations():
		tui.PrintWarning("sshd still logs the sites that tunnel users fail to reach: fail2ban counts their wrong passwords from that log here. To hide the sites, " + fail2ban.CountPAMAdvice() + ", then run 'sshtun-user configure --refresh'")
	case explicit && jailErr == nil:
		WarnUncounted()
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if explicit && !changed && len(repaired) == 0 && !jailReported {
		fmt.Println("Already up to date")
	}
	return nil
}
