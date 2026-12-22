package cmd

import (
	"fmt"

	"github.com/net2share/go-corelib/osdetect"
	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/fail2ban"
	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
	"github.com/spf13/cobra"
)

var configureNoFail2ban, configureRefresh bool

var configureCmd = &cobra.Command{
	Use:   "configure",
	Short: "Apply sshd hardening configuration",
	RunE:  runConfigure,
}

func init() {
	configureCmd.Flags().BoolVar(&configureNoFail2ban, "no-fail2ban", false, "Skip fail2ban installation")
	configureCmd.Flags().BoolVar(&configureRefresh, "refresh", false, "Bring a configured server up to this version (sshd files and users); do nothing if not configured")
}

func runConfigure(cmd *cobra.Command, args []string) error {
	if err := osdetect.RequireRoot(); err != nil {
		return err
	}

	if configureRefresh {
		return refresh()
	}

	if sshdconfig.IsConfigured() {
		return fmt.Errorf("sshd is already configured. Use 'sshtun-user configure --refresh' to update it, or 'sshtun-user uninstall config' to remove it")
	}

	osInfo, err := osdetect.Detect()
	if err != nil {
		tui.PrintWarning("Could not detect OS: " + err.Error())
	} else {
		fmt.Printf("Detected OS: %s (package manager: %s)\n", osInfo.ID, osInfo.PackageManager)
	}

	if err := sshdconfig.Configure(); err != nil {
		return err
	}

	if !configureNoFail2ban {
		if err := fail2ban.SetupWithFeedback(osInfo); err != nil {
			tui.PrintWarning("fail2ban setup warning: " + err.Error())
		}
	}

	fmt.Println()
	fmt.Println("Configuration complete!")
	return nil
}

// refresh rewrites sshd files older versions wrote, and repairs users they
// left in both tunnel groups.
func refresh() error {
	if !sshdconfig.IsConfigured() {
		fmt.Println("sshd is not configured by sshtun-user: nothing to refresh")
		return nil
	}
	changed, err := sshdconfig.Refresh()
	if err != nil {
		return err
	}
	if changed {
		fmt.Println("sshd configuration updated")
	}
	repaired, err := tunneluser.RepairMixedUsers()
	for _, u := range repaired {
		fmt.Printf("User '%s' was in both tunnel groups; now %s authentication only\n", u.Username, u.AuthMode)
	}
	if err != nil {
		return err
	}
	if !changed && len(repaired) == 0 {
		fmt.Println("Already up to date")
	}
	return nil
}
