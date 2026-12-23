package cmd

import (
	"fmt"
	"os"

	"github.com/net2share/go-corelib/osdetect"
	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/sshdconfig"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all tunnel users",
	Long: `List all tunnel users. Without a terminal, for example in a script, it prints
one line per user: the name, a tab, and the authentication mode.`,
	RunE: runList,
}

func runList(cmd *cobra.Command, args []string) error {
	if err := osdetect.RequireRoot(); err != nil {
		return err
	}

	if !sshdconfig.IsConfigured() {
		return fmt.Errorf("sshd not configured. Run 'sshtun-user configure' first")
	}

	users, err := tunneluser.List()
	if err != nil {
		return fmt.Errorf("failed to list users: %w", err)
	}

	// For scripts: no terminal, no list view.
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		for _, user := range users {
			fmt.Printf("%s\t%s\n", user.Username, user.AuthMode)
		}
		return nil
	}

	items := make([]string, len(users))
	for i, user := range users {
		items[i] = fmt.Sprintf("%s (%s auth)", user.Username, user.AuthMode)
	}

	// Set app info for fullscreen footer
	tui.SetAppInfo("sshtun-user", Version, BuildTime)

	return tui.ShowList(tui.ListConfig{
		Title:     "Tunnel Users",
		Items:     items,
		EmptyText: "No tunnel users found.",
	})
}
