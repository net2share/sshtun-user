package menu

import (
	"fmt"
	"strings"

	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
)

// runInput is a seam for tests.
var runInput = tui.RunInput

// ask asks for a value until check accepts it. After a wrong answer, the field
// shows the reason: printed text would be behind the next page. With keep, it
// also keeps what was typed. It returns ErrCancelled if the user cancelled.
func ask(cfg tui.InputConfig, keep bool, check func(string) error) (string, error) {
	description := cfg.Description
	for {
		value, ok, err := runInput(cfg)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", ErrCancelled
		}
		problem := check(value)
		if problem == nil {
			return value, nil
		}
		if keep {
			cfg.Value = value
		}
		cfg.Description = description + "\n" + tui.WarnStyle.Render("⚠ "+problem.Error())
	}
}

// checkUsername checks the name for a new tunnel user. An empty one is how to
// go back.
func checkUsername(name string) error {
	if name == "" {
		return nil
	}
	if err := tunneluser.CheckNewUsername(name); err != nil {
		return err
	}
	if tunneluser.Exists(name) {
		return fmt.Errorf("user '%s' already exists", name)
	}
	return nil
}

// countUsers returns "1 tunnel user" or "3 tunnel users".
func countUsers(users []tunneluser.UserInfo) string {
	if len(users) == 1 {
		return "1 tunnel user"
	}
	return fmt.Sprintf("%d tunnel users", len(users))
}

// listUsers names at most most users in one line, for a question about them.
func listUsers(users []tunneluser.UserInfo, most int) string {
	var names []string
	for i, u := range users {
		if i == most {
			names = append(names, fmt.Sprintf("and %d more", len(users)-most))
			break
		}
		names = append(names, u.Username)
	}
	return strings.Join(names, ", ")
}

// removesConfig says what goes with the configuration.
const removesConfig = `• The sshd hardening, for every SSH login
• The rules and groups for tunnel users
• The fail2ban jail, if there is one`

// The questions before something is deleted. They say what goes.

func userQuestion(username string, foreign bool) tui.ConfirmConfig {
	text := "Open connections of this user end."
	if foreign {
		text = "sshtun-user did not create this account.\nThe whole account is deleted, not only its tunnel access. Its home folder stays."
	}
	return tui.ConfirmConfig{Title: fmt.Sprintf("Delete user '%s'?", username), Description: text}
}

// usersQuestion asks about the users that will be deleted, and names the
// accounts that stay.
func usersQuestion(users []tunneluser.UserInfo, foreign []string) tui.ConfirmConfig {
	text := listUsers(users, 10) + "\nTheir open connections end."
	if len(foreign) > 0 {
		text += "\nNot created by sshtun-user, so they stay: " + strings.Join(foreign, ", ")
	}
	return tui.ConfirmConfig{Title: fmt.Sprintf("Delete %s?", countUsers(users)), Description: text}
}

func configQuestion() tui.ConfirmConfig {
	return tui.ConfirmConfig{Title: "Remove all configuration?", Description: removesConfig}
}

func allQuestion(users []tunneluser.UserInfo) tui.ConfirmConfig {
	return tui.ConfirmConfig{
		Title:       "Uninstall completely?",
		Description: fmt.Sprintf("• %s: %s\n%s", countUsers(users), listUsers(users, 3), removesConfig),
	}
}
