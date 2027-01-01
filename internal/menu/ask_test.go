package menu

import (
	"errors"
	"strings"
	"testing"

	"github.com/net2share/go-corelib/tui"
	"github.com/net2share/sshtun-user/pkg/tunneluser"
)

// answer types the answers into the fields, one after the other, and returns
// what each field showed.
func answer(t *testing.T, answers ...string) *[]tui.InputConfig {
	old := runInput
	t.Cleanup(func() { runInput = old })
	shown := &[]tui.InputConfig{}
	runInput = func(c tui.InputConfig) (string, bool, error) {
		*shown = append(*shown, c)
		if len(*shown) > len(answers) {
			return "", false, nil // esc
		}
		return answers[len(*shown)-1], true, nil
	}
	return shown
}

func TestPromptsShowWhatIsWrong(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@home"
	username := func() (string, error) { return PromptUsername() }
	password := func() (string, error) {
		v, generated, err := PromptPassword("me")
		if generated {
			v = "generated"
		}
		return v, err
	}
	for name, tt := range map[string]struct {
		prompt       func() (string, error)
		wrong        string
		reason       string
		kept         string // what the field holds after the wrong answer
		right, value string
	}{
		"existing user":  {username, "root", "'root' already exists", "root", "new-user", "new-user"},
		"bad user name":  {username, "Bad User", "invalid username", "Bad User", "new-user", "new-user"},
		"no key":         {func() (string, error) { return PromptPubkey("me") }, "", "public key is required", "", key, key},
		"bad key":        {func() (string, error) { return PromptPubkey("me") }, "nonsense", "invalid public key", "", " " + key + " ", key},
		"long password":  {password, strings.Repeat("x", 2000), "longer than", "", "secret", "secret"},
		"empty password": {password, strings.Repeat("x", 2000), "longer than", "", "", "generated"},
	} {
		t.Run(name, func(t *testing.T) {
			shown := answer(t, tt.wrong, tt.right)
			if got, err := tt.prompt(); got != tt.value || err != nil {
				t.Errorf("got %q, %v, want %q", got, err, tt.value)
			}
			if len(*shown) != 2 || !strings.Contains((*shown)[1].Description, tt.reason) || (*shown)[1].Value != tt.kept {
				t.Errorf("after the wrong answer the field shows %+v", (*shown)[1:])
			}
		})
	}
}

func TestPromptsCancel(t *testing.T) {
	for name, prompt := range map[string]func() error{
		"user name": func() error { _, err := PromptUsername(); return err },
		"password":  func() error { _, _, err := PromptPassword("me"); return err },
		"key":       func() error { _, err := PromptPubkey("me"); return err },
	} {
		answer(t)
		if err := prompt(); !errors.Is(err, ErrCancelled) {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer(t, "")
	if _, err := PromptUsername(); !errors.Is(err, ErrCancelled) {
		t.Errorf("an empty user name: %v", err)
	}
}

func TestDeleteQuestions(t *testing.T) {
	users := make([]tunneluser.UserInfo, 12)
	for i := range users {
		users[i].Username = string(rune('a' + i))
	}
	for name, tt := range map[string]struct {
		q           tui.ConfirmConfig
		title, text string
	}{
		"a user":      {userQuestion("a", false), "Delete user 'a'?", "Open connections of this user end."},
		"own account": {userQuestion("a", true), "Delete user 'a'?", "sshtun-user did not create this account.\nThe whole account is deleted, not only its tunnel access. Its home folder stays."},
		"one user":    {usersQuestion(users[:1], nil), "Delete 1 tunnel user?", "a\nTheir open connections end."},
		"some stay":   {usersQuestion(users[:1], []string{"admin", "www"}), "Delete 1 tunnel user?", "a\nTheir open connections end.\nNot created by sshtun-user, so they stay: admin, www"},
		"many users":  {usersQuestion(users, nil), "Delete 12 tunnel users?", "a, b, c, d, e, f, g, h, i, j, and 2 more\nTheir open connections end."},
		"config":      {configQuestion(), "Remove all configuration?", removesConfig},
		"all":         {allQuestion(users), "Uninstall completely?", "• 12 tunnel users: a, b, c, and 9 more\n" + removesConfig},
	} {
		if tt.q.Title != tt.title || tt.q.Description != tt.text || tt.q.Default {
			t.Errorf("%s: %+v", name, tt.q)
		}
	}
}
