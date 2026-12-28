package menu

import (
	"errors"
	"strings"
	"testing"

	"github.com/net2share/go-corelib/osdetect"
	"github.com/net2share/go-corelib/tui"
)

func TestConfigureAsks(t *testing.T) {
	defer func(ask func(tui.ConfirmConfig) (bool, error), run func(*osdetect.OSInfo) error) {
		runConfirm, configure = ask, run
	}(runConfirm, configure)
	for _, yes := range []bool{false, true} {
		configured := false
		configure = func(*osdetect.OSInfo) error { configured = true; return nil }
		runConfirm = func(c tui.ConfirmConfig) (bool, error) {
			if c.Default || !strings.Contains(c.Description, "every SSH login") {
				t.Errorf("asked %+v", c)
			}
			return yes, nil
		}
		err := configureInteractive(nil)
		if configured != yes || errors.Is(err, ErrCancelled) == yes {
			t.Errorf("answer %v: configured %v, %v", yes, configured, err)
		}
	}
}
