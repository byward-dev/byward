package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/isolation"
)

// The launcher's subcommand is dispatched before any configuration is read: given no rules, it
// fails as the launcher, never as byward's configuration (ADR-0003 as amended for #182).
func TestTheHiddenLauncherSubcommandIsTheLauncherNotByward(t *testing.T) {
	cmd := exec.Command(os.Args[0], isolation.LaunchArg) //nolint:gosec // G204: this test binary, run as byward
	cmd.Env = []string{asMain + "=1"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != isolation.ExitFailed || !strings.HasPrefix(stderr.String(), "byward: stdio launcher: ") {
		t.Fatalf("exit %v, stderr %q; want status %d from the launcher", err, stderr.String(), isolation.ExitFailed)
	}
}
