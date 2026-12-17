//go:build integration

package pgtest

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// containerExists reports whether docker knows the container name, running or stopped.
func containerExists(t *testing.T, name string) bool {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-a", "-q", "--filter", "name=^/"+name+"$").Output() //nolint:gosec // G204: our own container name
	if err != nil {
		t.Fatalf("docker ps: %v", err)
	}
	return strings.TrimSpace(string(out)) != ""
}

// #1056: every container carries Label, and a test's cleanup removes it at once; one whose cleanup
// never runs, as when the test binary is killed, ends on its own after its lifetime and is removed
// (--rm), with no other run's help.
func TestIntegrationAPostgresContainerIsLabelledAndEndsOnItsOwn(t *testing.T) {
	Require(t)
	var name string
	t.Run("removed at once by its test's cleanup", func(t *testing.T) {
		name = Start(t, Images[0].Image).container
		label, err := exec.Command("docker", "inspect", "-f", `{{index .Config.Labels "dev.byward.test"}}`, name).Output() //nolint:gosec // G204: our own container name
		if err != nil || strings.TrimSpace(string(label)) != "pgtest" {
			t.Errorf("label dev.byward.test = %q (%v), want pgtest", label, err)
		}
	})
	if containerExists(t, name) {
		t.Errorf("container %s outlived its test's cleanup", name)
	}

	const short = 30 * time.Second
	s := start(t, Images[0].Image, short) // its cleanup runs only once this test ends: the wait below is the lifetime's alone
	deadline := time.Now().Add(short + 2*time.Minute)
	for containerExists(t, s.container) {
		if time.Now().After(deadline) {
			t.Fatalf("container %s still exists %s after a %s lifetime", s.container, 2*time.Minute, short)
		}
		time.Sleep(time.Second)
	}
}
