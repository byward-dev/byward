//go:build linux || darwin

package stdio

import (
	"os"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/isolation"
)

func TestIsolationRefusesAnOperatorEnvThatSetsHomeOrTmpdir(t *testing.T) {
	for _, name := range []string{"HOME", "TMPDIR"} {
		_, err := New(Config{Command: []string{fakeBin}, Env: map[string]string{name: "/srv/x"}, LookupEnv: lookup(proxyEnv),
			Isolation: &Isolation{}})
		if err == nil || !strings.Contains(err.Error(), "env "+name) || strings.Contains(err.Error(), "/srv/x") {
			t.Errorf("env %s: New = %v, want a refusal naming %s and not its value", name, err, name)
		}
	}
	if _, err := New(Config{Command: []string{fakeBin}, Env: map[string]string{"HOME": "/srv/x"}, LookupEnv: lookup(proxyEnv)}); err != nil {
		t.Errorf("without isolation, an env HOME is the operator's: %v", err)
	}
}

func TestWithoutLandlockTheLauncherRefusesAndTheStartFailsNamingIt(t *testing.T) {
	if _, err := isolation.ABI(); err == nil {
		t.Skip("Landlock is available here; the isolation tests cover the start")
	}
	launcher, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.Isolation = &Isolation{Launcher: launcher} })
	_, _, err = h.m.Get(t.Context(), "a1", alice)
	if err == nil || !strings.Contains(err.Error(), "Landlock is unavailable") {
		t.Fatalf("Get: %v, want a start error naming Landlock", err)
	}
	if n := h.m.Len(); n != 0 {
		t.Fatalf("%d processes left after a refused start", n)
	}
}
