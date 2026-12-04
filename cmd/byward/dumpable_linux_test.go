//go:build linux

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// byward makes its process non-dumpable before anything else, for every command: the proxy, an
// operator's command, and downstream-token, run inside an upstream process (#786).
func TestBywardMakesItselfNonDumpable(t *testing.T) {
	t.Cleanup(func() { setDumpable(t, 1) })
	for _, args := range [][]string{{"--version"}, {"downstream-token"}, {"--no-such-flag"}} {
		setDumpable(t, 1)
		_, _, _ = runWith(args)
		if got, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || got != 0 {
			t.Errorf("%v: dumpable %d (%v) after run, want 0", args, got, err)
		}
	}
}

func setDumpable(t *testing.T, v uintptr) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, v, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
}
