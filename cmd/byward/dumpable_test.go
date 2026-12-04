package main

import (
	"errors"
	"testing"
)

// A byward that cannot make itself non-dumpable refuses to start, whatever the command: running on
// would leave its environment readable by every process of its uid, its upstream processes among
// them (#786). It runs nothing else first: no version, no configuration read.
func TestBywardRefusesToStartWhenItCannotBecomeNonDumpable(t *testing.T) {
	orig := nonDumpable
	t.Cleanup(func() { nonDumpable = orig })
	nonDumpable = func() error { return errors.New("prctl refused") }
	for _, args := range [][]string{{"--version"}, {"jwks"}, {"--no-such-flag"}} {
		code, stdout, stderr := runWith(args)
		if code != exitRuntime || stdout != "" || stderr != "byward: prctl refused\n" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 1, nothing on stdout, the error on stderr", args, code, stdout, stderr)
		}
	}
}
