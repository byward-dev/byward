//go:build linux

package stdio

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// metadataCalls are the calls the launcher's filter must refuse on x86-64, by their kernel numbers
// (arch/x86/entry/syscalls/syscall_64.tbl).
var metadataCalls = map[string]uint32{
	"chmod": 90, "fchmod": 91, "chown": 92, "fchown": 93, "lchown": 94, "utime": 132,
	"setxattr": 188, "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
	"utimes": 235, "fchownat": 260, "futimesat": 261, "fchmodat": 268, "utimensat": 280,
	"io_uring_setup": 425, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466, "file_setattr": 469,
}

// An x32 call carries x86-64's arch with bit 30 set in its number; the filter names only the 64-bit
// numbers, so it kills the process rather than let one through (#1183), where file metadata may change
// too (#1298).
func TestTheFilterKillsAProcessThatMakesAnX32Call(t *testing.T) {
	for _, metadata := range []bool{false, true} {
		p := isolatedHarness(t, func(c *Config) { c.Isolation.AllowFileMetadata = metadata }).get(t, "a1", alice)
		if err := p.Send(context.Background(), []byte("rawsyscall "+strconv.Itoa(0x40000000|syscall.SYS_GETPID))); err != nil {
			t.Fatal(err)
		}
		waitDone(t, p)
		var ee *exec.ExitError
		if !errors.As(p.Err(), &ee) {
			t.Fatalf("file metadata allowed %v: the process ended with %v, want killed by SIGSYS", metadata, p.Err())
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
			t.Fatalf("file metadata allowed %v: the process ended with %v, want killed by SIGSYS", metadata, p.Err())
		}
	}
}
