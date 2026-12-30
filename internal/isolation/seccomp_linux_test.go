//go:build linux

package isolation

import (
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/landlockhost"
	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// run interprets prog, the classic BPF the filter is, for one call: the subset launchFilter
// emits (a word load at an absolute offset, jeq and jge against a constant, a constant return).
func run(t *testing.T, prog []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			switch i := (int(in.K) - seccompArgs) / 8; {
			case in.K == seccompArch:
				acc = arch
			case in.K == seccompNR:
				acc = nr
			case in.K >= seccompArgs && in.K%8 == 0 && i < len(args):
				acc = uint32(args[i]) //nolint:gosec // G115: the low word, as a little-endian kernel lays it out
			default:
				t.Fatalf("instruction %d loads offset %d", pc, in.K)
			}
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			hit := acc == in.K
			if in.Code&0xf0 == unix.BPF_JGE {
				hit = acc >= in.K
			}
			if hit {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d has code %#x", pc, in.Code)
		}
	}
	t.Fatal("the program ran off its end")
	return 0
}

// What the filter returns for each kind of call, on x86-64, with its x32 check, and on arm64, without: a
// refused call gets EPERM, any other runs, and a call of another arch, or an x32 one, kills the process
// (#1183). The own calls, 95 and 96, stand before the refused ones, which must still be reached.
func TestTheFilterRefusesItsCallsAllowsTheRestAndKillsOtherABIs(t *testing.T) {
	const (
		x86, arm, foreign = 0xc000003e, 0xc00000b7, 0x40000003 // x86-64, arm64, i386
		allow             = unix.SECCOMP_RET_ALLOW
		eperm             = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		kill              = unix.SECCOMP_RET_KILL_PROCESS
	)
	refused := []uint32{90, 91, 452}
	for native, x32 := range map[uint32]bool{x86: true, arm: false} {
		prog := launchFilter(native, refused, []ownCall{{95, []uint32{0}}, {96, []uint32{1, 0}}}, x32)
		cases := []struct {
			arch, nr uint32
			want     uint32
		}{
			{native, 90, eperm}, {native, 91, eperm}, {native, 452, eperm}, // first, middle and last check
			{native, 0, allow}, {native, 89, allow}, {native, 92, allow}, {native, 451, allow},
			{foreign, 90, kill}, {foreign, 0, kill}, {foreign, 95, kill}, {x86 ^ arm ^ native, 90, kill}, // the other build's arch
		}
		x32Want := uint32(allow) // without the x32 check, the bit makes it a number no check names
		if x32 {
			x32Want = kill
		}
		cases = append(cases, struct{ arch, nr, want uint32 }{native, 0x40000000 | 90, x32Want}, // a refused number with the bit
			struct{ arch, nr, want uint32 }{native, 0x40000000, x32Want}) // the bit alone: x32's call 0
		for _, c := range cases {
			if got := run(t, prog, c.arch, c.nr); got != c.want {
				t.Errorf("x32 check %v: arch %#x nr %#x: %#x, want %#x", x32, c.arch, c.nr, got, c.want)
			}
		}
	}
}

// The build's own table: every metadata call gets EPERM from the program the launcher installs.
func TestTheBuildsFilterRefusesEachOfItsCalls(t *testing.T) {
	prog := launchFilter(filterArch, metadataCalls, ownCalls, filterX32)
	for _, nr := range metadataCalls {
		if got := run(t, prog, filterArch, nr); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
			t.Errorf("nr %d: %#x, want EPERM", nr, got)
		}
	}
	if got := run(t, prog, filterArch, unix.SYS_GETPID); got != unix.SECCOMP_RET_ALLOW {
		t.Errorf("getpid: %#x, want allowed", got)
	}
}

// The calls that change a process pass only when they name the caller (#1298), whether the metadata
// calls are refused or not: PID 0, and for setpriority and ioprio_set also the process form. The kernel
// reads the low 32 bits of each of these arguments, and so must the filter. The wants are this test's literals, not ownCalls.
func TestTheBuildsFilterAllowsAProcessToChangeOnlyItself(t *testing.T) {
	const high = 1 << 32 // bits the kernel drops
	for _, refused := range [][]uint32{metadataCalls, nil} {
		prog := launchFilter(filterArch, refused, ownCalls, filterX32)
		for name, c := range map[string]struct {
			nr            uint32
			allow, refuse [][]uint64
		}{
			"prlimit64":          {unix.SYS_PRLIMIT64, [][]uint64{{0}, {high}}, [][]uint64{{1}, {42}, {high | 42}, {1<<64 - 1}}},
			"sched_setscheduler": {unix.SYS_SCHED_SETSCHEDULER, [][]uint64{{0}, {high}}, [][]uint64{{1}, {42}, {high | 42}}},
			"sched_setparam":     {unix.SYS_SCHED_SETPARAM, [][]uint64{{0}, {high}}, [][]uint64{{1}, {42}, {high | 42}}},
			"sched_setattr":      {unix.SYS_SCHED_SETATTR, [][]uint64{{0}, {high}}, [][]uint64{{1}, {42}, {high | 42}}},
			"sched_setaffinity":  {unix.SYS_SCHED_SETAFFINITY, [][]uint64{{0}, {high}}, [][]uint64{{1}, {42}, {high | 42}}},
			// which (0 process, 1 group, 2 user), who
			"setpriority": {unix.SYS_SETPRIORITY, [][]uint64{{0, 0}, {high, high}}, [][]uint64{{0, 42}, {0, high | 42}, {1, 0}, {1, 42}, {2, 0}, {2, 42}, {high | 1, 0}}},
			// which (1 process, 2 group, 3 user), who
			"ioprio_set": {unix.SYS_IOPRIO_SET, [][]uint64{{1, 0}, {high | 1, high}}, [][]uint64{{1, 42}, {2, 0}, {2, 42}, {3, 0}, {3, 42}, {0, 0}}},
		} {
			for _, args := range c.allow {
				if got := run(t, prog, filterArch, c.nr, args...); got != unix.SECCOMP_RET_ALLOW {
					t.Errorf("%s%#x, metadata calls refused %v: %#x, want allowed", name, args, refused != nil, got)
				}
			}
			for _, args := range c.refuse {
				if got := run(t, prog, filterArch, c.nr, args...); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
					t.Errorf("%s%#x, metadata calls refused %v: %#x, want EPERM", name, args, refused != nil, got)
				}
			}
		}
		if got := run(t, prog, filterArch^1, unix.SYS_PRLIMIT64, 0); got != unix.SECCOMP_RET_KILL_PROCESS {
			t.Errorf("prlimit64 of another ABI: %#x, want the process killed", got)
		}
	}
}

// Where the filter cannot be installed the launcher reports it and runs nothing, whether the command may
// change file metadata or not. A child process stands in for the launcher: it first refuses itself
// seccomp(2), as a container's profile does. Had the launcher gone on, the command would have replaced
// the child, which then prints no failure.
func TestTheLauncherRunsNoCommandWithoutItsFilter(t *testing.T) {
	const metadata = "ISOLATION_TEST_METADATA"
	if rerun.Child() {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := installFilter(launchFilter(filterArch, []uint32{unix.SYS_SECCOMP}, nil, filterX32)); err != nil {
			t.Fatal(err)
		}
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		rerun.Print(restrictAndExec(launch{errFD: int(null.Fd()), metadata: os.Getenv(metadata) == "allow", rules: DefaultRules(), path: "/bin/true", argv: []string{"true"}}))
		return
	}
	_, err := ABI()
	landlockhost.Require(t, err)
	for _, mode := range []string{"refuse", "allow"} {
		t.Run("metadata "+mode, func(t *testing.T) {
			out := rerun.Run(t, "TestTheLauncherRunsNoCommandWithoutItsFilter", metadata+"="+mode)
			if got := rerun.Decode[Failure](t, out); got != (Failure{Step: StepSeccomp, Errno: unix.EPERM}) {
				t.Errorf("%+v, want a failure to install the filter", got)
			}
		})
	}
}

// Startup's probe agrees with the launcher on a host that allows seccomp(2), as this test's does: the
// stdio package's tests install the filter there.
func TestTheFilterIsAvailableWhereSeccompIsAllowed(t *testing.T) {
	if err := FilterAvailable(); err != nil {
		t.Fatalf("FilterAvailable = %v, want nil", err)
	}
}
