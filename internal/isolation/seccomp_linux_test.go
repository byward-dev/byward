//go:build linux

package isolation

import (
	"testing"

	"golang.org/x/sys/unix"
)

// run interprets prog, the classic BPF the filter is, for one call: the subset metadataFilter
// emits (a word load at an absolute offset, jeq and jge against a constant, a constant return).
func run(t *testing.T, prog []unix.SockFilter, arch, nr uint32) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			switch in.K {
			case seccompArch:
				acc = arch
			case seccompNR:
				acc = nr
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

// What the filter returns for each kind of call, on an x86-64-like build with x32 and on an
// arm64-like one without: a refused call gets EPERM, any other runs, and a call of another arch, or
// an x32 one, kills the process (#1183).
func TestTheFilterRefusesItsCallsAllowsTheRestAndKillsOtherABIs(t *testing.T) {
	const (
		native, foreign = 0xc000003e, 0x40000003 // x86-64, i386
		allow           = unix.SECCOMP_RET_ALLOW
		eperm           = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		kill            = unix.SECCOMP_RET_KILL_PROCESS
	)
	refused := []uint32{90, 91, 452}
	for _, x32 := range []bool{true, false} {
		prog := metadataFilter(native, refused, x32)
		cases := []struct {
			arch, nr uint32
			want     uint32
		}{
			{native, 90, eperm}, {native, 91, eperm}, {native, 452, eperm}, // first, middle and last check
			{native, 0, allow}, {native, 89, allow}, {native, 92, allow}, {native, 451, allow},
			{foreign, 90, kill}, {foreign, 0, kill},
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

// The build's own table: every refused call gets EPERM from the program the launcher installs.
func TestTheBuildsFilterRefusesEachOfItsCalls(t *testing.T) {
	prog := metadataFilter(filterArch, refusedCalls, filterX32)
	for _, nr := range refusedCalls {
		if got := run(t, prog, filterArch, nr); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
			t.Errorf("nr %d: %#x, want EPERM", nr, got)
		}
	}
	if got := run(t, prog, filterArch, unix.SYS_GETPID); got != unix.SECCOMP_RET_ALLOW {
		t.Errorf("getpid: %#x, want allowed", got)
	}
}

// Startup's probe agrees with the launcher on a host that allows seccomp(2), as this test's does: the
// stdio package's tests install the filter there.
func TestTheFilterIsAvailableWhereSeccompIsAllowed(t *testing.T) {
	if err := FilterAvailable(); err != nil {
		t.Fatalf("FilterAvailable = %v, want nil", err)
	}
}
