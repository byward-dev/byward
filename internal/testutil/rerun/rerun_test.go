package rerun

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The marker a shell might leave set never makes a test take the child's side, which would pass it
// without checking anything; the child Run starts still does. The test tells its own sides apart by
// a variable of its own (its parent's process ID, as Run's marker is), not by Child, so a broken Child
// cannot skip the check.
func TestOnlyTheChildOfARunTakesTheChildsSide(t *testing.T) {
	if os.Getenv("RERUN_SELF_TEST_PARENT") == strconv.Itoa(os.Getppid()) {
		fmt.Println("child: Child() =", Child())
		return
	}
	// A value left in the environment, such as a Run's own process ID inherited by its child's
	// children: never this process's parent. A fixed "1" would be the parent under docker run --init,
	// where the test binary's parent is PID 1 (#800).
	stray := strconv.Itoa(os.Getpid())
	t.Setenv(childVar, stray)
	if Child() {
		t.Fatalf("%s=%s from the environment made this process a child", childVar, stray)
	}
	if out := Run(t, "TestOnlyTheChildOfARunTakesTheChildsSide", "RERUN_SELF_TEST_PARENT="+strconv.Itoa(os.Getpid())); !strings.Contains(out, "child: Child() = true") {
		t.Fatalf("child output %q; want the child of Run to take the child's side", out)
	}
}

// A value the child prints comes back whole through Run's output, beside whatever else the child
// prints, Go's own PASS line included.
func TestAChildsPrintedValueComesBackWhole(t *testing.T) {
	type value struct {
		Name, Text string
		N          int
	}
	sent := value{Name: "x", Text: "a line\nwith \"quotes\"", N: 3}
	if Child() {
		fmt.Println("noise before")
		Print(sent)
		return
	}
	if got := Decode[value](t, Run(t, "TestAChildsPrintedValueComesBackWhole")); got != sent {
		t.Fatalf("value %+v; want %+v", got, sent)
	}
}
