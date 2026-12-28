package isolation

import (
	"reflect"
	"syscall"
	"testing"
)

func TestTheLauncherReadsBackTheRulesAndCommandItWasGiven(t *testing.T) {
	rules := []Rule{{Path: "/usr", Access: ReadExec}, {Path: "/srv/sock dir", Access: ReadExecUnix}, {Path: "/dev/null", Access: ReadWriteFile},
		{Path: "/tmp/s:1", Access: Full}, {Path: "/srv/models", Access: ReadExecUnix, Exact: true}, {Path: "/srv/data", Access: Full, Exact: true}}
	argv := []string{"server", "--flag", "--", "a:b"} // a -- in the command's own argv is the command's
	args := Args(3, false, rules, "/usr/bin/server", argv)
	if args[0] != LaunchArg {
		t.Fatalf("args start with %q, want %q", args[0], LaunchArg)
	}
	l, err := parseArgs(args[1:])
	if err != nil {
		t.Fatal(err)
	}
	want := launch{errFD: 3, rules: rules, path: "/usr/bin/server", argv: argv}
	if !reflect.DeepEqual(l, want) {
		t.Fatalf("parsed %+v, want %+v", l, want)
	}
	want.metadata = true
	if l, err := parseArgs(Args(3, true, rules, "/usr/bin/server", argv)[1:]); err != nil || !reflect.DeepEqual(l, want) {
		t.Fatalf("with file metadata allowed: parsed %+v (%v), want %+v", l, err, want)
	}
}

func TestTheLauncherRefusesMalformedArgumentsButKeepsTheReportDescriptor(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		wantFD int
	}{
		{"none", nil, 0},
		{"a descriptor below 3", []string{"2", "--", "/bin/x", "x"}, 0},
		{"no descriptor", []string{"x", "--", "/bin/x", "x"}, 0},
		{"no --", []string{"3", "r:/usr"}, 3},
		{"no argv", []string{"3", "--", "/bin/x"}, 3},
		{"a relative executable", []string{"3", "--", "bin/x", "x"}, 3},
		{"an unknown access", []string{"3", "w:/usr", "--", "/bin/x", "x"}, 3},
		{"exact without an access", []string{"3", "x:/usr", "--", "/bin/x", "x"}, 3},
		{"a relative rule path", []string{"3", "r:usr", "--", "/bin/x", "x"}, 3},
	}
	for _, c := range cases {
		l, err := parseArgs(c.args)
		if err == nil || l.errFD != c.wantFD {
			t.Errorf("%s: fd %d, err %v; want an error and fd %d", c.name, l.errFD, err, c.wantFD)
		}
	}
}

func TestAFailureTravelsAsOneLineWithoutAPath(t *testing.T) {
	f := Failure{Step: StepRule, Rule: 12, Errno: syscall.EACCES}
	if got := f.line(); got != "rule 12 13" {
		t.Fatalf("line %q, want %q", got, "rule 12 13")
	}
	if back, ok := ParseFailure([]byte(f.line() + "\n")); !ok || back != f {
		t.Fatalf("read back %+v %v, want %+v", back, ok, f)
	}
	for _, bad := range []string{"", "exec", "exec 0", "exec x 13", "exec 0 x", "exec 0 13 extra"} {
		if _, ok := ParseFailure([]byte(bad)); ok {
			t.Errorf("%q read as a failure", bad)
		}
	}
}
