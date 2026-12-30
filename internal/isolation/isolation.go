// Package isolation confines a stdio upstream process with Landlock (ADR-0003, amended 2026-12-04
// for #182). byward starts its own binary again as a launcher (LaunchArg): the launcher restricts
// itself to the process's rules and then execs the upstream command, so the restriction is in place
// before any of the command's code runs. After Landlock it installs a seccomp filter that refuses
// changes to another process's limits, priority, scheduling and CPUs (#1298) and, unless told not to,
// to file mode, owner, times and extended attributes (#1183). The PID stays the same through the exec.
// NonDumpable keeps those processes, and any other of byward's uid, out of byward's own environment
// and memory (#786); ChildSubreaper makes byward the parent of the descendants they leave behind
// (#1183).
package isolation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// LaunchArg is the hidden subcommand that runs Launch. byward's main dispatches it before anything
// else.
const LaunchArg = "__stdio-launch"

// ExitFailed is the launcher's exit status when it could not confine or exec the command. It never
// runs the command unconfined.
const ExitFailed = 121

// Access is what a rule allows beneath its path.
type Access uint8

const (
	// ReadExec reads files and directories and executes files: the system paths.
	ReadExec Access = iota + 1
	// ReadExecUnix is ReadExec, and from ABI 9 connecting to a Unix socket: an extra read-only path.
	ReadExecUnix
	// ReadWriteFile reads and writes a file, truncation included: the device files.
	ReadWriteFile
	// Full is every right the ruleset handles: the session directory and a read-write extra path.
	Full
)

var accessCodes = map[Access]string{ReadExec: "r", ReadExecUnix: "u", ReadWriteFile: "d", Full: "f"}

// Rule allows Access beneath Path, an absolute path. A path that does not exist when the launcher
// runs is skipped: that only ever allows less.
type Rule struct {
	Path   string
	Access Access
	// Exact has the launcher open Path without following a symbolic link in any of its components,
	// so a link an earlier process planted fails the rule instead of moving it (#1165). It is for the operator's extra paths, which byward
	// resolved at start; the default rules are never exact, as /lib and /bin are links on merged-usr
	// hosts.
	Exact bool
}

// exactCode marks an exact rule in Args: it follows the access code.
const exactCode = "x"

// DefaultRules are the rules every isolated process gets besides its session directory and the
// operator's extra paths (ADR-0003 as amended, decision 4).
func DefaultRules() []Rule {
	var rules []Rule
	for _, p := range []string{"/usr", "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin", "/etc", "/proc", "/opt"} {
		rules = append(rules, Rule{Path: p, Access: ReadExec})
	}
	for _, p := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"} {
		rules = append(rules, Rule{Path: p, Access: ReadWriteFile})
	}
	return rules
}

// allowMetadata, among the rules in Args, has the launcher's seccomp filter let metadata changes
// through. Without it the filter refuses them, so an argument lost on the way fails closed.
const allowMetadata = "allow-file-metadata"

// Args is the launcher's argument vector after its own program name: LaunchArg, the descriptor the
// launcher reports a failure on (Failure), allowMetadata if metadata, the rules, then -- and the
// command: the executable's path and its whole argv, argv[0] included.
func Args(errFD int, metadata bool, rules []Rule, path string, argv []string) []string {
	out := []string{LaunchArg, strconv.Itoa(errFD)}
	if metadata {
		out = append(out, allowMetadata)
	}
	for _, r := range rules {
		code := accessCodes[r.Access]
		if r.Exact {
			code += exactCode
		}
		out = append(out, code+":"+r.Path)
	}
	out = append(out, "--", path)
	return append(out, argv...)
}

// launch is a parsed launcher argument vector (Args, without LaunchArg).
type launch struct {
	errFD    int
	metadata bool // the command may change file metadata
	rules    []Rule
	path     string
	argv     []string
}

// parseArgs reads args. On an error, the returned launch still holds the report's descriptor when
// that much parsed, so the failure is reported where byward reads it.
func parseArgs(args []string) (launch, error) {
	if len(args) == 0 {
		return launch{}, errors.New("no arguments")
	}
	fd, err := strconv.Atoi(args[0])
	if err != nil || fd < 3 {
		return launch{}, fmt.Errorf("error descriptor %q", args[0])
	}
	l := launch{errFD: fd}
	bad := launch{errFD: fd}
	for i, a := range args[1:] {
		if a == "--" {
			rest := args[i+2:]
			if len(rest) < 2 || !filepath.IsAbs(rest[0]) {
				return bad, errors.New("want an absolute executable path and its argv after --")
			}
			l.path, l.argv = rest[0], rest[1:]
			return l, nil
		}
		if a == allowMetadata {
			l.metadata = true
			continue
		}
		code, path, _ := strings.Cut(a, ":")
		r := Rule{Path: path}
		code, r.Exact = strings.CutSuffix(code, exactCode)
		for acc, c := range accessCodes {
			if c == code {
				r.Access = acc
			}
		}
		if r.Access == 0 || !filepath.IsAbs(path) {
			return bad, fmt.Errorf("rule %d is malformed", i)
		}
		l.rules = append(l.rules, r)
	}
	return bad, errors.New("no -- before the command")
}

// LaunchIfAsked runs the launcher and exits when args, a process's whole argv, ask for it: byward's
// main calls it first, and so does the TestMain of every test binary that starts isolated upstream
// processes, since /proc/self/exe is then the test binary.
func LaunchIfAsked(args []string) {
	if len(args) > 1 && args[1] == LaunchArg {
		os.Exit(Launch(args[2:]))
	}
}

// Launch is the launcher: it confines its own thread with args' rules and execs the command, and
// returns only when it could not, with ExitFailed, having reported why (Failure). It runs nothing
// else between locking its thread and the exec. Only the calling thread is restricted: execve ends
// every other thread, so the command keeps this thread's domain and its no_new_privs, and that
// works in cgo binaries, where syscall.AllThreadsSyscall does not (ADR-0003 as amended, decision 3).
func Launch(args []string) int {
	l, err := parseArgs(args)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "byward: stdio launcher: %v\n", err)
		report(l.errFD, Failure{Step: StepArgs, Errno: syscall.EINVAL})
		return ExitFailed
	}
	runtime.LockOSThread() // never unlocked: the thread ends in the exec, or the process exits
	report(l.errFD, restrictAndExec(l))
	return ExitFailed
}

// report writes f on fd, the descriptor byward reads; 0 when there is none to write to.
func report(fd int, f Failure) {
	if fd >= 3 {
		_, _ = syscall.Write(fd, []byte(f.line()+"\n"))
	}
}

// Steps the launcher can fail at, as Failure reports them.
const (
	StepArgs     = "args"    // its own arguments are malformed
	StepABI      = "abi"     // Landlock is unavailable
	StepRuleset  = "ruleset" // landlock_create_ruleset
	StepRule     = "rule"    // opening a rule's path, or landlock_add_rule
	StepNoNew    = "nonewprivs"
	StepRestrict = "restrict" // landlock_restrict_self
	StepSeccomp  = "seccomp"  // installing the seccomp filter (#1183, #1298)
	StepExec     = "exec"     // execve of the command
)

// Failure is the launcher's report of why it did not run the command: the step, the index of the
// rule for StepRule, and the error number. It travels as one line, "step index errno", so it holds
// no path: byward names the path itself, and hides one the operator's env made secret.
type Failure struct {
	Step  string
	Rule  int
	Errno syscall.Errno
}

func (f Failure) line() string {
	return f.Step + " " + strconv.Itoa(f.Rule) + " " + strconv.Itoa(int(f.Errno))
}

// ParseFailure reads a launcher's report; ok is false when b is not one.
func ParseFailure(b []byte) (f Failure, ok bool) {
	fields := strings.Fields(string(b))
	if len(fields) != 3 {
		return Failure{}, false
	}
	idx, err1 := strconv.Atoi(fields[1])
	no, err2 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil {
		return Failure{}, false
	}
	return Failure{Step: fields[0], Rule: idx, Errno: syscall.Errno(no)}, true
}
