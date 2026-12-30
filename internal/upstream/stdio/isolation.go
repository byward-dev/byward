//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/byward-dev/byward/internal/isolation"
)

// Isolation confines every upstream process with Landlock: byward's binary starts as a launcher,
// confines itself to the process's rules and execs the command (ADR-0003 as amended for #182).
type Isolation struct {
	// Launcher is the byward binary whose main runs isolation.Launch; default /proc/self/exe.
	Launcher string
	// Paths are the operator's extra paths, beside the default rules and the session directory.
	Paths []isolation.Rule
	// AllowFileMetadata lets the processes change file metadata: the launcher's seccomp filter
	// then refuses only changes to other processes (#1183, #1298).
	AllowFileMetadata bool
}

// isolatedEnvNames are the variables isolation sets inside the session directory: a HOME or TMPDIR
// outside the rules would fail at a server's first write there, naming no cause.
var isolatedEnvNames = []string{"HOME", "TMPDIR"}

// check refuses operator env that sets one of isolatedEnvNames.
func (iso *Isolation) check(operatorEnv map[string]string) error {
	for _, k := range isolatedEnvNames {
		if _, ok := operatorEnv[k]; ok {
			return fmt.Errorf("stdio: env %s: with isolation, byward sets %s inside each process's session directory; remove it", k, k)
		}
	}
	return nil
}

func (iso *Isolation) launcher() string {
	if iso.Launcher != "" {
		return iso.Launcher
	}
	return "/proc/self/exe"
}

// rules are the process's rules: the defaults, its session directory, then the extra paths.
func (iso *Isolation) rules(sessionDir string) []isolation.Rule {
	rules := append(isolation.DefaultRules(), isolation.Rule{Path: sessionDir, Access: isolation.Full})
	return append(rules, iso.Paths...)
}

// isolatedEnv creates the session directory's home and tmp and returns them as HOME and TMPDIR.
func isolatedEnv(sessionDir string) (map[string]string, error) {
	env := map[string]string{}
	for k, sub := range map[string]string{"HOME": "home", "TMPDIR": "tmp"} {
		p := filepath.Join(sessionDir, sub)
		if err := os.Mkdir(p, 0o700); err != nil {
			return nil, fmt.Errorf("stdio: session directory: %w", err)
		}
		env[k] = p
	}
	return env, nil
}

// launched reads the launcher's report from r: nothing before end of file means the exec succeeded,
// as the launcher closes its end only then. It waits no longer than ctx.
func (m *Manager) launched(ctx context.Context, r *os.File, rules []isolation.Rule) error {
	if d, ok := ctx.Deadline(); ok {
		_ = r.SetReadDeadline(d)
	}
	b, err := io.ReadAll(io.LimitReader(r, 256))
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("stdio: spawn timeout: the isolation launcher did not exec %s in time: %w", m.cmd.name, context.DeadlineExceeded)
	case err != nil:
		return fmt.Errorf("stdio: start %s: isolation: reading the launcher's report: %w", m.cmd.name, err)
	case len(b) == 0:
		return nil
	}
	f, ok := isolation.ParseFailure(b)
	if !ok {
		return fmt.Errorf("stdio: start %s: isolation: the launcher failed with an unreadable report", m.cmd.name)
	}
	return fmt.Errorf("stdio: start %s: %w", m.cmd.name, m.launchError(f, rules))
}

// launchError is f as an error that names what failed. An exec failure goes through startError,
// which hides a path found on the operator env's PATH.
func (m *Manager) launchError(f isolation.Failure, rules []isolation.Rule) error {
	switch f.Step {
	case isolation.StepExec:
		err := m.cmd.startError(&fs.PathError{Op: "exec", Path: m.cmd.path, Err: f.Errno})
		if errors.Is(f.Errno, fs.ErrPermission) {
			return fmt.Errorf("isolation: %w (the command, and every file it runs, must be under a path the isolation rules allow)", err)
		}
		return fmt.Errorf("isolation: %w", err)
	case isolation.StepRule:
		if f.Rule >= 0 && f.Rule < len(rules) {
			// startError hides a rule under the PATH entry the operator env made secret.
			if err := m.cmd.startError(fmt.Errorf("rule for %s: %w", rules[f.Rule].Path, f.Errno)); !errors.Is(err, errStartNamesPath) {
				return fmt.Errorf("isolation: %w", err)
			}
		}
		return fmt.Errorf("isolation: rule %d: %w", f.Rule, f.Errno)
	case isolation.StepABI:
		return fmt.Errorf("isolation: Landlock is unavailable: %w", f.Errno)
	}
	return fmt.Errorf("isolation: %s: %w", f.Step, f.Errno)
}

// CommandPath is a file or directory the configured command runs from.
type CommandPath struct {
	Path string
	// Arg is the position in the command of what names it: 0 is the command itself, 1 its first
	// argument, as a message that must not show an argument, which can be a token, names it (#1255).
	Arg int
	// Hidden marks the executable found on the PATH the operator env sets, whose directory is secret
	// (security invariant 2): it is never shown.
	Hidden bool
}

// CommandPaths are what the command runs from, as isolation must allow them: the resolved executable,
// then each argument that is an absolute path to an existing file or directory. An argument with
// SessionDirPlaceholder is in the session directory, which isolation always allows.
func CommandPaths(argv []string, operatorEnv map[string]string, lookupEnv func(string) (string, bool)) ([]CommandPath, error) {
	c, err := newCommand(argv, operatorEnv, lookupEnv)
	if err != nil {
		return nil, err
	}
	path, err := filepath.Abs(c.path) // as New passes it to the launcher
	if err != nil {
		return nil, fmt.Errorf("stdio: command: %w", err)
	}
	out := []CommandPath{{Path: path, Hidden: c.pathHidden}}
	for i, a := range c.args {
		if !filepath.IsAbs(a) || strings.Contains(a, SessionDirPlaceholder) {
			continue
		}
		if _, err := os.Stat(a); err == nil {
			out = append(out, CommandPath{Path: a, Arg: i + 1})
		}
	}
	return out, nil
}
