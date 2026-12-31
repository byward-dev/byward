//go:build linux || darwin

package stdio

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// SessionDirPlaceholder in an argument or an operator env value is replaced by a temporary
// directory created for that upstream process and removed when it exits (ADR-0003 §6).
const SessionDirPlaceholder = "{session_dir}"

// Identity env names set on every upstream process (ADR-0016 §6). Operator env must not use the
// prefix, so an upstream can trust that these come from the proxy.
const (
	EnvSubject = "BYWARD_SUBJECT"
	EnvIssuer  = "BYWARD_ISSUER"
	// EnvPrincipalType is user, or client for an app-only caller (ADR-0022 §5).
	EnvPrincipalType = "BYWARD_PRINCIPAL_TYPE"
	reservedEnv      = "BYWARD_"
)

// inheritedEnv is the allowlist of the proxy's own environment passed to upstream processes. The
// rest of the proxy's environment (its configuration, secrets, cloud credentials) never reaches
// them (ADR-0016 §6).
var inheritedEnv = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ",
	"LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES",
}

// ErrCommandNotFound is returned when the configured command is not an executable file.
var ErrCommandNotFound = errors.New("stdio upstream command not found")

// Identity is the principal an upstream process acts for. Subject is the opaque user key;
// PrincipalType is user or client (an app-only caller), and empty only without authentication. It
// carries no email: a stdio upstream gets none (ADR-0016 §6, as amended for #330).
type Identity struct {
	Subject       string
	Issuer        string
	PrincipalType string
	// Grant and Client are the grant and MCP client of a request, for the downstream token of the
	// process that serves it (ADR-0017); they never reach the process's environment.
	Grant, Client string
}

// user keys a principal by its principal type, issuer and subject. The issuer is the proxy's own
// (the broker's, or the fixed one without authentication), never an IdP's; the principal type keeps
// an app apart from a user, so a user never shares a process with an app.
func (id Identity) user() string { return id.PrincipalType + "\x00" + id.Issuer + "\x00" + id.Subject }

func (id Identity) validate() error {
	if id.Subject == "" || id.Issuer == "" {
		return errors.New("stdio: identity needs a subject and an issuer")
	}
	for _, v := range []string{id.Subject, id.Issuer, id.PrincipalType, id.Grant, id.Client} {
		if strings.ContainsRune(v, 0) {
			return errors.New("stdio: identity contains a NUL byte")
		}
	}
	return nil
}

// command is a validated upstream command line.
type command struct {
	name string            // argv[0] as configured
	path string            // resolved executable; when pathHidden, never in an error or a log as it is: see startError
	args []string          // after argv[0]
	env  map[string]string // operator env
	// pathHidden marks a path found on the PATH the operator env sets, whose values are secret:
	// errors name the program as configured instead (startError).
	pathHidden bool
}

func newCommand(argv []string, operatorEnv map[string]string, proxyEnv func(string) (string, bool)) (command, error) {
	if len(argv) == 0 || argv[0] == "" {
		return command{}, errors.New("stdio: no command configured")
	}
	for k, v := range operatorEnv {
		switch {
		case k == "" || strings.ContainsAny(k, "=\x00"):
			return command{}, fmt.Errorf("stdio: invalid env name %q", k)
		case strings.HasPrefix(strings.ToUpper(k), reservedEnv):
			return command{}, fmt.Errorf("stdio: env %s: the %s prefix is reserved for identity set by the proxy", k, reservedEnv)
		case strings.ContainsRune(v, 0):
			return command{}, fmt.Errorf("stdio: env %s contains a NUL byte", k)
		}
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return command{}, errors.New("stdio: argument contains a NUL byte")
		}
	}
	c := command{name: argv[0], args: argv[1:], env: operatorEnv}
	path, operatorPath := c.childPath(proxyEnv)
	p, ok := lookPath(argv[0], path)
	if !ok {
		return command{}, notFound(argv[0], path, operatorPath)
	}
	c.path, c.pathHidden = p, operatorPath && !isPathName(argv[0])
	return c, nil
}

// makeAbsolute joins a relative path to the working directory. The path is not cleaned: the kernel
// takes a .. from where a link before it leads, so a cleaned one can name another program than the
// one configured, which newCommand found and the isolation plan checks (#1315).
func (c *command) makeAbsolute() error {
	if filepath.IsAbs(c.path) {
		return nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("stdio: command: %w", err)
	}
	c.path = wd + string(filepath.Separator) + c.path
	return nil
}

// childPath is the PATH the upstream process will see; the command is resolved against it, not
// against the proxy's PATH. operator reports that it comes from the operator env.
func (c command) childPath(proxyEnv func(string) (string, bool)) (path string, operator bool) {
	if v, ok := c.env["PATH"]; ok {
		return v, true
	}
	v, _ := proxyEnv("PATH")
	return v, false
}

// usesSessionDir reports whether any argument or env value needs a session directory.
func (c command) usesSessionDir() bool {
	for _, a := range c.args {
		if strings.Contains(a, SessionDirPlaceholder) {
			return true
		}
	}
	for _, v := range c.env {
		if strings.Contains(v, SessionDirPlaceholder) {
			return true
		}
	}
	return false
}

// argv returns the full argument vector, argv[0] included, with placeholders replaced.
func (c command) argv(sessionDir string) []string {
	out := []string{c.name}
	for _, a := range c.args {
		out = append(out, strings.ReplaceAll(a, SessionDirPlaceholder, sessionDir))
	}
	return out
}

// environ builds the upstream process environment: the inherited allowlist, then operator env,
// then fixed (the variables isolation sets), then identity. Later entries win; identity cannot be
// overridden.
func (c command) environ(proxyEnv func(string) (string, bool), id Identity, sessionDir string, fixed map[string]string) []string {
	m := map[string]string{}
	for _, k := range inheritedEnv {
		if v, ok := proxyEnv(k); ok {
			m[k] = v
		}
	}
	for k, v := range c.env {
		m[k] = strings.ReplaceAll(v, SessionDirPlaceholder, sessionDir)
	}
	maps.Copy(m, fixed)
	m[EnvSubject], m[EnvIssuer] = id.Subject, id.Issuer
	if id.PrincipalType != "" {
		m[EnvPrincipalType] = id.PrincipalType
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, len(keys))
	for i, k := range keys {
		env[i] = k + "=" + m[k]
	}
	return env
}

// isPathName reports whether name is a path (it holds a /), which is used as it is: no PATH is
// searched for it.
func isPathName(name string) bool { return strings.Contains(name, "/") }

// lookPath resolves name like a shell would, but against the upstream's PATH and only through
// absolute PATH entries; ok is false, and resolved empty, when no executable file is found.
// notFound counts the absolute entries as the ones searched: a change to which entries are
// searched must change that count too.
func lookPath(name, path string) (resolved string, ok bool) {
	if isPathName(name) {
		if !isExecutable(name) {
			return "", false
		}
		return name, true
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if p := filepath.Join(dir, name); isExecutable(p) {
			return p, true
		}
	}
	return "", false
}

func isExecutable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// notFound names the image pattern, because the usual cause is a runtime (node, python) that the
// proxy's image does not contain (ADR-0019 §3). A name given as a path shows no PATH, as none is
// searched. A PATH from the operator env is secret (security invariant 2), so only its entry
// counts are shown; the proxy's own PATH is shown.
func notFound(name, path string, operatorPath bool) error {
	shown := fmt.Sprintf("PATH %q", path)
	switch {
	case isPathName(name):
		shown = "not an executable file"
	case operatorPath:
		// Only absolute entries are searched (lookPath), so the count of them says what was, as no
		// entry is shown; a change to lookPath's search must change this count too.
		dirs, abs := filepath.SplitList(path), 0
		for _, d := range dirs {
			if filepath.IsAbs(d) {
				abs++
			}
		}
		shown = fmt.Sprintf("PATH from the upstream environment, %s not shown; %s searched", count(len(dirs), "entry", "entries"), count(abs, "absolute entry", "absolute entries"))
	}
	return fmt.Errorf("%w: %q (%s). The byward image has no node or python runtime: "+
		"build your own image FROM the runtime and add the proxy with "+
		"COPY --from=ghcr.io/byward-dev/byward:<version> /usr/local/bin/byward /usr/local/bin/byward",
		ErrCommandNotFound, name, shown)
}

// count is n with its noun: 1 entry, 0 entries.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// startError is err, from starting or launching the process, as an error may show it. The start names the
// resolved path (fork/exec <path>: …), so when that path was found on the operator env's PATH, the
// program is named as configured instead, and where it was found, keeping the cause (pe.Err; a
// wrapper around the *fs.PathError is dropped): the returned *fs.PathError's Path is that display
// name, not a path. Any other error naming the PATH entry the program was found in is replaced
// whole.
func (c command) startError(err error) error {
	if !c.pathHidden {
		return err
	}
	dir := filepath.Dir(c.path) // the PATH entry, cleaned as c.path holds it
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) && pe.Path == c.path && !strings.Contains(pe.Err.Error(), dir) {
		return &fs.PathError{Op: pe.Op, Path: c.name + " (found on the PATH from the upstream environment)", Err: pe.Err}
	}
	if strings.Contains(err.Error(), dir) {
		return errStartNamesPath
	}
	return err
}

var errStartNamesPath = errors.New("the start failed with an error that names the program's path on the PATH from the upstream environment, which is not shown")
