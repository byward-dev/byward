package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/fspath"
	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/secretfile"
	"github.com/byward-dev/byward/internal/store/sqlite"
	"github.com/byward-dev/byward/internal/tracing"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// isolationHost is the host as the isolation plan sees it; tests replace it.
type isolationHost struct {
	abi     func() (int, error)          // isolation.ABI
	filter  func() error                 // isolation.FilterAvailable
	resolve func(string) (string, error) // filepath.EvalSymlinks
	tempDir string                       // the parent of every session directory
	program string                       // byward's own executable
	lookup  func(string) (string, bool)  // byward's environment, for the command's PATH, the OTLP client key and SSL_CERT_FILE and SSL_CERT_DIR
	goos    string
	mounts  func() (isolation.Mounts, error) // isolation.ReadMounts
}

// hostIsolation is the running host.
var hostIsolation = func() isolationHost {
	program, _ := os.Executable() // "" when the system cannot tell: it is then not checked
	return isolationHost{abi: isolation.ABI, filter: isolation.FilterAvailable, resolve: filepath.EvalSymlinks, tempDir: os.TempDir(), program: program, lookup: os.LookupEnv, goos: runtime.GOOS, mounts: isolation.ReadMounts}
}

// isolationFinding is one line the plan reports: logged at every start (a pass at INFO, the rest at
// WARN) and reported by doctor under CheckStdioIsolation with its status.
type isolationFinding struct {
	status           doctor.Status
	message, setting string
	fix              string
}

// warning is f as a configuration Warning, so it is logged and printed as every other one is.
func (f isolationFinding) warning() Warning {
	return Warning{Message: f.message, Setting: f.setting, Fix: f.fix}
}

func (f isolationFinding) result() doctor.Result {
	return doctor.CheckStdioIsolation.Result(f.status, f.message, warningFix(f.warning()))
}

func (f isolationFinding) log(log *slog.Logger) {
	if f.status == doctor.Pass {
		log.Info(f.message)
		return
	}
	f.warning().log(log)
}

// isolationResults are the plan's findings as doctor reports them.
func isolationResults(findings []isolationFinding) []doctor.Result {
	out := make([]doctor.Result, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.result())
	}
	return out
}

// The end of the pass line, which names what the launcher's seccomp filter refuses, as Landlock covers
// it at no ABI: changes to other processes (#1298) and, unless the upstream may make them, to file
// metadata (#1183).
const (
	processFilter  = ", and a seccomp filter refuses changes to other processes' limits and priority"
	metadataFilter = " and to file mode, owner, times and extended attributes"
)

// The ABI gaps of decision 8, each reported at every start where the running ABI leaves it open.
var abiGaps = []struct {
	below int
	line  string
}{
	{3, "an upstream process can truncate byward's files (Landlock ABI < 3)"},
	{6, "an upstream process can signal byward and other upstream processes, and connect to abstract Unix sockets (Landlock ABI < 6)"},
	{9, "an upstream process can connect to Unix sockets outside its rules (Landlock ABI < 9); token sockets still refuse other processes"},
}

// landlockCause names why Landlock is unavailable, from the probe's error number (decision 8).
func landlockCause(goos string, err error) string {
	switch {
	case goos != "linux":
		return "Landlock is Linux's, and byward's " + goos + " builds are for development"
	case errors.Is(err, syscall.ENOSYS):
		return "the kernel was built without Landlock"
	case errors.Is(err, syscall.EOPNOTSUPP):
		return "Landlock is built into the kernel but not in its active LSM list (the lsm= boot parameter)"
	}
	return "the Landlock system call was refused (" + err.Error() + "), for example by a seccomp profile older than Docker 23.0's"
}

// ownPath is one of byward's own paths, resolved, and what it is. hidden marks a path no setting's
// shape vouches for, a static client's secret file or the OTLP client key, which a secret pasted where
// its path belongs would be: messages name it by what it is only (security invariant 2, #461).
// readable marks one a process may read but not change: byward's program, a certificate, or a
// symbolic link byward reaches another own path through, which a process could point elsewhere (#1315).
// passed marks a directory byward's path leaves again, with a .. or through a link: byward's own only as
// an entry, which a process could replace with a link. The mark covers nothing in it.
type ownPath struct {
	what, path               string
	hidden, readable, passed bool
	// within is the own directory a file is in, "" for any other own path: a default path that holds
	// both is reported for the directory alone.
	within string
	// given is the path as byward was given it, or as it found it in a directory it was given, when a
	// symbolic link leads from there to path; "" otherwise.
	given string
	// second are its other paths, through another mount (#1381); by is the one a message is about, if any.
	second []isolation.SecondName
	by     *isolation.SecondName
}

// named is the own path as messages show it.
func (o ownPath) named() string {
	if o.hidden {
		if o.by != nil { // by.Path can end as the own path does
			return o.what + " (through the mount at " + o.by.Mount + ")"
		}
		return o.what
	}
	what := o.what
	switch by := o.by; {
	case by == nil:
	case by.Part != "":
		what += "; part of it, " + by.Part + ", is also mounted at " + by.Path
	case by.Path == by.Mount:
		what += "; also mounted at " + by.Path
	default:
		what += "; also at " + by.Path + ", through the mount at " + by.Mount
	}
	if o.given != "" {
		return o.path + ", where " + o.given + " leads (" + what + ")"
	}
	return o.path + " (" + what + ")"
}

// outOf is what the operator does to have the own path no longer in dir: remove the second mount
// that shows it there, or move the target of the link the message names, or the path itself.
func (o ownPath) outOf(dir string) string {
	what := "it"
	switch {
	case o.by != nil && fspath.Within(dir, o.by.Mount):
		return "remove the mount at " + o.by.Mount
	case o.by == nil && o.given != "" && !o.hidden:
		what = "what the link leads to"
	}
	return "move " + what + " out of " + dir
}

// withSecondNames is own, each with its other paths by the mount table. A directory byward's path
// leaves again is its own only as an entry, so its second names are those of the directory it is in. So is
// a directory above an own path that is a mount: a second name of that directory doesn't show the own path,
// but a process that replaces it there takes the mount away with it. Those with such names are added.
func withSecondNames(own []ownPath, m isolation.Mounts) []ownPath {
	out := slices.Clone(own)
	for i, o := range own {
		if o.passed {
			out[i].second = entryNames(m, o.path)
			continue
		}
		if o.what == tempDirWhat { // session directories are made directly in it: a part of it mounted elsewhere holds none
			out[i].second = m.WholeSecondNames(o.path)
		} else {
			out[i].second = m.SecondNames(o.path)
		}
		for d := filepath.Dir(o.path); d != filepath.Dir(d); d = filepath.Dir(d) {
			if names := entryNames(m, d); len(names) > 0 {
				above := passedThrough(o, d)
				above.second = names
				out = append(out, above)
			}
		}
	}
	return out
}

// passedThrough is the directory dir on byward's way to o, its own only as an entry.
func passedThrough(o ownPath, dir string) ownPath {
	return ownPath{what: "a directory byward passes through to " + o.what, path: dir, hidden: o.hidden, readable: true, passed: true}
}

// entryNames are the second names of p as an entry, which a process could replace: those of the
// directory it is in, with its name. None if p is a mount point, and not those that are one themselves: the
// kernel lets a process rename one only from a mount namespace without that mount. An isolated process
// shares byward's, and Landlock refuses it every mount and unmount, in a namespace of its own too. A mount at
// one second name keeps the others in place too, but those are still returned, which refuses more than needed.
func entryNames(m isolation.Mounts, p string) []isolation.SecondName {
	if m.IsMountPoint(p) {
		return nil
	}
	var out []isolation.SecondName
	for _, n := range m.WholeSecondNames(filepath.Dir(p)) {
		n.Path = filepath.Join(n.Path, filepath.Base(p))
		if !m.IsMountPoint(n.Path) {
			out = append(out, n)
		}
	}
	return out
}

// insideSecond reports whether dir holds one of names.
func insideSecond(dir string, names []isolation.SecondName) bool {
	return slices.ContainsFunc(names, func(n isolation.SecondName) bool { return inside(dir, n.Path) })
}

// heldBy is o as dir holds it: under its own name, a second one, or by identity alone, as a hard link. In
// that order, and a second one by name before one by identity, so that a second mount at or in dir is named.
func (o ownPath) heldBy(dir string) (ownPath, bool) {
	if fspath.Within(dir, o.path) {
		return o, true
	}
	for _, holds := range []func(dir, p string) bool{fspath.Within, inside} {
		for _, n := range o.second {
			if holds(dir, n.Path) {
				o.by = &n
				return o, true
			}
		}
	}
	return o, inside(dir, o.path)
}

// planIsolation decides isolation for cfg's stdio upstream on host h (ADR-0003 as amended for #182):
// the Isolation to give the manager (nil for none), the findings to report, or the error that
// refuses startup.
func planIsolation(cfg *config.Config, u *config.Upstream, h isolationHost) (*stdio.Isolation, []isolationFinding, error) {
	modeName, pathsName := cfg.ValuesOfUpstream(u).NameAsGiven("stdio-isolation"), cfg.ValuesOfUpstream(u).NameAsGiven("stdio-isolation-paths")
	if u.StdioIsolation == "off" {
		if _, err := h.abi(); err == nil { // without Landlock no process is confined, so none can rewrite more than another
			if err := refuseRewritable(u, cfg.ValuesOfUpstream(u).CommandNameAsGiven(), h, writablePaths(cfg, h)); err != nil {
				return nil, nil, err
			}
		}
		return nil, []isolationFinding{{status: doctor.Warn, setting: modeName,
			message: "stdio upstream processes are not isolated: each can read the others' session directories and environment, and byward's keys, store and secret files",
			fix:     "set it to auto or on (ADR-0003, docs/how-to/stdio-upstream.md)"}}, nil
	}
	abi, err := h.abi()
	if err != nil {
		cause := landlockCause(h.goos, err)
		if u.StdioIsolation == "on" {
			return nil, nil, fmt.Errorf("%s is on, but Landlock is unavailable: %s", modeName, cause)
		}
		return nil, []isolationFinding{{status: doctor.Fail, setting: modeName,
			message: "stdio upstream processes run without isolation, because Landlock is unavailable: " + cause,
			fix:     "run byward on a Linux kernel with Landlock (5.13 or later, with landlock in its LSM list), or set it to off to accept running without isolation (docs/how-to/stdio-upstream.md)"}}, nil
	}
	allowsMetadata := u.StdioIsolationFileMetadata == "allow"
	filterErr := h.filter()
	fix := filterFix + ", or set " + modeName + " to off to accept running without isolation"
	if allowsMetadata { // off refuses it
		fix += ", and remove " + cfg.ValuesOfUpstream(u).NameAsGiven("stdio-isolation-file-metadata")
	}
	if filterErr != nil && u.StdioIsolation == "on" {
		return nil, nil, fmt.Errorf("%s is on, but %s: %s", modeName, filterRefused(filterErr), fix)
	}
	own, err := ownPaths(cfg, h)
	if err != nil {
		return nil, nil, err
	}
	iso := &stdio.Isolation{AllowFileMetadata: allowsMetadata}
	var findings []isolationFinding
	mounts, err := h.mounts()
	own = withSecondNames(own, mounts) // none without a table
	if err != nil {
		findings = append(findings, isolationFinding{status: doctor.Warn, setting: modeName,
			message: "byward cannot tell whether its own files are mounted a second time where an isolated upstream process can reach them: " + err.Error(),
			fix:     "let byward read /proc/self/mountinfo, or make sure that no path isolation allows holds a second mount of its keys, store, secret files or temporary directory (docs/how-to/stdio-upstream.md)"})
	}
	for _, p := range u.StdioIsolationPaths {
		r, err := h.resolve(p.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %s cannot be allowed: %w", pathsName, p.Path, unwrapPath(err))
		}
		if o, ok := overlapping(r, false, own); ok {
			return nil, nil, fmt.Errorf("%s: %s overlaps %s, which an upstream process must not reach: remove it", pathsName, p.Path, o.named())
		}
		if o, ok := overlapping(r, p.Write, own); ok {
			return nil, nil, fmt.Errorf("%s: %s overlaps %s, which an upstream process must not change: remove it, or list it without :rw", pathsName, p.Path, o.named())
		}
		access := isolation.ReadExecUnix
		if p.Write {
			access = isolation.Full
		}
		iso.Paths = append(iso.Paths, isolation.Rule{Path: r, Access: access, Exact: true})
	}
	if err := nestedUnderReadWrite(u.StdioIsolationPaths, iso.Paths, mounts, pathsName); err != nil {
		return nil, nil, err
	}
	if err := refuseRewritable(u, cfg.ValuesOfUpstream(u).CommandNameAsGiven(), h, writablePaths(cfg, h)); err != nil {
		return nil, nil, err
	}
	defaults := resolvedDefaults(h)
	allowed := append(append(deviceRules(), defaults...), iso.Paths...)
	added, addFindings, err := commandDirs(u, h, own, allowed, modeName, pathsName)
	if err != nil {
		return nil, nil, err
	}
	iso.Paths = append(iso.Paths, added...)
	findings = append(findings, addFindings...)
	for _, d := range defaults {
		var held []string // the own paths d holds: a file in one is reported with it
		for _, o := range own {
			if o.readable || o.within != "" && slices.Contains(held, o.within) {
				continue
			}
			o, ok := o.heldBy(d.Path)
			if !ok {
				continue
			}
			held = append(held, o.path)
			if u.StdioIsolation == "on" {
				return nil, nil, fmt.Errorf("%s is on, but %s is under %s, which every isolated upstream process can read: %s", modeName, o.named(), d.Path, o.outOf(d.Path))
			}
			findings = append(findings, underDefault(o, d.Path, modeName))
		}
	}
	first := isolationFinding{status: doctor.Pass, message: "stdio upstream processes are isolated with Landlock (ABI " + strconv.Itoa(abi) + ")" + processFilter}
	if !allowsMetadata {
		first.message += metadataFilter
	}
	if filterErr != nil { // the launcher never runs a command without the filter
		first = isolationFinding{status: doctor.Fail, setting: modeName, fix: fix + " (docs/how-to/stdio-upstream.md)",
			message: "no stdio upstream process can start: " + filterRefused(filterErr)}
	}
	findings = append([]isolationFinding{first}, findings...)
	if allowsMetadata {
		findings = append(findings, isolationFinding{status: doctor.Warn, setting: cfg.ValuesOfUpstream(u).NameAsGiven("stdio-isolation-file-metadata"),
			message: "stdio upstream " + stdioName(u) + " may change file metadata: its processes can make byward's key and secret files readable, or unreadable, to other users of this machine, though they cannot read them",
			fix:     "build what needs it, such as a venv or a git clone, into the image, and remove the setting (docs/how-to/stdio-upstream.md)"})
	} else if f, ok := installsAtStart(cfg, u); ok {
		findings = append(findings, f)
	}
	for _, g := range abiGaps {
		if abi < g.below {
			findings = append(findings, isolationFinding{status: doctor.Warn, message: g.line, setting: modeName,
				fix: "run byward on a kernel with Landlock ABI " + strconv.Itoa(g.below) + " or later (docs/how-to/stdio-upstream.md)"})
		}
	}
	return iso, findings, nil
}

// filterRefused says why the launcher cannot install its seccomp filter, and filterFix what to do.
func filterRefused(err error) string {
	return "the seccomp filter for upstream processes cannot be installed (" + err.Error() + "), as where the container's seccomp profile refuses the seccomp system call"
}

const filterFix = "allow the seccomp system call in the container's seccomp profile, as Docker's default profile does"

// installsAtStart is the warning for a command run through npx or uvx under isolation: each installs
// the server into the process's HOME at every start, and the seccomp filter refuses the metadata
// changes the install makes (#1183), so the process fails to start.
func installsAtStart(cfg *config.Config, u *config.Upstream) (isolationFinding, bool) {
	launcher := filepath.Base(u.Command[0])
	if launcher != "npx" && launcher != "uvx" {
		return isolationFinding{}, false
	}
	return isolationFinding{status: doctor.Warn, setting: cfg.ValuesOfUpstream(u).CommandNameAsGiven(),
		message: "the stdio upstream's command runs " + launcher + ", which installs the server at every start; under isolation that install fails, as the seccomp filter refuses the file metadata changes it makes",
		fix:     "install the server in the image and run it directly (docs/how-to/stdio-upstream.md)"}, true
}

// nestedUnderReadWrite refuses an extra path that is a read-write one or inside it, in every mode
// (#1165): a process could replace it with a symbolic link, and the next process's rule would allow
// the link's target. So is one reached through a link inside a read-write path, which a process could
// point elsewhere for the next start (#1315). given are the entries as listed, rules the same entries resolved, one rule per
// entry in the same order. An entry counts at a second mount of the directory it is in too (#1381). It sees one upstream's entries only (Known gaps).
func nestedUnderReadWrite(given []config.IsolationPath, rules []isolation.Rule, mounts isolation.Mounts, pathsName string) error {
	for i, r := range rules {
		for j, w := range rules {
			if i == j || w.Access != isolation.Full {
				continue
			}
			entries, _ := reachedEntries(given[i].Path)
			second := func(e string) bool { return insideSecond(w.Path, entryNames(mounts, e)) }
			where := "is inside " + given[j].Path + ", which is read-write"
			how := "replace it with a symbolic link, which the next process's rule would follow"
			switch {
			case r.Path == w.Path:
				where = "is also listed read-write, as " + given[j].Path
			case inside(w.Path, r.Path):
			case second(r.Path):
				where = "is inside " + given[j].Path + " through another mount, which is read-write"
			case slices.ContainsFunc(entries, func(e string) bool { return inside(w.Path, e) }):
				where = "is reached through a symbolic link inside " + given[j].Path + ", which is read-write"
				how = "point the link elsewhere, which the next start's rule would follow"
			case slices.ContainsFunc(entries, second):
				where = "is reached through an entry that is inside " + given[j].Path + " through another mount, which is read-write"
			default:
				continue
			}
			return fmt.Errorf("%s: %s %s: an upstream process could %s: remove one of them", pathsName, given[i].Path, where, how)
		}
	}
	return nil
}

// underDefault is decision 5's finding under auto: one of byward's own paths sits under a default
// path, so every upstream process can read it.
func underDefault(o ownPath, def, modeName string) isolationFinding {
	f := isolationFinding{status: doctor.Fail, setting: modeName,
		message: "every isolated upstream process can read " + o.named() + ", because it is under " + def + ", which isolation allows",
		fix:     o.outOf(def) + "; then set on to refuse a start that would leave one reachable"}
	if o.what == tempDirWhat {
		f.message += "; it holds every session directory, so each upstream process can read the others' files"
	}
	if o.what == tempDirWhat && o.by == nil {
		f.fix = "set TMPDIR outside " + def + "; with it moved, set on to refuse a start that would leave one reachable"
	}
	return f
}

// writablePath is a read-write extra path of any upstream, resolved, with the setting that lists it.
type writablePath struct{ path, given, setting string }

// writablePaths are the read-write extra paths of every isolated upstream, of every resource
// (#1198): a confined process of any of them can rewrite a file there. An upstream with isolation off
// grants nothing, so its paths impose nothing. One that cannot be resolved is its own upstream's
// start refusal.
func writablePaths(cfg *config.Config, h isolationHost) []writablePath {
	var out []writablePath
	for _, u := range cfg.Upstreams() {
		if u.StdioIsolation == "off" {
			continue
		}
		for _, p := range u.StdioIsolationPaths {
			if r, err := h.resolve(p.Path); err == nil && p.Write {
				out = append(out, writablePath{r, p.Path, cfg.ValuesOfUpstream(u).NameAsGiven("stdio-isolation-paths")})
			}
		}
	}
	return out
}

// commandDirs checks that the command and each absolute-path argument are under a rule (decision 4,
// and the user's decision of 2026-12-04): under auto, each one outside is allowed by its directory,
// read and execute, with a finding; under on, startup refuses. A directory that is / or overlaps one
// of byward's own paths is refused in every mode.
func commandDirs(u *config.Upstream, h isolationHost, own []ownPath, rules []isolation.Rule, modeName, pathsName string) ([]isolation.Rule, []isolationFinding, error) {
	paths, err := stdio.CommandPaths(u.Command, u.Env, h.lookup)
	if err != nil {
		return nil, nil, nil // the manager refuses the command itself, naming its settings
	}
	var added []isolation.Rule
	var findings []isolationFinding
	for _, cp := range paths {
		resolved, err := h.resolve(cp.Path)
		if err != nil {
			continue
		}
		if covered(resolved, rules) || covered(resolved, added) {
			continue
		}
		dir := resolved
		if fi, err := os.Stat(resolved); err != nil || !fi.IsDir() {
			dir = filepath.Dir(resolved)
		}
		shown := dir
		if cp.Hidden {
			shown = "the directory the command was found in on the PATH from the upstream environment (not shown)"
		}
		switch o, overlaps := overlapping(dir, false, own); { // what no mode can allow first: on's fix would not help
		case dir == "/":
			return nil, nil, fmt.Errorf("the command runs from /, which isolation cannot allow: move it into a directory of its own and list that in %s", pathsName)
		case overlaps && cp.Hidden: // o.path could show part of the hidden directory
			return nil, nil, fmt.Errorf("the command runs from %s, which overlaps %s, so isolation cannot allow it: move the command out", shown, o.what)
		case overlaps:
			return nil, nil, fmt.Errorf("the command runs from %s, which overlaps %s, so isolation cannot allow it: move the command out", shown, o.named())
		case u.StdioIsolation == "on":
			return nil, nil, fmt.Errorf("%s is on, but the command runs from %s, which no isolation rule allows: add it to %s", modeName, shown, pathsName)
		}
		added = append(added, isolation.Rule{Path: dir, Access: isolation.ReadExec, Exact: true}) // resolved, as an extra path is (#1165)
		findings = append(findings, isolationFinding{status: doctor.Fail, setting: pathsName,
			message: "every isolated upstream process can also read and execute " + shown + ", which the command runs from and no rule allowed, so " + modeName + "=auto added it",
			fix:     "list it there to allow it on purpose and silence this, or move the command under /usr or /opt"})
	}
	return added, findings, nil
}

// refuseRewritable refuses u's command, or a code argument, inside any isolated upstream's read-write
// extra path (writable, #1198), whatever u's own mode: one confined process could rewrite it, and the
// next, another user's or an unconfined one, would run it. commandName is the setting that gave the
// command, as the refusal of an argument names it.
func refuseRewritable(u *config.Upstream, commandName string, h isolationHost, writable []writablePath) error {
	paths, err := stdio.CommandPaths(u.Command, u.Env, h.lookup)
	if err != nil {
		return nil // the manager refuses the command itself, naming its settings
	}
	var mounts isolation.Mounts
	if len(writable) > 0 {
		mounts, _ = h.mounts() // the plan of the upstream that lists the path warns of a failure
	}
	for _, cp := range append(paths, relativePaths(u.Command)...) {
		if resolved, err := h.resolve(cp.Path); err == nil {
			if err := rewritable(cp, commandName, resolved, writable, mounts); err != nil {
				return err
			}
		}
	}
	return nil
}

// relativePaths are the files argv's arguments name that CommandPaths leaves out, which the
// process may run all the same, relative ones against byward's working directory, which the
// process inherits: a relative argument (node server.js); and the value of a --flag=value argument, split at the first =, absolute or relative
// (--require=./hook.js). A relative one is not cleaned (fspath.Absolute), so the walk takes its .. from
// where a linked directory leads, as the kernel does. Without a working directory only absolute
// values are returned.
func relativePaths(argv []string) []stdio.CommandPath {
	var out []stdio.CommandPath
	join := func(p string, arg int) {
		if a, err := fspath.Absolute(p); err == nil {
			out = append(out, stdio.CommandPath{Path: a, Arg: arg})
		}
	}
	for i, a := range argv {
		if i == 0 || strings.Contains(a, stdio.SessionDirPlaceholder) {
			continue
		}
		if _, v, ok := strings.Cut(a, "="); ok && v != "" {
			join(v, i)
		}
		if !filepath.IsAbs(a) {
			join(a, i)
		}
	}
	return out
}

// codeExtensions name the scripts and modules an interpreter runs (#1198): an argument with one, or
// with an execute bit, inside a read-write extra path is refused. Any other file there is data, such
// as a database the server writes. Compared without case.
var codeExtensions = []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".pyc", ".pyz", ".sh", ".bash", ".zsh", ".rb", ".pl", ".php", ".jar", ".wasm", ".dll", ".tsx", ".jsx"}

// rewritable refuses a command path inside one of writable (#1198): the command itself, or an
// argument file that is code, executable or named as a script (codeExtensions). One process could
// rewrite it, and the next, another user's, would run it. A directory, and any other file, is data,
// as a filesystem server's root or a database is; a directory's rule is exact, so it cannot be moved
// (#1165). Inside means the file itself, or any entry the kernel passes through to reach it
// (reachedEntries): a link there, to code outside, could be repointed. The file counts at a second
// mount of it too, and an entry at one of the directory it is in (#1381). An argument is named by its
// position in commandName, never by its text, which can be a token (#1255).
func rewritable(cp stdio.CommandPath, commandName, resolved string, writable []writablePath, mounts isolation.Mounts) error {
	command := cp.Arg == 0
	fi, err := os.Stat(resolved)
	if err != nil || fi.IsDir() || (command && !fi.Mode().IsRegular()) { // only a regular file can be executed
		return nil
	}
	what := "the command runs " + cp.Path
	if !command {
		why := codeArgument(cp.Path, resolved, fi)
		if why == "" {
			return nil
		}
		what = fmt.Sprintf("argument %d of %s is %s", cp.Arg, commandName, why)
	}
	reached, _ := reachedEntries(cp.Path)
	for _, w := range writable {
		through := ""
		if !slices.ContainsFunc(reached, func(e string) bool { return inside(w.path, e) }) {
			if !insideSecond(w.path, mounts.SecondNames(resolved)) && !slices.ContainsFunc(reached, func(e string) bool { return insideSecond(w.path, entryNames(mounts, e)) }) {
				continue
			}
			through = " through another mount"
		}
		where := what + ", which is inside " + w.given + through + ", which " + w.setting + " lists read-write"
		if cp.Hidden { // w.given would show part of the hidden PATH entry (security invariant 2)
			where = "the command, found on the PATH from the upstream environment (not shown), is inside a path " + w.setting + " lists read-write"
		}
		return fmt.Errorf("%s: one upstream process could rewrite it, and the next, another user's, would run it: move code to a read-only path and keep :rw for data", where)
	}
	return nil
}

// maxLinks is how many links reachedEntries follows, as Linux's path walk does (MAXSYMLINKS), and
// as internal/store/sqlite's maxLinks does.
const maxLinks = 40

// reachedEntries are the entries the kernel passes through to resolve the absolute path p: each
// component where it sits in its resolved parent, a link followed one hop at a time, so every link of
// a chain has its own entry wherever it points (#1198). A relative target is walked from the link's
// directory, and ".." in it steps up from what is reached so far, not from the text. end is where p
// leads: p resolved, with a missing component (a store not created, a link's missing target) taken as
// named.
func reachedEntries(p string) (entries []string, end string) {
	links := 0
	var walk func(dir string, target string) string
	walk = func(dir string, target string) string {
		for _, c := range strings.Split(target, "/") {
			switch c {
			case "", ".":
				continue
			case "..":
				dir = filepath.Dir(dir)
				continue
			}
			next := filepath.Join(dir, c)
			entries = append(entries, next)
			to, err := os.Readlink(next)
			if err != nil { // not a link, or missing
				dir = next
				continue
			}
			if links++; links > maxLinks {
				return next
			}
			if filepath.IsAbs(to) {
				dir = "/"
			}
			dir = walk(dir, to)
		}
		return dir
	}
	end = walk("/", p)
	return entries, end
}

// codeArgument names why the argument file at p (resolved to resolved) is code, or is "" for data:
// it is executable, or its name, or its target's, has one of codeExtensions.
func codeArgument(p, resolved string, fi fs.FileInfo) string {
	if fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 { // a socket's or FIFO's mode bits run nothing; its name still counts
		return "executable"
	}
	for _, name := range []string{p, resolved} {
		if ext := filepath.Ext(name); slices.Contains(codeExtensions, strings.ToLower(ext)) {
			return "named as a script (" + ext + ")"
		}
	}
	return ""
}

// deviceRules are the default rules on device files, which allow those files alone.
func deviceRules() []isolation.Rule {
	var out []isolation.Rule
	for _, r := range isolation.DefaultRules() {
		if r.Access == isolation.ReadWriteFile {
			out = append(out, r)
		}
	}
	return out
}

// resolvedDefaults are the default read-only rules, each with its symbolic links resolved (/lib is
// one to /usr/lib on most images), so containment is decided on real paths. A missing one is skipped,
// as the launcher skips it.
func resolvedDefaults(h isolationHost) []isolation.Rule {
	var out []isolation.Rule
	for _, r := range isolation.DefaultRules() {
		if r.Access != isolation.ReadExec {
			continue // the device files are files: no own path is under one
		}
		if p, err := h.resolve(r.Path); err == nil {
			out = append(out, isolation.Rule{Path: p, Access: r.Access})
		}
	}
	return out
}

const tempDirWhat = "byward's temporary directory, TMPDIR"

// ownPaths are byward's own paths that no upstream process may reach (decision 5), resolved.
func ownPaths(cfg *config.Config, h isolationHost) ([]ownPath, error) {
	keys := ownPath{what: "the sealing keys, " + cfg.Values.NameAsGiven("keys-dir"), path: cfg.KeysDir}
	assertionKeys := ownPath{what: "the identity assertion keys, " + cfg.Values.NameAsGiven("assertion-keys-dir"), path: cfg.AssertionKeysDir}
	store := ownPath{what: "the store, " + cfg.Values.NameAsGiven("store-dir"), path: cfg.StoreDir}
	named := []ownPath{keys, assertionKeys, store,
		{what: "the TLS key, " + cfg.Values.NameAsGiven("tls-key-file"), path: cfg.TLSKeyFile},
		{what: "the federated token, " + cfg.Values.NameAsGiven("entra-federated-token-file"), path: cfg.EntraFederatedTokenFile},
		{what: "the store's counter, " + cfg.Values.NameAsGiven("store-counter-file"), path: cfg.StoreCounterFile},
		{what: "the static clients, " + cfg.Values.NameAsGiven("static-clients-file"), path: cfg.StaticClientsFile},
		{what: "the resources file, " + cfg.Values.NameAsGiven("resources-file"), path: cfg.ResourcesFile},
		{what: tempDirWhat, path: h.tempDir},
	}
	if cfg.StoreCounterFile != "" {
		named = append(named, ownPath{what: "the store's next counter, beside " + cfg.Values.NameAsGiven("store-counter-file"), path: sqlite.NextCounterFile(cfg.StoreCounterFile)})
	}
	for _, f := range cfg.SecretFiles() {
		named = append(named, ownPath{what: "a secret file, " + f.From, path: f.Path})
	}
	for _, k := range tracing.ClientKeyFiles(h.lookup) {
		named = append(named, ownPath{what: "the OTLP client key, " + k.Variable, path: k.Path, hidden: true})
	}
	if !cfg.NoAuth && cfg.StaticClientsFile != "" { // without authentication byward reads no static clients
		files, err := registration.StaticSecretFiles(cfg.StaticClientsFile, os.ReadFile, staticClientsOptions(cfg)...)
		if err != nil { // the start fails on it anyway: no client's secret is left out unnoticed
			return nil, staticClientsError(cfg, err)
		}
		for _, f := range files {
			named = append(named, ownPath{what: "static client " + f.Client + "'s client_secret_file, " + cfg.Values.NameAsGiven("static-clients-file"), path: f.Path, hidden: true})
		}
	}
	named = append(named, linkedFiles(keys, secretfile.KeyFiles)...)
	named = append(named, linkedFiles(assertionKeys, secretfile.KeyFiles)...)
	named = append(named, linkedFiles(store, func(string) ([]string, error) { return sqlite.FileNames(), nil })...)
	var out []ownPath
	for _, o := range append(named, readableFiles(cfg, h)...) {
		if o.path != "" {
			out = append(out, reached(o)...)
		}
	}
	return out, nil
}

// readableFiles are byward's own files that are no secret, so a process may read them, as it does
// under /usr and /etc, but that byward trusts, so none may change them (#1315). An upstream's client
// certificate is not among them: its file holds the private key too, and is a secret file.
func readableFiles(cfg *config.Config, h isolationHost) []ownPath {
	out := []ownPath{
		{what: "byward's own program", path: h.program},
		{what: "the TLS certificate, " + cfg.Values.NameAsGiven("tls-cert-file"), path: cfg.TLSCertFile},
	}
	for _, u := range cfg.Upstreams() {
		v := cfg.ValuesOfUpstream(u)
		out = append(out, ownPath{what: "the upstream's CA certificates, " + v.NameAsGiven("upstream-tls-ca-file"), path: u.TLSCAFile})
	}
	// The roots Go trusts for the IdP and every upstream without its own (docs/how-to/private-ca.md).
	file, _ := h.lookup("SSL_CERT_FILE")
	dirs, _ := h.lookup("SSL_CERT_DIR")
	out = append(out, ownPath{what: "the trusted CA certificates, SSL_CERT_FILE", path: file, hidden: true})
	for _, d := range filepath.SplitList(dirs) {
		dir := ownPath{what: "the trusted CA certificates, SSL_CERT_DIR", path: d, hidden: true}
		out = append(append(out, dir), linkedFiles(dir, doctor.CertDirEntries)...)
	}
	for i := range out {
		out[i].readable = true
	}
	return out
}

// linkedFiles are the files of the own directory dir, named by list, each byward's own where its links
// lead (#1315): a rule for a place outside dir would open the file there, or let a process point a link
// there elsewhere, though the rule doesn't hold dir. So would a rule for a second name of a file inside
// dir, such as a mount of that file alone. A directory that cannot be listed
// has none here: byward refuses to start without its keys or store, and Go passes over SSL_CERT_DIR.
func linkedFiles(dir ownPath, list func(string) ([]string, error)) []ownPath {
	if dir.path == "" {
		return nil
	}
	names, _ := list(dir.path)
	_, root := reachedEntries(absolute(dir.path))
	var out []ownPath
	for _, name := range names {
		f := dir
		f.path = filepath.Join(dir.path, name) // as what reads the directory joins it
		_, end := reachedEntries(absolute(f.path))
		if inside(root, end) {
			f.within = root
		}
		out = append(out, f)
	}
	return out
}

// reached is o resolved, and with it each symbolic link byward follows to it: a process that can
// write to a link's directory could point the link elsewhere (#1315). A path with a .. is resolved both
// as the kernel takes it and cleaned, as filepath.Join and filepath.Abs leave it where byward joins a
// file or a session directory to it: after a link, the two can lead to different places. The one may pass
// through the place the other leads to, which is then both.
func reached(o ownPath) []ownPath {
	asGiven := absolute(o.path)
	out := reachedFrom(o, asGiven)
	if cleaned := filepath.Clean(asGiven); cleaned != asGiven {
		for _, c := range reachedFrom(o, cleaned) {
			if !slices.ContainsFunc(out, func(p ownPath) bool { return p.path == c.path && p.passed == c.passed }) {
				out = append(out, c)
			}
		}
	}
	return out
}

// reachedFrom is o at the absolute path p, resolved, then each symbolic link on the way, then
// each directory the path leaves again. One it leaves through a link holds that link, which is named first.
func reachedFrom(o ownPath, p string) []ownPath {
	entries, end := reachedEntries(p)
	own := ownPath{what: o.what, path: end, hidden: o.hidden, readable: o.readable, within: o.within}
	var links, passed []ownPath
	for _, e := range entries {
		if fi, err := os.Lstat(e); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			own.given = o.path
			links = append(links, ownPath{what: "a symbolic link byward follows to " + o.what, path: e, hidden: o.hidden, readable: true})
		} else if !fspath.Within(e, end) {
			passed = append(passed, passedThrough(o, e))
		}
	}
	return slices.Concat([]ownPath{own}, links, passed)
}

// absolute is fspath.Absolute, or p itself without a working directory.
func absolute(p string) string {
	if a, err := fspath.Absolute(p); err == nil {
		return a
	}
	return p
}

// overlapping is the first of own that p contains or sits inside; the readable ones count only when p
// is read-write, and a passed one only when p holds its entry, which a process could then replace. One that p
// overlaps under its own name comes before one it overlaps under a second name.
func overlapping(p string, write bool, own []ownPath) (ownPath, bool) {
	overlaps := func(o ownPath, name string) bool {
		if o.passed {
			return inside(p, filepath.Dir(name))
		}
		return inside(p, name) || inside(name, p)
	}
	counts := func(o ownPath) bool { return write || !o.readable }
	for _, o := range own {
		if counts(o) && overlaps(o, o.path) {
			return o, true
		}
	}
	for _, o := range own {
		for _, n := range o.second {
			if counts(o) && overlaps(o, n.Path) {
				o.by = &n
				return o, true
			}
		}
	}
	return ownPath{}, false
}

// inside reports whether the resolved path p is dir or inside it, by name or by identity on disk: two
// spellings on a file system that ignores case, and two mounts of one directory, are one (#1315). It
// cannot see p mounted a second time below dir, nor dir as a mount of a directory above p when p itself is
// a narrower mount: nothing on p's own way up is dir then. Ask for each of p's SecondNames too (#1381).
func inside(dir, p string) bool {
	if fspath.Within(dir, p) {
		return true
	}
	d, err := os.Lstat(dir)
	if err != nil {
		return false
	}
	for {
		if fi, err := os.Lstat(p); err == nil && os.SameFile(d, fi) {
			return true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

// covered reports whether a rule allows reading p: a device file's rule allows that file alone. By name
// only: a path under a rule's second name is taken as not covered, so its directory is checked and
// reported like any other.
func covered(p string, rules []isolation.Rule) bool {
	for _, r := range rules {
		if p == r.Path || r.Access != isolation.ReadWriteFile && fspath.Within(r.Path, p) {
			return true
		}
	}
	return false
}

// unwrapPath is err without its *fs.PathError, whose path the caller already names.
func unwrapPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// refusedIsolation is the refusal, if any, of a stdio upstream's isolation plan. Startup asks before it
// opens the store, which replaces a counter file that is a symbolic link with a file of its own: the
// plan made afterwards, with the upstream, no longer sees where the link led (#1315).
func refusedIsolation(cfg *config.Config) error {
	for _, u := range cfg.Upstreams() {
		if u.Command == nil {
			continue
		}
		if _, _, err := planIsolation(cfg, u, hostIsolation()); err != nil {
			return fmt.Errorf("stdio upstream: %w", err)
		}
	}
	return nil
}

// landlockIsolates reports whether u's stdio processes start confined by Landlock on this host.
func landlockIsolates(cfg *config.Config, u *config.Upstream) bool {
	iso, _, err := planIsolation(cfg, u, hostIsolation())
	return err == nil && iso != nil
}

// isolationWarnings are the plan's findings that startup logs at WARN, as check --offline prints
// them; none for an HTTP upstream.
func isolationWarnings(cfg *config.Config, u *config.Upstream) []Warning {
	if u.Command == nil {
		return nil
	}
	_, findings, _ := planIsolation(cfg, u, hostIsolation())
	var out []Warning
	for _, f := range findings {
		if f.status != doctor.Pass {
			out = append(out, f.warning())
		}
	}
	return out
}
