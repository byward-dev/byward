package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/upstream/stdio"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/isolation"
)

// testHost is a Linux host with Landlock at abi, on the real filesystem, whose temporary directory is
// a directory of the test's own.
func testHost(t *testing.T, abi int) isolationHost {
	t.Helper()
	return isolationHost{abi: func() (int, error) { return abi, nil }, filter: func() error { return nil }, resolve: filepath.EvalSymlinks, tempDir: t.TempDir(),
		lookup: func(k string) (string, bool) {
			if k == "PATH" {
				return "/usr/bin:/bin", true
			}
			return "", false
		}, goos: "linux", mounts: mountTable(rootMount)}
}

// setEnv sets variables in h's environment.
func setEnv(h *isolationHost, env map[string]string) {
	host := h.lookup
	h.lookup = func(k string) (string, bool) {
		if v, ok := env[k]; ok {
			return v, true
		}
		return host(k)
	}
}

// rootMount is the mount table line of /, whose ID is 1.
const rootMount = "1 0 8:1 / / rw - ext4 /dev/sda1 rw"

// mountTable is an isolationHost's mounts for a mountinfo of these lines, rootMount among them.
func mountTable(lines ...string) func() (isolation.Mounts, error) {
	return func() (isolation.Mounts, error) { return isolation.ParseMounts(strings.Join(lines, "\n")+"\n", 1) }
}

// resolvingTo is an isolationHost's resolve that takes each path in to for the one given there, as if it
// were a link or a mount, and resolves any other.
func resolvingTo(to map[string]string) func(string) (string, error) {
	return func(p string) (string, error) {
		if r, ok := to[p]; ok {
			return r, nil
		}
		return filepath.EvalSymlinks(p)
	}
}

// resolved is p with its symbolic links resolved, as the plan names it (macOS's /var is /private/var).
func resolved(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// executable writes an executable file named name in a new directory and returns its path.
func executable(t *testing.T, name string) string {
	t.Helper()
	return executableIn(t, t.TempDir(), name)
}

// executableIn writes an executable file named name in dir and returns its path.
func executableIn(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // G306: an executable the test runs
		t.Fatal(err)
	}
	return p
}

// isolationCfg is a stdio upstream running /bin/sh under mode, with keys in their own directory.
func isolationCfg(t *testing.T, mode string) *config.Config {
	t.Helper()
	return &config.Config{KeysDir: t.TempDir(), Resources: []config.Resource{{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: mode}}}}
}

// planIsolationFor is planIsolation for isolationCfg's one resource, under mode.
func planIsolationFor(t *testing.T, mode string, h isolationHost) (*stdio.Isolation, []isolationFinding, error) {
	cfg := isolationCfg(t, mode)
	return planIsolation(cfg, &cfg.Resources[0].Upstream, h)
}

func statuses(findings []isolationFinding) []doctor.Status {
	var out []doctor.Status
	for _, f := range findings {
		out = append(out, f.status)
	}
	return out
}

func TestIsolationOffIsAWarningOnEveryHost(t *testing.T) {
	iso, findings, err := planIsolationFor(t, "off", testHost(t, 8))
	if err != nil || iso != nil || len(findings) != 1 || findings[0].status != doctor.Warn || findings[0].setting != "BYWARD_STDIO_ISOLATION" {
		t.Fatalf("off: iso %v, findings %+v, err %v; want no isolation and one warning naming BYWARD_STDIO_ISOLATION", iso, findings, err)
	}
}

func TestWithoutLandlockAutoFailsDoctorAndOnRefusesNamingTheCause(t *testing.T) {
	cases := []struct {
		name  string
		goos  string
		err   error
		cause string
	}{
		{"not built", "linux", syscall.ENOSYS, "the kernel was built without Landlock"},
		{"not in the LSM list", "linux", syscall.EOPNOTSUPP, "Landlock is built into the kernel but not in its active LSM list (the lsm= boot parameter)"},
		{"refused", "linux", syscall.EPERM, "the Landlock system call was refused (operation not permitted), for example by a seccomp profile older than Docker 23.0's"},
		{"not Linux", "darwin", syscall.ENOSYS, "Landlock is Linux's, and byward's darwin builds are for development"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := testHost(t, 0)
			h.abi, h.goos = func() (int, error) { return 0, c.err }, c.goos
			iso, findings, err := planIsolationFor(t, "auto", h)
			if err != nil || iso != nil || len(findings) != 1 || findings[0].status != doctor.Fail || !strings.Contains(findings[0].message, c.cause) {
				t.Fatalf("auto: iso %v, findings %+v, err %v; want no isolation and one failure naming %q", iso, findings, err, c.cause)
			}
			if _, _, err := planIsolationFor(t, "on", h); err == nil || !strings.Contains(err.Error(), "BYWARD_STDIO_ISOLATION is on, but Landlock is unavailable: "+c.cause) {
				t.Fatalf("on: %v, want a refusal naming %q", err, c.cause)
			}
		})
	}
}

// Startup and doctor report the ABI with the seccomp filter (#1183), and one line for each
// gap the ABI leaves open (decision 8).
func TestTheRunningABIIsReportedWithEachGapItLeavesOpen(t *testing.T) {
	// The lines of decision 8, as a log search finds them.
	const (
		truncate = "an upstream process can truncate byward's files (Landlock ABI < 3)"
		signal   = "an upstream process can signal byward and other upstream processes, and connect to abstract Unix sockets (Landlock ABI < 6)"
		unix     = "an upstream process can connect to Unix sockets outside its rules (Landlock ABI < 9); token sockets still refuse other processes"
	)
	cases := []struct {
		abi  int
		gaps []string
	}{
		{1, []string{truncate, signal, unix}},
		{2, []string{truncate, signal, unix}},
		{3, []string{signal, unix}},
		{5, []string{signal, unix}},
		{6, []string{unix}},
		{8, []string{unix}},
		{9, nil},
		{12, nil},
	}
	for _, c := range cases {
		iso, findings, err := planIsolationFor(t, "on", testHost(t, c.abi))
		if err != nil || iso == nil {
			t.Fatalf("ABI %d: %v", c.abi, err)
		}
		pass := "stdio upstream processes are isolated with Landlock (ABI " + strconv.Itoa(c.abi) + "), and a seccomp filter refuses changes to other processes' limits and priority and to file mode, owner, times and extended attributes"
		if findings[0].status != doctor.Pass || findings[0].message != pass {
			t.Errorf("ABI %d: first finding %+v, want a pass naming the ABI and the seccomp filter", c.abi, findings[0])
		}
		var gaps []string
		for _, f := range findings[1:] {
			if f.status != doctor.Warn || f.setting != "BYWARD_STDIO_ISOLATION" {
				t.Errorf("ABI %d: %+v, want a warning naming BYWARD_STDIO_ISOLATION", c.abi, f)
			}
			gaps = append(gaps, f.message)
		}
		if !slices.Equal(gaps, c.gaps) {
			t.Errorf("ABI %d: gaps %q, want %q", c.abi, gaps, c.gaps)
		}
	}
}

func TestAnExtraPathMustExistAndIsAllowedWithItsAccess(t *testing.T) {
	ro, rw := t.TempDir(), t.TempDir()
	// A single file is an extra path too; the launcher gives it the file rights of its access.
	roFile, rwFile := filepath.Join(t.TempDir(), "ca.pem"), filepath.Join(t.TempDir(), "state.db")
	for _, f := range []string{roFile, rwFile} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := isolationCfg(t, "on")
	cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: ro}, {Path: rw, Write: true}, {Path: roFile}, {Path: rwFile, Write: true}}
	iso, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
	if err != nil {
		t.Fatal(err)
	}
	// Each is exact: the launcher follows no link in it, so a link planted later cannot move it (#1165).
	want := []isolation.Rule{{Path: resolved(t, ro), Access: isolation.ReadExecUnix, Exact: true}, {Path: resolved(t, rw), Access: isolation.Full, Exact: true},
		{Path: resolved(t, roFile), Access: isolation.ReadExecUnix, Exact: true}, {Path: resolved(t, rwFile), Access: isolation.Full, Exact: true}}
	if !slices.Equal(iso.Paths, want) {
		t.Fatalf("rules %v, want %v", iso.Paths, want)
	}
	cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Join(ro, "missing")}}
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9)); err == nil || !strings.Contains(err.Error(), "BYWARD_STDIO_ISOLATION_PATHS: "+filepath.Join(ro, "missing")+" cannot be allowed: no such file or directory") {
		t.Fatalf("a missing extra path: %v, want a refusal naming the setting and the entry", err)
	}
}

// An extra path that is a read-write one or inside it is refused in every mode (#1165): an upstream
// process could replace it with a link that the next process's rule would follow. A read-write path
// inside a read-only one, or beside another, is not refused.
func TestAnExtraPathInsideAReadWriteOneIsRefusedInEveryMode(t *testing.T) {
	data := t.TempDir()
	models, cache := filepath.Join(data, "models"), filepath.Join(data, "cache")
	for _, d := range []string{models, cache} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linkedModels, linkedData, outside := linkTo(t, models), linkTo(t, data), link(t, t.TempDir(), filepath.Join(data, "outside"))
	cases := []struct {
		name  string
		paths []config.IsolationPath
		want  string // the refusal after the setting's name; "" for none
	}{
		{"read-only inside read-write", []config.IsolationPath{{Path: data, Write: true}, {Path: models}}, models + " is inside " + data + ", which is read-write"},
		{"read-write inside read-write", []config.IsolationPath{{Path: data, Write: true}, {Path: cache, Write: true}}, cache + " is inside " + data + ", which is read-write"},
		{"listed before the read-write one", []config.IsolationPath{{Path: models}, {Path: data, Write: true}}, models + " is inside " + data + ", which is read-write"},
		{"the read-write path again, read-only", []config.IsolationPath{{Path: data, Write: true}, {Path: data}}, data + " is also listed read-write, as " + data},
		{"a path inside it, through a link", []config.IsolationPath{{Path: data, Write: true}, {Path: linkedModels}}, linkedModels + " is inside " + data + ", which is read-write"},
		{"a path outside it, through a link inside it", []config.IsolationPath{{Path: data, Write: true}, {Path: outside}}, outside + " is reached through a symbolic link inside " + data + ", which is read-write"},
		{"the read-write path again, through a link", []config.IsolationPath{{Path: data, Write: true}, {Path: linkedData}}, linkedData + " is also listed read-write, as " + data},
		{"read-write inside read-only", []config.IsolationPath{{Path: data}, {Path: cache, Write: true}}, ""},
		{"read-write beside read-write", []config.IsolationPath{{Path: models, Write: true}, {Path: cache, Write: true}}, ""},
	}
	how := func(want string) string {
		if strings.Contains(want, "reached through a symbolic link") {
			return "point the link elsewhere, which the next start's rule would follow"
		}
		return "replace it with a symbolic link, which the next process's rule would follow"
	}
	for _, mode := range []string{"auto", "on"} {
		for _, c := range cases {
			cfg := isolationCfg(t, mode)
			cfg.Resources[0].Upstream.StdioIsolationPaths = c.paths
			_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
			switch {
			case c.want == "" && err != nil:
				t.Errorf("%s, %s: %v, want it planned", mode, c.name, err)
			case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), "BYWARD_STDIO_ISOLATION_PATHS: ") || !strings.Contains(err.Error(), c.want) ||
				!strings.HasSuffix(err.Error(), "an upstream process could "+how(c.want)+": remove one of them")):
				t.Errorf("%s, %s: %v, want a refusal containing %q", mode, c.name, err, c.want)
			}
		}
	}
}

// A command, or an argument file that is code, inside any isolated upstream's read-write extra path is
// refused under auto and on (#1198): one process could rewrite it, and the next, another user's, would run it.
// Code is the command itself, a file with an execute bit, or one named with a script's or module's
// extension (codeExtensions), in any case. That holds for the upstream's own :rw path and for another
// resource's, a gateway upstream's included. Any other file there is data, as a database the server
// writes is, and is still planned, as are a directory argument and code outside every :rw path.
// Inside is on the path as the launcher reaches it: a link in the :rw path to code outside it is
// refused too, as a process could repoint it. Found on the operator's PATH, the refusal shows neither the command nor the read-write path, which
// is a prefix of the hidden directory.
func TestACommandOrCodeInsideAnIsolatedUpstreamsReadWritePathIsRefusedUnderAutoAndOn(t *testing.T) {
	shared, beside := resolved(t, t.TempDir()), resolved(t, t.TempDir())
	tools, bin := filepath.Join(shared, "tools"), filepath.Join(shared, "bin")
	for _, d := range []string{tools, bin} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, db := fileIn(t, tools, "server.js"), fileIn(t, tools, "app.db")
	// byward's working directory, which a process inherits: a relative argument names a file there. It is
	// reached through a link, as a shell's cd leaves it, so a .. in an argument steps up from tools.
	wd := linkTo(t, tools)
	t.Chdir(wd)
	server, tool := executableIn(t, bin, "shared-server"), executableIn(t, tools, "tool")
	// Links inside the :rw path to code outside it, which any process there could repoint: to a
	// script, to the shell as the command, and a directory on the script's path.
	elsewhere := resolved(t, t.TempDir())
	scriptLink, shellLink, libLink, current := filepath.Join(tools, "run.sh"), filepath.Join(bin, "sh"), filepath.Join(shared, "lib"), filepath.Join(tools, "current")
	for link, target := range map[string]string{scriptLink: fileIn(t, elsewhere, "real.sh"), shellLink: "/bin/sh", libLink: elsewhere, current: fileIn(t, elsewhere, "app.js")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	fileIn(t, elsewhere, "lib.js")
	sharedLink, linkIntoShared := linkTo(t, shared), filepath.Join(linkTo(t, tools), "server.js")     // the :rw path, and a script in it, each named through a link outside it
	entry, linkToLink := filepath.Join(beside, "entry.js"), filepath.Join(linkTo(t, tools), "run.sh") // a link outside to a script inside; a linked directory to a link inside
	if err := os.Symlink(script, entry); err != nil {
		t.Fatal(err)
	}
	// A FIFO with execute bits, as a server's socket or pipe left from its last run is: data.
	fifo := filepath.Join(tools, "server.fifo")
	if err := syscall.Mkfifo(fifo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fifo, 0o755); err != nil { //nolint:gosec // G302: the execute bits are what the row checks
		t.Fatal(err)
	}
	// A FIFO named as a script, and a script name in the :rw path linking to a FIFO outside: an
	// interpreter runs what a process writes into it.
	fifoScript, fifoLink := filepath.Join(tools, "in.py"), filepath.Join(tools, "pipe.js")
	if err := syscall.Mkfifo(fifoScript, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(elsewhere, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "pipe"), fifoLink); err != nil {
		t.Fatal(err)
	}
	// A socket with execute bits, as bind leaves it under umask 022: data, unless named as a script.
	// Its own short :rw path, as a socket's path is limited (104 bytes on macOS).
	sockets := shortDir(t)
	sock, sockScript := listenUnix(t, filepath.Join(sockets, "srv.sock")), listenUnix(t, filepath.Join(sockets, "srv.js"))
	sockRW := []config.IsolationPath{{Path: sockets, Write: true}}
	// A script named through a link to the :rw path's parent: the walk goes on from where it leads.
	parentArg := filepath.Join(linkTo(t, filepath.Dir(shared)), filepath.Base(shared), "tools", "server.js")
	// ".." after a link steps up from where the link leads, not from the text: in the argument, and
	// in a relative link's target.
	dotDot := linkTo(t, tools) + "/../tools/server.js"
	via := resolved(t, t.TempDir())
	viaLink, viaRel := filepath.Join(via, "L"), filepath.Join(via, "rel.js")
	for link, target := range map[string]string{viaLink: tools, viaRel: "L/../tools/server.js"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	// A chain of 30 links outside the :rw path before the one in it (macOS stops at 32).
	deep := resolved(t, t.TempDir())
	deepStart, next := filepath.Join(deep, "l0.sh"), scriptLink
	for i := 29; i >= 0; i-- {
		link := filepath.Join(deep, "l"+strconv.Itoa(i)+".sh")
		if err := os.Symlink(next, link); err != nil {
			t.Fatal(err)
		}
		next = link
	}
	// Chains whose middle link is in the :rw path: to a script, relative, to the shell, to a directory.
	argChain, relChain, cmdChain, dirChain := filepath.Join(beside, "a.js"), filepath.Join(beside, "rel.js"), filepath.Join(beside, "cmd"), filepath.Join(beside, "dl")
	relTarget, err := filepath.Rel(beside, scriptLink)
	if err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{argChain: scriptLink, relChain: relTarget, cmdChain: shellLink, dirChain: libLink} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	rw := []config.IsolationPath{{Path: shared, Write: true}}
	const suffix = " lists read-write: one upstream process could rewrite it, and the next, another user's, would run it: move code to a read-only path and keep :rw for data"
	inShared := ", which is inside " + shared + ", which BYWARD_STDIO_ISOLATION_PATHS" + suffix
	type row struct {
		name       string
		own, other []config.IsolationPath // the upstream's extra paths, and another resource's
		gateway    bool                   // the other resource is a gateway, its upstream the one with other
		command    []string
		env        map[string]string
		want       string // the whole refusal; "" for planned
	}
	cases := []row{
		{"a script in its own :rw path", rw, nil, false, []string{"/bin/sh", script}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"the command in its own :rw path", rw, nil, false, []string{server}, nil, "the command runs " + server + inShared},
		{"an executable argument without an extension", rw, nil, false, []string{"/bin/sh", "-c", "true", tool}, nil, "argument 3 of BYWARD_UPSTREAM_COMMAND is executable" + inShared},
		{"a script after flags", nil, rw, false, []string{"/bin/sh", "-u", "--flag", script}, nil, "argument 3 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script in another resource's :rw path", nil, rw, false, []string{"/bin/sh", script}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script in a gateway upstream's :rw path", nil, rw, true, []string{"/bin/sh", script}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script listed :rw itself", []config.IsolationPath{{Path: script, Write: true}}, nil, false, []string{"/bin/sh", script}, nil,
			"argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js), which is inside " + script + ", which BYWARD_STDIO_ISOLATION_PATHS" + suffix},
		{"found on the operator's PATH, in another's :rw path", nil, rw, false, []string{"shared-server"}, map[string]string{"PATH": bin},
			"the command, found on the PATH from the upstream environment (not shown), is inside a path BYWARD_STDIO_ISOLATION_PATHS" + suffix},
		{"a script through a link in a :rw path", rw, nil, false, []string{"/bin/sh", scriptLink}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.sh)" + inShared},
		{"a link without an extension to a script", rw, nil, false, []string{"/bin/sh", current}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a link outside a :rw path to a script inside it", rw, nil, false, []string{"/bin/sh", entry}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a linked directory to a link in a :rw path", rw, nil, false, []string{"/bin/sh", linkToLink}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.sh)" + inShared},
		{"a chain of links whose middle one is in a :rw path", rw, nil, false, []string{"/bin/sh", argChain}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative chain of links whose middle one is in a :rw path", rw, nil, false, []string{"/bin/sh", relChain}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"the command through a chain of links via a :rw path", rw, nil, false, []string{cmdChain}, nil, "the command runs " + cmdChain + inShared},
		{"a script under a chain of directory links via a :rw path", rw, nil, false, []string{"/bin/sh", filepath.Join(dirChain, "lib.js")}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a chain of 30 links outside a :rw path before one in it", rw, nil, false, []string{"/bin/sh", deepStart}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.sh)" + inShared},
		{"a .. after a link into a :rw path", rw, nil, false, []string{"/bin/sh", dotDot}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a link whose relative target has a .. after a link into a :rw path", rw, nil, false, []string{"/bin/sh", viaRel}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative script argument in byward's working directory, in a :rw path", rw, nil, false, []string{"/bin/sh", "server.js"}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a ./ script argument in byward's working directory, in a :rw path", rw, nil, false, []string{"/bin/sh", "./server.js"}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative argument whose .. steps up from where the linked working directory leads, in a :rw path", rw, nil, false, []string{"/bin/sh", "../tools/server.js"}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script given as a relative --flag=path argument, in a :rw path", rw, nil, false, []string{"/bin/sh", "--script=server.js"}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script given as a ./ --flag=path argument, in a :rw path", rw, nil, false, []string{"/bin/sh", "--require=./server.js"}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative command whose .. steps up from where the linked working directory leads, in a :rw path", rw, nil, false, []string{"../bin/shared-server"}, nil, "the command runs " + wd + "/../bin/shared-server" + inShared},
		{"a script given as a --flag=/path argument, in a :rw path", rw, nil, false, []string{"/bin/sh", "--script=" + script}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative script after other arguments, in a :rw path", rw, nil, false, []string{"/bin/sh", "-u", "app.db", "server.js"}, nil, "argument 3 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a --flag=path script after other arguments, in a :rw path", rw, nil, false, []string{"/bin/sh", "-u", db, "--script=server.js"}, nil, "argument 3 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative data argument in byward's working directory, in a :rw path", rw, nil, false, []string{"/bin/sh", "app.db", "--db=" + db}, nil, ""},
		{"an executable FIFO in a :rw path", rw, nil, false, []string{"/bin/sh", fifo}, nil, ""},
		{"a FIFO named as a script in a :rw path", rw, nil, false, []string{"/bin/sh", fifoScript}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.py)" + inShared},
		{"a script name in a :rw path linking to a FIFO outside", rw, nil, false, []string{"/bin/sh", fifoLink}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"an executable socket in a :rw path", sockRW, nil, false, []string{"/bin/sh", sock}, nil, ""},
		{"a socket named as a script in a :rw path", sockRW, nil, false, []string{"/bin/sh", sockScript}, nil,
			"argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js), which is inside " + sockets + ", which BYWARD_STDIO_ISOLATION_PATHS" + suffix},
		{"a script named through a link to the :rw path's parent", rw, nil, false, []string{"/bin/sh", parentArg}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"the command through a link in a :rw path", rw, nil, false, []string{shellLink}, nil, "the command runs " + shellLink + inShared},
		{"a script under a linked directory in a :rw path", nil, rw, false, []string{"/bin/sh", filepath.Join(libLink, "lib.js")}, nil,
			"argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script in a :rw path given through a link", []config.IsolationPath{{Path: sharedLink, Write: true}}, nil, false, []string{"/bin/sh", script}, nil,
			"argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js), which is inside " + sharedLink + ", which BYWARD_STDIO_ISOLATION_PATHS" + suffix},
		{"a script given through a link into a :rw path", nil, rw, false, []string{"/bin/sh", linkIntoShared}, nil, "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a data file in a :rw path", nil, rw, false, []string{"/bin/sh", "--db-path", db}, nil, ""},
		{"a directory argument in a :rw path", nil, rw, false, []string{"/bin/sh", "-c", "true", tools}, nil, ""},
		{"code under a read-only extra path", []config.IsolationPath{{Path: shared}}, nil, false, []string{"/bin/sh", script, tool}, nil, ""},
	}
	// Every extension the docs list, written out rather than read from codeExtensions, so one dropped
	// there fails its row; and two in another case.
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".pyc", ".pyz", ".sh", ".bash", ".zsh", ".rb", ".pl", ".php", ".jar", ".wasm", ".dll", ".tsx", ".jsx", ".PY", ".Js"} {
		named := fileIn(t, tools, "code"+ext)
		cases = append(cases, row{"an argument named " + ext, nil, rw, false, []string{"/bin/sh", named}, nil,
			"argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (" + ext + ")" + inShared})
		outside := fileIn(t, beside, "code"+ext)
		cases = append(cases, row{"an argument named " + ext + " outside every :rw path", nil, rw, false, []string{"/bin/sh", outside}, nil, ""})
	}
	for _, mode := range []string{"auto", "on"} {
		for _, c := range cases {
			cfg := isolationCfg(t, mode)
			u := &cfg.Resources[0].Upstream
			u.Command, u.Env, u.StdioIsolationPaths = c.command, c.env, c.own
			if mode == "on" { // on refuses a command no rule allows; allow each, read-only, to reach the check
				u.StdioIsolationPaths = append(slices.Clone(c.own), config.IsolationPath{Path: beside})
				if c.own == nil {
					u.StdioIsolationPaths = append(u.StdioIsolationPaths, config.IsolationPath{Path: shared})
				}
			}
			other := config.Resource{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: mode, StdioIsolationPaths: c.other}}
			if c.gateway {
				other = config.Resource{Gateway: []config.Upstream{{Name: "g", Command: []string{"/bin/sh"}, StdioIsolation: mode, StdioIsolationPaths: c.other}}}
			}
			cfg.Resources = append(cfg.Resources, other)
			_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
			switch {
			case c.want == "" && err != nil:
				t.Errorf("%s, %s: %v, want it planned", mode, c.name, err)
			case c.want != "" && (err == nil || err.Error() != c.want):
				t.Errorf("%s, %s: %v,\nwant %s", mode, c.name, err, c.want)
			}
		}
	}
}

// An upstream with isolation off is refused too when its command or script is inside an isolated
// upstream's :rw path: a confined process could rewrite code that runs unconfined. Its own paths, and
// another unisolated upstream's, grant nothing; without Landlock nothing is confined.
func TestAnUnisolatedUpstreamsCodeInsideAnIsolatedUpstreamsReadWritePathIsRefused(t *testing.T) {
	shared, beside := resolved(t, t.TempDir()), resolved(t, t.TempDir())
	script, server, outside := fileIn(t, shared, "server.js"), executableIn(t, shared, "shared-server"), fileIn(t, beside, "server.js")
	rw := []config.IsolationPath{{Path: shared, Write: true}}
	inShared := ", which is inside " + shared + ", which BYWARD_STDIO_ISOLATION_PATHS lists read-write: one upstream process could rewrite it, and the next, another user's, would run it: move code to a read-only path and keep :rw for data"
	noLandlock := testHost(t, 9)
	noLandlock.abi = func() (int, error) { return 0, errors.New("unsupported") }
	// byward's working directory, which the process inherits, reached through a link: a relative
	// argument names a file there, and a .. steps up from shared, as the kernel takes it.
	wd := linkTo(t, shared)
	t.Chdir(wd)
	executableIn(t, shared, "sh") // a bare command name is looked up on the PATH, never in the working directory
	cases := []struct {
		name      string
		own       []config.IsolationPath // the off upstream's own extra paths
		otherMode string                 // the other resource's mode, which lists rw
		command   []string
		host      isolationHost
		want      string // the whole refusal; "" for planned
	}{
		{"a script in an isolated upstream's :rw path", nil, "auto", []string{"/bin/sh", script}, testHost(t, 9), "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative script in byward's working directory, in an isolated upstream's :rw path", nil, "auto", []string{"/bin/sh", "server.js"}, testHost(t, 9), "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a script given as a relative --flag=path argument, in an isolated upstream's :rw path", nil, "auto", []string{"/bin/sh", "--script=server.js"}, testHost(t, 9), "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"a relative command whose .. steps up from where the linked working directory leads, in an isolated upstream's :rw path", nil, "auto", []string{"../" + filepath.Base(shared) + "/shared-server"}, testHost(t, 9), "the command runs " + wd + "/../" + filepath.Base(shared) + "/shared-server" + inShared},
		{"a script given as a --flag=/path argument, in an isolated upstream's :rw path", nil, "auto", []string{"/bin/sh", "--script=" + script}, testHost(t, 9), "argument 1 of BYWARD_UPSTREAM_COMMAND is named as a script (.js)" + inShared},
		{"the command in an isolated upstream's :rw path", nil, "on", []string{server}, testHost(t, 9), "the command runs " + server + inShared},
		{"an absolute command whose .. steps up from where a link leads, in an isolated upstream's :rw path", nil, "auto", []string{wd + "/../" + filepath.Base(shared) + "/shared-server"}, testHost(t, 9), "the command runs " + wd + "/../" + filepath.Base(shared) + "/shared-server" + inShared},
		{"a bare command name that a file in byward's working directory has too", nil, "auto", []string{"sh"}, testHost(t, 9), ""},
		{"a script outside every :rw path", nil, "auto", []string{"/bin/sh", outside}, testHost(t, 9), ""},
		{"a script in its own :rw path", rw, "off", []string{"/bin/sh", script}, testHost(t, 9), ""},
		{"a script in another unisolated upstream's :rw path", nil, "off", []string{"/bin/sh", script}, testHost(t, 9), ""},
		{"a script in an isolated upstream's :rw path, without Landlock", nil, "auto", []string{"/bin/sh", script}, noLandlock, ""},
	}
	for _, c := range cases {
		cfg := isolationCfg(t, "off")
		u := &cfg.Resources[0].Upstream
		u.Command, u.StdioIsolationPaths = c.command, c.own
		otherPaths := rw
		if c.own != nil {
			otherPaths = nil
		}
		cfg.Resources = append(cfg.Resources, config.Resource{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: c.otherMode, StdioIsolationPaths: otherPaths}})
		_, _, err := planIsolation(cfg, u, c.host)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v, want it planned", c.name, err)
		case c.want != "" && (err == nil || err.Error() != c.want):
			t.Errorf("%s: %v,\nwant %s", c.name, err, c.want)
		}
	}
}

// An argument can hold a token, so no refusal of code prints one (#1255), however it names the file: the operator
// gets the argument's position and the setting that gave the command.
func TestACodeRefusalNeverPrintsTheArgument(t *testing.T) {
	shared := resolved(t, t.TempDir())
	const secret = "ghp_LK7CANARYLK7CANARYLK7CANARYLK7CANARY0"
	script, tool := fileIn(t, shared, secret+".js"), executableIn(t, shared, secret)
	t.Chdir(shared)
	for _, arg := range []string{script, tool, secret + ".js", "./" + secret, "--token=" + script, "--token=" + secret} {
		for _, mode := range []string{"off", "auto", "on"} {
			cfg := isolationCfg(t, mode)
			u := &cfg.Resources[0].Upstream
			u.Command = []string{"/bin/sh", "-u", arg}
			cfg.Resources = append(cfg.Resources, config.Resource{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: "auto",
				StdioIsolationPaths: []config.IsolationPath{{Path: shared, Write: true}}}})
			_, _, err := planIsolation(cfg, u, testHost(t, 9))
			if err == nil || strings.Contains(err.Error(), "CANARY") || !strings.HasPrefix(err.Error(), "argument 2 of BYWARD_UPSTREAM_COMMAND is ") {
				t.Errorf("%s, %s: %v, want a refusal of argument 2 of BYWARD_UPSTREAM_COMMAND that does not print it", mode, arg, err)
			}
		}
	}
}

// A refusal for another resource's :rw path names that resource's key as the resources file gives it,
// not the flat setting, and so does the name of the command whose argument it refuses.
func TestACodeRefusalNamesBothResourcesSettingsAsGiven(t *testing.T) {
	shared := resolved(t, t.TempDir())
	script := fileIn(t, shared, "server.js")
	file := filepath.Join(t.TempDir(), "resources.json")
	body, _ := json.Marshal(map[string]any{"resources": []map[string]any{
		{"name": "a", "path": "/a", "scope": "files", "upstream-command": []string{"/bin/sh", script}},
		{"name": "off", "path": "/off", "scope": "off", "upstream-command": []string{"/bin/sh", script}, "stdio-isolation": "off"},
		{"name": "g", "path": "/g", "scope": "tools", "upstreams": []map[string]any{{"name": "a", "upstream-command": []string{"/bin/sh", "-u", "--flag", script}}}},
		{"name": "b", "path": "/b", "scope": "mail", "upstream-command": []string{"/bin/sh"}, "stdio-isolation-paths": []string{shared + ":rw"}},
	}})
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadResourcesFile(t, stdioAuthEnv(t), file)
	for _, c := range []struct {
		u        *config.Upstream
		argument string
	}{
		{&cfg.Resources[0].Upstream, "argument 1 of BYWARD_RESOURCES_FILE: resource a: upstream-command"},
		{&cfg.Resources[1].Upstream, "argument 1 of BYWARD_RESOURCES_FILE: resource off: upstream-command"},
		{&cfg.Resources[2].Gateway[0], "argument 3 of BYWARD_RESOURCES_FILE: resource g: upstream a: upstream-command"},
	} {
		_, _, err := planIsolation(cfg, c.u, testHost(t, 9))
		want := c.argument + " is named as a script (.js), which is inside " + shared + ", which BYWARD_RESOURCES_FILE: resource b: stdio-isolation-paths lists read-write"
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%v, want a refusal starting %q", err, want)
		}
	}
}

// A command given on the command line is named as the operator typed it, whichever mode checks its
// argument: after --, where there is no flag or variable to name, or by its flag.
func TestACodeRefusalNamesACommandGivenOnTheCommandLine(t *testing.T) {
	shared := resolved(t, t.TempDir())
	script := fileIn(t, shared, "server.js")
	command, _ := json.Marshal([]string{"/bin/sh", script}) // strings always marshal
	for _, c := range []struct {
		args []string
		name string
	}{
		{[]string{"--", "/bin/sh", script}, "the command after --"},
		{[]string{"--upstream-command=" + string(command)}, "--upstream-command"},
	} {
		for _, mode := range []string{"off", "auto"} {
			cfg, _, err := config.Load(c.args, append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_STDIO_ISOLATION="+mode), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Resources = append(cfg.Resources, config.Resource{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: "auto",
				StdioIsolationPaths: []config.IsolationPath{{Path: shared, Write: true}}}})
			_, _, err = planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
			if want := "argument 1 of " + c.name + " is named as a script (.js), "; err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("%s: %v, want a refusal starting %q", mode, err, want)
			}
		}
	}
}

// A link loop ends the walk at the cap instead of running forever (a confined process could make one
// between the command's resolution and the check).
func TestALinkLoopEndsTheWalkForCodeUnderAReadWritePath(t *testing.T) {
	dir := resolved(t, t.TempDir())
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for link, target := range map[string]string{a: b, b: a} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := reachedEntries(a); !slices.Contains(got, a) || !slices.Contains(got, b) {
		t.Errorf("reached %v, want both links", got)
	}
}

// shortDir is a new directory with a short path, resolved, for a Unix socket (t.TempDir's can exceed
// the 104 bytes macOS allows).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "byw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return resolved(t, d)
}

// listenUnix leaves a Unix socket at p with mode 0755, as a server's bind under umask 022 does.
func listenUnix(t *testing.T, p string) string {
	t.Helper()
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.Chmod(p, 0o755); err != nil { //nolint:gosec // G302: the execute bits are what the rows check
		t.Fatal(err)
	}
	return p
}

// linkTo is a new symbolic link to p.
func linkTo(t *testing.T, p string) string {
	t.Helper()
	return link(t, p, filepath.Join(t.TempDir(), "link"))
}

// fileIn writes x, readable by its owner only, to the file name in dir and returns its path.
func fileIn(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An extra path that holds one of byward's own paths, or sits inside one, is refused in every mode
// (decision 5), read-only too: one row per kind of own path no process may read.
func TestAnExtraPathOverlappingAnyOfBywardsOwnPathsIsRefusedInEveryMode(t *testing.T) {
	// own puts the row's own path in a new directory and returns the extra path to list.
	cases := []struct {
		name, what string
		hidden     bool // named by what it is alone, never its path
		own        func(t *testing.T, cfg *config.Config, h *isolationHost) string
	}{
		{"the keys directory", "the sealing keys, BYWARD_KEYS_DIR", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.KeysDir = d
			return filepath.Dir(d)
		}},
		{"a directory inside the keys directory", "the sealing keys, BYWARD_KEYS_DIR", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			c.KeysDir = t.TempDir()
			sub := filepath.Join(c.KeysDir, "sub")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			return sub
		}},
		{"the assertion keys directory", "the identity assertion keys, BYWARD_ASSERTION_KEYS_DIR", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.AssertionKeysDir = d
			return d
		}},
		{"the TLS key", "the TLS key, BYWARD_TLS_KEY_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.TLSKeyFile = fileIn(t, d, "tls.key")
			return d
		}},
		{"the federated token", "the federated token, BYWARD_ENTRA_FEDERATED_TOKEN_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.EntraFederatedTokenFile = fileIn(t, d, "token")
			return d
		}},
		{"a store not created yet, resolved through its parent", "the store, BYWARD_STORE_DIR", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.StoreDir = filepath.Join(d, "store")
			return d
		}},
		{"the store's counter", "the store's counter, BYWARD_STORE_COUNTER_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.StoreCounterFile = filepath.Join(d, "store-writes")
			return d
		}},
		{"the store's next counter, named by itself", "the store's next counter, beside BYWARD_STORE_COUNTER_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.StoreCounterFile = filepath.Join(d, "store-writes")
			return fileIn(t, d, "store-writes.next")
		}},
		{"the static clients", "the static clients, BYWARD_STATIC_CLIENTS_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			c.StaticClientsFile = fileOf(t, `{"clients":[]}`, 0o600)
			return filepath.Dir(c.StaticClientsFile)
		}},
		// The files no setting names are named a pasted secret: the refusal must not show it.
		{"a static client's secret file", "static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE", true, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			c.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"`+fileIn(t, d, "pasted-S3CRET")+`"}]}`, 0o600)
			return d
		}},
		{"a static client's secret file named relative to the clients file", "static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE", true, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			c.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"secrets/pasted-S3CRET"}]}`, 0o600)
			sub := filepath.Join(filepath.Dir(c.StaticClientsFile), "secrets")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			fileIn(t, sub, "pasted-S3CRET")
			return sub
		}},
		{"the OTLP client key", "the OTLP client key, OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY", true, func(t *testing.T, _ *config.Config, h *isolationHost) string {
			d := t.TempDir()
			key := fileIn(t, d, "pasted-S3CRET")
			setEnv(h, map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY": key})
			return d
		}},
		{"a secret file", "a secret file, BYWARD_ENTRA_CLIENT_SECRET_FILE", false, func(t *testing.T, c *config.Config, _ *isolationHost) string {
			d := t.TempDir()
			secret := fileIn(t, d, "secret")
			env, _ := stdioEnv(t, stdioAuthEnv(t))
			for i, kv := range env {
				if strings.HasPrefix(kv, "BYWARD_ENTRA_CLIENT_SECRET_FILE=") {
					env[i] = "BYWARD_ENTRA_CLIENT_SECRET_FILE=" + secret
				}
			}
			loaded, _, err := config.Load(nil, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			*c = *loaded
			return d
		}},
		{"a directory inside the temporary directory", tempDirWhat, false, func(t *testing.T, _ *config.Config, h *isolationHost) string {
			d := filepath.Join(h.tempDir, "data")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			return d
		}},
		{"a relative TMPDIR, the working directory's", tempDirWhat, false, func(t *testing.T, _ *config.Config, h *isolationHost) string {
			d := t.TempDir()
			t.Chdir(d)
			if err := os.Mkdir("sessions", 0o700); err != nil {
				t.Fatal(err)
			}
			h.tempDir = "sessions" // not tmp: from / it would be /tmp, which holds the test's directories
			return d
		}},
	}
	for _, c := range cases {
		for _, mode := range []string{"auto", "on", "on, read-write"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				cfg, h := isolationCfg(t, "auto"), testHost(t, 9)
				extra := c.own(t, cfg, &h)
				on, _, write := strings.Cut(mode, ", ")
				cfg.Resources[0].Upstream.StdioIsolation = on
				err := planned(cfg, h, extra, write)
				want := " (" + c.what + "), which an upstream process must not reach"
				if c.hidden {
					want = " overlaps " + c.what + ", which an upstream process must not reach"
				}
				if err == nil || !strings.HasPrefix(err.Error(), "BYWARD_STDIO_ISOLATION_PATHS: "+extra+" overlaps ") || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "S3CRET") {
					t.Fatalf("%v, want a refusal naming %s, and a file no setting names without its path", err, c.what)
				}
			})
		}
	}
}

// A command or argument outside every rule: auto allows its directory with a doctor failure, on
// refuses (the user's decision of 2026-12-04).
func TestACommandOutsideTheRulesIsAddedUnderAutoAndRefusedUnderOn(t *testing.T) {
	cmd, script, data := executable(t, "server"), executable(t, "server.js"), t.TempDir()
	cfg := isolationCfg(t, "auto")
	cfg.Resources[0].Upstream.Command = []string{cmd, script, "--root", data, "--flag", "/no/such/path"}
	iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
	if err != nil {
		t.Fatal(err)
	}
	// A directory argument is added itself, never its parent. Each is exact, as an extra path is, so
	// a link planted there fails the rule instead of moving it (#1165).
	want := []isolation.Rule{{Path: resolved(t, filepath.Dir(cmd)), Access: isolation.ReadExec, Exact: true},
		{Path: resolved(t, filepath.Dir(script)), Access: isolation.ReadExec, Exact: true}, {Path: resolved(t, data), Access: isolation.ReadExec, Exact: true}}
	if !slices.Equal(iso.Paths, want) {
		t.Fatalf("rules %v, want the command's and the script's directories and the directory argument, %v", iso.Paths, want)
	}
	if got := statuses(findings); !slices.Equal(got, []doctor.Status{doctor.Pass, doctor.Fail, doctor.Fail, doctor.Fail}) {
		t.Fatalf("statuses %v, want a pass and a failure for each directory added", got)
	}
	for i, f := range findings[1:] {
		if f.setting != "BYWARD_STDIO_ISOLATION_PATHS" || !strings.Contains(f.message, want[i].Path+", which the command runs from") {
			t.Errorf("finding %+v, want one naming %s and BYWARD_STDIO_ISOLATION_PATHS", f, want[i].Path)
		}
	}
	cfg.Resources[0].Upstream.StdioIsolation = "on"
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9)); err == nil || !strings.Contains(err.Error(), "the command runs from "+resolved(t, filepath.Dir(cmd))+", which no isolation rule allows: add it to BYWARD_STDIO_ISOLATION_PATHS") {
		t.Fatalf("on: %v, want a refusal naming the directory and the setting", err)
	}
	cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Dir(cmd)}, {Path: filepath.Dir(script)}, {Path: data}}
	if _, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9)); err != nil || len(findings) != 1 {
		t.Fatalf("with all three listed: %v, findings %+v; want a start with only the pass", err, findings)
	}
}

// Where seccomp(2) is refused the launcher starts nothing, as it never runs a command without its
// filter (#1183, #1298): startup says so instead of the pass, and on refuses to start.
func TestARefusedSeccompFilterFailsThePlanNamingTheContainersProfile(t *testing.T) {
	h := testHost(t, 9)
	h.filter = func() error { return syscall.EPERM }
	const why = "cannot be installed (operation not permitted), as where the container's seccomp profile refuses the seccomp system call"
	iso, findings, err := planIsolationFor(t, "auto", h)
	if err != nil || iso == nil {
		t.Fatalf("auto: isolation %v, error %v; want a start that stays isolated", iso, err)
	}
	if f := findings[0]; f.status != doctor.Fail || f.setting != "BYWARD_STDIO_ISOLATION" || !strings.HasPrefix(f.message, "no stdio upstream process can start: ") ||
		!strings.Contains(f.message, why) || !strings.Contains(f.fix, "allow the seccomp system call") || !strings.Contains(f.fix, "set BYWARD_STDIO_ISOLATION to off") {
		t.Errorf("auto: first finding %+v, want a failure naming the profile and the fix", f)
	}
	for _, f := range findings {
		if f.status == doctor.Pass {
			t.Errorf("auto: %+v still says processes are isolated", f)
		}
	}
	if _, _, err := planIsolationFor(t, "on", h); err == nil || !strings.HasPrefix(err.Error(), "BYWARD_STDIO_ISOLATION is on, but ") || !strings.Contains(err.Error(), why) ||
		!strings.Contains(err.Error(), "set BYWARD_STDIO_ISOLATION to off") {
		t.Errorf("on: %v, want a refusal naming the profile and the way out, isolation off", err)
	}
	if _, findings, err := planIsolationFor(t, "off", h); err != nil || len(findings) != 1 || findings[0].status != doctor.Warn {
		t.Errorf("off: %+v, %v; want only the off warning", findings, err)
	}
}

// An upstream allowed to change file metadata (#1183): the plan warns, naming the upstream, its setting
// and what it can do. Its processes still have the filter for changes to other processes (#1298), so the
// pass names that part alone, and a container that refuses seccomp(2) stops them as it stops any
// other's. Without Landlock there is no isolation for it to loosen.
func TestAllowingFileMetadataIsAWarningNamingTheUpstreamAndKeepsTheRestOfTheFilter(t *testing.T) {
	const can = "may change file metadata: its processes can make byward's key and secret files readable, or unreadable, to other users of this machine"
	for _, mode := range []string{"auto", "on"} {
		for _, allow := range []bool{true, false} {
			cfg := isolationCfg(t, mode)
			u := &cfg.Resources[0].Upstream
			if allow {
				u.StdioIsolationFileMetadata = "allow"
			}
			cmd := executable(t, "npx") // it installs at start: a warning only where the filter breaks that
			u.Command, u.StdioIsolationPaths = []string{cmd}, []config.IsolationPath{{Path: filepath.Dir(cmd)}}
			h := testHost(t, 9)
			iso, findings, err := planIsolation(cfg, u, h)
			if err != nil || iso.AllowFileMetadata != allow {
				t.Fatalf("%s, allow %v: isolation %+v, error %v", mode, allow, iso, err)
			}
			if f := findings[0]; f.status != doctor.Pass || !strings.Contains(f.message, "a seccomp filter refuses changes to other processes' limits and priority") || strings.Contains(f.message, "file mode") == allow {
				t.Errorf("%s, allow %v: first finding %+v, want a pass that names what the filter refuses", mode, allow, f)
			}
			if len(findings) != 2 {
				t.Fatalf("%s, allow %v: findings %+v, want the pass and one warning", mode, allow, findings)
			}
			w := findings[1]
			if named := w.setting == "BYWARD_STDIO_ISOLATION_FILE_METADATA" && strings.HasPrefix(w.message, "stdio upstream npx "+can); w.status != doctor.Warn || named != allow {
				t.Errorf("%s, allow %v: warning %+v", mode, allow, w)
			}
			h.filter = func() error { return syscall.EPERM }
			// The way out is off, which refuses to start beside allow: the fix names both.
			const remove = ", and remove BYWARD_STDIO_ISOLATION_FILE_METADATA"
			switch iso, findings, err := planIsolation(cfg, u, h); {
			case mode == "on" && (err == nil || !strings.Contains(err.Error(), "the seccomp filter for upstream processes cannot be installed") || strings.Contains(err.Error(), remove) != allow):
				t.Errorf("on, allow %v, without seccomp(2): %v, want a refusal", allow, err)
			case mode == "auto" && (err != nil || iso == nil || findings[0].status != doctor.Fail || !strings.HasPrefix(findings[0].message, "no stdio upstream process can start: ") || strings.Contains(findings[0].fix, remove) != allow):
				t.Errorf("auto, allow %v, without seccomp(2): isolation %+v, %+v, %v; want a failure that stays isolated", allow, iso, findings, err)
			}
		}
	}
	cfg := isolationCfg(t, "auto")
	cfg.Resources[0].Upstream.StdioIsolationFileMetadata = "allow"
	h := testHost(t, 0)
	h.abi = func() (int, error) { return 0, syscall.ENOSYS }
	if iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err != nil || iso != nil || len(findings) != 1 || !strings.Contains(findings[0].message, "run without isolation") {
		t.Errorf("without Landlock: %+v, %+v, %v; want only the Landlock failure", iso, findings, err)
	}
}

// npx and uvx install the server at every start, which the seccomp filter makes fail (#1183): the
// plan warns, naming the command's setting, under auto and on alike, and only for those two.
func TestACommandRunThroughNpxOrUvxIsAWarningUnderIsolation(t *testing.T) {
	for _, tc := range []struct {
		launcher string
		warns    bool
	}{{"npx", true}, {"uvx", true}, {"node", false}, {"uv", false}, {"npx.sh", false}} {
		for _, mode := range []string{"auto", "on"} {
			cfg := isolationCfg(t, mode)
			cmd := executable(t, tc.launcher)
			cfg.Resources[0].Upstream.Command = []string{cmd, "-y", "server"}
			cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Dir(cmd)}} // on refuses a command no rule allows
			_, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
			if err != nil {
				t.Fatalf("%s under %s: %v", tc.launcher, mode, err)
			}
			var warned []isolationFinding
			for _, f := range findings {
				if strings.Contains(f.message, "installs the server at every start") {
					warned = append(warned, f)
				}
			}
			switch {
			case !tc.warns && len(warned) > 0:
				t.Errorf("%s under %s: warned %+v", tc.launcher, mode, warned)
			case tc.warns && (len(warned) != 1 || warned[0].status != doctor.Warn || warned[0].setting != "BYWARD_UPSTREAM_COMMAND" ||
				!strings.HasPrefix(warned[0].message, "the stdio upstream's command runs "+tc.launcher+",") || !strings.Contains(warned[0].fix, "install the server in the image")):
				t.Errorf("%s under %s: findings %+v, want one warning naming %s and BYWARD_UPSTREAM_COMMAND", tc.launcher, mode, findings, tc.launcher)
			}
		}
	}
	cfg := isolationCfg(t, "off") // no filter, no install failure: only the off warning
	cfg.Resources[0].Upstream.Command = []string{executable(t, "npx")}
	if _, findings, _ := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9)); len(findings) != 1 || strings.Contains(findings[0].message, "npx") {
		t.Errorf("off: findings %+v, want only the off warning", findings)
	}
}

// A device file the defaults allow, given as an argument, needs no rule: /dev itself is not added.
func TestADeviceFileArgumentIsAllowedByItsDefaultRule(t *testing.T) {
	for _, mode := range []string{"auto", "on"} {
		cfg := isolationCfg(t, mode)
		cfg.Resources[0].Upstream.Command = []string{"/bin/sh", "/dev/null"}
		iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
		if err != nil || len(iso.Paths) != 0 || len(findings) != 1 {
			t.Errorf("%s: rules %v, findings %+v, err %v; want no rule added and only the pass", mode, iso, findings, err)
		}
	}
}

func TestACommandFoundOnTheOperatorsPathIsAddedWithoutShowingItsDirectory(t *testing.T) {
	cmd := executable(t, "secret-server")
	cfg := isolationCfg(t, "auto")
	cfg.Resources[0].Upstream.Command, cfg.Resources[0].Upstream.Env = []string{"secret-server"}, map[string]string{"PATH": filepath.Dir(cmd)}
	iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings %+v, err %v; want the pass and one added directory", findings, err)
	}
	if want := []isolation.Rule{{Path: resolved(t, filepath.Dir(cmd)), Access: isolation.ReadExec, Exact: true}}; !slices.Equal(iso.Paths, want) {
		t.Fatalf("rules %v, want the hidden directory added, %v", iso.Paths, want)
	}
	if strings.Contains(findings[1].message, filepath.Dir(cmd)) || strings.Contains(findings[1].message, resolved(t, filepath.Dir(cmd))) ||
		!strings.Contains(findings[1].message, "on the PATH from the upstream environment (not shown)") {
		t.Fatalf("finding %q shows the directory from the operator's PATH", findings[1].message)
	}
	cfg.Resources[0].Upstream.StdioIsolation = "on"
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9)); err == nil || strings.Contains(err.Error(), filepath.Dir(cmd)) {
		t.Fatalf("on: %v, want a refusal that does not show the directory", err)
	}
}

// A command directory that overlaps one of byward's own paths cannot be added in any mode. Found on
// the operator's PATH, the refusal doesn't show the own path either, as it is a prefix of the hidden
// directory.
func TestACommandInsideBywardsOwnPathsIsRefusedInEveryMode(t *testing.T) {
	cases := []struct {
		name   string
		hidden bool
	}{{"given by its path", false}, {"found on the operator's PATH", true}}
	for _, c := range cases {
		for _, mode := range []string{"auto", "on"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				h := testHost(t, 9)
				h.tempDir = resolved(t, h.tempDir)
				dir := filepath.Join(h.tempDir, "bin")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				cmd := executableIn(t, dir, "server")
				cfg := isolationCfg(t, mode)
				// on's own refusal would advise listing the directory, which would then be refused too.
				want := "overlaps " + h.tempDir + " (byward's temporary directory, TMPDIR), so isolation cannot allow it"
				cfg.Resources[0].Upstream.Command = []string{cmd}
				if c.hidden {
					cfg.Resources[0].Upstream.Command, cfg.Resources[0].Upstream.Env = []string{"server"}, map[string]string{"PATH": dir}
					want = "overlaps " + tempDirWhat + ", so isolation cannot allow it"
				}
				_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("%v, want a refusal containing %q", err, want)
				}
				if c.hidden && (strings.Contains(err.Error(), h.tempDir) || strings.Contains(err.Error(), resolved(t, h.tempDir))) {
					t.Errorf("%v shows TMPDIR, a prefix of the directory from the operator's PATH", err)
				}
			})
		}
	}
}

// A command whose directory holds a static client's secret file is refused naming the file by what
// it is, never its path, which a secret pasted where the path belongs would be (#846).
func TestACommandBesideAStaticClientsSecretIsRefusedWithoutShowingTheSecretsPath(t *testing.T) {
	for _, mode := range []string{"auto", "on"} {
		t.Run(mode, func(t *testing.T) {
			cmd := executable(t, "server")
			secret := fileIn(t, filepath.Dir(cmd), "pasted-S3CRET")
			cfg := isolationCfg(t, mode)
			cfg.Resources[0].Upstream.Command = []string{cmd}
			cfg.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"`+secret+`"}]}`, 0o600)
			_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
			const want = "overlaps static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE, so isolation cannot allow it"
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "S3CRET") {
				t.Fatalf("%v, want a refusal containing %q and not the secret file's path", err, want)
			}
		})
	}
}

// One of byward's own paths under a default path: on refuses; auto isolates, with a doctor failure
// on every start (decision 5).
func TestAnOwnPathUnderADefaultPathFailsDoctorUnderAutoAndRefusesUnderOn(t *testing.T) {
	etc := resolved(t, "/etc")
	clients := fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"/etc/pasted-S3CRET"}]}`, 0o600)
	cases := []struct {
		name, want string
		edit       func(*config.Config, *isolationHost)
	}{
		{"a TLS key under /etc", "every isolated upstream process can read " + etc + "/passwd (the TLS key, BYWARD_TLS_KEY_FILE), because it is under " + etc,
			func(c *config.Config, _ *isolationHost) { c.TLSKeyFile = etc + "/passwd" }},
		{"the temporary directory under /usr", "it holds every session directory, so each upstream process can read the others' files",
			func(_ *config.Config, h *isolationHost) { h.tempDir = "/usr/byward-test-missing/tmp" }},
		{"a static client's secret file under /etc, named without its path", "every isolated upstream process can read static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE, because it is under " + etc,
			func(c *config.Config, _ *isolationHost) { c.StaticClientsFile = clients }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, h := isolationCfg(t, "auto"), testHost(t, 9)
			c.edit(cfg, &h)
			iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
			if err != nil || iso == nil {
				t.Fatalf("auto: %v, want isolation anyway", err)
			}
			if got := statuses(findings); !slices.Equal(got, []doctor.Status{doctor.Pass, doctor.Fail}) || !strings.Contains(findings[1].message, c.want) || strings.Contains(findings[1].message, "S3CRET") {
				t.Fatalf("auto: findings %+v, want a pass and a failure containing %q", findings, c.want)
			}
			cfg.Resources[0].Upstream.StdioIsolation = "on"
			if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.HasPrefix(err.Error(), "BYWARD_STDIO_ISOLATION is on, but ") || !strings.Contains(err.Error(), "which every isolated upstream process can read: move it out of ") || strings.Contains(err.Error(), "S3CRET") {
				t.Fatalf("on: %v, want the refusal naming the default path to move it out of", err)
			}
		})
	}
}

// What doctor reports is what startup logs: the same findings, with the setting before the fix.
func TestDoctorReportsEachFindingUnderTheStdioIsolationCheck(t *testing.T) {
	f := isolationFinding{status: doctor.Fail, message: "m", setting: "BYWARD_STDIO_ISOLATION", fix: "f"}
	r := isolationResults([]isolationFinding{f})
	if len(r) != 1 || r[0] != doctor.CheckStdioIsolation.Result(doctor.Fail, "m", "BYWARD_STDIO_ISOLATION: f") {
		t.Fatalf("result %+v", r)
	}
}

// The plan reads the static clients file for the secret files it names: one it cannot read or decode
// refuses the start, as it would without isolation, so no client's secret file is left out unnoticed.
// Without authentication byward reads no static clients, nor does the plan; with CIMD or DCR an
// absent file at the default path is no clients (#846).
func TestTheStaticClientsFileThePlanCannotUseRefusesTheStartWhereBywardReadsIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(t *testing.T, c *config.Config)
		want string // "" for no refusal
	}{
		{"not JSON", func(t *testing.T, c *config.Config) { c.StaticClientsFile = fileOf(t, "x", 0o600) },
			"BYWARD_STATIC_CLIENTS_FILE: static clients: the file does not parse at line 1, column 1 (see docs/reference/static-clients.md)"},
		{"absent", func(t *testing.T, c *config.Config) { c.StaticClientsFile = filepath.Join(t.TempDir(), "clients.json") },
			"BYWARD_STATIC_CLIENTS_FILE: static clients: no such file or directory (see docs/reference/static-clients.md)"},
		{"not JSON, without authentication", func(t *testing.T, c *config.Config) {
			c.StaticClientsFile, c.NoAuth = fileOf(t, "x", 0o600), true
		}, ""},
		{"absent at the default path with CIMD", func(t *testing.T, c *config.Config) {
			c.StaticClientsFile, c.CIMD = filepath.Join(t.TempDir(), "clients.json"), true
		}, ""},
		{"absent where it is named, with CIMD", func(t *testing.T, c *config.Config) {
			c.StaticClientsFile, c.StaticClientsFileNamed, c.CIMD = filepath.Join(t.TempDir(), "clients.json"), true, true
		}, "BYWARD_STATIC_CLIENTS_FILE: static clients: no such file or directory (see docs/reference/static-clients.md)"},
	} {
		for _, mode := range []string{"auto", "on"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				cfg := isolationCfg(t, mode)
				tc.set(t, cfg)
				_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, testHost(t, 9))
				if got := fmt.Sprint(err); tc.want == "" && err != nil || tc.want != "" && got != tc.want {
					t.Fatalf("%v, want %q", err, tc.want)
				}
			})
		}
	}
}
