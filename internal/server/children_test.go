package server

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// processStarts are the ways Go code starts a child process.
var processStarts = []string{`"os/exec"`, "os.StartProcess(", "syscall.ForkExec(", "unix.ForkExec("}

// startsProcessesOutsideStdio is each file of files (paths relative to the repository, with their
// contents) that starts a child process, but in internal/upstream/stdio and the test-only packages
// under internal/testutil.
func startsProcessesOutsideStdio(files map[string]string) []string {
	var out []string
	for rel, src := range files {
		dir := path.Dir(rel)
		if dir == "internal/upstream/stdio" || strings.HasPrefix(dir, "internal/testutil/") {
			continue
		}
		for _, s := range processStarts {
			if strings.Contains(src, s) {
				out = append(out, rel+" uses "+s+": only internal/upstream/stdio starts child processes, as the Reaper takes every other child of byward for an orphan (#1183)")
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestOnlyTheStdioAdapterAndTheTestFakesStartAChildProcess(t *testing.T) {
	for _, tc := range []struct {
		name string
		rel  string
		src  string
		want int
	}{
		{"the stdio adapter execs the upstream", "internal/upstream/stdio/stdio.go", `import "os/exec"`, 0},
		{"a shared fake runs a command", "internal/testutil/pgtest/pgtest.go", `import "os/exec"`, 0},
		{"a core package imports os/exec", "internal/broker/run.go", `import "os/exec"`, 1},
		{"the command starts a process", "cmd/byward/main.go", `os.StartProcess("/bin/x", nil, nil)`, 1},
		{"a package forks with syscall", "internal/server/fork.go", `syscall.ForkExec("/bin/x", nil, nil)`, 1},
		{"a package forks with x/sys", "internal/doctor/fork.go", `unix.ForkExec("/bin/x", nil, nil)`, 1},
		{"a package under stdio is not stdio", "internal/upstream/stdio/sub/x.go", `import "os/exec"`, 1},
	} {
		if got := startsProcessesOutsideStdio(map[string]string{tc.rel: tc.src}); len(got) != tc.want {
			t.Errorf("%s: %q, want %d refusals", tc.name, got, tc.want)
		}
	}
}

// No production package but the stdio adapter starts a child process (#1183): the Reaper reaps and
// kills every child of byward that no Manager started, so another package's child would lose its
// exit status, or be killed at shutdown.
func TestNoPackageButTheStdioAdapterStartsAChildProcess(t *testing.T) {
	files := map[string]string{}
	for _, rel := range gosource.Tree(t, repoRoot) {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel))) //nolint:gosec // G304: a file of the repository the walk listed
		if err != nil {
			t.Fatal(err)
		}
		files[rel] = string(b)
	}
	// The scan must see the adapter start processes, or it has gone blind.
	if !strings.Contains(files["internal/upstream/stdio/stdio.go"], `"os/exec"`) {
		t.Fatal("the scan sees internal/upstream/stdio/stdio.go import no os/exec: it went blind, or the start moved and this test should say so")
	}
	for _, r := range startsProcessesOutsideStdio(files) {
		t.Error(r)
	}
}
