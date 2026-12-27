package pgtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// pgCalls are the functions that make a test need PostgreSQL: it skips without BYWARD_POSTGRES=1
// (Require), or starts a container (Start, StartPooler, and this package's own start).
var pgCalls = []string{"Require", "Start", "StartPooler"}

// postgresTests returns, for each package directory under root, the Test functions of its _test.go
// files that call pgtest's Require, Start or StartPooler, directly or through a function of the same
// directory (a helper such as requirePostgres), as "dir TestName" with dir relative to root.
func postgresTests(t *testing.T, root string) []string {
	t.Helper()
	byDir := map[string][]*ast.File{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "testdata", "build":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir, _ := filepath.Rel(root, filepath.Dir(path))
		byDir[filepath.ToSlash(dir)] = append(byDir[filepath.ToSlash(dir)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for dir, files := range byDir {
		own := dir == "internal/testutil/pgtest"
		calls := map[string][]string{} // function name -> same-directory functions it calls
		needs := map[string]bool{}     // function name -> it calls pgtest directly
		tests := map[string]bool{}
		for _, f := range files {
			local := pgtestName(f) // what this file imports pgtest as; "" if it does not
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				name := fn.Name.Name
				if fn.Recv == nil && strings.HasPrefix(name, "Test") {
					tests[name] = true
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch fun := call.Fun.(type) {
					case *ast.SelectorExpr:
						if x, ok := fun.X.(*ast.Ident); ok && local != "" && x.Name == local && slices.Contains(pgCalls, fun.Sel.Name) {
							needs[name] = true
						}
					case *ast.Ident:
						if own && (slices.Contains(pgCalls, fun.Name) || fun.Name == "start") {
							needs[name] = true
						}
						calls[name] = append(calls[name], fun.Name)
					}
					return true
				})
			}
		}
		for changed := true; changed; { // a function needs PostgreSQL if one it calls does
			changed = false
			for name, callees := range calls {
				if !needs[name] && slices.ContainsFunc(callees, func(c string) bool { return needs[c] }) {
					needs[name], changed = true, true
				}
			}
		}
		for name := range tests {
			if needs[name] {
				found = append(found, dir+" "+name)
			}
		}
	}
	slices.Sort(found)
	return found
}

// pgtestName is the name f imports this package by, or "" when it does not import it.
func pgtestName(f *ast.File) string {
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == "github.com/byward-dev/byward/internal/testutil/pgtest" {
			if imp.Name != nil {
				return imp.Name.Name
			}
			return "pgtest"
		}
	}
	return ""
}

// laneSelection is test:postgres's -run pattern and package directories, read from mise.toml.
func laneSelection(t *testing.T, mise string) (*regexp.Regexp, []string) {
	t.Helper()
	_, task, ok := strings.Cut(mise, "\n[tasks.\"test:postgres\"]\n")
	if !ok {
		t.Fatal(`mise.toml has no [tasks."test:postgres"]`)
	}
	task, _, _ = strings.Cut(task, "\n[")
	m := regexp.MustCompile(`(?m)^run = "sh scripts/postgres-lane\.sh .*-run '([^']+)' ([^"]+)"$`).FindStringSubmatch(task)
	if m == nil {
		t.Fatalf("test:postgres's run line is not scripts/postgres-lane.sh, whose check fails a lane that skipped, with -run '…' followed by its packages:\n%s", task)
	}
	if strings.Contains(m[1], "/") {
		t.Fatalf("test:postgres's -run %q has a /, which go test reads as a subtest pattern", m[1])
	}
	var dirs []string
	for _, p := range strings.Fields(m[2]) {
		if p, ok := strings.CutPrefix(p, "./"); ok {
			dirs = append(dirs, strings.TrimSuffix(p, "/"))
		}
	}
	return regexp.MustCompile(m[1]), dirs
}

// laneGaps names each PostgreSQL test the lane would not run: its package is not one the lane
// tests, or its name does not match the lane's -run. No test at all is a gap too: the scan is
// broken or the tests moved, and a check of nothing must not pass.
func laneGaps(tests []string, run *regexp.Regexp, dirs []string) []string {
	if len(tests) == 0 {
		return []string{"found no test that needs PostgreSQL: the scan is broken, or the tests moved"}
	}
	var gaps []string
	for _, tc := range tests {
		dir, name, _ := strings.Cut(tc, " ")
		switch {
		case !slices.Contains(dirs, dir):
			gaps = append(gaps, name+" in ./"+dir+": test:postgres does not test that package")
		case !run.MatchString(name):
			gaps = append(gaps, name+" in ./"+dir+": test:postgres's -run does not match it")
		}
	}
	return gaps
}

// Every test that needs PostgreSQL skips unless BYWARD_POSTGRES=1, which only the postgres CI job
// sets, through test:postgres's -run. So a PostgreSQL test the lane does not select never runs in
// CI: #978's, cited for invariant 27, did not (#1196). It also fails when it finds no PostgreSQL
// test at all, so it cannot pass by checking nothing.
func TestThePostgresLaneRunsEveryTestThatNeedsPostgreSQL(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	mise, err := os.ReadFile(filepath.Join(root, "mise.toml")) //nolint:gosec // G304: the repository's own mise.toml
	if err != nil {
		t.Fatal(err)
	}
	tests := postgresTests(t, root)
	run, dirs := laneSelection(t, string(mise))
	gaps := laneGaps(tests, run, dirs)
	for _, gap := range gaps {
		t.Error(gap)
	}
	if len(gaps) == 0 {
		t.Logf("%d PostgreSQL tests, all in the lane", len(tests))
	}
}

// The scan finds a PostgreSQL test however it reaches pgtest, and the lane check names one the lane
// misses; a tree with none finds none, which the lane check refuses.
func TestTheLaneScanFindsAPostgreSQLTestTheLaneMisses(t *testing.T) {
	root := t.TempDir()
	write := func(path, src string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := postgresTests(t, root); len(got) != 0 {
		t.Fatalf("an empty tree: %v", got)
	}
	if gaps := laneGaps(nil, regexp.MustCompile("."), []string{"a"}); len(gaps) != 1 || !strings.Contains(gaps[0], "found no test") {
		t.Fatalf("no tests: gaps %q, want the scan refused", gaps)
	}
	write("a/a_test.go", `package a
import (
	"testing"
	pg "github.com/byward-dev/byward/internal/testutil/pgtest"
)
func requirePostgres(t *testing.T) { pg.Require(t) }
func startIt(t *testing.T) { requirePostgres(t) }
func TestIntegrationDirect(t *testing.T) { pg.Start(t, "") }
func TestIntegrationThroughTwoHelpers(t *testing.T) { startIt(t) }
func TestIntegrationInAClosure(t *testing.T) { t.Run("x", func(t *testing.T) { pg.StartPooler(t, nil) }) }
func TestUnitNoPostgres(t *testing.T) { _ = "pg.Require" }
`)
	write("b/b_test.go", `package b
import (
	"testing"
	require "example.com/require"
)
func Require(t *testing.T) {}
func TestASameNamedFunctionIsNotPgtests(t *testing.T) { Require(t) }
func TestAnotherPackagesRequireIsNotPgtests(t *testing.T) { require.Require(t) }
`)
	write("internal/testutil/pgtest/x_test.go", `package pgtest
import "testing"
func TestIntegrationOwnPackage(t *testing.T) { start(t, "", 0) }
`)
	got := postgresTests(t, root)
	want := []string{"a TestIntegrationDirect", "a TestIntegrationInAClosure", "a TestIntegrationThroughTwoHelpers", "internal/testutil/pgtest TestIntegrationOwnPackage"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	gaps := laneGaps(got, regexp.MustCompile(`^TestIntegrationDirect$|^TestIntegrationThrough`), []string{"a"})
	wantGaps := []string{
		"TestIntegrationInAClosure in ./a: test:postgres's -run does not match it",
		"TestIntegrationOwnPackage in ./internal/testutil/pgtest: test:postgres does not test that package",
	}
	if !slices.Equal(gaps, wantGaps) {
		t.Fatalf("gaps %q, want %q", gaps, wantGaps)
	}
}

// The lane's selection is read from the run line as mise.toml writes it.
func TestTheLaneSelectionIsReadFromTheTask(t *testing.T) {
	mise := "[tasks.x]\nrun = \"other\"\n\n[tasks.\"test:postgres\"]\nenv = { BYWARD_POSTGRES = \"1\" }\nrun = \"sh scripts/postgres-lane.sh -v -tags=integration -run '^TestA$|^TestB' ./a/ ./b/c/\"\nextends = \"go-test\"\n\n[tasks.y]\nrun = \"z\"\n"
	run, dirs := laneSelection(t, mise)
	if run.String() != "^TestA$|^TestB" || !slices.Equal(dirs, []string{"a", "b/c"}) {
		t.Fatalf("got %q %v", run, dirs)
	}
}
