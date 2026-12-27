package pgtest

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// pgCalls are the functions that make a test need PostgreSQL: it skips without BYWARD_POSTGRES=1
// (Require), or starts a container (Start, and this package's own start). A pooler is a *Server's
// method (StartPooler), so its test has called Start already.
var pgCalls = []string{"Require", "Start"}

// pgtestPath is this package's import path.
const pgtestPath = "github.com/byward-dev/byward/internal/testutil/pgtest"

// laneBuild is what the postgres lane builds: CI's Linux runner, with -tags=integration.
var laneBuild = func() build.Context {
	c := build.Default
	c.GOOS, c.GOARCH, c.BuildTags = "linux", "amd64", []string{"integration"}
	return c
}()

// pgTest is a Test function that needs PostgreSQL: its package directory, relative to the root, and
// whether the lane builds its file at all.
type pgTest struct {
	dir, name string
	built     bool
}

// postgresTests returns the Test functions of the _test.go files under root that need PostgreSQL:
// that refer to pgtest's Require or Start, as a call, a value or an argument, or to any
// function or method of the same directory that does (a helper such as requirePostgres, or a
// harness's method). It matches a function by name alone, so it may find a test that does not need
// PostgreSQL, which the lane check then names; it never misses one that does.
func postgresTests(t *testing.T, root string) []pgTest {
	t.Helper()
	type file struct {
		f     *ast.File
		built bool
	}
	byDir := map[string][]file{}
	fset := token.NewFileSet()
	for _, rel := range gosource.TestTree(t, root) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		built, err := laneBuild.MatchFile(filepath.Dir(name), filepath.Base(name))
		if err != nil {
			t.Fatal(err)
		}
		byDir[path.Dir(rel)] = append(byDir[path.Dir(rel)], file{f, built})
	}
	var found []pgTest
	for dir, files := range byDir {
		own := dir == "internal/testutil/pgtest"
		refs := map[string][]string{} // function or method name -> the names its body refers to
		needs := map[string]bool{}    // function or method name -> it refers to pgtest's directly
		tests := map[string]bool{}    // Test name -> the lane builds its file
		for _, f := range files {
			local := gosource.ImportName(f.f, pgtestPath) // "" if it does not import it
			// read records what name's body or value refers to.
			read := func(name string, body ast.Node) {
				ast.Inspect(body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.SelectorExpr:
						if x, ok := n.X.(*ast.Ident); ok && local != "" && x.Name == local && slices.Contains(pgCalls, n.Sel.Name) {
							needs[name] = true
						}
					case *ast.Ident: // pgtest's own tests, or a file that dot-imports it
						if (own && n.Name == "start") || ((own || local == ".") && slices.Contains(pgCalls, n.Name)) {
							needs[name] = true
						}
						refs[name] = append(refs[name], n.Name)
					}
					return true
				})
			}
			for _, decl := range f.f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Body == nil {
						continue
					}
					if d.Recv == nil && strings.HasPrefix(d.Name.Name, "Test") {
						tests[d.Name.Name] = tests[d.Name.Name] || f.built
					}
					read(d.Name.Name, d.Body)
				case *ast.GenDecl: // a package variable such as var need = pgtest.Require
					for _, spec := range d.Specs {
						if v, ok := spec.(*ast.ValueSpec); ok {
							for _, n := range v.Names {
								for _, value := range v.Values {
									read(n.Name, value)
								}
							}
						}
					}
				}
			}
		}
		for changed := true; changed; { // a function needs PostgreSQL if one it refers to does
			changed = false
			for name, names := range refs {
				if !needs[name] && slices.ContainsFunc(names, func(c string) bool { return needs[c] }) {
					needs[name], changed = true, true
				}
			}
		}
		for name, built := range tests {
			if needs[name] {
				found = append(found, pgTest{dir, name, built})
			}
		}
	}
	slices.SortFunc(found, func(a, b pgTest) int { return strings.Compare(a.dir+" "+a.name, b.dir+" "+b.name) })
	return found
}

// pgtestImporters is each non-test .go file under root, outside pgtest, that imports pgtest: a
// helper there could reach PostgreSQL for a test the scan, which reads only _test.go files, would
// not see.
func pgtestImporters(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, rel := range gosource.Tree(t, root) {
		if path.Dir(rel) == "internal/testutil/pgtest" {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(rel)), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		if gosource.ImportName(f, pgtestPath) != "" {
			out = append(out, rel)
		}
	}
	return out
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
func laneGaps(tests []pgTest, run *regexp.Regexp, dirs []string) []string {
	if len(tests) == 0 {
		return []string{"found no test that needs PostgreSQL: the scan is broken, or the tests moved"}
	}
	var gaps []string
	for _, tc := range tests {
		switch {
		case !tc.built:
			gaps = append(gaps, tc.name+" in ./"+tc.dir+": its file's build constraints keep it out of the lane (linux, -tags=integration)")
		case !slices.Contains(dirs, tc.dir):
			gaps = append(gaps, tc.name+" in ./"+tc.dir+": test:postgres does not test that package")
		case !run.MatchString(tc.name):
			gaps = append(gaps, tc.name+" in ./"+tc.dir+": test:postgres's -run does not match it")
		}
	}
	return gaps
}

// Every test that needs PostgreSQL skips unless BYWARD_POSTGRES=1, which only the postgres CI job
// sets, through test:postgres's -run. So a PostgreSQL test the lane does not select never runs in
// CI: #978's, cited for invariant 13, did not (#1196). It also fails when it finds no PostgreSQL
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
	for _, rel := range pgtestImporters(t, root) {
		gaps = append(gaps, rel+" imports pgtest outside a _test.go: keep PostgreSQL helpers in test files, which the scan reads")
	}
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
type harness struct{}
func (harness) setup(t *testing.T) { pg.Require(t) }
var need = pg.Require
func requirePostgres(t *testing.T) { pg.Require(t) }
func startIt(t *testing.T) { requirePostgres(t) }
func with(t *testing.T, f func(testing.TB)) { f(t) }
func generic[T any](t *testing.T) { pg.Require(t) }
func TestIntegrationDirect(t *testing.T) { pg.Start(t, "") }
func TestIntegrationThroughTwoHelpers(t *testing.T) { startIt(t) }
func TestIntegrationInAClosure(t *testing.T) { t.Run("x", func(t *testing.T) { pg.Start(t, "") }) }
func TestIntegrationThroughAMethod(t *testing.T) { harness{}.setup(t) }
func TestIntegrationThroughAVariable(t *testing.T) { need(t) }
func TestIntegrationAsAnArgument(t *testing.T) { with(t, pg.Require) }
func TestIntegrationThroughAGeneric(t *testing.T) { generic[int](t) }
func TestUnitNoPostgres(t *testing.T) { _ = "pg.Require" }
`)
	write("a/export_test.go", `package a
import (
	"testing"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)
func RequirePG(t *testing.T) { pgtest.Require(t) }
`)
	write("a/ext_test.go", `package a_test
import (
	"testing"
	"example.com/a"
)
func TestIntegrationFromTheExternalPackage(t *testing.T) { a.RequirePG(t) }
`)
	write("a/load_test.go", `//go:build load

package a
import (
	"testing"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)
func TestIntegrationUnderAnotherTag(t *testing.T) { pgtest.Require(t) }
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
	write("c/c_test.go", `package c
import (
	"testing"
	. "github.com/byward-dev/byward/internal/testutil/pgtest"
)
func TestIntegrationDotImport(t *testing.T) { Require(t) }
`)
	var got []string
	for _, tc := range postgresTests(t, root) {
		got = append(got, tc.dir+" "+tc.name)
	}
	want := []string{
		"a TestIntegrationAsAnArgument", "a TestIntegrationDirect", "a TestIntegrationFromTheExternalPackage",
		"a TestIntegrationInAClosure", "a TestIntegrationThroughAGeneric", "a TestIntegrationThroughAMethod",
		"a TestIntegrationThroughAVariable", "a TestIntegrationThroughTwoHelpers", "a TestIntegrationUnderAnotherTag",
		"c TestIntegrationDotImport", "internal/testutil/pgtest TestIntegrationOwnPackage",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	gaps := laneGaps(postgresTests(t, root), regexp.MustCompile(`^TestIntegration(Direct|Through|As|From|UnderAnother|Dot)`), []string{"a", "c"})
	wantGaps := []string{
		"TestIntegrationInAClosure in ./a: test:postgres's -run does not match it",
		"TestIntegrationUnderAnotherTag in ./a: its file's build constraints keep it out of the lane (linux, -tags=integration)",
		"TestIntegrationOwnPackage in ./internal/testutil/pgtest: test:postgres does not test that package",
	}
	if !slices.Equal(gaps, wantGaps) {
		t.Fatalf("gaps %q, want %q", gaps, wantGaps)
	}
	if got := pgtestImporters(t, root); len(got) != 0 {
		t.Fatalf("importers %v in a tree of test files only", got)
	}
	write("internal/testutil/pgwrap/wrap.go", `package pgwrap
import "github.com/byward-dev/byward/internal/testutil/pgtest"
var Require = pgtest.Require
`)
	write("internal/testutil/pgtest/pgtest.go", `package pgtest
`)
	if got := pgtestImporters(t, root); !slices.Equal(got, []string{"internal/testutil/pgwrap/wrap.go"}) {
		t.Fatalf("importers %v, want the wrapper", got)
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
