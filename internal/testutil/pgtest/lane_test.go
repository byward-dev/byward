package pgtest

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

// pgCalls are the functions that make a test need PostgreSQL: it skips without BYWARD_POSTGRES=1
// (Require), or starts a container (Start, and this package's own start). A pooler is a *Server's
// method (StartPooler), so its test has called Start already. pgtestReach checks the list against
// pgtest's own functions.
var pgCalls = []string{"Require", "Start"}

// pgtestPath is this package's import path.
const pgtestPath = "github.com/byward-dev/byward/internal/testutil/pgtest"

// laneBuild is what the postgres lane builds: CI's Linux runner, with -race, which sets the race
// tag, and -tags=integration.
var laneBuild = func() build.Context {
	c := build.Default
	c.GOOS, c.GOARCH, c.BuildTags = "linux", "amd64", []string{"integration", "race"}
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
// PostgreSQL, which the lane check then names. It misses one only through a function value assigned
// inside a function body (need = pgtest.Require in an init), which no test here does.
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
	// The functions of pgtest's non-test files that reach PostgreSQL, unexported ones included, for
	// pgtest's own tests, which may call any of them.
	reach := pgtestReach(t, filepath.Join(root, "internal", "testutil", "pgtest"))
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
						if (own && slices.Contains(reach, n.Name)) || ((own || local == ".") && slices.Contains(pgCalls, n.Name)) {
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

// pgtestReach is each package-level function or variable of the pgtest package in dir that reaches
// PostgreSQL: Require, or start, directly or through another function, method or variable of the
// package, sorted. pgCalls must list its exported ones, or the scan misses a test that calls one.
// It runs postgresTests' fixed point over the package's non-test files; methods take part in it,
// by name, but are not returned, since a test reaches one only through a value it already has.
func pgtestReach(t *testing.T, dir string) []string {
	t.Helper()
	refs := map[string][]string{}
	needs := map[string]bool{"Require": true, "start": true}
	methods := map[string]bool{}
	read := func(name string, body ast.Node) {
		ast.Inspect(body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				refs[name] = append(refs[name], id.Name)
			}
			return true
		})
	}
	for _, name := range gosource.Package(t, dir) {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				if d.Recv != nil {
					methods[d.Name.Name] = true
				}
				read(d.Name.Name, d.Body)
			case *ast.GenDecl: // var Dial = func(t testing.TB) { start(t) }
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
	for changed := true; changed; {
		changed = false
		for name, names := range refs {
			if !needs[name] && slices.ContainsFunc(names, func(c string) bool { return needs[c] }) {
				needs[name], changed = true, true
			}
		}
	}
	out := slices.DeleteFunc(slices.Collect(maps.Keys(needs)), func(n string) bool { return methods[n] })
	slices.Sort(out)
	return out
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

// laneFlag is a go test flag the lane's run line may carry before -run: one that runs no fewer
// tests. A -skip filters tests out without a --- SKIP line, so no check of the lane's log would
// see them go.
var laneFlag = regexp.MustCompile(`^(-race|-v|-count=1|-timeout|[0-9]+[smh]|-tags=integration)$`)

// laneSelection is test:postgres's -run pattern and package directories, read from mise.toml. It
// refuses a run line whose flags could drop a test the pattern selects, since invariant-tests.sh,
// which reads the same line, relies on this.
func laneSelection(t testing.TB, mise string) (*regexp.Regexp, []string) {
	t.Helper()
	_, task, ok := strings.Cut(mise, "\n[tasks.\"test:postgres\"]\n")
	if !ok {
		t.Fatal(`mise.toml has no [tasks."test:postgres"]`)
	}
	task, _, _ = strings.Cut(task, "\n[")
	m := regexp.MustCompile(`(?m)^run = "sh scripts/postgres-lane\.sh (.*?)-run '([^']+)' ([^"]+)"$`).FindStringSubmatch(task)
	if m == nil {
		t.Fatalf("test:postgres's run line is not scripts/postgres-lane.sh, whose check fails a lane that skipped, with -run '…' followed by its packages:\n%s", task)
	}
	for _, f := range strings.Fields(m[1]) {
		if !laneFlag.MatchString(f) {
			t.Fatalf("test:postgres's run line has %q before -run; only %s may be there, so that no flag drops a test -run selects", f, laneFlag)
		}
	}
	if strings.Contains(m[2], "/") {
		t.Fatalf("test:postgres's -run %q has a /, which go test reads as a subtest pattern", m[2])
	}
	var dirs []string
	for _, p := range strings.Fields(m[3]) {
		d, ok := strings.CutPrefix(p, "./")
		if !ok {
			t.Fatalf("test:postgres's run line has %q after -run; only ./ package directories may be there", p)
		}
		dirs = append(dirs, strings.TrimSuffix(d, "/"))
	}
	return regexp.MustCompile(m[2]), dirs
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
			gaps = append(gaps, tc.name+" in ./"+tc.dir+": its file's build constraints keep it out of the lane (linux, -race, -tags=integration)")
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
	if got := slices.DeleteFunc(pgtestReach(t, "."), func(n string) bool { return !ast.IsExported(n) }); !slices.Equal(got, pgCalls) {
		gaps = append(gaps, fmt.Sprintf("pgtest's exported functions that reach PostgreSQL are %v, but pgCalls lists %v: list them all, so the scan finds a test that calls one", got, pgCalls))
	}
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
	write("a/race_test.go", `//go:build integration && !race

package a
import (
	"testing"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)
func TestIntegrationNotUnderRace(t *testing.T) { pgtest.Require(t) }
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
func TestIntegrationThroughAnUnexportedHelper(t *testing.T) { startShort(t) }
`)
	write("internal/testutil/pgtest/pgtest.go", `package pgtest
import "testing"
func Require(t testing.TB) {}
func start(t testing.TB) {}
func startShort(t testing.TB) { start(t) }
func Start(t testing.TB) { start(t) }
func Open(t testing.TB) { open1(t) }
func Boot(t testing.TB) { (&Server{}).boot(t) }
func (s *Server) boot(t testing.TB) { start(t) }
var Dial = func(t testing.TB) { start(t) }
func open1(t testing.TB) { open2(t) }
func open2(t testing.TB) { Start(t) }
func ClearEnv(t testing.TB) {}
func (s *Server) Pooler(t testing.TB) { start(t) }
`)
	if got, want := pgtestReach(t, filepath.Join(root, "internal", "testutil", "pgtest")), []string{"Boot", "Dial", "Open", "Require", "Start", "open1", "open2", "start", "startShort"}; !slices.Equal(got, want) {
		t.Fatalf("pgtest's functions that reach PostgreSQL: %v, want %v", got, want)
	}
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
		"a TestIntegrationInAClosure", "a TestIntegrationNotUnderRace", "a TestIntegrationThroughAGeneric", "a TestIntegrationThroughAMethod",
		"a TestIntegrationThroughAVariable", "a TestIntegrationThroughTwoHelpers", "a TestIntegrationUnderAnotherTag",
		"c TestIntegrationDotImport", "internal/testutil/pgtest TestIntegrationOwnPackage",
		"internal/testutil/pgtest TestIntegrationThroughAnUnexportedHelper",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	gaps := laneGaps(postgresTests(t, root), regexp.MustCompile(`^TestIntegration(Direct|Through|As|From|UnderAnother|Dot)`), []string{"a", "c"})
	wantGaps := []string{
		"TestIntegrationInAClosure in ./a: test:postgres's -run does not match it",
		"TestIntegrationNotUnderRace in ./a: its file's build constraints keep it out of the lane (linux, -race, -tags=integration)",
		"TestIntegrationUnderAnotherTag in ./a: its file's build constraints keep it out of the lane (linux, -race, -tags=integration)",
		"TestIntegrationOwnPackage in ./internal/testutil/pgtest: test:postgres does not test that package",
		"TestIntegrationThroughAnUnexportedHelper in ./internal/testutil/pgtest: test:postgres does not test that package",
	}
	if !slices.Equal(gaps, wantGaps) {
		t.Fatalf("gaps %q, want %q", gaps, wantGaps)
	}
	if got := pgtestImporters(t, root); len(got) != 0 {
		t.Fatalf("importers %v where only pgtest's own files import it", got)
	}
	write("internal/testutil/pgwrap/wrap.go", `package pgwrap
import "github.com/byward-dev/byward/internal/testutil/pgtest"
var Require = pgtest.Require
`)
	if got := pgtestImporters(t, root); !slices.Equal(got, []string{"internal/testutil/pgwrap/wrap.go"}) {
		t.Fatalf("importers %v, want the wrapper", got)
	}
}

// The lane's selection is read from the run line as mise.toml writes it, and a run line with a flag
// that could drop a selected test, or with anything but packages after -run, is refused.
func TestTheLaneSelectionIsReadFromTheTask(t *testing.T) {
	task := func(run string) string {
		return "[tasks.x]\nrun = \"other\"\n\n[tasks.\"test:postgres\"]\nenv = { BYWARD_POSTGRES = \"1\" }\nrun = \"sh scripts/postgres-lane.sh " + run + "\"\nextends = \"go-test\"\n\n[tasks.y]\nrun = \"z\"\n"
	}
	run, dirs := laneSelection(t, task("-race -count=1 -v -timeout 10m -tags=integration -run '^TestA$|^TestB' ./a/ ./b/c/"))
	if run.String() != "^TestA$|^TestB" || !slices.Equal(dirs, []string{"a", "b/c"}) {
		t.Fatalf("got %q %v", run, dirs)
	}
	for name, line := range map[string]string{
		"a -skip before -run":  "-v -skip '^TestA$' -run '^TestA$|^TestB' ./a/",
		"a -skip after -run":   "-v -run '^TestA$|^TestB' -skip '^TestA$' ./a/",
		"a -short":             "-short -run '^TestA$' ./a/",
		"a second -run":        "-run '^TestA$' ./a/ -run '^TestB$' ./b/",
		"a subtest pattern":    "-run '^TestA$/x' ./a/",
		"a package without ./": "-run '^TestA$' a/",
	} {
		if rep := recordtb.Run(t, func(tb testing.TB) { laneSelection(tb, task(line)) }); len(rep.Fatals) != 1 {
			t.Errorf("%s: %v, want the run line refused", name, rep)
		}
	}
}
