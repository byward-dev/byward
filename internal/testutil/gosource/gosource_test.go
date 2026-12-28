package gosource

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

// Tree lists the non-test .go files under a root, relative and slash-separated, and skips dot
// directories and SkippedDirs at any depth.
func TestTreeIsTheNonTestGoFilesOutsideSkippedDirs(t *testing.T) {
	root := tree(t, "a.go", "a_test.go", "p/b.go", "p/notes.md", "p/testdata/x.go", ".hidden/y.go",
		"q/build/z.go", "q/vendor/v.go", "q/node_modules/n.go", "q/r/c.go")
	want := []string{"a.go", "p/b.go", "q/r/c.go"}
	if got := Tree(t, root); !slices.Equal(got, want) {
		t.Errorf("Tree = %q, want %q", got, want)
	}
}

// Read gives each file Tree lists with its contents, in Tree's order.
func TestReadIsTreesFilesWithTheirContents(t *testing.T) {
	root := tree(t, "a.go", "a_test.go", "p/b.go", "p/testdata/x.go")
	if err := os.WriteFile(filepath.Join(root, "p", "b.go"), []byte("package other\n"), 0o600); err != nil { // not a.go's text
		t.Fatal(err)
	}
	got := Read(t, root)
	if len(got) != 2 || got[0].Rel != "a.go" || got[1].Rel != "p/b.go" {
		t.Fatalf("Read = %+v, want a.go then p/b.go", got)
	}
	for _, f := range got {
		want, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Rel))) //nolint:gosec // G304: a file of the test's own tree
		if err != nil || string(f.Src) != string(want) {
			t.Errorf("%s: %q, want its contents %q (%v)", f.Rel, f.Src, want, err)
		}
	}
}

// TestTree lists the _test.go files under a root, with Tree's skips.
func TestTestTreeIsTheTestGoFilesOutsideSkippedDirs(t *testing.T) {
	root := tree(t, "a.go", "a_test.go", "p/b_test.go", "p/testdata/x_test.go", ".hidden/y_test.go", "q/vendor/v_test.go", "q/r/c_test.go")
	want := []string{"a_test.go", "p/b_test.go", "q/r/c_test.go"}
	if got := TestTree(t, root); !slices.Equal(got, want) {
		t.Errorf("TestTree = %q, want %q", got, want)
	}
}

// Package lists one directory's non-test .go files, joined to it, and none of its subdirectories'.
func TestPackageIsOneDirectorysNonTestGoFiles(t *testing.T) {
	root := tree(t, "a.go", "b.go", "a_test.go", "notes.md", "p/c.go")
	want := []string{filepath.Join(root, "a.go"), filepath.Join(root, "b.go")}
	if got := Package(t, root); !slices.Equal(got, want) {
		t.Errorf("Package = %q, want %q", got, want)
	}
}

// tree is a new directory holding a one-line Go file at each relative, slash-separated path.
func tree(t *testing.T, rels ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range rels {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package p\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// StringConsts reads each constant of a block as its name and unquoted value, in order; a constant
// that is not a plain string literal (an expression, a number, a repeated spec) fails.
func TestStringConstsReadsAConstBlocksPlainStringLiterals(t *testing.T) {
	block := func(src string) *ast.GenDecl {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n\nconst (\n"+src+"\n)\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		return f.Decls[0].(*ast.GenDecl)
	}
	got := StringConsts(t, block("A = \"a\"\nB, C = `b`, \"c\\x21\""))
	if want := [][2]string{{"A", "a"}, {"B", "b"}, {"C", "c!"}}; !slices.Equal(got, want) {
		t.Errorf("StringConsts = %q, want %q", got, want)
	}
	for _, src := range []string{"A = \"a\" + \"b\"", "A = 1", "A = \"a\"\nB", "A = T(\"a\")"} {
		rep := recordtb.Run(t, func(tb testing.TB) { StringConsts(tb, block(src)) })
		if len(rep.Fatals) != 1 || !strings.Contains(rep.Fatals[0], "not a plain string literal") {
			t.Errorf("%q: fatals %q, want one naming a constant that is not a plain string literal", src, rep.Fatals)
		}
	}
}

// EachDecl visits each function and method body, by its name, and each var or const spec, by its first
// name; not imports, types, or a function without a body.
func TestEachDeclVisitsEachBodyAndValueSpecByItsOwner(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", `package x
import "fmt"
type T struct{}
func (T) M() { fmt.Println() }
func F() {}
func external()
var V, W = 1, 2
const C = "c"
`, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	EachDecl(f, func(owner string, n ast.Node) { got = append(got, fmt.Sprintf("%s %T", owner, n)) })
	if want := []string{"M *ast.BlockStmt", "F *ast.BlockStmt", "V *ast.ValueSpec", "C *ast.ValueSpec"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// ImportName is the name a file uses for an import: its alias, or else the path's last element, and
// "" when the file does not import the path.
func TestImportNameIsAnImportsAliasOrItsPathsLastElement(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", `package x
import (
	"net/url"
	h "example.com/internal/host"
	. "example.com/pgtest"
	_ "example.com/driver"
)
`, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"net/url": "url", "example.com/internal/host": "h", "example.com/pgtest": ".", "example.com/driver": "_",
		"example.com/other": "", "url": "",
	} {
		if got := ImportName(f, path); got != want {
			t.Errorf("ImportName(%q) = %q, want %q", path, got, want)
		}
	}
}
