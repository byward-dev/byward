package host

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/byward-dev/byward/"

// byward is the byward packages the non-test Go files in dir import, as paths after the module. It
// fails the test when dir holds no such file, so a moved package cannot pass for a leaf.
func byward(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	files := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, module) {
				out = append(out, strings.TrimPrefix(p, module))
			}
		}
	}
	if files == 0 {
		t.Fatalf("%s holds no Go file to scan", dir)
	}
	return out
}

// The host parser imports nothing from byward but leaf packages, which themselves import nothing
// from byward, so its import graph stays small enough to audit and fuzz (ADR-0032 §1, amended for
// #743). Today the one leaf is internal/invisible.
func TestHostImportsNothingFromBywardButLeafPackages(t *testing.T) {
	for _, p := range byward(t, ".") {
		if leaf := byward(t, filepath.Join("..", "..", p)); len(leaf) > 0 {
			t.Errorf("host imports %s, which imports %s from byward: host may import only a byward package that imports nothing from byward (ADR-0032 §1)", p, strings.Join(leaf, ", "))
		}
	}
}
