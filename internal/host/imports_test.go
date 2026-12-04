package host

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// module is the module path from go.mod, with a trailing slash: the prefix of every byward import.
func module(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(l, "module "); ok {
			return strings.TrimSpace(p) + "/"
		}
	}
	t.Fatal("go.mod names no module")
	return ""
}

// byward is the byward packages the non-test Go files in dir import, as paths after the module. It
// fails the test when dir holds no such file, so a moved package cannot pass for a leaf.
func byward(t *testing.T, dir string) []string {
	t.Helper()
	files := gosource.Package(t, dir)
	var out []string
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, module(t)) {
				out = append(out, strings.TrimPrefix(p, module(t)))
			}
		}
	}
	if len(files) == 0 {
		t.Fatalf("%s holds no Go file to scan", dir)
	}
	return out
}

// The host parser imports nothing from byward but leaf packages, which themselves import nothing
// from byward, so its import graph stays small enough to audit and fuzz (ADR-0032 §1, amended for
// #743). Today the one leaf is internal/invisible.
func TestHostImportsNothingFromBywardButLeafPackages(t *testing.T) {
	imports := byward(t, ".")
	if len(imports) == 0 {
		t.Fatal("the scan finds no byward import in host, which imports internal/invisible: it went blind, or host's imports changed and this test should say so")
	}
	for _, p := range imports {
		if leaf := byward(t, filepath.Join("..", "..", p)); len(leaf) > 0 {
			t.Errorf("host imports %s, which imports %s from byward: host may import only a byward package that imports nothing from byward (ADR-0032 §1)", p, strings.Join(leaf, ", "))
		}
	}
}
