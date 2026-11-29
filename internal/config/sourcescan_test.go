package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// skippedDirs hold no source of the proxy (gosource.SkippedDirs).
var skippedDirs = gosource.SkippedDirs

// packageGoFiles are this package's non-test .go files, which the package's own source scans read.
func packageGoFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(files, func(f string) bool { return strings.HasSuffix(f, "_test.go") })
}

// eachProductionGoFile parses every non-test .go file of the repository, but in dot directories and
// skippedDirs, and calls visit with its path relative to the repository root (slash-separated) and
// the file set its positions are in. Test helpers outside _test.go files, as in internal/testutil, are
// read too. The source scans of this package share it.
func eachProductionGoFile(t *testing.T, visit func(rel string, fset *token.FileSet, f *ast.File)) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, rel := range gosource.Tree(t, root) {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		visit(rel, fset, f)
	}
}
