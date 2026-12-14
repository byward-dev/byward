package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// eachDecl calls visit with each function body of f and each spec of its package-level vars and
// consts, and their owner: the function's name, or the spec's first name. The package's source scans
// that report a finding by its declaration share it.
func eachDecl(f *ast.File, visit func(owner string, n ast.Node)) {
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				visit(d.Name.Name, d.Body)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					visit(vs.Names[0].Name, vs)
				}
			}
		}
	}
}

// skippedDirs hold no source of the proxy (gosource.SkippedDirs).
var skippedDirs = gosource.SkippedDirs

// packageGoFiles are this package's non-test .go files, which the package's own source scans read.
func packageGoFiles(t *testing.T) []string { return gosource.Package(t, ".") }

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
