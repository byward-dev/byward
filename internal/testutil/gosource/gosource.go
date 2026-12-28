// Package gosource lists the proxy's Go source for the tests that scan it, and reads its constants.
package gosource

import (
	"go/ast"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// SkippedDirs hold no source of the proxy: test data, and dependency or build output. Tree skips
// them, and dot directories.
var SkippedDirs = []string{"testdata", "vendor", "node_modules", "bin", "dist", "build"}

// Tree is every non-test .go file under root, but in dot directories and SkippedDirs, as paths
// relative to root and slash-separated, in walk order (lexical, directory by directory). Build
// constraints are not applied.
func Tree(t testing.TB, root string) []string {
	t.Helper()
	return walk(t, root, false)
}

// File is one file Tree lists, with its contents.
type File struct {
	Rel string // relative to the root, slash-separated
	Src []byte
}

// Read is Tree's files with their contents, in Tree's order; a file it cannot read fails t.
func Read(t testing.TB, root string) []File {
	t.Helper()
	var out []File
	for _, rel := range Tree(t, root) {
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // G304: a file of the tree Tree listed
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, File{Rel: rel, Src: src})
	}
	return out
}

// TestTree is Tree of the _test.go files instead.
func TestTree(t testing.TB, root string) []string {
	t.Helper()
	return walk(t, root, true)
}

// walk is Tree of the _test.go files when tests, of the other .go files when not.
func walk(t testing.TB, root string, tests bool) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || slices.Contains(SkippedDirs, d.Name())) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") != tests {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Package is the non-test .go files of the one package in dir, not its subdirectories', as
// filepath.Glob writes them (joined to dir, in lexical order). Build constraints are not applied.
func Package(t testing.TB, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(files, func(f string) bool { return strings.HasSuffix(f, "_test.go") })
}

// StringConsts is the name and value of each constant gd declares, in order: for a test that reads a
// closed set from its const block. A constant that is not a plain string literal fails t.
func StringConsts(t testing.TB, gd *ast.GenDecl) [][2]string {
	t.Helper()
	var out [][2]string
	for _, s := range gd.Specs {
		vs := s.(*ast.ValueSpec)
		for i, n := range vs.Names {
			var lit ast.Expr
			if i < len(vs.Values) {
				lit = vs.Values[i]
			}
			b, ok := lit.(*ast.BasicLit)
			v, err := "", strconv.ErrSyntax
			if ok && b.Kind == token.STRING {
				v, err = strconv.Unquote(b.Value)
			}
			if err != nil {
				t.Fatalf("constant %s is not a plain string literal", n.Name)
				return nil
			}
			out = append(out, [2]string{n.Name, v})
		}
	}
	return out
}

// EachDecl calls visit with each function or method body of f and each spec of its package-level
// vars and consts, and their owner: the function's or method's name, or the spec's first name. The
// source scans that credit what they find to a declaration share it.
func EachDecl(f *ast.File, visit func(owner string, n ast.Node)) {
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

// ImportName is the name f refers to the package at path by: its import's alias ("." for a dot
// import, "_" for a blank one), or else the path's last element, which is the package name of every
// package these scans look for. It is "" when f does not import path.
func ImportName(f *ast.File, path string) string {
	for _, imp := range f.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == path {
			if imp.Name != nil {
				return imp.Name.Name
			}
			return path[strings.LastIndex(path, "/")+1:]
		}
	}
	return ""
}
