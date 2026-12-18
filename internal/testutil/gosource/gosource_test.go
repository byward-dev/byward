package gosource

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
