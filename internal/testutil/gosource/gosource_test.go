package gosource

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Files lists the non-test .go files of a directory, sorted, and nothing else.
func TestFilesAreTheNonTestGoFilesSorted(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"b.go", "a.go", "a_test.go", "notes.md", "c.go.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("package p\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{filepath.Join(dir, "a.go"), filepath.Join(dir, "b.go")}
	if got := Files(t, dir); !slices.Equal(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
}

// Tree lists the non-test .go files under a root, relative and slash-separated, and skips dot
// directories and SkippedDirs at any depth.
func TestTreeIsTheNonTestGoFilesOutsideSkippedDirs(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"a.go", "a_test.go", "p/b.go", "p/notes.md", "p/testdata/x.go", ".hidden/y.go",
		"q/build/z.go", "q/vendor/v.go", "q/node_modules/n.go", "q/r/c.go"} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package p\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"a.go", "p/b.go", "q/r/c.go"}
	if got := Tree(t, root); !slices.Equal(got, want) {
		t.Errorf("Tree = %q, want %q", got, want)
	}
}
