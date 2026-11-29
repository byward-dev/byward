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
