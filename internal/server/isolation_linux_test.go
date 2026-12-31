package server

import (
	"os"
	"path/filepath"
	"testing"
)

// A path is inside a directory that has a second name (#1315). /proc/self/root is one for every
// directory, as a second mount would be, and no link's text shows it.
func TestAPathIsInsideADirectoryUnderItsSecondName(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if second := "/proc/self/root" + dir; !inside(second, keys) {
		t.Errorf("%s is not inside %s, want it inside: they are one directory", keys, second)
	}
	if other := "/proc/self/root" + t.TempDir(); inside(other, keys) {
		t.Errorf("%s is inside %s, want it outside", keys, other)
	}
}
