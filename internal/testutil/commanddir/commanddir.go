// Package commanddir makes directories for a test's stdio upstream command outside the temporary
// directory. Under isolation, a command or an extra path inside the temporary directory, which holds
// every session directory, is refused (ADR-0003, decision 5), and t.TempDir() is inside it.
package commanddir

import (
	"os"
	"path/filepath"
	"testing"
)

// New is a new directory under the user's cache directory, which the caller removes.
func New() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	parent := filepath.Join(cache, "byward-tests")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, "cmd-")
}

// Dir is New, removed when t ends.
func Dir(t testing.TB) string {
	t.Helper()
	dir, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
