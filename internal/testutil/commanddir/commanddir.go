// Package commanddir makes directories for a test's stdio upstream command outside the temporary
// directory. Under isolation, a command or an extra path inside the temporary directory, which holds
// every session directory, is refused (ADR-0003, decision 5), and t.TempDir() is inside it.
package commanddir

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/byward-dev/byward/internal/fspath"
)

// New is a new directory under the user's cache directory, which the caller removes.
func New() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	parent := filepath.Join(cache, "byward-tests")
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", err
	}
	if fspath.Within(tmp, real) {
		return "", fmt.Errorf("the user cache directory %s is inside TMPDIR %s, where isolation refuses a command: set XDG_CACHE_HOME (or HOME) outside it", cache, tmp)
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
