// Package gosource lists a package's Go source for the tests that scan it.
package gosource

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Files are the non-test .go files in dir, as paths joined to dir, sorted. Build constraints are not
// applied: a scan reads every file it could build.
func Files(t testing.TB, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	files = slices.DeleteFunc(files, func(f string) bool { return strings.HasSuffix(f, "_test.go") })
	slices.Sort(files)
	return files
}
