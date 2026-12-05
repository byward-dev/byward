// Package fspath holds rules about filesystem paths that several packages decide alike.
package fspath

import (
	"path/filepath"
	"strings"
)

// Within reports whether path is dir or inside it. Both are compared as given, cleaned: resolve
// symbolic links first where they matter.
func Within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
