// Package fspath holds rules about filesystem paths that several packages decide alike.
package fspath

import (
	"os"
	"path/filepath"
	"strings"
)

// Absolute is path, joined to the working directory when it is relative. Unlike filepath.Abs it does
// not clean the result: the kernel takes a .. from where a link before it leads, so a cleaned path can
// name another file.
func Absolute(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return wd + string(filepath.Separator) + path, nil
}

// Within reports whether path is dir or inside it. Both are compared as given, cleaned: resolve
// symbolic links first where they matter.
func Within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
