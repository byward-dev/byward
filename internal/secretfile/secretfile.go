// Package secretfile checks the files secrets are read from, such as the IdP client secret, the TLS
// key, the sealing and assertion keys and static clients' `client_secret_file` (ADR-0018 §11). Check
// refuses a secret file with any permission for its group or others; only --dev relaxes it.
// ReadOnlyFS reports whether a path is on a read-only mount, where Check lets a secret file pass
// and the key loaders (sealing and assertion keys) let a world-writable key directory pass.
package secretfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
)

// KeyFiles are the names of the key files in the key directory dir: every entry but dotfiles and
// directories (a Kubernetes secret volume holds ..data entries). One that cannot be examined is among
// them, for the key loaders to refuse; the stdio isolation plan reads the list too.
func KeyFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && fi.IsDir() { // follows symlinks
			continue
		}
		names = append(names, e.Name())
	}
	return names, nil
}

// readOnlyFS is ReadOnlyFS; tests replace it.
var readOnlyFS = ReadOnlyFS

// Check refuses a secret file (symlinks followed) with any permission for its group or others,
// execute alone included (#449).
// A file on a read-only mount passes: Kubernetes secret volumes and similar platform mounts are
// mode 0644 by default, are visible only inside the pod, and cannot be changed from it.
func Check(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return logging.FileError(err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && !readOnlyFS(path) {
		return fmt.Errorf("secret file has mode %04o, so other users can access it; chmod 600 it and chown it to the proxy's user (uid 65532 in the image), or mount it read-only (e.g. docker run -v ./secret:/run/secrets/x:ro)", perm)
	}
	return nil
}
