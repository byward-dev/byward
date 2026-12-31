package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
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

// Every rule about a :rw or own directory holds under the directory's second name too, as when one
// volume is mounted at two paths (#1315): the plan is given /proc/self/root's name for it.
func TestEveryIsolationRuleHoldsUnderADirectorysSecondName(t *testing.T) {
	d := resolved(t, t.TempDir())
	for _, n := range []string{"models", "own"} {
		if err := os.Mkdir(filepath.Join(d, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	outside := link(t, t.TempDir(), filepath.Join(d, "outside"))
	script := fileIn(t, d, "server.js")
	const mount = "/mnt/second" // resolves to d's second name
	for _, c := range []struct {
		name, want string
		edit       func(*config.Config, *config.Upstream)
	}{
		{"a path inside a :rw one", "models is inside " + mount, func(_ *config.Config, u *config.Upstream) {
			u.StdioIsolationPaths = []config.IsolationPath{{Path: mount, Write: true}, {Path: filepath.Join(d, "models")}}
		}},
		{"a path through a link in a :rw one", "is reached through a symbolic link inside " + mount, func(_ *config.Config, u *config.Upstream) {
			u.StdioIsolationPaths = []config.IsolationPath{{Path: mount, Write: true}, {Path: outside}}
		}},
		{"code in a :rw path", "is named as a script (.js), which is inside " + mount, func(_ *config.Config, u *config.Upstream) {
			u.Command, u.StdioIsolationPaths = []string{"/bin/sh", script}, []config.IsolationPath{{Path: mount, Write: true}}
		}},
		{"a path holding an own one not created yet", "BYWARD_STORE_DIR", func(c *config.Config, u *config.Upstream) {
			c.StoreDir, u.StdioIsolationPaths = filepath.Join(d, "new", "store"), []config.IsolationPath{{Path: mount}}
		}},
		{"a path inside an own one", "BYWARD_KEYS_DIR", func(c *config.Config, u *config.Upstream) {
			c.KeysDir, u.StdioIsolationPaths = d, []config.IsolationPath{{Path: mount + "/own"}}
		}},
	} {
		cfg, h := isolationCfg(t, "auto"), testHost(t, 9)
		h.resolve = func(p string) (string, error) {
			if rest, ok := strings.CutPrefix(p, mount); ok {
				return "/proc/self/root" + d + rest, nil
			}
			return filepath.EvalSymlinks(p)
		}
		c.edit(cfg, &cfg.Resources[0].Upstream)
		if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal containing %q", c.name, err, c.want)
		}
	}
}
