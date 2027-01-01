package server

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/isolation"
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
		h.resolve = resolvingTo(map[string]string{mount: "/proc/self/root" + d, mount + "/own": "/proc/self/root" + d + "/own"})
		c.edit(cfg, &cfg.Resources[0].Upstream)
		if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal containing %q", c.name, err, c.want)
		}
	}
}

// The plan of the running host reads the real mount table (#1381). Another process may mount something
// between two reads, so a difference counts only when it stays.
func TestTheRunningHostsMountTableIsTheSystems(t *testing.T) {
	var got, want isolation.Mounts
	for range 10 {
		var err, gotErr error
		want, err = isolation.ReadMounts()
		got, gotErr = hostIsolation().mounts()
		if err != nil || gotErr != nil {
			t.Fatalf("reading the mount table: %v; through the host: %v", err, gotErr)
		}
		if reflect.DeepEqual(got, want) {
			return
		}
	}
	t.Errorf("mount table %+v, want the system's, %+v", got, want)
}

// A second mount at a default path itself is the same directory on disk, and still the mount to remove
// (#1381). /proc/self/root stands for it, as above.
func TestASecondMountAtADefaultPathIsTheOneToRemove(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on")
	second := "/proc/self/root" + d + "/keys"
	h.mounts = mountTable(rootMount, "2 1 8:2 /vol/keys "+inTable(d)+"/keys rw - ext4 /dev/sdb1 rw", "3 1 8:2 /vol/keys "+inTable(second)+" rw - ext4 /dev/sdb1 rw")
	h.resolve = resolvingTo(map[string]string{"/opt": second, "/proc": filepath.Join(d, "data")}) // /proc holds second here
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.HasSuffix(err.Error(), "remove the mount at "+second) {
		t.Errorf("%v, want a refusal that says to remove the mount at the default path", err)
	}
}
