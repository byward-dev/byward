package fspath

import (
	"os"
	"testing"
)

// A relative path is joined to the working directory, and a .. after a link stays for the kernel.
func TestAbsoluteKeepsDotDot(t *testing.T) {
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"/a/link/../b": "/a/link/../b", "link/../b": wd + "/link/../b"} {
		if got, err := Absolute(p); err != nil || got != want {
			t.Errorf("Absolute(%q) = %q, %v, want %q", p, got, err, want)
		}
	}
}

func TestWithinIsTheDirectoryItselfOrAPathInsideIt(t *testing.T) {
	cases := []struct {
		dir, path string
		want      bool
	}{
		{"/srv/a", "/srv/a", true},
		{"/srv/a", "/srv/a/b/c", true},
		{"/", "/etc", true},
		{"/srv/a/", "/srv/a/b", true},
		{"/srv/a", "/srv/ab", false}, // a sibling sharing the prefix
		{"/srv/a", "/srv", false},
		{"/srv/a", "/srv/a/../b", false},
		{"/srv/a", "/srv/a/..data", true}, // a Kubernetes secret volume's real directory
		{"/srv/a", "relative", false},
	}
	for _, c := range cases {
		if got := Within(c.dir, c.path); got != c.want {
			t.Errorf("Within(%q, %q) = %v, want %v", c.dir, c.path, got, c.want)
		}
	}
}
