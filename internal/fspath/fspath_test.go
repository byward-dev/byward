package fspath

import "testing"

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
