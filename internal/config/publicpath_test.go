package config

import (
	"strings"
	"testing"
)

const wantPublicPath = "BYWARD_PUBLIC_URL: want the MCP endpoint's path of segments of letters, digits, - . _ and ~, such as https://mcp.example.com/mcp; got a path no resource can have, not shown: "

// The flat public URL's path is checked as a resource's path is (#1174): each path below loaded, or
// reached server.New, which panicked on a pattern clash. Each is now refused at Load, saying why
// without showing the path.
func TestAPublicURLPathNoResourceCouldHaveIsRefusedSayingWhy(t *testing.T) {
	const chars = "it has a character other than letters, digits, - . _ and ~"
	for path, tc := range map[string]struct{ want, hidden string }{
		"/token":           {wantPublicPath + "byward serves /token itself; choose another path", ""},
		"/metrics":         {wantPublicPath + "byward serves /metrics itself; choose another path", ""},
		"/.well-known/foo": {wantPublicPath + "byward serves /.well-known itself; choose another path", ""},
		"/GET%20/x":        {wantPublicPath + chars, "GET"},
		"/{x}":             {wantPublicPath + chars, "{"},
		"/x/{$}":           {wantPublicPath + chars, ""},
		"/a%2Fb":           {wantPublicPath + chars, ""},
		"/%61bc":           {wantPublicPath + chars, "bc"},
		"/a//b":            {wantPublicPath + "it has an empty segment (//)", ""},
		"/a/../b":          {wantPublicPath + "it has a . or .. segment", ""},
	} {
		t.Run(path, func(t *testing.T) {
			c, err := load(t, nil, "BYWARD_PUBLIC_URL=https://mcp.example.com"+path)
			if err == nil {
				t.Fatalf("loaded with the resource at %q", c.Resources[0].Path)
			}
			if !strings.Contains(err.Error(), tc.want) || tc.hidden != "" && strings.Contains(err.Error(), tc.hidden) {
				t.Fatalf("got %v\nwant %q, with %q not shown", err, tc.want, tc.hidden)
			}
		})
	}
}

// The flat path and a resources file's path are one rule (#658, #1174): for each path, the public URL
// with it loads exactly when a resources file's resource with it does, over every path byward serves
// and each of resourcePathReason's refusals.
func TestThePublicURLPathAndAResourcesPathAreRefusedAlike(t *testing.T) {
	paths := []string{"/mcp", "/Tickets/MCP", "/a.b/c~d_e-f", "/tokens", "/", "/a/", "/a%20b", "/ghp_" + strings.Repeat("A", 36), "/{x}", "/a%2Fb", "/a//b", "/a/./b", "/a/../b", "/" + strings.Repeat("a", maxResourcePath)}
	for _, r := range ReservedPaths {
		paths = append(paths, r, r+"/x")
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			_, flat := load(t, nil, "BYWARD_PUBLIC_URL=https://mcp.example.com"+p)
			_, file := loadResources(t, `{"resources": [{"name": "a", "path": "`+p+`", "upstream-url": "http://a:9000/mcp"}]}`, nil)
			if (flat == nil) != (file == nil) {
				t.Fatalf("the public URL's path: %v\na resource's path: %v", flat, file)
			}
		})
	}
}
