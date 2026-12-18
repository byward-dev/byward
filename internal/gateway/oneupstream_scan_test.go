package gateway

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// oneUpstreamMarker is the comment a test that builds a gateway of one upstream carries, with the
// reason: a per-upstream rule (routing, prefixing, permission, list cache, omission, hiding, retry)
// is tested with two upstreams, so that one never gets the other's item, rule or cache entry
// (#1078).
const oneUpstreamMarker = "// one upstream:"

// Every newGateway call with exactly one upstream sits in a function that says why one is enough
// (#1078: a per-X rule tested with one X passed a mix-up, #962, #1037, #1047).
func TestEveryOneUpstreamGatewaySaysWhy(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range unmarkedOneUpstreamGateways(fset, f) {
			t.Errorf("%s: newGateway with one upstream: add a second upstream with another name, or %q and the reason in the function", at, oneUpstreamMarker)
		}
	}
}

// unmarkedOneUpstreamGateways are the positions of f's newGateway calls with exactly one upstream
// argument (t, now and one more, not spread) in a function with no oneUpstreamMarker comment.
func unmarkedOneUpstreamGateways(fset *token.FileSet, f *ast.File) []string {
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		marked := false
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if c.Pos() >= fn.Pos() && c.End() <= fn.End() && strings.HasPrefix(c.Text, oneUpstreamMarker) {
					marked = true
				}
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "newGateway" && len(call.Args) == 3 && !call.Ellipsis.IsValid() && !marked {
				out = append(out, fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	return out
}

// The scan finds a one-upstream call in a function without the marker, however the call is nested,
// and no call with another count of upstreams, a spread list, or a marker in its own function.
func TestTheOneUpstreamScanFindsOnlyAnUnmarkedCall(t *testing.T) {
	for _, c := range []struct {
		name, src string
		want      int
	}{
		{"one upstream", `func f() { newGateway(t, now, a) }`, 1},
		{"in a closure", `func f() { t.Run("x", func(t *testing.T) { newGateway(t, now, a) }) }`, 1},
		{"marked", "func f() {\n\t// one upstream: why\n\tnewGateway(t, now, a)\n}", 0},
		{"marked on its line", "func f() {\n\tnewGateway(t, now, a) // one upstream: why\n}", 0},
		{"marked in a closure", "func f() {\n\tt.Run(\"x\", func(t *testing.T) {\n\t\t// one upstream: why\n\t\tnewGateway(t, now, a)\n\t})\n}", 0},
		{"the marker in another function", "func g() {\n\t// one upstream: why\n}\n\nfunc f() { newGateway(t, now, a) }", 1},
		{"the marker in a later function", "func f() { newGateway(t, now, a) }\n\nfunc g() {\n\t// one upstream: why\n}", 1},
		{"a doc comment is not the marker", "// one upstream: why\nfunc f() { newGateway(t, now, a) }", 1},
		{"two upstreams", `func f() { newGateway(t, now, a, b) }`, 0},
		{"none", `func f() { newGateway(t, now) }`, 0},
		{"a spread list", `func f() { newGateway(t, now, ups...) }`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x_test.go", "package gateway\n\n"+c.src+"\n", parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if got := unmarkedOneUpstreamGateways(fset, f); len(got) != c.want {
				t.Errorf("found %v, want %d", got, c.want)
			}
		})
	}
}
