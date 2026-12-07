package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/resource"
)

// Every route byward serves itself is on or under one of config.ReservedPaths, so no resource of a
// resources file is mounted over it (ADR-0035 §3). The routes are read from every Handle and
// HandleFunc call in the files that register them; a pattern that is not a literal is resolved by
// the table below, and one the table does not know fails the test, so a new route is checked too.
func TestEveryRouteTheProxyServesIsAReservedPath(t *testing.T) {
	resolve := map[string][]string{
		`"GET " + jwksPath`:  {jwksPath},
		"StylesheetPath":     {broker.StylesheetPath},
		"b.callbackPath()":   {"/callback/entra", "/callback/oidc"},                     // callbackPath is /callback/<the IdP's name>
		"p":                  {resource.WellKnownPath, resource.WellKnownPath + "/mcp"}, // meta.Paths()
		"cfg.PublicURL.Path": nil,                                                       // the resource itself
	}
	fset := token.NewFileSet()
	routes := 0
	for _, file := range []string{"server.go", "../broker/broker.go"} {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc" {
				return true
			}
			var patterns []string
			if lit, ok := call.Args[0].(*ast.BasicLit); ok {
				p, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				patterns = []string{p}
			} else {
				src := types.ExprString(call.Args[0])
				resolved, known := resolve[src]
				if !known {
					t.Errorf("%s: the route %s is not a literal: resolve it in this test's table", fset.Position(call.Pos()), src)
				}
				patterns = resolved
			}
			for _, p := range patterns {
				routes++
				if _, path, ok := strings.Cut(p, " "); ok { // a method before the path
					p = path
				}
				if !underReserved(p) {
					t.Errorf("%s: byward serves %s, which is under none of config.ReservedPaths %v: add it there", fset.Position(call.Pos()), p, config.ReservedPaths)
				}
			}
			return true
		})
	}
	if routes < 10 {
		t.Fatalf("found %d routes; the scan has lost them", routes)
	}
}

// underReserved reports whether path is one of config.ReservedPaths or under one.
func underReserved(path string) bool {
	for _, r := range config.ReservedPaths {
		if path == r || strings.HasPrefix(path, r+"/") {
			return true
		}
	}
	return false
}
