package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/reftable"
)

// routeDirs are the packages that register byward's HTTP routes: the public and internal muxes
// (here), the broker's OAuth routes, and the health routes of the internal listener.
var routeDirs = []string{".", "../broker", "../health"}

// patternRoutes names the routes a registration's pattern argument stands for, when it is not a string
// literal: the expression as written in the source, mapped to the route patterns it registers.
// A registration whose pattern is neither a literal nor listed here fails the reference test.
var patternRoutes = map[string][]string{
	"StylesheetPath":     {broker.StylesheetPath},
	"b.callbackPath()":   {"/callback/{idp}"},
	"cfg.PublicURL.Path": {"{path}"},
	`"GET "+jwksPath`:    {"GET " + jwksPath},
	// server.go's loop over resource.Metadata.Paths(): path-inserted, then the root.
	"p": {resource.WellKnownPath + "{path}", resource.WellKnownPath},
}

// registeredRoutes is every route pattern the non-test sources of routeDirs register with a
// Handle or HandleFunc call, resolved through patternRoutes, each once, sorted. It fails t on a
// pattern it cannot resolve.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, dir := range routeDirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			src, err := os.ReadFile(path) //nolint:gosec // G304: a source file of this repository
			if err != nil {
				t.Fatal(err)
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
					return true
				}
				arg := call.Args[0]
				if id, ok := arg.(*ast.Ident); ok && id.Name == "ctx" { // slog.Handler.Handle(ctx, record)
					return true
				}
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					p, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					seen[p] = true
					return true
				}
				expr := string(src[fset.Position(arg.Pos()).Offset:fset.Position(arg.End()).Offset])
				routes, ok := patternRoutes[expr]
				if !ok {
					t.Errorf("%s: a route registered as %s, which patternRoutes does not name: add it there and to docs/reference/endpoints.md", fset.Position(arg.Pos()), expr)
					return true
				}
				for _, r := range routes {
					seen[r] = true
				}
				return true
			})
		}
	}
	routes := make([]string, 0, len(seen))
	for r := range seen {
		routes = append(routes, r)
	}
	// By path, so a method prefix ("GET /livez") sorts with its path.
	slices.SortFunc(routes, func(a, b string) int { return strings.Compare(routePath(a), routePath(b)) })
	return routes
}

// routePath is a route pattern without its method.
func routePath(route string) string {
	if _, path, ok := strings.Cut(route, " "); ok {
		return path
	}
	return route
}

// The endpoints reference lists every route byward registers, one row each, in the same order;
// the other cells are written by hand (OSPS SA-02.01, #733). A new route fails here until it has
// a row.
func TestTheEndpointsReferenceListsEveryRoute(t *testing.T) {
	routes := registeredRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("found %d routes, want every one: %q", len(routes), routes)
	}
	table := reftable.Table{Path: "../../docs/reference/endpoints.md", Heading: "## Routes", Package: "./internal/server/"}
	table.Sync(t, routes, func(route string, old []string) []string {
		row := []string{"`" + route + "`", reftable.Todo, reftable.Todo, reftable.Todo, reftable.Todo}
		if len(old) == len(row) {
			copy(row[1:], old[1:])
		}
		return row
	})
}
