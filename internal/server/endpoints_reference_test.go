package server

import (
	"cmp"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/reftable"
)

// routeRoots are where the scan looks for route registrations: every production package of the
// proxy. internal/testutil (fakes that serve their own routes) is skipped.
var routeRoots = []string{"..", "../../cmd"}

// patternRoute is what a registration whose pattern is not a string literal stands for: the routes
// it registers, and how many call sites in its file register it.
type patternRoute struct {
	calls  int
	routes []string
}

// patternRoutes names each registration whose pattern is not a string literal, keyed by its file
// and its expression as written there. A registration that is neither a literal nor listed here, or
// a listed one found a different number of times, fails the reference test: a new route cannot hide
// behind a name another route already uses.
var patternRoutes = map[string]patternRoute{
	"broker.go: StylesheetPath":     {1, []string{broker.StylesheetPath}},
	"broker.go: b.callbackPath()":   {1, []string{"/callback/{idp}"}},
	"server.go: cfg.PublicURL.Path": {1, []string{"{path}"}},
	`server.go: "GET "+jwksPath`:    {2, []string{"GET " + jwksPath}}, // the public and the internal listener
	// The loop over resource.Metadata.Paths(): path-inserted, then the root.
	"server.go: p": {1, []string{resource.WellKnownPath + "{path}", resource.WellKnownPath}},
}

// listenerOf is the listener whose mux each function that registers routes fills, keyed by its file
// and function; "New, a function literal" is the register closure New hands to Handler. A route
// registered anywhere else fails the reference test until it is named here.
var listenerOf = map[string]string{
	"server.go: Handler":                 "public",
	"server.go: New, a function literal": "public",
	"server.go: New":                     "internal",
	"broker.go: Register":                "public",
	"health.go: Register":                "internal",
}

// routeDirs are the directories under routeRoots holding Go files, but internal/testutil, testdata
// and dot directories.
func routeDirs(t *testing.T) []string {
	t.Helper()
	var dirs []string
	for _, root := range routeRoots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || filepath.ToSlash(path) == "../testutil") {
				return filepath.SkipDir
			}
			dirs = append(dirs, path)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dirs
}

// registeredRoutes is every route pattern the production sources register with a Handle or
// HandleFunc call, resolved through patternRoutes, mapped to the listeners that serve it (through
// listenerOf). It fails t on a pattern or a registering function it cannot resolve.
func registeredRoutes(t *testing.T) map[string]map[string]bool {
	t.Helper()
	routes := map[string]map[string]bool{}
	calls := map[string]int{}
	for _, dir := range routeDirs(t) {
		for _, path := range gosource.Files(t, dir) {
			src, err := os.ReadFile(path) //nolint:gosec // G304: a source file of this repository
			if err != nil {
				t.Fatal(err)
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Base(path)
			// scan visits the registrations in body, made by the function named site; a function
			// literal in a declared function is a site of its own (New's register closure).
			var scan func(site string, top bool, body ast.Node)
			scan = func(site string, top bool, body ast.Node) {
				ast.Inspect(body, func(n ast.Node) bool {
					if lit, ok := n.(*ast.FuncLit); ok && top {
						scan(site+", a function literal", false, lit.Body)
						return false
					}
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
					listener, ok := listenerOf[file+": "+site]
					if !ok {
						t.Errorf("%s: a route registered in %s, which listenerOf does not name: add it there with the listener it serves", fset.Position(arg.Pos()), site)
						return true
					}
					var pats []string
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						p, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						pats = []string{p}
					} else {
						expr := file + ": " + string(src[fset.Position(arg.Pos()).Offset:fset.Position(arg.End()).Offset])
						pr, ok := patternRoutes[expr]
						if !ok {
							t.Errorf("%s: a route registered as %s, which patternRoutes does not name: add it there and to docs/reference/endpoints.md", fset.Position(arg.Pos()), expr)
							return true
						}
						calls[expr]++
						pats = pr.routes
					}
					for _, p := range pats {
						if routes[p] == nil {
							routes[p] = map[string]bool{}
						}
						routes[p][listener] = true
					}
					return true
				})
			}
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					scan(fn.Name.Name, true, fn.Body)
				}
			}
		}
	}
	for expr, pr := range patternRoutes {
		if calls[expr] != pr.calls {
			t.Errorf("patternRoutes expects %d registration(s) as %s, the source has %d: a new route needs its own entry and a row in docs/reference/endpoints.md", pr.calls, expr, calls[expr])
		}
	}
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
	served := registeredRoutes(t)
	if len(served) < 15 {
		t.Fatalf("found %d routes, want every one: %v", len(served), served)
	}
	routes := make([]string, 0, len(served))
	for r := range served {
		routes = append(routes, r)
	}
	// By path, so a method prefix ("GET /livez") sorts with its path; then by the whole pattern, so
	// two methods on one path keep one order.
	slices.SortFunc(routes, func(a, b string) int {
		return cmp.Or(strings.Compare(routePath(a), routePath(b)), strings.Compare(a, b))
	})
	table := reftable.Table{Path: "../../docs/reference/endpoints.md", Heading: "## Routes", Package: "./internal/server/"}
	table.Sync(t, routes, func(route string, old []string) []string {
		// The listener comes from the code too: a route moved to, or added on, the other listener
		// changes the page.
		listener := "public and internal"
		switch {
		case !served[route]["internal"]:
			listener = "public"
		case !served[route]["public"]:
			listener = "internal"
		}
		row := []string{"`" + route + "`", listener, reftable.Todo, reftable.Todo, reftable.Todo}
		if len(old) == len(row) {
			copy(row[2:], old[2:])
		}
		return row
	})
}
