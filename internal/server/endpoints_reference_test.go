package server

import (
	"cmp"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// repoRoot is the repository root, which the scan reads every production Go file under:
// internal/testutil (fakes that serve their own routes) is left out.
const repoRoot = "../.."

// patternRoute is what a registration whose pattern is not a string literal stands for: the routes
// it registers, and how many call sites in its file register it.
type patternRoute struct {
	calls  int
	routes []string
}

// patternRoutes names each registration whose pattern is not a string literal, keyed by its file
// (relative to the repository root) and its expression as written there. A registration that is
// neither a literal nor listed here, or a listed one found a different number of times, fails the
// reference test: a new route cannot hide behind a name another route already uses.
var patternRoutes = map[string]patternRoute{
	"internal/broker/broker.go: StylesheetPath":     {1, []string{broker.StylesheetPath}},
	"internal/broker/broker.go: b.callbackPath()":   {1, []string{"/callback/{idp}"}},
	"internal/server/server.go: cfg.PublicURL.Path": {1, []string{"{path}"}},
	`internal/server/server.go: "GET "+jwksPath`:    {2, []string{"GET " + jwksPath}}, // the public and the internal listener
	// The loop over resource.Metadata.Paths(): path-inserted, then the root.
	"internal/server/server.go: p": {1, resource.Metadata{Resource: &url.URL{Path: "{path}"}}.Paths()},
}

// registeredRoutes is every route pattern the production sources register with a Handle or
// HandleFunc call anywhere in a file (a function, a function literal, a package-level value),
// resolved through patternRoutes. It fails t on a pattern it cannot resolve.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	calls := map[string]int{}
	registrations := map[string]int{} // every registration of a route's path, literal or not
	for _, rel := range gosource.Tree(t, repoRoot) {
		if strings.HasPrefix(rel, "internal/testutil/") {
			continue
		}
		path := filepath.Join(repoRoot, filepath.FromSlash(rel))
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
				registrations[routePath(p)]++
				return true
			}
			expr := rel + ": " + string(src[fset.Position(arg.Pos()).Offset:fset.Position(arg.End()).Offset])
			pr, ok := patternRoutes[expr]
			if !ok {
				t.Errorf("%s: a route registered as %s, which patternRoutes does not name: add it there and to docs/reference/endpoints.md", fset.Position(arg.Pos()), expr)
				return true
			}
			calls[expr]++
			for _, r := range pr.routes {
				seen[r] = true
				registrations[routePath(r)]++
			}
			return true
		})
	}
	// A path registered more often than patternRoutes declares (once, for a literal), under any
	// method or none, is most likely the same route on the other listener behind a setting the probe
	// leaves off; servedOn cannot see that, so it fails here. Today only the JWKS's path is registered
	// twice, as declared.
	for r, n := range registrations {
		allowed := 0
		for _, pr := range patternRoutes {
			if slices.ContainsFunc(pr.routes, func(route string) bool { return routePath(route) == r }) {
				allowed += pr.calls
			}
		}
		if n > max(allowed, 1) {
			t.Errorf("the path %s is registered %d times, %d declared: if it is on purpose, register it through a named expression with its count in patternRoutes, and say on its row where each is served", r, n, max(allowed, 1))
		}
	}
	for expr, pr := range patternRoutes {
		if calls[expr] != pr.calls {
			t.Errorf("patternRoutes expects %d registration(s) as %s, the source has %d: a new route needs its own entry and a row in docs/reference/endpoints.md", pr.calls, expr, calls[expr])
		}
	}
	routes := make([]string, 0, len(seen))
	for r := range seen {
		routes = append(routes, r)
	}
	// By path, so a method prefix ("GET /livez") sorts with its path; then by the whole pattern, so
	// two methods on one path keep one order.
	slices.SortFunc(routes, func(a, b string) int {
		return cmp.Or(strings.Compare(routePath(a), routePath(b)), strings.Compare(a, b))
	})
	return routes
}

// routePath is a route pattern without its method.
func routePath(route string) string {
	if _, path, ok := strings.Cut(route, " "); ok {
		return path
	}
	return route
}

// servedOn names the listeners that serve route, asked over HTTP: a server built from a config that
// turns every route on (authentication, an HTTP upstream, DCR and the internal listener), and a
// request for the route on each listener. A route is served unless its listener's mux answers it
// with its own 404 page.
func servedOn(t *testing.T, s *Servers, route string) string {
	t.Helper()
	// The request uses the route's own method (getBody sends only GET). The mux's own answers, its
	// 404 page for a path it has no route for, or its 405 when the path is held only for another
	// method on this listener, mean not served here; handlers write their own 405 in lower case.
	path := strings.NewReplacer("{path}", "/mcp", "{idp}", "entra").Replace(routePath(route))
	method := http.MethodGet
	if m, _, ok := strings.Cut(route, " "); ok {
		method = m
	}
	served := func(h http.Handler, host string) bool {
		r := httptest.NewRequest(method, path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusMisdirectedRequest {
			t.Fatalf("%s on %s: the listener refused the probe's Host (421), so the probe cannot tell where it is served", route, host)
		}
		muxAnswer := (w.Code == http.StatusNotFound && w.Body.String() == "404 page not found\n") ||
			(w.Code == http.StatusMethodNotAllowed && w.Body.String() == "Method Not Allowed\n")
		return !muxAnswer
	}
	public, internal := served(s.Public.Handler, "mcp.example.com"), served(s.Internal.Handler, "127.0.0.1:9090")
	switch {
	case public && internal:
		return "public and internal"
	case public:
		return "public"
	case internal:
		return "internal"
	}
	t.Errorf("%s is registered but served on no listener under the test config: turn on the setting it needs in servedOn's config", route)
	return reftable.Todo
}

// The endpoints reference lists every route byward registers, one row each, in the same order, with
// the listeners that serve it; the other cells are written by hand (OSPS SA-02.01, #733). A new
// route fails here until it has a row, and a route moved to, or also served on, the other listener
// changes the page.
func TestTheEndpointsReferenceListsEveryRoute(t *testing.T) {
	routes := registeredRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("found %d routes, want every one: %q", len(routes), routes)
	}
	s, err := New(context.Background(), loadConfig(t, "https://mcp.example.com/mcp"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	table := reftable.Table{Path: "../../docs/reference/endpoints.md", Heading: "## Routes", Package: "./internal/server/"}
	table.Sync(t, routes, func(route string, old []string) []string {
		row := []string{"`" + route + "`", servedOn(t, s, route), reftable.Todo, reftable.Todo, reftable.Todo}
		if len(old) == len(row) {
			copy(row[2:], old[2:])
		}
		return row
	})
}
