package server

import (
	"cmp"
	"context"
	"crypto/mldsa"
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
	"github.com/byward-dev/byward/internal/testutil/assertionkey"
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
	"internal/broker/broker.go: StylesheetPath":   {1, []string{broker.StylesheetPath}},
	"internal/broker/broker.go: b.callbackPath()": {1, []string{"/callback/{idp}"}},
	"internal/server/server.go: m.resource.Path":  {1, []string{"{path}"}},
	// mountJWKS, called for the public and the internal listener: every JWKS document (#817).
	`internal/server/wire_assertion.go: "GET "+d.path`: {1, []string{"GET " + jwksPath, "GET " + jwksMLDSAPath}},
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

// listener is one of the two servers New builds, with the Host a probe sends it.
type listener struct {
	name, host string
	h          http.Handler
}

// probe sends route's path to l with method, and returns the answer.
func probe(t *testing.T, l listener, method, route string) *httptest.ResponseRecorder {
	t.Helper()
	// The probe keeps its own request code: getBody sends only GET.
	path := strings.NewReplacer("{path}", "/mcp", "{idp}", "entra").Replace(routePath(route))
	r := httptest.NewRequest(method, path, nil)
	r.Host = l.host
	w := httptest.NewRecorder()
	l.h.ServeHTTP(w, r)
	if w.Code == http.StatusMisdirectedRequest {
		t.Fatalf("%s %s on the %s listener: the listener refused the probe's Host (421), so the probe cannot tell how it is served", method, route, l.name)
	}
	return w
}

// servedOn is the listeners that serve route, asked over HTTP: a server built from a config that
// turns every route on (authentication, an HTTP upstream, DCR and the internal listener), and a
// request for the route, with its own method, on each listener. The mux's own answers, its 404 page
// for a path it has no route for, or its 405 when the path is held only for another method on this
// listener, mean not served there; handlers write their own 405 in lower case.
func servedOn(t *testing.T, s *Servers, route string) []listener {
	t.Helper()
	method := http.MethodGet
	if m, _, ok := strings.Cut(route, " "); ok {
		method = m
	}
	var on []listener
	for _, l := range []listener{{"public", "mcp.example.com", s.Public.Handler}, {"internal", "127.0.0.1:9090", s.Internal.Handler}} {
		w := probe(t, l, method, route)
		muxAnswer := (w.Code == http.StatusNotFound && w.Body.String() == "404 page not found\n") ||
			(w.Code == http.StatusMethodNotAllowed && w.Body.String() == "Method Not Allowed\n")
		if !muxAnswer {
			on = append(on, l)
		}
	}
	if len(on) == 0 {
		t.Errorf("%s is registered but served on no listener under the test config: turn on the setting it needs in the test's config", route)
	}
	return on
}

// listenerCell is the Listener cell for the listeners a route is served on.
func listenerCell(on []listener) string {
	names := make([]string, 0, len(on))
	for _, l := range on {
		names = append(names, l.name)
	}
	if len(names) == 0 {
		return reftable.Todo
	}
	return strings.Join(names, " and ")
}

// methodsOf is the methods route takes, as each listener serving it says: a method no route takes
// (TRACE) gets 405 with Allow, before authentication, from the handler (the broker's
// methodNotAllowed, the MCP endpoint's mcpMethods) or from the mux for a method pattern. A route
// that answers otherwise, or whose listeners disagree, fails the test.
func methodsOf(t *testing.T, route string, on []listener) string {
	t.Helper()
	allow := ""
	for _, l := range on {
		w := probe(t, l, http.MethodTrace, route)
		got := w.Header().Get("Allow")
		if w.Code != http.StatusMethodNotAllowed || got == "" {
			t.Errorf("%s on the %s listener: TRACE got %d with Allow %q, want 405 with the methods it takes in Allow", route, l.name, w.Code, got)
			return reftable.Todo
		}
		if allow != "" && got != allow {
			t.Errorf("%s: the listeners disagree on its methods, Allow %q and %q", route, allow, got)
			return reftable.Todo
		}
		allow = got
	}
	if allow == "" {
		return reftable.Todo
	}
	return allow
}

// The endpoints reference lists every route byward registers, one row each, in the same order, with
// the listeners that serve it and the methods it takes; the other cells are written by hand (OSPS
// SA-02.01, #733, #738). A new route fails here until it has a row, and a route moved to, or also
// served on, the other listener, or one that takes another method, changes the page.
func TestTheEndpointsReferenceListsEveryRoute(t *testing.T) {
	routes := registeredRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("found %d routes, want every one: %q", len(routes), routes)
	}
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	assertionkey.WriteMLDSA(t, cfg.AssertionKeysDir, "k0", mldsa.MLDSA65()) // beside the ES256 key, so the ML-DSA JWKS is served
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	table := reftable.Table{Path: "../../docs/reference/endpoints.md", Heading: "## Routes", Package: "./internal/server/"}
	table.Sync(t, routes, func(route string, old []string) []string {
		on := servedOn(t, s, route)
		row := []string{"`" + route + "`", listenerCell(on), methodsOf(t, route, on), reftable.Todo, reftable.Todo}
		if len(old) == len(row) {
			copy(row[3:], old[3:])
		}
		return row
	})
}
