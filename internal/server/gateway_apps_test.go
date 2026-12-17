package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// appGateway is the proxy beside a resources file with app-only tokens on (ADR-0036 §7 as amended):
//   - gateway resource g admits caller set ci (app role Builder, from one client ID): upstream files,
//     whose rules allow ci its read tool only, and upstream graph, which needs On-Behalf-Of and
//     speaks 2025-11-25;
//   - gateway resource h admits caller set bots (app role Robot), over upstream other;
//   - direct resource d admits no app.
//
// The fake Entra tenant has three apps: ci (Builder), bot (Robot) and plain (no role).
type appGateway struct {
	public             http.Handler
	cfg                *config.Config
	fake               *fakeidp.IdP
	files, graph, othr *fakeupstream.Server
	ci, bot, plain     fakeidp.Client
}

func newAppGateway(t *testing.T) *appGateway {
	t.Helper()
	g := &appGateway{}
	role := func(r string) map[string][]string { return map[string][]string{fixtureClientID: {r}} }
	g.ci = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}, AppRoles: role("Builder")}
	g.bot = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}, AppRoles: role("Robot")}
	g.plain = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}}
	g.fake = fakeidp.New(t, fakeidp.Entra, fakeidp.WithTenantID(fixtureTenant),
		fakeidp.WithClient(fakeidp.Client{ID: fixtureClientID, Secrets: []string{fixtureSecret}, RedirectURIs: []string{severalPublic + "/callback/entra"}}),
		fakeidp.WithClient(g.ci), fakeidp.WithClient(g.bot), fakeidp.WithClient(g.plain))
	orig := idpHTTPClient
	idpHTTPClient = g.fake.HTTPClient()
	t.Cleanup(func() { idpHTTPClient = orig })
	up := func(h http.HandlerFunc) *fakeupstream.Server {
		s := fakeupstream.New()
		s.Handler = h
		t.Cleanup(s.Close)
		return s
	}
	g.files = up(catalogUpstream(&atomic.Bool{}, []string{"read", "write"}, nil, nil))
	g.graph = up(legacyHTTPUpstream())
	g.othr = up(gatewayUpstream(&atomic.Bool{}, "z"))
	upstream := func(name string, s *fakeupstream.Server, keys map[string]any) map[string]any {
		e := map[string]any{"name": name, "upstream-url": s.URL + "/mcp", "assertion-header": "X-Byward-Identity"}
		for k, v := range keys {
			e[k] = v
		}
		return e
	}
	raw, _ := json.Marshal(map[string]any{
		"callers": map[string]any{
			"ci":   map[string]any{"app-roles": []string{"Builder"}, "app-client-ids": []string{g.ci.ID}},
			"bots": map[string]any{"app-roles": []string{"Robot"}},
		},
		"resources": []any{
			map[string]any{"name": "g", "path": "/g", "scope": "tools", "gate-app-callers": []string{"ci"}, "upstreams": []any{
				upstream("files", g.files, map[string]any{"tools": []any{map[string]any{"callers": []string{"ci"}, "allow": []string{"read"}}}}),
				upstream("graph", g.graph, map[string]any{"obo-scopes": []string{"api://graph/.default"}}),
			}},
			map[string]any{"name": "h", "path": "/h", "scope": "bots", "gate-app-callers": []string{"bots"}, "upstreams": []any{upstream("other", g.othr, nil)}},
			map[string]any{"name": "d", "path": "/d", "scope": "direct", "upstream-url": g.othr.URL + "/mcp"},
		},
	})
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	g.cfg = loadResourcesFile(t, append(authEnv(t), "BYWARD_APP_TOKENS=entra"), file)
	s, err := New(t.Context(), g.cfg, slog.New(slog.NewJSONHandler(&logsink.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	g.public = s.Public.Handler
	return g
}

func (g *appGateway) token(t *testing.T, c fakeidp.Client) string {
	t.Helper()
	return g.fake.AppToken(t, c.ID, callerSecret, fixtureClientID)
}

// modern sends method to resource path as a 2026-07-28 client does, as severalEnv.modern does at the
// one gateway resource there (a second copy, for another resource and server).
func (g *appGateway) modern(t *testing.T, path, tok, method, name string) *httptest.ResponseRecorder {
	t.Helper()
	params := map[string]any{"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": gateway.Version}}
	h := mcpHeader(tok)
	h.Set("MCP-Protocol-Version", gateway.Version)
	h.Set("Mcp-Method", method)
	if field, _ := mcpheader.MirroredName(method); name != "" {
		params[field] = name
		if method == "tools/call" {
			params["arguments"] = map[string]any{}
		}
		h.Set("Mcp-Name", mcpheader.HeaderValue(name))
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
	r := httptest.NewRequest(http.MethodPost, severalPublic+path, strings.NewReader(string(body)))
	r.Header = h
	w := httptest.NewRecorder()
	g.public.ServeHTTP(w, r)
	return w
}

// An app-only caller of a set g's gate names sees and calls only what g's rules allow its set, and
// reaches the upstream as a client principal (ADR-0036 §7; invariant 19). graph, which needs
// On-Behalf-Of, is absent: missing from the list, a call to it answers -32602 as an unknown name, and
// no request of the caller's ever reaches it, at initialize either (invariants 22, 26).
func TestAnAppCallerSeesOnlyWhatItsSetIsAllowedAndNeverAnOnBehalfOfUpstream(t *testing.T) {
	g := newAppGateway(t)
	tok := g.token(t, g.ci)
	if got := readAnswer(t, g.modern(t, "/g", tok, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"files_read"}) {
		t.Fatalf("tools %v, want files_read only", got)
	}
	call := readAnswer(t, g.modern(t, "/g", tok, "tools/call", "files_read"))
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called read" {
		t.Fatalf("files_read: %+v, want files' answer", call)
	}
	last, _ := g.files.Last()
	raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
	if c := verified(t, jwks(t, g.public, "mcp.example.com"), raw, g.files.URL+"/mcp"); c["principal_type"] != "client" || c["client_id"] != g.ci.ID {
		t.Errorf("files' assertion %v: want principal_type client, for ci", c)
	}
	for _, name := range []string{"files_write", "graph_y"} {
		if a := readAnswer(t, g.modern(t, "/g", tok, "tools/call", name)); a.Error == nil || a.Error.Code != -32602 {
			t.Errorf("%s: %+v, want -32602, as an unknown name", name, a)
		}
	}
	sid := legacySession(t, g.public, severalPublic+"/g", tok)
	if got := readAnswer(t, legacyRPC(t, g.public, severalPublic+"/g", tok, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"files_read"}) {
		t.Errorf("a 2025-11-25 client's tools %v, want files_read only", got)
	}
	if n := len(g.graph.Requests()); n != 0 {
		t.Errorf("the On-Behalf-Of upstream got %d requests of an app-only caller, want none", n)
	}
}

// An app-only token gets 403 at every resource whose gate does not admit it: every app's audience
// is the proxy's app, so each resource's gate is the only boundary (ADR-0036 §7 as amended). An app
// named at g is refused at h, which names another set, and at the direct resource d, which names
// none (the tenant lists are gate.AppGate's, TestAnAppGateOfSetsAdmitsByAnySetWithinEveryTenantList); an app no gate names, and one without a role, are refused at
// g; none of them reaches an upstream.
func TestAnAppOnlyTokenIsRefusedAtEveryResourceWhoseGateDoesNotAdmitIt(t *testing.T) {
	g := newAppGateway(t)
	for _, tc := range []struct {
		name, path string
		app        fakeidp.Client
	}{
		{"ci at h", "/h", g.ci},
		{"ci at the direct resource", "/d", g.ci},
		{"bots at g", "/g", g.bot},
		{"an app without a role at g", "/g", g.plain},
		{"an app without a role at h", "/h", g.plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := g.modern(t, tc.path, g.token(t, tc.app), "tools/list", ""); w.Code != http.StatusForbidden {
				t.Fatalf("%d %s, want 403", w.Code, w.Body)
			}
		})
	}
	if n := len(g.files.Requests()) + len(g.graph.Requests()) + len(g.othr.Requests()); n != 0 {
		t.Errorf("upstreams got %d requests of refused apps, want none", n)
	}
	if got := readAnswer(t, g.modern(t, "/h", g.token(t, g.bot), "tools/list", "")).toolNames(); !slices.Equal(got, []string{"other_z"}) {
		t.Errorf("bots at h: tools %v, want other_z", got)
	}
}

// check --offline names, per resource that admits app-only callers, the upstreams they never reach:
// g's graph, which needs On-Behalf-Of; h's other serves them (ADR-0036 §7).
func TestCheckOfflineNamesTheUpstreamsAppCallersNeverReach(t *testing.T) {
	g := newAppGateway(t)
	report, err := CheckOfflineReport(g.cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"resource g: app-only callers (ci) never reach upstream graph, which needs On-Behalf-Of, which acts for a user (ADR-0036 §7)"}
	if !slices.Equal(report.AppUnreachable, want) {
		t.Errorf("app unreachable %q, want %q", report.AppUnreachable, want)
	}
}
