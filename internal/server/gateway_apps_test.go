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

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// appGateway is the proxy beside a resources file with app-only tokens on (ADR-0036 §7 as amended):
//   - gateway resource g admits caller set ci (app role Builder, from one client ID): upstream files,
//     whose rules allow ci its read tool only, and upstream graph, which needs On-Behalf-Of and
//     speaks 2025-11-25;
//   - gateway resource h admits caller sets ops (app role Operator, which no app has) and bots (app
//     role Robot), so bot passes its gate by the second set it names, over upstream other;
//   - direct resource d admits no app.
//
// The fake Entra tenant has four apps: ci (Builder), bot (Robot), plain (no role) and stranger
// (Builder, but not ci's client ID).
type appGateway struct {
	public             http.Handler
	logs               *logsink.Buffer
	cfg                *config.Config
	fake               *fakeidp.IdP
	files, graph, othr *fakeupstream.Server
	ci, bot, plain     fakeidp.Client
	stranger           fakeidp.Client // ci's app role, another client ID
}

// newAppGateway builds it; its fake Entra tenant of app callers is newAppProxy's (a second copy, for a
// resources file).
func newAppGateway(t *testing.T) *appGateway {
	t.Helper()
	g := &appGateway{logs: &logsink.Buffer{}}
	role := func(r string) map[string][]string { return map[string][]string{fixtureClientID: {r}} }
	g.ci = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}, AppRoles: role("Builder")}
	g.bot = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}, AppRoles: role("Robot")}
	g.plain = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}}
	g.stranger = fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{callerSecret}, AppRoles: role("Builder")}
	g.fake = fakeidp.New(t, fakeidp.Entra, fakeidp.WithTenantID(fixtureTenant),
		fakeidp.WithClient(fakeidp.Client{ID: fixtureClientID, Secrets: []string{fixtureSecret}, RedirectURIs: []string{severalPublic + "/callback/entra"}}),
		fakeidp.WithClient(g.ci), fakeidp.WithClient(g.bot), fakeidp.WithClient(g.plain), fakeidp.WithClient(g.stranger))
	useIdPClient(t, g.fake.HTTPClient())
	up := func(h http.HandlerFunc) *fakeupstream.Server {
		s := fakeupstream.New()
		s.Handler = h
		t.Cleanup(s.Close)
		return s
	}
	g.files = up(catalogUpstream(&atomic.Bool{}, []string{"read", "write"}, nil, nil))
	g.graph = up(legacyUpstream().ServeHTTP)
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
			"ops":  map[string]any{"app-roles": []string{"Operator"}},
		},
		"resources": []any{
			map[string]any{"name": "g", "path": "/g", "scope": "tools", "gate-app-callers": []string{"ci"}, "upstreams": []any{
				upstream("files", g.files, map[string]any{"tools": []any{map[string]any{"callers": []string{"ci"}, "allow": []string{"read"}}}}),
				upstream("graph", g.graph, map[string]any{"obo-scopes": []string{"api://graph/.default"}}),
			}},
			map[string]any{"name": "h", "path": "/h", "scope": "bots", "gate-app-callers": []string{"ops", "bots"}, "upstreams": []any{upstream("other", g.othr, nil)}},
			map[string]any{"name": "d", "path": "/d", "scope": "direct", "upstream-url": g.othr.URL + "/mcp"},
		},
	})
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	g.cfg = loadResourcesFile(t, append(authEnv(t), "BYWARD_APP_TOKENS=entra"), file)
	s, err := New(t.Context(), g.cfg, slog.New(slog.NewJSONHandler(g.logs, nil)))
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
// no request of the caller's ever reaches it, at initialize either, and the resource's instructions
// never name it (invariants 22, 26).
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
	if got, _ := result(t, g.modern(t, "/g", tok, "server/discover", ""))["instructions"].(string); !strings.HasSuffix(got, " Its upstreams: files.") {
		t.Errorf("instructions %q: want files alone, which a rule names ci's set for, and never graph", got)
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
// none; an app another gate names (bots), one without a role, and one with ci's role but another
// client ID are refused at g; none of them reaches an upstream. No row has an app outside a tenant
// list: config takes only a GUID tenant (parseTenant), an app token's tid must be that tenant (entra
// checkIssuer), and every gate-tenants list must hold it, so no configuration that starts can show
// the tenant rule refuse one here; it is gate.AppGate's
// (TestAnAppGateOfSetsAdmitsByAnySetWithinEveryTenantList).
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
		{"an app with ci's role but not its client ID at g", "/g", g.stranger},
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
// g's graph, which needs On-Behalf-Of; h's other serves them (ADR-0036 §7). doctor checks the app
// roles those gates name.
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
	// doctor checks the app roles of the sets the gates name, each once (Builder of ci, Operator of
	// ops, Robot of bots).
	_, d, _, err := entraClientAuth(g.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.AppRoles, []string{"Builder", "Operator", "Robot"}) {
		t.Errorf("doctor's app roles %v, want Builder, Operator and Robot", d.AppRoles)
	}
}

// doctor's app roles are those of the caller sets a gate names, each once however many sets and
// gates name it, and none of a set no gate names, which admits no app (ADR-0036 §7).
func TestDoctorNamesTheAppRolesOfTheSetsGatesNameOnce(t *testing.T) {
	cfg := &config.Config{AppTokens: "entra", ResourcesFile: "/etc/byward/resources.json",
		Callers:   map[string]permission.CallerSet{"a": {AppRoles: []string{"R", "S"}}, "b": {AppRoles: []string{"S", "T"}}, "spare": {AppRoles: []string{"X"}}},
		Resources: []config.Resource{{Name: "g", AppCallers: []string{"a", "b"}}, {Name: "h", AppCallers: []string{"b", "a"}}}}
	if got := appRoles(cfg); !slices.Equal(got, []string{"R", "S", "T"}) {
		t.Errorf("doctor's app roles %v, want R, S and T", got)
	}
}

// A gateway resource's own audit records name an app-only caller as its call's mcp_request_handled
// does, by the tid:oid that revoke-user takes, so an operator can join them (#1338).
func TestAGatewayResourcesRecordsNameAnAppCallerByItsUserKey(t *testing.T) {
	g := newAppGateway(t)
	g.othr.Handler = legacyUpstream().ServeHTTP // asks an elicitation during each call
	tok := g.token(t, g.bot)
	if w := g.modern(t, "/h", tok, "tools/call", "other_y"); w.Code != http.StatusOK {
		t.Fatalf("the app's call: %d %s", w.Code, w.Body)
	}
	target := severalPublic + "/h"
	sid := legacySession(t, g.public, target, tok)
	if w := legacyRPC(t, g.public, target, tok, sid+"x", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Fatalf("a tampered session: %d, want 404", w.Code)
	}
	bot, _ := g.fake.Client(g.bot.ID)
	key := fixtureTenant + ":" + bot.ServicePrincipalID
	for event, n := range map[string]int{audit.MCPRequestHandled: 3, audit.UpstreamRequestRefused: 1, audit.SessionRejected: 1} {
		records := auditRecords(t, g.logs.String(), event)
		if len(records) != n {
			t.Errorf("%d %s records, want %d: %v", len(records), event, n, records)
		}
		for _, r := range records {
			if r["user_key"] != key {
				t.Errorf("%s has user_key %v, want %s", event, r["user_key"], key)
			}
		}
	}
}
