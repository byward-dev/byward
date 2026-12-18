package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/rawanswer"
)

// checkRows are those of results that check c gave.
func checkRows(results []doctor.Result, c doctor.Check) []doctor.Result {
	var out []doctor.Result
	for _, r := range results {
		if r.Name == c.Name() {
			out = append(out, r)
		}
	}
	return out
}

// #1004, ADR-0036 §6: doctor reports each tool, prompt and resource the running proxy's gateway hid,
// read from its internal listener, as a warning with its resource and upstream, its name shown as the
// log shows it; before any list it passes, saying what it can know.
func TestDoctorReportsEachNameTheRunningGatewayHid(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	e.ups[resourceA].Handler = catalogUpstream(e.down[resourceA], []string{"x", "has space"}, []string{"x", "bad prompt"},
		[]string{"file:///x", "relative/p?key=hunter2", "//alice:hunter3@host/x"})
	run := func() doctor.Report {
		rep, err := Doctor(context.Background(), e.cfg, DoctorOptions{IdP: e.fake.HTTPClient(), Proxy: &http.Client{Transport: viaHandler{e.public}},
			Internal: &http.Client{Transport: viaHandler{e.internal}}})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rows := checkRows(run().Checks, doctor.CheckHiddenNames); len(rows) != 1 || rows[0].Status != doctor.Pass || !strings.Contains(rows[0].Message, hiddenNamesScope) {
		t.Fatalf("before any list: %+v, want one pass stating the scope", rows)
	}
	access, _ := e.tokenFor(gatewayResource)
	for _, method := range []string{"tools/list", "prompts/list", "resources/list"} {
		e.modern(access, method, "")
	}
	rep := run()
	var text strings.Builder
	rep.WriteText(&text)
	want := []string{
		`hidden names (resource g, upstream a): tool "has space" is hidden: its prefixed name is not a valid tool name`,
		`hidden names (resource g, upstream a): prompt "bad prompt" is hidden: its prefixed name is not a valid prompt name`,
		`hidden names (resource g, upstream a): resource "relative/p" is hidden: its URI is not an absolute URI`,
		`hidden names (resource g, upstream a): a resource whose URI holds @ (not shown: it may hold a password) is hidden`,
	}
	rows := checkRows(rep.Checks, doctor.CheckHiddenNames)
	if len(rows) != len(want) {
		t.Fatalf("%d hidden names results, want %d:\n%s", len(rows), len(want), text.String())
	}
	for _, r := range rows {
		if r.Status != doctor.Warn || r.Fix == "" || !strings.HasSuffix(r.Message, hiddenNamesScope) {
			t.Errorf("%+v: want a warning with a fix, stating the scope", r)
		}
	}
	for _, line := range want {
		if !strings.Contains(text.String(), line) {
			t.Errorf("no line %q in:\n%s", line, text.String())
		}
	}
	for _, s := range []string{"hunter2", "hunter3"} {
		if strings.Contains(text.String(), s) {
			t.Errorf("a hidden resource's query or password (%s) reached doctor's report", s)
		}
	}
	// The replica keeps each name as its log shows it: what the internal listener serves holds no
	// query or password either, whoever else reads it.
	served := httptest.NewRecorder()
	e.internal.ServeHTTP(served, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/doctor/hidden-names", nil))
	for _, s := range []string{"hunter2", "hunter3"} {
		if strings.Contains(served.Body.String(), s) {
			t.Errorf("a hidden resource's query or password (%s) is in what the internal listener serves: %s", s, served.Body.String())
		}
	}
	for _, s := range []string{`"name":"relative/p"`, `"name":"` + logging.Hidden + `"`} {
		if !strings.Contains(served.Body.String(), s) {
			t.Errorf("no %s in what the internal listener serves: %s", s, served.Body.String())
		}
	}
}

// Doctor's hidden names check runs only with a gateway resource, and when it cannot read the names it
// says so as a skip, naming the setting, never as a pass (#1004).
func TestDoctorSkipsTheHiddenNamesItCannotRead(t *testing.T) {
	gw := func(t *testing.T, env ...string) *config.Config {
		return loadResourcesFile(t, append(authEnv(t), env...), gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://mcp.internal:8080/mcp"}))
	}
	answer := func(status int, body string) *http.Client {
		return &http.Client{Transport: viaHandler{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status == http.StatusFound {
				w.Header().Set("Location", "/elsewhere") // followed, it would answer the document
			}
			if r.URL.Path == "/elsewhere" {
				status, body = http.StatusOK, `{"names":[],"dropped":0}`
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})}}
	}
	for name, tc := range map[string]struct {
		cfg    func(*testing.T) *config.Config
		client *http.Client
		want   string // in the skip's message; "" is no result at all
	}{
		"no gateway resource":        {func(t *testing.T) *config.Config { return loadConfig(t, "https://mcp.example.com/mcp") }, nil, ""},
		"internal listener off":      {func(t *testing.T) *config.Config { return gw(t, "BYWARD_INTERNAL_LISTEN=") }, nil, "the internal listener is off (BYWARD_INTERNAL_LISTEN)"},
		"not found":                  {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusNotFound, ""), "it answered 404, want 200"},
		"a redirect, never followed": {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusFound, ""), "it answered 302, want 200"},
		"not the document":           {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, "<html>"), "its answer is not the hidden names document"},
		"too long":                   {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, strings.Repeat(" ", maxHiddenNamesBytes+1)), "its answer is over 4194304 bytes"},
		// Anything but byward's document, from whatever answers at the address, is never a pass, and
		// its names are never printed.
		"null":             {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, "null"), "cannot read the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer is not the hidden names document"},
		"no list":          {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, `{"dropped":0}`), "cannot read the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer is not the hidden names document"},
		"a negative count": {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, `{"names":[],"dropped":-1}`), "cannot read the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer is not the hidden names document"},
		// A proxy started before its resources file changed: doctor cannot use what it read.
		"an unknown kind":     {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, `{"names":[{"kind":"weird","resource":"g","upstream":"a","name":"x"}]}`), "cannot use the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer names a kind, resource or upstream this configuration has not"},
		"an unknown resource": {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, `{"names":[{"kind":"tool","resource":"g\u001b[2J","upstream":"a","name":"x"}]}`), "cannot use the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer names a kind, resource or upstream this configuration has not"},
		"an unknown upstream": {func(t *testing.T) *config.Config { return gw(t) }, answer(http.StatusOK, `{"names":[{"kind":"tool","resource":"g","upstream":"b","name":"x"}]}`), "cannot use the hidden names at http://127.0.0.1:9090/doctor/hidden-names: its answer names a kind, resource or upstream this configuration has not"},
	} {
		t.Run(name, func(t *testing.T) {
			rows := hiddenNamesResults(context.Background(), tc.cfg(t), tc.client)
			if tc.want == "" {
				if len(rows) != 0 {
					t.Fatalf("%+v, want no hidden names result", rows)
				}
				return
			}
			// What the operator does next: start the proxy where doctor reaches it, or match its configuration.
			fix := map[bool]string{true: "run doctor with the configuration the running proxy started with", false: "start the proxy, and run doctor where it reaches"}[strings.HasPrefix(tc.want, "cannot use")]
			if strings.HasPrefix(tc.want, "the internal listener is off") {
				fix = "set BYWARD_INTERNAL_LISTEN"
			}
			if len(rows) != 1 || rows[0].Status != doctor.Skip || !strings.Contains(rows[0].Message, tc.want) || !strings.HasPrefix(rows[0].Fix, fix) {
				t.Fatalf("%+v, want one skip saying %q, with the fix %q", rows, tc.want, fix)
			}
		})
	}
}

// Without a client of its own, doctor dials the internal listener on this host through dialInternal,
// which the package's tests refuse (TestMain), so none reads a proxy on this machine (#1004).
func TestDoctorReadsTheHiddenNamesThroughItsOwnDial(t *testing.T) {
	cfg := loadNoAuthResources(t, gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://127.0.0.1:1/mcp"}))
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := `cannot read the hidden names at http://127.0.0.1:9090/doctor/hidden-names: Get "http://127.0.0.1:9090/doctor/hidden-names": the tests read no internal listener of their own: 127.0.0.1:9090`
	if rows := checkRows(rep.Checks, doctor.CheckHiddenNames); len(rows) != 1 || rows[0].Status != doctor.Skip || rows[0].Message != want {
		t.Fatalf("%+v, want one skip: %s", rows, want)
	}
}

// A header or trailer line the client refuses in the internal listener's answer is named by the
// failure, never quoted (security invariant 2): whatever answers at the address may not be byward's.
func TestDoctorNeverQuotesARefusedLineOfTheHiddenNamesAnswer(t *testing.T) {
	for name, answer := range map[string]string{
		// As internal/logging/url_test.go's "a header line without a colon".
		"a header line":  "HTTP/1.1 200 OK\r\nSet-Cookie sid=SECRET\r\nContent-Length: 0\r\n\r\n",
		"a trailer line": rawanswer.RefusedTrailer,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(rawanswer.Handler(answer))
			t.Cleanup(srv.Close)
			cfg := loadResourcesFile(t, append(authEnv(t), "BYWARD_INTERNAL_LISTEN="+srv.Listener.Addr().String()),
				gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://mcp.internal:8080/mcp"}))
			rows := hiddenNamesResults(context.Background(), cfg, srv.Client())
			if len(rows) != 1 || rows[0].Status != doctor.Skip || !strings.Contains(rows[0].Message, "a malformed header or trailer line") ||
				strings.Contains(rows[0].Message+rows[0].Fix, "SECRET") {
				t.Fatalf("%+v, want one skip naming the refused line without quoting it", rows)
			}
		})
	}
}

// Doctor shows a name from the internal listener as the log would, quoted, whatever the answer holds:
// cut to 256 bytes, a resource's URI before its query or not at all with an @, a control character
// escaped; names past the replica's bound are counted (#1004).
func TestDoctorShowsAHiddenNameAsTheLogDoes(t *testing.T) {
	cfg := loadResourcesFile(t, authEnv(t), gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://mcp.internal:8080/mcp"}))
	doc, _ := json.Marshal(hiddenNamesDoc{Dropped: 3, Names: []hiddenName{
		{Kind: "tool", Resource: "g", Upstream: "a", Name: strings.Repeat("x", 300)},
		{Kind: "prompt", Resource: "g", Upstream: "a", Name: "a\x1b[2Jb"},
		{Kind: "resource", Resource: "g", Upstream: "a", Name: "relative/p?key=hunter2"},
		{Kind: "resource", Resource: "g", Upstream: "a", Name: "//alice:hunter3@host/x"},
		{Kind: "tool", Resource: "g", Upstream: "a", Name: "mail@team?v=2;x"}, // a tool or prompt name is no URI: shown whole
		{Kind: "prompt", Resource: "g", Upstream: "a", Name: "p@q#r"},
	}})
	var asked atomic.Value
	client := &http.Client{Transport: viaHandler{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store("http://" + r.Host + r.URL.Path)
		_, _ = w.Write(doc)
	})}}
	rows := hiddenNamesResults(context.Background(), cfg, client)
	if got := asked.Load(); got != "http://127.0.0.1:9090/doctor/hidden-names" {
		t.Errorf("asked %v, want the internal listener's hidden names", got)
	}
	want := []string{
		`tool "` + strings.Repeat("x", 256) + `" is hidden`,
		`prompt "a\x1b[2Jb" is hidden`,
		`resource "relative/p" is hidden`,
		"a resource whose URI holds @ (not shown: it may hold a password) is hidden",
		`tool "mail@team?v=2;x" is hidden`,
		`prompt "p@q#r" is hidden`,
		"3 more are hidden, past the 1000 names a replica keeps for doctor",
	}
	if len(rows) != len(want) {
		t.Fatalf("%d results %+v, want %d", len(rows), rows, len(want))
	}
	for i, r := range rows {
		if r.Status != doctor.Warn || !strings.HasPrefix(r.Message, want[i]) {
			t.Errorf("result %d: %v %q, want a warning starting %q", i, r.Status, r.Message, want[i])
		}
		if i < 6 && (r.Resource != "g" || r.Upstream != "a") {
			t.Errorf("result %d names resource %q, upstream %q, want g and a", i, r.Resource, r.Upstream)
		}
	}
}

// A replica keeps each hidden name until maxHiddenNames, then only counts them; it serves them as one
// JSON document, an empty list when it keeps none (#1004).
func TestTheHiddenNamesAReplicaKeepsAreBounded(t *testing.T) {
	serve := func(h *hiddenNames) hiddenNamesDoc {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/doctor/hidden-names", nil))
		var doc hiddenNamesDoc
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%v: %s (%s)", err, w.Body, w.Header().Get("Content-Type"))
		}
		return doc
	}
	var none *hiddenNames
	none.add(hiddenName{Kind: "tool", Name: "x"})
	if doc := serve(none); doc.Names == nil || len(doc.Names) != 0 || doc.Dropped != 0 {
		t.Errorf("a nil store serves %+v, want an empty list", doc)
	}
	h := &hiddenNames{}
	for range maxHiddenNames + 2 {
		h.add(hiddenName{Kind: "tool", Resource: "g", Upstream: "a", Name: "x y"})
	}
	if doc := serve(h); len(doc.Names) != maxHiddenNames || doc.Dropped != 2 || doc.Names[0] != (hiddenName{Kind: "tool", Resource: "g", Upstream: "a", Name: "x y"}) {
		t.Errorf("%d names, %d dropped, first %+v; want %d kept and 2 dropped", len(doc.Names), doc.Dropped, doc.Names[0], maxHiddenNames)
	}
}

// Doctor dials the internal listener where the proxy listens, an unspecified host as the loopback
// address of its family (#1004).
func TestDoctorDialsTheInternalListenerOnThisHost(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1:9090":  "127.0.0.1:9090",
		":9090":           "127.0.0.1:9090",
		"0.0.0.0:9090":    "127.0.0.1:9090",
		"[::]:9090":       "[::1]:9090",
		"[::1]:9090":      "[::1]:9090",
		"10.0.0.5:9090":   "10.0.0.5:9090",
		"localhost:9090":  "localhost:9090",
		"metrics.lan:900": "metrics.lan:900",
	} {
		if got := localAddr(listen); got != want {
			t.Errorf("localAddr(%q) = %q, want %q", listen, got, want)
		}
	}
}

// Without authentication doctor reports the hidden names too: a gateway resource hides names whether
// or not callers sign in (#1004).
func TestTheNoAuthDoctorReportsTheHiddenNames(t *testing.T) {
	cfg := loadNoAuthResources(t, gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://127.0.0.1:1/mcp"}))
	doc, _ := json.Marshal(hiddenNamesDoc{Names: []hiddenName{{Kind: "tool", Resource: "g", Upstream: "a", Name: "has space"}}})
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{Internal: &http.Client{Transport: viaHandler{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(doc)
	})}}})
	if err != nil {
		t.Fatal(err)
	}
	if rows := checkRows(rep.Checks, doctor.CheckHiddenNames); len(rows) != 1 || rows[0].Status != doctor.Warn || !strings.HasPrefix(rows[0].Message, `tool "has space" is hidden`) {
		t.Fatalf("%+v, want one warning for the hidden tool", rows)
	}
}
