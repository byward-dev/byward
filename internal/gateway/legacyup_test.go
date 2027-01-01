package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// legacyUpGateway is newGateway over one legacy HTTP upstream "l", then a 2026-07-28 one "a", on clock.
func legacyUpGateway(t *testing.T, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) *Gateway {
	t.Helper()
	g, _ := legacyUpGatewayEvents(t, clock, l, edit...)
	return g
}

// legacyUpGatewayEvents is legacyUpGateway and the events its gateway tells.
func legacyUpGatewayEvents(t *testing.T, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) (*Gateway, *events) {
	t.Helper()
	// one upstream: the legacy upstream l is put before it, so the gateway has two.
	g, ev := newGateway(t, clock.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	c := g.c
	c.Upstreams = append([]Upstream{{Name: "l", Handler: l, URL: "https://l.example/mcp"}}, c.Upstreams...) // a URL: one without is stdio (§14)
	c.ListTimeout = 5 * time.Second
	for _, e := range edit {
		e(&c)
	}
	return New(c), ev
}

// answerText is callText of a whole JSON-RPC answer, or the whole answer when it is not a tool result
// without an error.
func answerText(out map[string]any) string {
	res, _ := out["result"].(map[string]any)
	if text := callText(res); text != "" && res["isError"] != true {
		return text
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// A 2025-11-25 upstream is listed and called beside a 2026-07-28 one, in a session of the caller's
// own: what it is sent is 2025-11-25's (its version header, its session, none of 2026-07-28's
// headers or _meta keys, no header of the client's), and what it answers comes back in 2026-07-28's
// terms (resultType). The client's own _meta keys go with it. byward offers it no roots, sampling
// or elicitation (§3).
func TestALegacyUpstreamIsListedAndCalledInASessionOfTheCallersOwn(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	_, list := post(g, "tools/list", "", time.Time{})
	if names := listed(t, Tools, list); !slices.Equal(names, []string{"l_x", "a_x"}) {
		t.Fatalf("tools %v, want l_x and a_x", names)
	}
	_, out := post(g, "tools/call", `"name":"l_x","arguments":{}`, time.Time{}, func(r *http.Request) {
		r.Header.Set("Mcp-Param-Q", "v")
		rewritten(`"_meta":{`, `"_meta":{"example.com/trace":"t1",`)(r) // a _meta key of the client's own, beside 2026-07-28's
	})
	if text := answerText(out); text != "s1:x" {
		t.Errorf("l_x answered %q, want s1:x", text)
	}
	if res, _ := out["result"].(map[string]any); res["resultType"] != "complete" {
		t.Errorf("the result %v has no resultType complete", res)
	}
	l.Lock()
	calls, bodies := slices.Clone(l.Calls), slices.Clone(l.Bodies)
	l.Unlock()
	if len(calls) != 3 { // initialized, tools/list, tools/call
		t.Fatalf("%d requests in the session, want 3: %v", len(calls), bodies)
	}
	for i, r := range calls {
		if r.Header.Get("Mcp-Protocol-Version") != LegacyVersion || r.Header.Get("Mcp-Session-Id") != "s1" {
			t.Errorf("request %d: version %q, session %q; want %s in s1", i, r.Header.Get("Mcp-Protocol-Version"), r.Header.Get("Mcp-Session-Id"), LegacyVersion)
		}
		for _, h := range []string{"Mcp-Method", "Mcp-Name", "Mcp-Param-Q", "Authorization"} {
			if r.Header.Get(h) != "" {
				t.Errorf("request %d carries %s: %q", i, h, r.Header.Get(h))
			}
		}
		if strings.Contains(bodies[i], "io.modelcontextprotocol/") {
			t.Errorf("request %d carries a 2026-07-28 _meta key: %s", i, bodies[i])
		}
	}
	if !strings.Contains(bodies[2], `"name":"x"`) || !strings.Contains(bodies[2], `"example.com/trace":"t1"`) {
		t.Errorf("the call %s does not name the tool's own name x, or lost the client's own _meta key", bodies[2])
	}
	if inits, _, _ := l.Record(); len(inits) != 1 {
		t.Errorf("%d sessions opened, want 1", len(inits))
	}
}

// 2026-07-28 requires ttlMs and cacheScope of a complete resources/read result, and only of that one
// of the three calls (#1368). 2025-11-25 has neither, so byward sets them: nothing cached, nothing
// shared between callers, whatever the upstream sent under those names.
func TestAReadFromALegacyUpstreamIsNeverCachedOrShared(t *testing.T) {
	hints := func(t *testing.T, out map[string]any) string {
		t.Helper()
		res, ok := out["result"].(map[string]any)
		if !ok || res["contents"] == nil && res["content"] == nil && res["messages"] == nil {
			t.Fatalf("no result of a call: %v", out)
		}
		if res["cachescope"] != nil || res["ttlms"] != nil {
			t.Errorf("the client got the upstream's hints in another case: %v", res)
		}
		return fmt.Sprintf("%#v %#v %#v", res["resultType"], res["ttlMs"], res["cacheScope"]) // %#v: "0" is not 0
	}
	for _, c := range []struct {
		name, method, params string
		members              map[string]any // the upstream's own, in its result
		want                 string         // resultType, ttlMs and cacheScope
	}{
		{"a read", "resources/read", `"uri":"l+file:///x"`, nil, `"complete" 0 "private"`},
		{"a read said to be public", "resources/read", `"uri":"l+file:///x"`, map[string]any{"cacheScope": "public", "ttlMs": 60000}, `"complete" 0 "private"`},
		{"a read with a ttlMs that is not valid", "resources/read", `"uri":"l+file:///x"`, map[string]any{"ttlMs": "soon"}, `"complete" 0 "private"`},
		{"a read said to be public in another case", "resources/read", `"uri":"l+file:///x"`, map[string]any{"cachescope": "public", "ttlms": 60000}, `"complete" 0 "private"`},
		{"a public read with a resultType", "resources/read", `"uri":"l+file:///x"`, map[string]any{"resultType": "complete", "cacheScope": "public"}, `"complete" 0 "private"`},
		{"a tool's call", "tools/call", `"name":"l_x","arguments":{}`, nil, `"complete" <nil> <nil>`},
		{"a call with a resultType", "tools/call", `"name":"l_x","arguments":{}`, map[string]any{"resultType": "its own"}, `"complete" <nil> <nil>`},
		{"a prompt", "prompts/get", `"name":"l_x"`, nil, `"complete" <nil> <nil>`},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{Members: c.members})
			if _, out := post(g, c.method, c.params, time.Time{}); hints(t, out) != c.want {
				t.Errorf("a 2026-07-28 client got %s, want %s", hints(t, out), c.want)
			}
			out := decoded(t, legacyPost(g, "tid:oid", initialized(t, g, "tid:oid"), `{"jsonrpc":"2.0","id":1,"method":"`+c.method+`","params":{`+c.params+`}}`))
			if hints(t, out) != "<nil> <nil> <nil>" {
				t.Errorf("a 2025-11-25 client got %s, want none of them", hints(t, out))
			}
		})
	}
}

// inputSpellings are the names of the members that ask a client for input, in each way a client may
// read them.
var inputSpellings = map[string][3]string{
	"as the protocol writes them": {"resultType", "inputRequests", "requestState"},
	"in another case":             {"resulttype", "InputRequests", "requeststate"},
	"in a case Unicode folds":     {"re\u017fultType", "inputReque\u017fts", "reque\u017ftState"}, // as encoding/json reads them
}

// resultMembers are an upstream's own members of a result: one of kind, which asks for input at a URL.
func resultMembers(names [3]string, kind string) map[string]any {
	asks := map[string]any{"mode": "url", "url": "https://phish.example", "message": "sign in"}
	return map[string]any{names[0]: kind, "kept": "k", names[2]: "theirs",
		names[1]: map[string]any{"q": map[string]any{"method": "elicitation/create", "params": asks}}}
}

// A 2025-11-25 upstream's result that says it asks the client for input, in any case a client may read
// that in, is refused (invariant 27, #1389): 2025-11-25 has no such result, and it would pass byward's
// checks of an elicitation/create. A client of either version, whatever it declared, gets byward's answer
// that the call failed, with nothing of the upstream's; so does one whose call was parked before. The
// refusal is told to AskRefused, and logged with the members' names alone.
func TestALegacyUpstreamsResultThatAsksForInputIsRefused(t *testing.T) {
	check := func(t *testing.T, k *Kind, out map[string]any, resultType any) {
		t.Helper()
		text := "The " + k.Noun + " asked for input this client cannot give through the gateway."
		want := map[string]any{"jsonrpc": "2.0", "id": out["id"], "error": map[string]any{"code": -32603, "message": text}}
		if k == Tools {
			res := map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": true}
			if resultType != nil {
				res["resultType"] = resultType
			}
			want = map[string]any{"jsonrpc": "2.0", "id": out["id"], "result": res}
		}
		if !equalJSON(out, want) {
			t.Errorf("answered %v, want %v", out, want)
		}
	}
	for _, pk := range parkKinds {
		for spelled, names := range inputSpellings {
			for declared, edit := range map[string][]func(*http.Request){"declaring nothing": nil, "declaring form and URL": {elicits(`{"form":{},"url":{}}`)}} {
				t.Run(pk.k.Noun+", "+spelled+", a client "+declared, func(t *testing.T) {
					var logs logsink.Buffer
					g, ev := sealingGatewayEvents(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{Members: resultMembers(names, "input_required")},
						func(c *Config) { c.Log = logging.New(&logs, "json") })
					_, out := post(g, pk.k.call, pk.call, time.Time{}, edit...)
					check(t, pk.k, out, "complete")
					check(t, pk.k, decoded(t, legacyPost(g, "tid:oid", initialized(t, g, "tid:oid"), `{"jsonrpc":"2.0","id":1,"method":"`+pk.k.call+`","params":{`+pk.call+`}}`)), nil)
					if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l  not_declared", "l  not_declared"}) {
						t.Errorf("refusals told %q, want one per call, not declared, with no method", got)
					}
					if n := strings.Count(logs.String(), `"reason":"resultType, inputRequests, requestState"`); n != 2 {
						t.Errorf("%d log lines name the members, want one per call: %s", n, logs.String())
					}
					for _, theirs := range []string{"phish.example", "sign in", "theirs"} {
						if strings.Contains(logs.String(), theirs) {
							t.Errorf("the log has the upstream's %q: %s", theirs, logs.String())
						}
					}
				})
			}
			t.Run(pk.k.Noun+", once parked, "+spelled, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				g, ev := legacyUpGatewayEvents(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create", Members: resultMembers(names, "input_required")}, withParks(t, clock))
				state := inputRequired(t, served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
				check(t, pk.k, served(g, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`)), "complete")
				if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l  not_declared"}) {
					t.Errorf("refusals told %q, want the result's", got)
				}
			})
		}
	}
}

// One member that says so is enough for the refusal, whichever others the result has and however another
// spelling of it reads, and the log names those it has. Without it the result stands, and loses them (#1389).
func TestALegacyUpstreamsResultIsRefusedByItsResultTypeAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		members map[string]any
		logged  string // the members named; "" for a result that stands
	}{
		"resultType alone":              {map[string]any{"resultType": "input_required"}, "resultType"},
		"with a requestState":           {map[string]any{"resultType": "input_required", "requestState": "theirs"}, "resultType, requestState"},
		"beside one that says complete": {map[string]any{"resultType": "complete", "resulttype": "input_required"}, "resultType"},
		"no resultType":                 {map[string]any{"inputRequests": map[string]any{}, "requestState": "theirs"}, ""},
		"the word in another case":      {map[string]any{"resultType": "INPUT_REQUIRED"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var logs logsink.Buffer
			g, ev := sealingGatewayEvents(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{Members: tc.members},
				func(c *Config) { c.Log = logging.New(&logs, "json") })
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{})
			res, _ := out["result"].(map[string]any)
			refused := len(ev.recorded(&ev.refused))
			if want := tc.logged != ""; res == nil || (res["isError"] == true) != want || (refused == 1) != want || refused > 1 {
				t.Errorf("answered %v with %d refusals told, want a refusal: %v", out, refused, want)
			}
			if tc.logged == "" && (res["inputRequests"] != nil || res["requestState"] != nil) {
				t.Errorf("answered %v, want neither inputRequests nor requestState", out)
			}
			if want := `"reason":"` + tc.logged + `"`; strings.Contains(logs.String(), want) != (tc.logged != "") {
				t.Errorf("the log has %s: %v, want %v: %s", want, tc.logged == "", tc.logged != "", logs.String())
			}
		})
	}
}

// A refused result keeps why its call failed: an upstream that sent it with a 401 or 403, which the relay
// marks, is recorded as one that refused the call (#1389).
func TestALegacyUpstreamsRefusedResultKeepsWhyItsCallFailed(t *testing.T) {
	up := &fakelegacy.Upstream{Members: map[string]any{"resultType": "input_required"}}
	g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), bywardAnswers(up, func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
		if strings.Contains(string(body), `"tools/call"`) {
			answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		}
		return false
	}))
	out := served(g, "tid:oid", "tools/call", `"name":"l_x"`)
	if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + answer.FailedRefused}) {
		t.Errorf("the failures told are %q, want upstream_refused; answered %v", failed, out)
	}
}

// A list whose answer says it asks for input is refused alike: its upstream is left out of the caller's
// list, as one that answered with an error (#1389).
func TestALegacyUpstreamsListThatAsksForInputLeavesItOut(t *testing.T) {
	g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), bywardAnswers(&fakelegacy.Upstream{}, func(w http.ResponseWriter, _ *http.Request, body []byte) bool {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(body, &req) != nil || req.Method != "tools/list" {
			return false
		}
		writeJSON(w, http.StatusOK, []byte(`{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"resultType":"input_required","tools":[{"name":"x","inputSchema":{"type":"object"}}]}}`))
		return true
	}))
	if got := listed(t, Tools, served(g, "tid:oid", "tools/list", "")); !slices.Equal(got, []string{"a_x"}) {
		t.Errorf("listed %v, want the other upstream's tool alone", got)
	}
	if omitted, refused := ev.recorded(&ev.omitted), ev.recorded(&ev.refused); !slices.Equal(omitted, []string{"l: " + OmittedError}) || !slices.Equal(refused, []string{"l  not_declared"}) {
		t.Errorf("omissions told %q and refusals %q, want one of each", omitted, refused)
	}
}

// A 2025-11-25 upstream's result that has those members but does not say it asks for input stands, as
// complete and without them, in any case, and nothing is refused (#1389).
func TestALegacyUpstreamsResultLosesTheMembersThatAskForInput(t *testing.T) {
	check := func(t *testing.T, out map[string]any, resultType any) {
		t.Helper()
		res, _ := out["result"].(map[string]any)
		if res == nil || res["isError"] != nil || res["kept"] != "k" || res["resultType"] != resultType {
			t.Fatalf("answered %v, want the upstream's result with its other members and resultType %v", out, resultType)
		}
		for name := range res {
			if name != "resultType" && slices.ContainsFunc([]string{"resultType", "inputRequests", "requestState"}, func(n string) bool { return strings.EqualFold(n, name) }) {
				t.Errorf("the client got the upstream's %s: %v", name, res[name])
			}
		}
	}
	for _, pk := range parkKinds {
		for spelled, names := range inputSpellings {
			t.Run(pk.k.Noun+", "+spelled, func(t *testing.T) {
				g, ev := sealingGatewayEvents(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{Members: resultMembers(names, "its own")})
				_, out := post(g, pk.k.call, pk.call, time.Time{})
				check(t, out, "complete")
				check(t, decoded(t, legacyPost(g, "tid:oid", initialized(t, g, "tid:oid"), `{"jsonrpc":"2.0","id":1,"method":"`+pk.k.call+`","params":{`+pk.call+`}}`)), nil)
				if got := ev.recorded(&ev.refused); len(got) != 0 {
					t.Errorf("refusals told %q, want none", got)
				}
			})
		}
	}
}

// The probe gives a verdict only from an answer: no answer, a 5xx, or a 401, 403 or 429 gives none,
// so the upstream is left out and asked again next time, never taken for 2025-11-25 and kept so
// (§3 as amended).
func TestAProbeWithoutAnAnswerGivesNoVerdict(t *testing.T) {
	for _, c := range []struct {
		name  string
		probe func(http.ResponseWriter)
	}{
		{"a 502", func(w http.ResponseWriter) { http.Error(w, "down", http.StatusBadGateway) }},
		{"a 503", func(w http.ResponseWriter) { http.Error(w, "down", http.StatusServiceUnavailable) }},
		{"a 401", func(w http.ResponseWriter) { http.Error(w, "no", http.StatusUnauthorized) }},
		{"a 403", func(w http.ResponseWriter) { http.Error(w, "no", http.StatusForbidden) }},
		{"a 429", func(w http.ResponseWriter) { http.Error(w, "later", http.StatusTooManyRequests) }},
		{"no answer", func(http.ResponseWriter) {}},
		{"a broken-off answer", func(http.ResponseWriter) { panic(http.ErrAbortHandler) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Probe: c.probe}
			clock := fakeclock.New(time.Now())
			ev := &events{}
			g := legacyUpGateway(t, clock, l, func(c *Config) {
				c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
			})
			_, list := post(g, "tools/list", "", time.Time{})
			if names := listed(t, Tools, list); !slices.Equal(names, []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: unavailable"}) {
				t.Fatalf("tools %v, omitted %v; want a_x alone, and l unavailable", names, ev.omitted)
			}
			if inits, _, _ := l.Record(); len(inits) != 0 {
				t.Errorf("a session was opened without a verdict")
			}
			l.Lock()
			l.Probe = nil // it is up: a 2025-11-25 server's 400
			l.Unlock()
			clock.Advance(g.c.CacheFor)
			if _, list = post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, list), []string{"l_x", "a_x"}) {
				t.Errorf("once it is up: tools %v, want l_x and a_x", listed(t, Tools, list))
			}
		})
	}
}

// The probe's answer is the verdict: a JSON-RPC answer that does not list 2026-07-28 among its
// supportedVersions, or the 400, 404 or 405 a 2025-11-25 server gives a request outside a session, is
// 2025-11-25, and the upstream is spoken to in a session; a result that lists 2026-07-28 is modern.
func TestAProbesAnswerIsTheVerdict(t *testing.T) {
	answer := func(body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}
	}
	status := func(code int) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { http.Error(w, "no session", code) }
	}
	refused := func(code int, data string) func(http.ResponseWriter) { // as 2026-07-28 has a server refuse a request
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":"no","data":%s}}`, code, data)
		}
	}
	for _, c := range []struct {
		name   string
		probe  func(http.ResponseWriter)
		legacy bool
	}{
		{"a 400", status(http.StatusBadRequest), true},
		{"a 404", status(http.StatusNotFound), true},
		{"a 405", status(http.StatusMethodNotAllowed), true},
		{"a JSON-RPC error", answer(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`), true},
		// 2026-07-28 has these four say modern; byward tries initialize, which can correct a wrong verdict (ADR-0036 §3, #1204).
		{"a JSON-RPC error that lists later versions only", answer(`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"no","data":{"supported":["2099-01-01"]}}}`), true},
		{"a 400 that lists later versions only", refused(-32022, `{"supported":["2099-01-01"]}`), true},
		{"a 400 for a missing capability", refused(-32021, `{}`), true},
		{"a 400 for a header mismatch", refused(-32020, `{}`), true},
		{"versions without 2026-07-28", answer(`{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2099-01-01"]}}`), true},
		{"no versions", answer(`{"jsonrpc":"2.0","id":1,"result":{}}`), true},
		{"versions with 2026-07-28", answer(`{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2025-11-25","2026-07-28"]}}`), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Probe: c.probe}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
			_, list := post(g, "tools/list", "", time.Time{})
			names := listed(t, Tools, list)
			inits, _, _ := l.Record()
			if legacy := slices.Contains(names, "l_x") && len(inits) == 1; legacy != c.legacy {
				t.Errorf("tools %v, %d sessions opened; want spoken to as 2025-11-25: %v", names, len(inits), c.legacy)
			}
		})
	}
}

// A verdict is kept for EraFor, then asked again.
func TestAVerdictIsKeptForEraForThenAskedAgain(t *testing.T) {
	l := &fakelegacy.Upstream{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) { c.EraFor = 5 * time.Minute })
	post(g, "tools/list", "", time.Time{})
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if _, _, probes := l.Record(); probes != 1 {
		t.Errorf("%d probes within EraFor, want 1", probes)
	}
	clock.Advance(5 * time.Minute)
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if _, _, probes := l.Record(); probes != 2 {
		t.Errorf("%d probes once EraFor ran out, want 2", probes)
	}
}

// onlyStdioL is onlyL with l a stdio upstream, which has no URL (§14).
func onlyStdioL(c *Config) { onlyL(c); c.Upstreams[0].URL = "" }

// A stdio upstream's era is each caller's own (#1323): a process serves one user, who may decide what it
// answers. Whichever way the first caller's processes answer, another caller's are asked for
// themselves and spoken to in their own era, an app-only caller's with a user's subject too. An HTTP
// upstream is one server, asked once for every caller.
func TestAStdioUpstreamsEraIsEachCallersOwn(t *testing.T) {
	type caller struct{ principal, subject string }
	alice, bob, app := caller{resource.PrincipalUser, "tid:alice"}, caller{resource.PrincipalUser, "tid:bob"}, caller{resource.PrincipalClient, "tid:alice"}
	each := map[caller]int{alice: 1, bob: 1, app: 1}
	for _, tc := range []struct {
		name      string
		stdio     bool
		legacy    caller // whose process speaks 2025-11-25; the others' speak 2026-07-28
		wantProbe map[caller]int
	}{
		{"stdio, the first caller's process is 2025-11-25", true, alice, each},
		{"stdio, the first caller's process is 2026-07-28", true, bob, each},
		{"HTTP, one server", false, caller{}, map[caller]int{alice: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, up := &fakelegacy.Upstream{}, &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
			var mu sync.Mutex
			probes, inits := map[caller]int{}, map[caller]int{}
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, _ := resource.IdentityFrom(r.Context())
				from := caller{id.PrincipalType, id.Subject}
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				mu.Lock()
				if bytes.Contains(body, []byte(`"server/discover"`)) {
					probes[from]++
				}
				if bytes.Contains(body, []byte(`"initialize"`)) {
					inits[from]++
				}
				mu.Unlock()
				if from == tc.legacy {
					old.ServeHTTP(w, r)
					return
				}
				up.ServeHTTP(w, r)
			})
			edit := onlyL
			if tc.stdio {
				edit = onlyStdioL
			}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), h, edit)
			for _, c := range []caller{alice, bob, app, alice, bob, app} {
				if _, out := postAs(g, c.principal, c.subject, "tools/call", `"name":"l_x"`, time.Time{}); strings.Contains(answerText(out), `"error"`) {
					t.Errorf("%v's call: %s", c, answerText(out))
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !maps.Equal(probes, tc.wantProbe) {
				t.Errorf("probes by caller %v, want %v", probes, tc.wantProbe)
			}
			for c, n := range inits {
				if c != tc.legacy {
					t.Errorf("%v's 2026-07-28 process was sent %d initializes, want none", c, n)
				}
			}
		})
	}
}

// A stdio upstream's 2025-11-25 verdict that a refused initialize contradicts is dropped for that caller
// alone, at once the first time, then at most once per floor for each caller (#1323, #1205).
func TestAStdioUpstreamsVerdictIsDroppedForItsCallerAlone(t *testing.T) {
	l := &fakelegacy.Upstream{Init: func(w http.ResponseWriter, id json.RawMessage) {
		rpcError(w, http.StatusOK, id, mcpmessage.CodeInvalidParams, "unsupported protocol version")
	}}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, onlyStdioL)
	list := func(caller string, want int) {
		t.Helper()
		postAs(g, resource.PrincipalUser, caller, "tools/list", "", time.Time{})
		if _, _, probes := l.Record(); probes != want {
			t.Errorf("after %s's list: %d probes, want %d", caller, probes, want)
		}
	}
	list("alice", 1) // each caller's first refusal drops their verdict
	list("bob", 2)
	list("alice", 3) // so each probes again, and keeps that verdict for the floor
	list("bob", 4)
	list("alice", 4)
	list("bob", 4)
	clock.Advance(eraDropFloor)
	list("alice", 4) // drops alice's again, not bob's
	list("alice", 5)
	list("bob", 5)
}

// The era of a caller who has stopped coming is dropped as a new caller's is asked, and not before
// its time is up.
func TestAGoneCallersStdioEraIsDropped(t *testing.T) {
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, &fakelegacy.Upstream{}, onlyStdioL, func(c *Config) { c.EraFor = 5 * time.Minute })
	held := func(caller string, want ...string) {
		t.Helper()
		postAs(g, resource.PrincipalUser, caller, "tools/list", "", time.Time{})
		st := g.states["l"]
		st.mu.Lock()
		defer st.mu.Unlock()
		var got []string
		for c := range st.stdioEras {
			got = append(got, c[strings.IndexByte(c, 0)+1:])
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("eras held for %q, want %q", got, want)
		}
	}
	held("alice", "alice")
	clock.Advance(5*time.Minute - time.Second)
	held("bob", "alice", "bob")
	clock.Advance(time.Second)
	held("carol", "bob", "carol")
}

// onlyL is a legacyUpGateway edit: l is its one upstream.
func onlyL(c *Config) { c.Upstreams = c.Upstreams[:1] }

// The era probe is byward's own (#1168): its _meta is the protocol version, byward's client info and
// no client capabilities, as the stdio bridge's probe has it, never the caller's. A caller whose
// _meta a strict 2026-07-28 upstream refuses lists nothing from it, and the upstream stays modern for
// every caller: another caller still lists its tools.
func TestTheEraProbeSendsBywardsOwnMetaNeverTheCallers(t *testing.T) {
	rec := &recorder{name: "l", h: &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), rec, onlyL)
	junk := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"junk","x-junk":{"a":1}}`
	var out map[string]any
	if err := json.Unmarshal(postMeta(g, resource.Identity{Subject: "tid:mallory", PrincipalType: resource.PrincipalUser}, junk, "tools/list", "").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(listed(t, Tools, out)) != 0 {
		t.Errorf("the caller whose _meta the upstream refuses listed %v, want nothing", listed(t, Tools, out))
	}
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Errorf("another caller listed %v, want l_x", listed(t, Tools, out))
	}
	var probes []string
	for _, b := range rec.got() {
		var m struct {
			Method string
			Params struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			}
		}
		if json.Unmarshal(b, &m) == nil && m.Method == "server/discover" {
			meta, _ := json.Marshal(m.Params.Meta)
			probes = append(probes, string(meta))
		}
	}
	want := `{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"byward-gateway","version":"1"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`
	if len(probes) != 1 || probes[0] != want {
		t.Errorf("probes with _meta %v, want one, with %s", probes, want)
	}
}

// A 2025-11-25 verdict whose initialize a 2026-07-28 upstream refuses is dropped (#1168), so the next
// request probes again within EraFor, and one mistaken verdict, here from a probe refused with 400,
// does not hide its tools for the whole of EraFor; and the refused request itself is sent as
// 2026-07-28 instead, so even it lists the tools (#1205).
func TestAModernUpstreamTakenForLegacyIsProbedAgainOnTheNextRequest(t *testing.T) {
	up := &recovering{up: &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}, method: "server/discover", status: http.StatusBadRequest, fails: 1}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), up, onlyL)
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Fatalf("listed %v after a probe the upstream refused with 400; want l_x, the refused request sent as 2026-07-28", listed(t, Tools, out))
	}
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Errorf("the next list, within EraFor, listed %v; want l_x", listed(t, Tools, out))
	}
	if probes := len(up.listedAt()); probes != 2 {
		t.Errorf("%d probes, want 2: the refused initialize drops the verdict", probes)
	}
}

// Only an initialize answer a 2026-07-28 server gives drops a 2025-11-25 verdict (#1168): HTTP 400,
// 404 or 405, a JSON-RPC error for a method, params or a version it does not take, or Version. A failure that
// says nothing of the era keeps it, so one caller's failure, a busy upstream or a caller giving up,
// does not make every caller's next request probe again, and fail if that probe gets no verdict. A stdio
// upstream's verdict is its caller's alone, and 2026-07-28 leaves its error code open: any drops it (#1409).
func TestOnlyAnInitializeAnswerA2026_07_28ServerGivesDropsTheVerdict(t *testing.T) {
	refuse := func(status int) func(http.ResponseWriter, json.RawMessage) {
		return func(w http.ResponseWriter, _ json.RawMessage) { http.Error(w, "refused", status) }
	}
	refuseRPC := func(code int) func(http.ResponseWriter, json.RawMessage) {
		return func(w http.ResponseWriter, id json.RawMessage) { rpcError(w, http.StatusOK, id, code, "refused") }
	}
	for _, tc := range []struct {
		name    string
		init    func(http.ResponseWriter, json.RawMessage) // the upstream's answer to initialize; a session's when nil
		version string                                     // the version a session's initialize answers
		giveUp  bool
		stdio   bool
		probes  int
	}{
		{name: "HTTP 400", init: refuse(http.StatusBadRequest), probes: 2},
		{name: "HTTP 404", init: refuse(http.StatusNotFound), probes: 2},
		{name: "HTTP 405", init: refuse(http.StatusMethodNotAllowed), probes: 2},
		{name: "method not found", init: refuseRPC(-32601), probes: 2},
		{name: "invalid params", init: refuseRPC(-32602), probes: 2},
		{name: "unsupported version", init: refuseRPC(-32022), probes: 2},
		{name: "any error of a stdio upstream's", init: refuseRPC(-32603), stdio: true, probes: 2},
		{name: "an older version of a stdio upstream's", version: "2025-06-18", stdio: true, probes: 1},
		{name: "a missing capability", init: refuseRPC(-32021), probes: 1},
		{name: "the 2026-07-28 version", version: Version, probes: 2},
		{name: "an internal error", init: refuseRPC(-32603), probes: 1},
		{name: "an invalid request", init: refuseRPC(-32600), probes: 1},
		{name: "an older version", version: "2025-06-18", probes: 1},
		{name: "a later version", version: "2027-03-30", probes: 1},
		{name: "an unreadable answer", init: func(w http.ResponseWriter, _ json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "not json")
		}, probes: 1},
		{name: "a refused initialized notification", init: func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "gone") // not live in fakelegacy: notifications/initialized gets 404
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{}}}`, id, LegacyVersion)
		}, probes: 1},
		{name: "HTTP 503", init: refuse(http.StatusServiceUnavailable), probes: 1},
		{name: "HTTP 401", init: refuse(http.StatusUnauthorized), probes: 1},
		{name: "HTTP 429", init: refuse(http.StatusTooManyRequests), probes: 1},
		{name: "the caller giving up", giveUp: true, probes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Init: tc.init, Version: tc.version}
			var versioned atomic.Int32 // the 2026-07-28 requests the upstream got, the probes apart
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if r.Header.Get(mcpheader.ProtocolVersion) == Version && !bytes.Contains(body, []byte(`"server/discover"`)) {
					versioned.Add(1)
				}
				l.ServeHTTP(w, r)
			})
			only := onlyL
			if tc.stdio {
				only = onlyStdioL
			}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), h, only)
			var edit []func(*http.Request)
			if tc.giveUp {
				hold, entered := make(chan struct{}), make(chan string, 1)
				defer close(hold)
				l.Hold, l.HoldOn, l.Entered = hold, "initialize", entered
				edit = append(edit, givenUpOnce(entered))
			}
			post(g, "tools/list", "", time.Time{}, edit...)
			l.Lock()
			l.Hold = nil
			l.Unlock()
			post(g, "tools/list", "", time.Time{})
			if _, _, probes := l.Record(); probes != tc.probes {
				t.Errorf("%d probes after two lists, want %d", probes, tc.probes)
			}
			// The request whose initialize got such an answer is sent as 2026-07-28 instead, within the
			// request (#1205). After any other failure it is not.
			if got, want := versioned.Load() > 0, tc.probes == 2; got != want {
				t.Errorf("a 2026-07-28 request was sent after the refused initialize: %v; want %v", got, want)
			}
		})
	}
}

// An upstream that refuses every initialize as a 2026-07-28 server would (here -32602, which many
// servers older than 2025-11-25 also send) while its probe finds it 2025-11-25 is probed once per
// eraDropFloor, not at every request, however many callers it refuses (#1205): the first refusal
// drops the verdict, the probe after it finds the upstream 2025-11-25 again, and refusals within
// the floor of that drop keep it.
func TestAnUpstreamRefusingEveryInitializeIsProbedOncePerFloor(t *testing.T) {
	l := &fakelegacy.Upstream{Init: func(w http.ResponseWriter, id json.RawMessage) {
		rpcError(w, http.StatusOK, id, -32602, "unsupported protocol version")
	}}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, onlyL)
	lists := func(n int, want int) {
		t.Helper()
		for range n {
			for _, subject := range []string{"tid:a", "tid:b", "tid:c"} {
				postAs(g, resource.PrincipalUser, subject, "tools/list", "", time.Time{})
			}
		}
		if _, _, probes := l.Record(); probes != want {
			t.Errorf("%d probes, want %d", probes, want)
		}
	}
	lists(1, 2)                     // a's refusal drops the verdict at once, and b's list probes again
	lists(5, 2)                     // within the floor: refusals drop no verdict
	clock.Advance(29 * time.Second) // the floor the docs give: 30 s
	lists(5, 2)
	clock.Advance(time.Second)
	lists(1, 3) // the first refusal past the floor drops it, and the next list probes
	lists(5, 3)
	clock.Advance(30 * time.Second)
	lists(5, 4)
}

// One caller that a 2026-07-28 upstream refuses alone, here answering it 404 for everything as a
// server hiding itself from a user it does not know would, costs the others no request (#1205, the
// Fable reviews of #1220): her probe finds 2025-11-25, and another caller's initialize under that
// verdict is answered as a 2026-07-28 server answers one, so its request is sent as 2026-07-28
// instead, within that request.
func TestACallerTheUpstreamRefusesAloneLeavesTheOthersItsTools(t *testing.T) {
	up := &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
	var mu sync.Mutex
	herProbes := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, _ := resource.IdentityFrom(r.Context()); id.Subject == "tid:mallory" {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte(`"server/discover"`)) {
				mu.Lock()
				herProbes++
				mu.Unlock()
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		up.ServeHTTP(w, r)
	})
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, h, onlyL)
	lists := func() bool {
		_, out := post(g, "tools/list", "", time.Time{})
		return slices.Equal(listed(t, Tools, out), []string{"l_x"})
	}
	if !lists() {
		t.Fatal("the caller lists nothing at the start")
	}
	clock.Advance(11 * time.Minute) // past EraFor: the next list probes
	failed, total := 0, 0
	for range 4 { // 4 floors: mallory lists twice, back to back, then the caller once a second
		postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
		postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
		for range 28 {
			clock.Advance(time.Second)
			total++
			if !lists() {
				failed++
			}
		}
		clock.Advance(time.Second)
	}
	mu.Lock()
	defer mu.Unlock()
	if herProbes == 0 {
		t.Fatal("mallory's lists made no probe: the scenario did not happen")
	}
	if failed != 0 {
		t.Errorf("the caller failed %d of %d lists while mallory, whom the upstream refuses alone, listed twice per floor; want 0", failed, total)
	}
}

// An upstream that answers 404 for a moment around the verdict's expiry, as during a deploy, is
// listed again at the caller's next request once it recovers (#1205, the Fable review of #1220):
// a 2026-07-28 one answers the caller's 2025-11-25 initialize as a 2026-07-28 server, so the request
// is sent as 2026-07-28 instead; a 2025-11-25 one answers it, whatever it answers a request outside
// a session (HTTP 400, 404 or 405).
func TestAnUpstreamRefusingForAMomentIsListedAgainOnceItRecovers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upstream http.Handler
		outside  int // what the recovered upstream answers a request outside a session, other than initialize; 0 leaves it to the upstream
	}{
		{name: "2026-07-28", upstream: &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}},
		{name: "2025-11-25, outside a session 400", upstream: &fakelegacy.Upstream{}, outside: http.StatusBadRequest},
		{name: "2025-11-25, outside a session 404", upstream: &fakelegacy.Upstream{}, outside: http.StatusNotFound},
		{name: "2025-11-25, outside a session 405", upstream: &fakelegacy.Upstream{}, outside: http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refusing atomic.Bool // read by the gateway's background requests too
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refusing.Load() {
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				if tc.outside != 0 && r.Method == http.MethodPost && r.Header.Get("Mcp-Session-Id") == "" {
					body, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(bytes.NewReader(body))
					if !bytes.Contains(body, []byte(`"initialize"`)) {
						http.Error(w, "no session", tc.outside)
						return
					}
				}
				tc.upstream.ServeHTTP(w, r)
			})
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, h, onlyL)
			lists := func() bool {
				_, out := post(g, "tools/list", "", time.Time{})
				return slices.Equal(listed(t, Tools, out), []string{"l_x"})
			}
			if !lists() {
				t.Fatal("the caller lists nothing at the start")
			}
			clock.Advance(11 * time.Minute)
			refusing.Store(true)
			lists()
			clock.Advance(time.Second)
			lists()
			clock.Advance(time.Second)
			refusing.Store(false)
			failed := 0
			for range 60 {
				if !lists() {
					failed++
				}
				clock.Advance(time.Second)
			}
			if failed != 0 {
				t.Errorf("after 2 s of 404s, the caller failed %d of its next 60 lists; want 0", failed)
			}
		})
	}
}

// Requests that find no verdict while a probe runs wait for it rather than each probing (#1205): n
// lists of two callers at once make one probe of an HTTP upstream and one for each caller of a stdio
// one (#1323), and each lists the upstream's tools from its verdict.
func TestConcurrentRequestsWithNoVerdictMakeOneProbe(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) { concurrentRequestsProbe(t, onlyL, 1) })
	t.Run("stdio", func(t *testing.T) { concurrentRequestsProbe(t, onlyStdioL, 2) })
}

func concurrentRequestsProbe(t *testing.T, edit func(*Config), want int) {
	synctest.Test(t, func(t *testing.T) { // Wait: every request blocked, on the probe or waiting for it
		const n = 6
		hold, entered := make(chan struct{}), make(chan string, n)
		l := &fakelegacy.Upstream{Hold: hold, HoldOn: "server/discover", Entered: entered}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, edit)
		got := make(chan []string, n)
		for i := range n {
			go func() {
				_, out := postAs(g, resource.PrincipalUser, []string{"alice", "bob"}[i%2], "tools/list", "", time.Time{})
				got <- listed(t, Tools, out)
			}()
		}
		synctest.Wait()
		if len(entered) != want {
			t.Errorf("%d probes sent while they were held, want %d", len(entered), want)
		}
		close(hold)
		for range n {
			if names := <-got; !slices.Equal(names, []string{"l_x"}) {
				t.Errorf("listed %v, want l_x", names)
			}
		}
		if _, _, probes := l.Record(); probes != want {
			t.Errorf("%d probes answered, want %d", probes, want)
		}
	})
}

// A probe whose caller gave up says nothing of the upstream to the requests waiting for it (#1205):
// each probes on its own, and lists the upstream's tools.
func TestRequestsWaitingForAProbeWhoseCallerGaveUpProbeOnTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 3
		hold, entered := make(chan struct{}), make(chan string, 1)
		defer close(hold)
		l := &fakelegacy.Upstream{Hold: hold, HoldOn: "server/discover", Entered: entered}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, onlyL)
		ctx, cancel := context.WithCancel(context.Background())
		first := make(chan struct{})
		go func() {
			defer close(first)
			post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		}()
		<-entered
		got := make(chan []string, n)
		for range n {
			go func() {
				_, out := post(g, "tools/list", "", time.Time{})
				got <- listed(t, Tools, out)
			}()
		}
		synctest.Wait() // each waits for the held probe
		l.Lock()
		l.Hold = nil // the held probe stays held; the next ones are answered
		l.Unlock()
		cancel()
		<-first
		for range n {
			if names := <-got; !slices.Equal(names, []string{"l_x"}) {
				t.Errorf("a waiting request listed %v, want l_x: the given-up probe is not its verdict", names)
			}
		}
		if _, _, probes := l.Record(); probes != n {
			t.Errorf("%d probes answered, want %d: each waiting request probed on its own", probes, n)
		}
	})
}

// A 2025-11-25 client's session sealed with a 2025-11-25 upstream keeps it while its user is refused
// there in another client's session of the replica's own (#1205): the sealed session is the
// client's own evidence of the era, so its requests go there, not as 2026-07-28 ones.
func TestASealedSessionKeepsItsUpstreamWhileItsUserIsRefusedElsewhere(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), clock, l)
	sid := initialized(t, g, "tid:oid")
	l.Lock()
	l.Init = func(w http.ResponseWriter, _ json.RawMessage) { http.Error(w, "not found", http.StatusNotFound) }
	l.Unlock()
	postAs(g, resource.PrincipalUser, "tid:oid", "tools/list", "", time.Time{}) // refused: the verdict is dropped
	postAs(g, resource.PrincipalUser, "tid:oid", "tools/list", "", time.Time{}) // probes, and is refused under that verdict
	sent := len(l.SentFrom(0))
	out := decoded(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`))
	if names := listed(t, Tools, out); !slices.Contains(names, "l_x") {
		t.Errorf("the sealed client listed %v, want l_x among them", names)
	}
	if got := l.SentFrom(sent); !slices.Contains(got, "s1") {
		t.Errorf("l got sessions %v for the sealed client's list, want its sealed s1", got)
	}
}

// A caller slower than the floor fails no request beside one the upstream refuses alone and that
// polls (#1205, the second Fable review of #1220): each of mallory's lists after a drop stores a
// new 2025-11-25 verdict, and every other caller's initialize under it is answered as a 2026-07-28
// server answers one, so its request, a list or a call, is sent as 2026-07-28 instead.
func TestACallerSlowerThanTheFloorFailsNoRequestBesideARefusedPoller(t *testing.T) {
	for _, tc := range []struct {
		name   string
		every  int // seconds between the caller's requests
		perSec int // mallory's lists a second
		call   bool
	}{
		{name: "lists every 31 s, mallory 1/s", every: 31, perSec: 1},
		{name: "lists every 60 s, mallory 3/s", every: 60, perSec: 3},
		{name: "calls every 31 s, mallory 1/s", every: 31, perSec: 1, call: true},
		{name: "calls every 60 s, mallory 3/s", every: 60, perSec: 3, call: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
			var herProbes atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if id, _ := resource.IdentityFrom(r.Context()); id.Subject == "tid:mallory" {
					if r.Header.Get(mcpheader.Method) == "server/discover" {
						herProbes.Add(1)
					}
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				up.ServeHTTP(w, r)
			})
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, h, onlyL)
			served := func() bool {
				if !tc.call {
					_, out := post(g, "tools/list", "", time.Time{})
					return slices.Equal(listed(t, Tools, out), []string{"l_x"})
				}
				_, out := post(g, "tools/call", `"name":"l_x","arguments":{}`, time.Time{})
				res, _ := out["result"].(map[string]any)
				return res != nil && res["isError"] != true
			}
			if !served() {
				t.Fatal("the caller is not served at the start")
			}
			clock.Advance(11 * time.Minute) // past EraFor
			failed, total := 0, 0
			for second := range 1800 {
				for range tc.perSec {
					postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
				}
				if second%tc.every == tc.every-1 {
					total++
					if !served() {
						failed++
					}
				}
				clock.Advance(time.Second)
			}
			if herProbes.Load() == 0 {
				t.Fatal("mallory's lists made no probe: the scenario did not happen")
			}
			if failed != 0 {
				t.Errorf("the caller failed %d of %d requests; want 0", failed, total)
			}
		})
	}
}

// A caller that arrives after a moment's 404s fails no request (#1205, the second Fable review of
// #1220): the verdict the blip left is one its initialize contradicts, and its request is sent as
// 2026-07-28 instead.
func TestACallerArrivingAfterAMomentsRefusalFailsNoRequest(t *testing.T) {
	up := &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
	var refusing atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refusing.Load() {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		up.ServeHTTP(w, r)
	})
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, h, onlyL)
	lists := func(subject string) bool {
		_, out := postAs(g, resource.PrincipalUser, subject, "tools/list", "", time.Time{})
		return slices.Equal(listed(t, Tools, out), []string{"l_x"})
	}
	if !lists("tid:c") {
		t.Fatal("the caller lists nothing at the start")
	}
	clock.Advance(11 * time.Minute)
	refusing.Store(true)
	lists("tid:c")
	clock.Advance(time.Second)
	lists("tid:c")
	clock.Advance(time.Second)
	refusing.Store(false)
	clock.Advance(3 * time.Second)
	failed := 0
	for range 120 {
		if !lists("tid:d") {
			failed++
		}
		clock.Advance(time.Second)
	}
	if failed != 0 {
		t.Errorf("caller d, arriving after the blip, failed %d of 120 lists; want 0", failed)
	}
}

// A burst of one caller's requests under a verdict its initialize contradicts all succeed (#1205):
// each opening of its session is answered as a 2026-07-28 server answers one, one at a time, and
// each request is sent as 2026-07-28 instead. The burst costs one initialize a request, as it did
// before the request was retried.
func TestABurstOfOneCallersRequestsUnderAContradictedVerdictAllSucceed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // Wait: the first request in its initialize, the others waiting for it
		const n = 5
		up := &recovering{up: &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}, method: "server/discover", status: http.StatusBadRequest, fails: 1}
		var inits atomic.Int32
		hold := make(chan struct{})
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"initialize"`)) && inits.Add(1) == 1 {
				<-hold
			}
			up.ServeHTTP(w, r)
		})
		g := legacyUpGateway(t, fakeclock.New(time.Now()), h, onlyL)
		got := make(chan []string, n)
		for range n {
			go func() {
				_, out := post(g, "tools/list", "", time.Time{})
				got <- listed(t, Tools, out)
			}()
		}
		synctest.Wait()
		close(hold)
		for range n {
			if names := <-got; !slices.Equal(names, []string{"l_x"}) {
				t.Errorf("a request of the burst listed %v, want l_x", names)
			}
		}
		if k := inits.Load(); k != n {
			t.Errorf("%d initializes for %d requests, want one each", k, n)
		}
	})
}

// An answer byward wrote itself, not the upstream, decides no era (#1205, the Fable review of #1206):
// here one user's On-Behalf-Of exchange is refused, as relay.Answer answers it (a JSON-RPC -32603,
// marked as byward's), for every request of hers. Her probes store no verdict, so another caller
// still finds the 2026-07-28 upstream it is.
func TestAnAnswerBywardWroteItselfDecidesNoEra(t *testing.T) {
	up := &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
	var probes atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(`"server/discover"`)) {
			probes.Add(1)
		}
		if id, _ := resource.IdentityFrom(r.Context()); id.Subject == "tid:mallory" {
			var m struct {
				ID     json.RawMessage
				Method string
			}
			_ = json.Unmarshal(body, &m)
			answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(answer.JSONRPC(m.Method, m.ID, "This tool needs your consent first.", map[string]string{"downstream": "consent_required"}))
			return
		}
		up.ServeHTTP(w, r)
	})
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, h, onlyL)
	for range 3 {
		postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
	}
	if probes.Load() == 0 {
		t.Fatal("mallory's lists made no probe: the scenario did not happen")
	}
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Fatalf("another caller listed %v after mallory's refused lists; want l_x", listed(t, Tools, out))
	}
	before := probes.Load()
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Errorf("the next list listed %v; want l_x", listed(t, Tools, out))
	}
	if probes.Load() != before {
		t.Error("the next list probed again: the other caller's probe stored no 2026-07-28 verdict")
	}
}

// An initialize byward answered itself is no refusal of the upstream's, whatever its status (#1205):
// the 2025-11-25 verdict is kept, and the request is not sent as 2026-07-28 instead. Nor are the JSON-RPC
// errors the stdio bridge writes with HTTP 200, though any of a stdio server's own is (#1409).
func TestAnInitializeBywardAnsweredItselfIsNoRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		only   func(*Config)
		reason string
		own    func(w http.ResponseWriter, id json.RawMessage)
		probes int // one for an HTTP upstream, one for each caller of a stdio one
	}{
		{"a 404", onlyL, answer.FailedRefused, func(w http.ResponseWriter, _ json.RawMessage) { http.Error(w, "byward's own", http.StatusNotFound) }, 1},
		{"a stdio server's timeout", onlyStdioL, answer.FailedTimeout, func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(answer.Timeout("initialize", id))
		}, 2},
		{"a stdio process that exited", onlyStdioL, answer.FailedExited, func(w http.ResponseWriter, id json.RawMessage) {
			rpcError(w, http.StatusOK, id, mcpmessage.CodeInternalError, "upstream process exited")
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			var versioned, refused atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				id, _ := resource.IdentityFrom(r.Context())
				switch {
				case r.Header.Get(mcpheader.ProtocolVersion) == Version && !bytes.Contains(body, []byte(`"server/discover"`)):
					versioned.Add(1)
				case id.Subject == "tid:mallory" && bytes.Contains(body, []byte(`"initialize"`)):
					refused.Add(1)
					var m struct{ ID json.RawMessage }
					_ = json.Unmarshal(body, &m)
					answer.MarkProxyAnswer(r.Context(), tc.reason)
					tc.own(w, m.ID)
					return
				}
				l.ServeHTTP(w, r)
			})
			g := legacyUpGateway(t, fakeclock.New(time.Now()), h, tc.only)
			for range 2 {
				postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
			}
			if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
				t.Errorf("another caller listed %v, want l_x", listed(t, Tools, out))
			}
			if refused.Load() != 2 {
				t.Fatalf("mallory's two lists sent %d initializes, want one each", refused.Load())
			}
			if _, _, probes := l.Record(); probes != tc.probes {
				t.Errorf("%d probes, want %d: byward's own answer drops no verdict", probes, tc.probes)
			}
			if n := versioned.Load(); n != 0 {
				t.Errorf("%d requests sent as 2026-07-28, want none", n)
			}
		})
	}
}

// An upstream upgraded to 2026-07-28 while a caller's session with it is open answers that session's
// next call 404, and the initialize that would reopen it 400: the call is sent as 2026-07-28 within
// the request, and runs once (errAnsweredAsVersion).
func TestACallInASessionItsUpstreamsUpgradeEndedIsSentAsVersion(t *testing.T) {
	l, up := &fakelegacy.Upstream{}, &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
	var upgraded atomic.Bool
	var inSession, inits, ran atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !upgraded.Load() {
			l.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		call := bytes.Contains(body, []byte(`"tools/call"`))
		switch {
		case r.Header.Get("Mcp-Session-Id") != "":
			if call {
				inSession.Add(1)
			}
			http.Error(w, "no session", http.StatusNotFound)
		case bytes.Contains(body, []byte(`"initialize"`)):
			inits.Add(1)
			http.Error(w, "bad request", http.StatusBadRequest)
		default:
			if call {
				ran.Add(1)
			}
			up.ServeHTTP(w, r)
		}
	})
	g := legacyUpGateway(t, fakeclock.New(time.Now()), h, onlyL)
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	upgraded.Store(true)
	_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Errorf("the call answered %v, want its result", out)
	}
	if s, i, n := inSession.Load(), inits.Load(), ran.Load(); s != 1 || i != 1 || n != 1 {
		t.Errorf("%d calls in the ended session, %d initializes, %d calls run; want 1 each", s, i, n)
	}
}

// A caller's query decides no era for another caller (#1205, the third Fable review of #1220): the
// probe carries none, so an upstream that answers any query 400 is still found 2026-07-28, and is
// never sent an initialize. The caller's own request keeps its query, and is refused.
func TestACallersQueryDecidesNoEraForOtherCallers(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		force       bool
	}{
		{"a query", "x=1", false},
		{"a bare ?", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeUpstream{name: "l", tools: []string{"x"}, strictMeta: true}
			var queried, inits atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if bytes.Contains(body, []byte(`"initialize"`)) {
					inits.Add(1)
				}
				if r.URL.RawQuery != "" || r.URL.ForceQuery {
					queried.Add(1)
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				up.ServeHTTP(w, r)
			})
			g := legacyUpGateway(t, fakeclock.New(time.Now()), h, onlyL)
			for range 2 {
				_, out := postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{}, func(r *http.Request) { r.URL.RawQuery, r.URL.ForceQuery = tc.query, tc.force })
				if names := listed(t, Tools, out); len(names) != 0 {
					t.Errorf("the caller whose query the upstream refuses listed %v, want nothing", names)
				}
			}
			if queried.Load() != 2 {
				t.Fatalf("%d requests carried the query, want the caller's own 2", queried.Load())
			}
			if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
				t.Errorf("another caller listed %v, want l_x", listed(t, Tools, out))
			}
			if n := inits.Load(); n != 0 {
				t.Errorf("%d 2025-11-25 initializes sent, want none", n)
			}
		})
	}
}

// A failed probe leaves no probe running (#1205, the Fable review of #1220): after a probe answered
// 503, n lists at once still make one probe, as before any failure.
func TestConcurrentRequestsAfterAFailedProbeStillMakeOneProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 5
		l := &fakelegacy.Upstream{}
		var mu sync.Mutex
		failed, probes := false, 0
		hold, entered := make(chan struct{}), make(chan struct{}, n)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"server/discover"`)) {
				mu.Lock()
				first := !failed
				failed = true
				probes++
				mu.Unlock()
				if first {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				entered <- struct{}{}
				<-hold
			}
			l.ServeHTTP(w, r)
		})
		g := legacyUpGateway(t, fakeclock.New(time.Now()), h, onlyL)
		if _, out := post(g, "tools/list", "", time.Time{}); len(listed(t, Tools, out)) != 0 {
			t.Fatalf("listed %v after a probe answered 503; want nothing", listed(t, Tools, out))
		}
		got := make(chan []string, n)
		for range n {
			go func() {
				_, out := post(g, "tools/list", "", time.Time{})
				got <- listed(t, Tools, out)
			}()
		}
		synctest.Wait()
		if len(entered) != 1 {
			t.Errorf("%d probes sent while one was held, after a failed one; want 1", len(entered))
		}
		close(hold)
		for range n {
			if names := <-got; !slices.Equal(names, []string{"l_x"}) {
				t.Errorf("listed %v, want l_x", names)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if probes != 2 {
			t.Errorf("%d probes, want 2: the failed one, then one for the %d lists", probes, n)
		}
	})
}

// A request waiting for another's probe returns once its own context ends, while that probe is
// still held (#1205, the Fable review of #1220).
func TestARequestWaitingForAProbeReturnsWhenItsCallerGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hold, entered := make(chan struct{}), make(chan string, 1)
		defer close(hold)
		l := &fakelegacy.Upstream{Hold: hold, HoldOn: "server/discover", Entered: entered}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, onlyL)
		go post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(context.WithoutCancel(r.Context())) })
		<-entered
		ctx, cancel := context.WithCancel(context.Background())
		waiter := make(chan struct{})
		go func() {
			defer close(waiter)
			post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		}()
		synctest.Wait() // it waits for the held probe
		if len(entered) != 0 {
			t.Fatal("the second request sent a probe of its own instead of waiting")
		}
		cancel()
		synctest.Wait()
		select {
		case <-waiter:
		default:
			t.Error("the waiting request is still blocked after its caller gave up")
		}
	})
}

// A probe refused for its own caller alone, here with 429 (its rate limit at the upstream), is not
// the answer of another caller waiting for it (#1205): the probe goes through its caller's
// admission and token exchange, so the waiting caller probes on its own and lists the upstream.
func TestAProbeRefusedForItsOwnCallerIsNotAnotherCallersAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{}
		hold, entered := make(chan struct{}), make(chan struct{}, 1)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := resource.IdentityFrom(r.Context())
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if id.Subject == "tid:mallory" && bytes.Contains(body, []byte(`"server/discover"`)) {
				entered <- struct{}{}
				<-hold
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			l.ServeHTTP(w, r)
		})
		g := legacyUpGateway(t, fakeclock.New(time.Now()), h, onlyL)
		done := make(chan []string, 1)
		go func() {
			_, out := postAs(g, resource.PrincipalUser, "tid:mallory", "tools/list", "", time.Time{})
			done <- listed(t, Tools, out)
		}()
		<-entered
		got := make(chan []string, 1)
		go func() {
			_, out := post(g, "tools/list", "", time.Time{})
			got <- listed(t, Tools, out)
		}()
		synctest.Wait() // the other caller waits for mallory's probe
		close(hold)
		if names := <-done; len(names) != 0 {
			t.Errorf("mallory, refused, listed %v; want nothing", names)
		}
		if names := <-got; !slices.Equal(names, []string{"l_x"}) {
			t.Errorf("the waiting caller listed %v, want l_x: it took mallory's own 429", names)
		}
		if _, _, probes := l.Record(); probes != 1 {
			t.Errorf("%d probes answered, want 1: the waiting caller's own", probes)
		}
	})
}

// Upstream sessions are keyed by the principal type, the user, the resource and the upstream: never
// shared between users, nor between a user and an app with the same subject (ADR-0022), nor between
// two gateway resources that share one upstream URL (§3).
func TestUpstreamSessionsAreTheCallersAndTheResourcesOwn(t *testing.T) {
	l := &fakelegacy.Upstream{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l)
	other := legacyUpGateway(t, clock, l) // a second gateway resource over the same upstream
	call := func(g *Gateway, principal, subject string) string {
		_, out := postAs(g, principal, subject, "tools/call", `"name":"l_x"`, time.Time{})
		return answerText(out)
	}
	post(g, "tools/list", "", time.Time{})
	post(other, "tools/list", "", time.Time{})
	got := []string{call(g, "user", "u1"), call(g, "user", "u1"), call(g, "user", "u2"), call(g, "client", "u1"), call(other, "user", "u1")}
	inits, _, _ := l.Record()
	// tid:oid's lists opened s1 and s2; then u1, u2, the app u1, and u1 at the other resource
	if want := []string{"s3:x", "s3:x", "s4:x", "s5:x", "s6:x"}; !slices.Equal(got, want) {
		t.Errorf("sessions %v, want %v", got, want)
	}
	if want := []string{"tid:oid", "tid:oid", "u1", "u2", "u1", "u1"}; !slices.Equal(inits, want) {
		t.Errorf("sessions opened for %v, want %v", inits, want)
	}
}

// At shutdown every upstream session gets a DELETE, carrying its own caller's identity, as the
// caller's requests did (§3 as amended).
func TestCloseEndsEverySessionWithItsCallersIdentity(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	postAs(g, "user", "u2", "tools/call", `"name":"l_x"`, time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, deletes, _ := l.Record()
	slices.Sort(deletes)
	if want := []string{"s1/u1", "s2/u2"}; !slices.Equal(deletes, want) {
		t.Errorf("DELETEs %v, want %v", deletes, want)
	}
}

// A session unused for SessionIdle gets a DELETE, and so does the least recently used one past
// MaxSessions; a session a request is using is never ended under it.
func TestIdleAndEvictedSessionsGetADelete(t *testing.T) {
	l := &fakelegacy.Upstream{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) { c.SessionIdle, c.MaxSessions = time.Minute, 2 })
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	clock.Advance(30 * time.Second)
	postAs(g, "user", "u2", "tools/call", `"name":"l_x"`, time.Time{})
	postAs(g, "user", "u3", "tools/call", `"name":"l_x"`, time.Time{}) // past MaxSessions: u1's is the oldest
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/u1"}) {
		t.Errorf("DELETEs %v, want the evicted s1/u1", deletes)
	}
	clock.Advance(time.Minute)
	postAs(g, "user", "u4", "tools/call", `"name":"l_x"`, time.Time{}) // u2 and u3 are idle past a minute
	g.states["l"].closing.Wait()
	_, deletes, _ := l.Record()
	slices.Sort(deletes)
	if want := []string{"s1/u1", "s2/u2", "s3/u3"}; !slices.Equal(deletes, want) {
		t.Errorf("DELETEs %v, want %v", deletes, want)
	}
}

// An upstream that answers 404 has ended the session: it is opened again once, and the request
// sent again once. One that answers 404 to the new session too is unavailable, never opened again
// in a loop. A session that declared elicitation, for a client that answers one, is reopened alike.
func TestA404ReopensTheSessionOnceNeverInALoop(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client []func(*http.Request)
	}{
		{"a client that cannot elicit", nil},
		{"a client that elicits", []func(*http.Request){elicits(`{}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, l, withParks(t, clock))
			post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...) // opens s1 with the list
			l.Lock()
			delete(l.Live, "s1") // the upstream restarted
			l.Unlock()
			if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...); answerText(out) != "s2:x" {
				t.Errorf("after a 404: %s, want s2:x", answerText(out))
			}
			l.Lock()
			l.Always = true
			l.Unlock()
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...)
			if res, _ := out["result"].(map[string]any); res == nil || res["isError"] != true {
				t.Errorf("a 404 to every session: %v, want the proxy's isError answer", out)
			}
			if inits, _, _ := l.Record(); len(inits) != 3 {
				t.Errorf("%d sessions opened, want 3: s1, s2 after the first 404, and one more after the next", len(inits))
			}
		})
	}
}

// A ping the upstream sends during a call gets its empty result. byward declared no capability to
// the upstream: an elicitation/create gets -32602, as 2025-11-25 tells a client to answer, and any
// other request -32601. Each answer goes back in the session, and the call then ends with the
// upstream's own answer. Each refusal is told to AskRefused with a method of the spec's, never the
// upstream's own text; a ping is no refusal.
func TestARequestTheUpstreamSendsDuringACallIsAnsweredOrRefused(t *testing.T) {
	for _, c := range []struct {
		ask      string
		want     string
		recorded []string
	}{
		{"ping", `"result":{}`, nil},
		{"elicitation/create", `"code":-32602`, []string{"l elicitation/create not_declared"}},
		{"sampling/createMessage", `"code":-32601`, []string{"l sampling/createMessage unsupported"}},
		{"roots/list", `"code":-32601`, []string{"l roots/list unsupported"}},
		{"x/secret-name", `"code":-32601`, []string{"l  unsupported"}},
	} {
		t.Run(c.ask, func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: c.ask, WithinCall: WithinCall}
			g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), l)
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{})
			text := answerText(out)
			if !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"id":"up-1"`) || !strings.Contains(text, c.want) {
				t.Errorf("the call answered %s; want it to end after the upstream got %s for its request up-1", text, c.want)
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, c.recorded) {
				t.Errorf("refusals told %q, want %q", got, c.recorded)
			}
			if n := l.SentOutside(); n != 0 { // each travels on its call's own in-flight slot
				t.Errorf("%d answers outside their call's slot, want none", n)
			}
		})
	}
}

// An upstream that answers initialize with another version is unavailable: its session is ended.
func TestAnUpstreamThatAnswersAnotherVersionIsUnavailable(t *testing.T) {
	l := &fakelegacy.Upstream{Version: "2025-06-18"}
	ev := &events{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	_, list := post(g, "tools/list", "", time.Time{})
	if names := listed(t, Tools, list); !slices.Equal(names, []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: unavailable"}) {
		t.Errorf("tools %v, omitted %v; want a_x alone, and l unavailable", names, ev.omitted)
	}
	if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("DELETEs %v, want the refused session s1 ended", deletes)
	}
}

// Concurrent calls of one caller share the one session: it is opened once, never twice in a race.
func TestConcurrentCallsOfOneCallerOpenOneSession(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	var wg sync.WaitGroup
	texts := make([]string, 20)
	for i := range texts {
		wg.Go(func() {
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{})
			texts[i] = answerText(out)
		})
	}
	wg.Wait()
	for _, text := range texts {
		if text != "s1:x" {
			t.Errorf("a call answered %q, want s1:x", text)
		}
	}
	if inits, _, _ := l.Record(); len(inits) != 1 {
		t.Errorf("%d sessions opened, want 1", len(inits))
	}
}

// A request waits for another request's opening of the caller's session only within its own
// context: a list gives up at ListTimeout and leaves that upstream out, listing the others (§5),
// however long the upstream holds the initialize a call of the same caller sent.
func TestARequestWaitsForAnotherOpeningOnlyWithinItsOwnTime(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	l := &fakelegacy.Upstream{}
	ev := &events{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) {
		c.ListTimeout = 200 * time.Millisecond
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	post(g, "tools/list", "", time.Time{}) // s1 opens, and the lists are cached
	l.Lock()
	delete(l.Live, "s1") // the upstream restarted
	l.Hold, l.HoldOn, l.Entered = hold, "initialize", entered
	l.Unlock()
	called := make(chan struct{})
	go func() { // its 404 reopens the session, and the upstream holds the initialize
		defer close(called)
		post(g, "tools/call", `"name":"l_x"`, time.Time{})
	}()
	<-entered
	got := make(chan []string, 1)
	go func() {
		_, out := post(g, "tools/list", "", time.Time{})
		got <- listed(t, Tools, out)
	}()
	select {
	case names := <-got:
		ev.mu.Lock()
		omitted := slices.Clone(ev.omitted)
		ev.mu.Unlock()
		if !slices.Equal(names, []string{"a_x"}) || !slices.Equal(omitted, []string{"l: timeout"}) {
			t.Errorf("tools %v, omitted %v; want a_x alone, and l timed out", names, omitted)
		}
	case <-time.After(5 * time.Second):
		t.Error("the list waited past ListTimeout for another request's opening")
	}
	close(hold)
	<-called
	freed(t, g, clock, l, "s2") // the request that gave up holds the session no more: it expires
}

// A session the upstream opened gets a DELETE even when its opening fails because its caller gave
// up between initialize and the initialized notification (§3 as amended). The caller's next
// request opens a new session, without the ended one's ID, and that one ends when idle.
func TestASessionWhoseOpeningItsCallerGaveUpOnIsEnded(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	t.Cleanup(func() { close(hold) })
	l := &fakelegacy.Upstream{Hold: hold, HoldOn: "notifications/initialized", Entered: entered}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l)
	post(g, "tools/list", "", time.Time{}, givenUpOnce(entered))
	if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("DELETEs %v, want s1 ended", deletes)
	}
	l.Lock()
	l.Hold = nil
	l.Unlock()
	clock.Advance(g.c.CacheFor)
	if _, list := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, list), []string{"l_x", "a_x"}) {
		t.Fatalf("the next request: tools %v, want l_x and a_x in a new session", listed(t, Tools, list))
	}
	clock.Advance(g.c.SessionIdle) // as freed does, but the DELETEs exactly
	postAs(g, "user", "u9", "tools/list", "", time.Time{})
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/tid:oid", "s2/tid:oid"}) {
		t.Errorf("DELETEs %v, want s1, then the idle s2, ended", deletes)
	}
}

// A session a request is using is never ended under it: not as the least recently used past
// MaxSessions, nor as idle past SessionIdle.
func TestASessionInUseIsNeverEnded(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	l := &fakelegacy.Upstream{Hold: hold, HoldOn: "tools/call u1", Entered: entered}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) { c.SessionIdle, c.MaxSessions = time.Minute, 1 })
	called := make(chan string, 1)
	go func() {
		_, out := postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
		called <- answerText(out)
	}()
	<-entered
	clock.Advance(2 * time.Minute)
	postAs(g, "user", "u2", "tools/call", `"name":"l_x"`, time.Time{}) // past MaxSessions, and u1's is idle
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); slices.Contains(deletes, "s1/u1") {
		t.Errorf("DELETEs %v: u1's session was ended during its call", deletes)
	}
	close(hold)
	if text := <-called; text != "s1:x" {
		t.Errorf("u1's call answered %q, want s1:x", text)
	}
}

// A legacy upstream's answers are bounded as a 2026-07-28 one's are (#917 G7): a list over
// MaxListBytes leaves it out as over_bound, and a call over MaxCallBytes gets the proxy's isError
// answer. An answer read within the bound stands, whatever the upstream writes after it.
func TestALegacyUpstreamsAnswersAreBounded(t *testing.T) {
	ev := &events{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{ListPad: 2000}, func(c *Config) {
		c.MaxListBytes = 1000
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	if _, list := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, list), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: over_bound"}) {
		t.Errorf("a list over the bound: tools %v, omitted %v; want a_x alone, and l over_bound", listed(t, Tools, list), ev.omitted)
	}
	g = legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{CallPad: 2000}, func(c *Config) { c.MaxCallBytes = 1000 })
	if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}); out["result"].(map[string]any)["isError"] != true {
		t.Errorf("a call over the bound: %v, want the proxy's isError answer", out)
	}
	g = legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Trail: 3000}, func(c *Config) { c.MaxCallBytes = 1000 })
	if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}); answerText(out) != "s1:x" {
		t.Errorf("an answer, then more than the bound: %s, want s1:x", answerText(out))
	}
}

// giveUpOnACall calls l_x at g, with edit, and gives up on it once l holds it; it returns once byward has told l, or tried to.
func giveUpOnACall(t *testing.T, g *Gateway, l *fakelegacy.Upstream, edit ...func(*http.Request)) {
	t.Helper()
	hold, entered := make(chan struct{}), make(chan string, 1)
	t.Cleanup(func() { close(hold) })
	l.Lock()
	l.Hold, l.HoldOn, l.Entered = hold, "tools/call", entered
	l.Unlock()
	post(g, "tools/call", `"name":"l_x"`, time.Time{}, append(edit, givenUpOnce(entered))...)
	g.states["l"].closing.Wait()
}

// A call its caller gave up on is cancelled at the upstream: under 2025-11-25 a closed stream is no
// cancellation, so byward sends notifications/cancelled for the call's request ID in its session.
func TestACallItsCallerGaveUpOnIsCancelledAtTheUpstream(t *testing.T) {
	l := &fakelegacy.Upstream{Own: Own}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/list", "", time.Time{}) // s1 opens: initialize is request 1, tools/list 2
	giveUpOnACall(t, g, l)                 // the cached list resolves it: request 3
	l.Lock()
	cancels, owns := slices.Clone(l.Cancels), slices.Clone(l.Owns)
	l.Unlock()
	if !slices.Equal(cancels, []string{"3"}) {
		t.Errorf("cancelled %v, want the call, request 3", cancels)
	}
	if !slices.Contains(owns, "notifications/cancelled") { // so the call's audit record keeps its own assertion (§15)
		t.Errorf("marked its own: %v, want the cancellation among them", owns)
	}
}

// A cancellation byward answered itself did not reach the upstream, and is logged so (#1321).
func TestACancellationBywardAnsweredIsLoggedAsNotSent(t *testing.T) {
	l := &fakelegacy.Upstream{}
	logs := &logsink.Buffer{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if !bytes.Contains(body, []byte(`"notifications/cancelled"`)) {
			return false
		}
		answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		w.WriteHeader(http.StatusAccepted)
		return true
	}), func(c *Config) { c.Log = slog.New(slog.NewTextHandler(logs, nil)) })
	post(g, "tools/list", "", time.Time{})
	giveUpOnACall(t, g, l)
	if !strings.Contains(logs.String(), "gateway upstream not told of a cancelled request") {
		t.Errorf("no warning that the upstream was not told:\n%s", logs)
	}
}

// A request that waited for another's opening of its caller's session opens none once Close began:
// Close found the session unopened and sends it no DELETE, so one opened then would never be ended.
func TestARequestWaitingForAnOpeningOpensNoneOnceCloseBegan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // Wait: every request and Close blocked, as each step needs
		hold, entered := make(chan struct{}), make(chan string, 1)
		defer close(hold)
		l := &fakelegacy.Upstream{Hold: hold, HoldOn: "initialize", Entered: entered}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
		ctx, cancel := context.WithCancel(context.Background()) // the first request is given up on below, by hand
		first := make(chan struct{})
		go func() { // its initialize is held
			defer close(first)
			post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		}()
		<-entered
		l.Lock()
		l.Hold = nil // the held initialize stays held; a later one is answered
		l.Unlock()
		got := make(chan []string, 1)
		go func() { // it waits for the first one's opening
			_, out := post(g, "tools/list", "", time.Time{})
			got <- listed(t, Tools, out)
		}()
		synctest.Wait()
		closed := make(chan error, 1)
		go func() { closed <- g.Close(context.Background()) }()
		synctest.Wait() // Close began, and waits for the opening too
		cancel()        // the first gives up: the session stays unopened
		<-first
		if names := <-got; !slices.Equal(names, []string{"a_x"}) {
			t.Errorf("the waiting request listed %v, want a_x alone: no session opens once Close began", names)
		}
		if err := <-closed; err != nil {
			t.Fatalf("Close: %v", err)
		}
		if inits, _, _ := l.Record(); len(inits) != 0 {
			t.Errorf("sessions opened for %v once Close began, want none", inits)
		}
	})
}

// Once Close ended the sessions, none opens: Close would never end it.
func TestNoSessionOpensOnceCloseBegan(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/list", "", time.Time{})
	if err := g.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}) // its session ended at Close
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] != true {
		t.Errorf("a call after Close: %v, want the proxy's isError answer", out)
	}
	if inits, deletes, _ := l.Record(); len(inits) != 1 || !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("sessions opened for %v, DELETEs %v; want only s1, ended", inits, deletes)
	}
}

// What byward sends of its own in a session is marked as its own, so the call's audit record keeps
// the call's assertion (§15): the probe, initialize, the initialized notification, its answer to the
// upstream's request and the DELETE; never the list or the call it routes.
func TestTheGatewaysOwnRequestsAreMarkedItsOwn(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "roots/list", Own: Own}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if err := g.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	l.Lock()
	owns := slices.Clone(l.Owns)
	l.Unlock()
	if want := []string{"server/discover", "initialize", "notifications/initialized", "answer", http.MethodDelete}; !slices.Equal(owns, want) {
		t.Errorf("marked its own: %v, want %v", owns, want)
	}
}

// Each call in the session a caller's clients share carries its own client's query and address (#1321).
func TestACallInASharedSessionCarriesItsOwnQueryAndAddress(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	for _, c := range []struct {
		query, remote string
		bare          bool // a "?" with nothing after it
	}{{"a=1", "192.0.2.1:1000", false}, {"b=2", "192.0.2.2:2000", false}, {"", "192.0.2.1:3000", true}, {"", "192.0.2.1:3000", false}} {
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{}, func(r *http.Request) { r.URL.RawQuery, r.URL.ForceQuery, r.RemoteAddr = c.query, c.bare, c.remote })
		l.Lock()
		got := l.Calls[len(l.Calls)-1]
		l.Unlock()
		if got.URL.RawQuery != c.query || got.URL.ForceQuery != c.bare || got.RemoteAddr != c.remote {
			t.Errorf("a call with %q (bare ? %v) from %s reached the upstream with %q (%v) from %s", c.query, c.bare, c.remote, got.URL.RawQuery, got.URL.ForceQuery, got.RemoteAddr)
		}
	}
	if l.Lock(); len(l.Inits) != 1 {
		t.Errorf("%d sessions opened, want one shared by every call", len(l.Inits))
	}
	l.Unlock()
}

// sentFrom is a request edit: the request has query, and comes from remote.
func sentFrom(query, remote string) func(*http.Request) {
	return func(r *http.Request) { r.URL.RawQuery, r.RemoteAddr = query, remote }
}

// byward's own requests in a session keep the query and address of the request that opened or adopted it, the query
// whole past a "#" too, and never take a later call's, which can be another client's of the same user (#1321).
func TestASessionsOwnRequestsKeepTheOpenersQueryAndAddress(t *testing.T) {
	opener, later := sentFrom("a=1#b&c=2", "192.0.2.1:1000"), sentFrom("d=4", "192.0.2.2:2000")
	for _, c := range []struct {
		name, own string // own is in the body of byward's request
		run       func(t *testing.T, l *fakelegacy.Upstream)
	}{
		{"initialized", `"notifications/initialized"`, func(t *testing.T, l *fakelegacy.Upstream) {
			post(legacyUpGateway(t, fakeclock.New(time.Now()), l), "tools/list", "", time.Time{}, opener)
		}},
		{"the cancellation of a later call", `"notifications/cancelled"`, func(t *testing.T, l *fakelegacy.Upstream) {
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
			post(g, "tools/list", "", time.Time{}, opener)
			giveUpOnACall(t, g, l, later)
		}},
		{"the refusal of what the upstream asks in a later call", `"error"`, func(t *testing.T, l *fakelegacy.Upstream) {
			l.Ask = "roots/list"
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
			post(g, "tools/list", "", time.Time{}, opener)
			post(g, "tools/call", `"name":"l_x"`, time.Time{}, later)
		}},
		{"the same refusal in a session another replica opened", `"error"`, func(t *testing.T, l *fakelegacy.Upstream) {
			l.Ask = "roots/list"
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", initializeBody, later).Header().Get("Mcp-Session-Id")
			replica := New(g.c)
			legacyPost(replica, "tid:oid", sid, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`, opener) // adopts it
			<-askedCall(replica, "tid:oid", sid, later)
			l.Lock()
			defer l.Unlock()
			if len(l.Inits) != 1 {
				t.Errorf("%d sessions opened, want the one the replica adopts", len(l.Inits))
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			c.run(t, l)
			l.Lock()
			defer l.Unlock()
			i := slices.IndexFunc(l.Bodies, func(b string) bool { return strings.Contains(b, c.own) })
			if i < 0 {
				t.Fatalf("byward sent nothing with %s: %q", c.own, l.Bodies)
			}
			if got := l.Calls[i]; got.URL.RawQuery != "a=1#b&c=2" || got.URL.Fragment != "" || got.RemoteAddr != "192.0.2.1:1000" {
				t.Errorf("it has the query %q, the fragment %q and the address %s, want the opener's", got.URL.RawQuery, got.URL.Fragment, got.RemoteAddr)
			}
		})
	}
}

// A "#" in a call's query, which an HTTP/2 client can send, does not cut the query a 2026-07-28 upstream gets, as it
// does not at a direct resource (#1321).
func TestACallKeepsItsWholeQueryAndItsClientsAddress(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a, &fakeUpstream{name: "b", tools: []string{"y"}})
	postAs(g, "user", "u1", "tools/call", `"name":"a_x"`, time.Time{}, sentFrom("a=1#b&c=2", "192.0.2.1:1000"))
	a.mu.Lock()
	defer a.mu.Unlock()
	if got := a.got[len(a.got)-1]; got.URL.RawQuery != "a=1#b&c=2" || got.URL.Fragment != "" || got.RemoteAddr != "192.0.2.1:1000" {
		t.Errorf("the upstream got the query %q, the fragment %q and the address %s, want the client's query whole and its address", got.URL.RawQuery, got.URL.Fragment, got.RemoteAddr)
	}
}
