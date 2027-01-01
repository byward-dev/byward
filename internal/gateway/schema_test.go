package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/mcpschema"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// Every message the gateway writes a client or an upstream itself keeps to MCP's schema of the
// revision its reader speaks (#1362).
func TestEveryMessageTheGatewayWritesKeepsToMCPsSchema(t *testing.T) {
	const (
		// JSON-RPC 2.0 §5 has the id null when the request's could not be read; MCP's schema has it
		// a string, an integer or absent (to be left out in v0.11, #1362).
		nullID = "RequestId"
		// The groups add-on's methods are its own (ADR-0036 §22), and 2026-07-28 has no ping, which the
		// gateway answers all the same.
		notMCPs = "defines no"
		legacy  = mcpschema.V20251125
		modern  = mcpschema.V20260728
	)
	// one upstream: these rows check a message's shape, which does not depend on how many there are.
	items := func() *fakeUpstream {
		return &fakeUpstream{name: "a", tools: []string{"x"}, prompts: []string{"p"}, uris: []string{"file:///r"}}
	}
	// at20260728 sends one request of a 2026-07-28 client to a gateway over a and b, b down since it last listed.
	at20260728 := func(method, params string, edit ...func(*http.Request)) func(*testing.T) string {
		return func(t *testing.T) string {
			b := &fakeUpstream{name: "b", tools: []string{"y"}, prompts: []string{"q"}}
			g, _ := newGateway(t, time.Now, items(), b)
			g.c.AddOns = []AddOn{Groups{}}
			postID(g, caller("alice"), "tools/list", "")
			postID(g, caller("alice"), "prompts/list", "")
			b.setDown(true)
			return postID(g, caller("alice"), method, params, edit...).Body.String()
		}
	}
	// inSession sends body in a 2025-11-25 client's session with a gateway over a.
	inSession := func(a *fakeUpstream, body string) func(*testing.T) string {
		return func(t *testing.T) string {
			g, _ := legacyGateway(t, legacyRing(t), time.Now, a)
			return legacyPost(g, "alice", initialized(t, g, "alice"), body).Body.String()
		}
	}
	// at20251125 sends a request with method and params in one.
	at20251125 := func(method, params string) func(*testing.T) string {
		return inSession(items(), `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":{`+params+`}}`)
	}
	// opening sends body as a 2025-11-25 client that has no session yet.
	opening := func(body string) func(*testing.T) string {
		return func(t *testing.T) string {
			g, _ := legacyGateway(t, legacyRing(t), time.Now, items())
			return legacyPost(g, "alice", "", body).Body.String()
		}
	}
	const ask = `{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{"message":"which one?","requestedSchema":{"type":"object","properties":{"n":{"type":"number"}}}}}`
	// parked has a call parked on its upstream's elicitation, and is what then answers.
	parked := func(then func(g *Gateway, state string) *httptest.ResponseRecorder) func(*testing.T) string {
		return func(t *testing.T) string {
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create", AskID: `7`, RawAsk: ask}, withParks(t, clock))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w := postID(g, caller("alice"), "tools/call", `"name":"l_x"`, elicits(`{}`), func(r *http.Request) { *r = *r.WithContext(ctx) })
			if then == nil {
				return w.Body.String()
			}
			return then(g, inputRequired(t, decoded(t, w))).Body.String()
		}
	}
	// stream is msgs as an event stream's text.
	stream := func(msgs []string) string { return "data: " + strings.Join(msgs, "\ndata: ") }
	// listened is a listen of every list to its end, with a change of the tools list on it.
	listened := func(t *testing.T) string {
		g, srv := listenGateway(t, time.Hour)
		var revoked atomic.Bool
		g.c.Revoked, g.c.keepAlive = func(resource.Identity) bool { return revoked.Load() }, 20*time.Millisecond
		data := ssedata.Read(listen(t, srv, "alice", allLists).Body)
		events := []string{next(t, data)}
		g.changed("user\x00alice", "a", Tools)
		events = append(events, next(t, data))
		revoked.Store(true) // byward ends it
		return stream(append(events, next(t, data)))
	}
	whole := func(body string) func(*http.Request) {
		return func(r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		}
	}
	// asking answers a call with a request for input, which a 2025-11-25 client can't give.
	asking := items()
	asking.results = map[string]string{"x": `{"resultType":"input_required","inputRequests":{"q":{"method":"elicitation/create","params":{}}},"requestState":"s"}`}
	// got is what l got, as an event stream's text, once drive has a gateway with it: l_x is its tool.
	got := func(l *fakelegacy.Upstream, drive func(t *testing.T, g *Gateway), edit ...func(*Config)) func(*testing.T) string {
		return func(t *testing.T) string {
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, l, append([]func(*Config){withParks(t, clock)}, edit...)...)
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			drive(t, g)
			l.Lock()
			defer l.Unlock()
			return stream(l.Bodies)
		}
	}
	// askingInResult has l, a 2025-11-25 upstream, ask for input in the result of a call, which it can't.
	askingInResult := func(t *testing.T) *Gateway {
		return sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{Members: resultMembers(inputSpellings["as the protocol writes them"], "input_required")})
	}
	callsL := func(edit ...func(*http.Request)) func(*testing.T, *Gateway) {
		return func(_ *testing.T, g *Gateway) { postID(g, caller("alice"), "tools/call", `"name":"l_x"`, edit...) }
	}
	// gotModern is the first message with method a 2026-07-28 upstream got, once drive has a gateway with it.
	gotModern := func(method string, drive func(t *testing.T, g *Gateway)) func(*testing.T) string {
		return func(t *testing.T) string {
			sent := make(chan string, 1)
			g, _ := newGateway(t, time.Now)
			c := g.c
			c.Resource, c.Changes = "g", NewHub()
			c.RetryFirst, c.RetryMax = time.Second, time.Second
			c.Upstreams = []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: bywardAnswers(items(), func(_ http.ResponseWriter, _ *http.Request, body []byte) bool {
				if strings.Contains(string(body), `"method":"`+method+`"`) {
					select {
					case sent <- string(body):
					default:
					}
				}
				return false
			})}}
			g = New(c)
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			drive(t, g)
			select {
			case body := <-sent:
				return body
			case <-time.After(5 * time.Second):
				t.Fatalf("the upstream got no %s", method)
				return ""
			}
		}
	}
	callsA := func(_ *testing.T, g *Gateway) { postID(g, caller("alice"), "tools/call", `"name":"a_x"`) }
	entered := make(chan string, 1)

	mcpschema.Table(t, ".", []string{"writeResult"}, nil, []mcpschema.Row{
		// before the request is known to be one
		{Site: "ServeHTTP: Error", Revision: modern, Method: "tools/list", Want: "-32600", Breaks: nullID, Send: at20260728("tools/list", "", whole(`[]`))},
		{Site: "ServeHTTP: Error", Revision: legacy, Method: "tools/list", Want: "-32600", Breaks: nullID, Send: opening(`[]`)},
		{Site: "ServeHTTP: Invalid Request: this server sent no request to answer", Revision: modern, Method: "tools/list", Want: "sent no request", Breaks: nullID,
			Send: at20260728("tools/list", "", whole(`{"jsonrpc":"2.0","id":7,"result":{}}`))},
		{Site: "answerUpstream: Invalid Request: this server sent no request to answer", Revision: legacy, Method: "tools/list", Want: "sent no request", Breaks: nullID,
			Send: inSession(items(), `{"jsonrpc":"2.0","id":7,"result":{}}`)},
		{Site: "legacy: Invalid Request: initialize is a request", Revision: legacy, Method: "initialize", Want: "initialize is a request", Breaks: nullID,
			Send: opening(`{"jsonrpc":"2.0","method":"initialize","params":{}}`)},

		// refused before it is served
		{Site: "refusedAmbiguous: Invalid Request: ambiguous message", Revision: modern, Method: "tools/call", Want: "ambiguous message",
			Send: at20260728("tools/call", `"name":"a_x"`, rewritten(`"name":"a_x"`, `"name":"a_x","name":"a_y"`))},
		{Site: "refusedAmbiguous: Invalid Request: ambiguous message", Revision: legacy, Method: "tools/call", Want: "ambiguous message", Send: at20251125("tools/call", `"name":"a_x","name":"a_y"`)},
		{Site: "ServeHTTP: Unsupported protocol version: this gateway resource serves", Revision: modern, Method: "tools/list", Want: "Unsupported protocol version",
			Send: at20260728("tools/list", "", rewritten(`protocolVersion":"2026-07-28"`, `protocolVersion":"2099-01-01"`), func(r *http.Request) { r.Header.Set("Mcp-Protocol-Version", "2099-01-01") })},
		{Site: "ServeHTTP: Header mismatch:", Revision: modern, Method: "tools/list", Want: "Header mismatch", Send: at20260728("tools/list", "", func(r *http.Request) { r.Header.Set("Mcp-Method", "ping") })},

		// a session of a 2025-11-25 client
		{Site: "initialize: writeResult", Revision: legacy, Method: "initialize", Want: "serverInfo", Send: opening(initializeBody)},
		{Site: "initialize: Invalid params", Revision: legacy, Method: "initialize", Want: `"Invalid params"`, Send: opening(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":[]}`)},
		{Site: "initialize: Internal error", Revision: legacy, Method: "initialize", Want: "Internal error", Send: func(t *testing.T) string {
			g, _ := legacyGateway(t, legacyRing(t), time.Now, items())
			g.c.Sessions.Lifetime = 0 // a session that has ended can't be sealed
			return legacyPost(g, "alice", "", initializeBody).Body.String()
		}},
		{Site: "initialize: Invalid params: the client's info and capabilities are too large", Revision: legacy, Method: "initialize", Want: "too large",
			Send: opening(initializeDeclaring(`{"experimental":{"x":{"y":"` + strings.Repeat("n", maxSessionState) + `"}}}`))},
		{Site: "legacy: Method not found", Revision: legacy, Method: "server/discover", Want: "Method not found", Send: at20251125("server/discover", "")},
		{Site: "legacyCannot: ; use a client that speaks MCP", Revision: legacy, Method: "tools/call", Want: "asked for input", Send: inSession(asking, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"a_x"}}`)},
		{Site: "Write: Internal error", Revision: legacy, Method: "tools/call", Want: "Internal error", Send: func(t *testing.T) string {
			w := &lockedRecorder{header: http.Header{}}
			cs := &clientStream{w: w, ctx: context.Background(), id: json.RawMessage(`7`), every: time.Hour}
			if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err != nil {
				t.Fatal(err)
			}
			if _, err := cs.Write([]byte("Bad Gateway\n")); err != nil {
				t.Fatal(err)
			}
			return w.String()
		}},

		// the methods the gateway answers itself
		{Site: "dispatch: writeResult", Revision: modern, Method: "server/discover", Want: "supportedVersions", Send: at20260728("server/discover", "")},
		{Site: "discoverResult: map", Revision: modern, Method: "server/discover", Want: "supportedVersions", Send: at20260728("server/discover", "")},
		{Site: `dispatch: {"resultType":"complete"}`, Revision: modern, Method: "ping", Want: `"result"`, Breaks: notMCPs, Send: at20260728("ping", "")},
		{Site: `dispatch: {"resultType":"complete"}`, Revision: legacy, Method: "ping", Want: `"result"`, Send: at20251125("ping", "")},
		{Site: `dispatch: {"resultType":"complete","resourceTemplates":[],"cacheScope":"private","ttlMs":0}`, Revision: modern, Method: "resources/templates/list", Want: "resourceTemplates", Send: at20260728("resources/templates/list", "")},
		{Site: `dispatch: {"resultType":"complete","resourceTemplates":[],"cacheScope":"private","ttlMs":0}`, Revision: legacy, Method: "resources/templates/list", Want: "resourceTemplates", Send: at20251125("resources/templates/list", "")},
		{Site: "dispatch: Method not found", Revision: modern, Method: "completion/complete", Want: "Method not found", Send: at20260728("completion/complete", "")},
		{Site: "dispatch: Method not found", Revision: legacy, Method: "completion/complete", Want: "Method not found", Send: at20251125("completion/complete", "")},

		// lists
		{Site: "serveList: writeResult", Revision: modern, Method: "tools/list", Want: `"a_x"`, Send: at20260728("tools/list", "")},
		{Site: "serveList: writeResult", Revision: modern, Method: "prompts/list", Want: `"a_p"`, Send: at20260728("prompts/list", "")},
		{Site: "serveList: writeResult", Revision: modern, Method: "resources/list", Want: `"a+file:///r"`, Send: at20260728("resources/list", "")},
		{Site: "serveList: writeResult", Revision: legacy, Method: "tools/list", Want: `"a_x"`, Send: at20251125("tools/list", "")},
		{Site: "serveList: writeResult", Revision: legacy, Method: "prompts/list", Want: `"a_p"`, Send: at20251125("prompts/list", "")},
		{Site: "serveList: writeResult", Revision: legacy, Method: "resources/list", Want: `"a+file:///r"`, Send: at20251125("resources/list", "")},
		{Site: "serveList: Invalid params: unknown cursor", Revision: modern, Method: "tools/list", Want: "unknown cursor", Send: at20260728("tools/list", `"cursor":"zz"`)},
		{Site: "serveList: Invalid params: unknown cursor", Revision: legacy, Method: "tools/list", Want: "unknown cursor", Send: at20251125("tools/list", `"cursor":"zz"`)},

		// calls
		{Site: "withID: map #2", Revision: modern, Method: "tools/call", Want: "a:x", Send: at20260728("tools/call", `"name":"a_x"`)},
		{Site: "withID: map #2", Revision: modern, Method: "resources/read", Want: "file:///x", Send: func(t *testing.T) string {
			g := legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{}) // a 2025-11-25 upstream's result, completed here (#1368)
			return postID(g, caller("alice"), "resources/read", `"uri":"l+file:///x"`).Body.String()
		}},
		{Site: "withID: map #2", Revision: legacy, Method: "tools/call", Want: "a:x", Send: at20251125("tools/call", `"name":"a_x"`)},
		{Site: "refuseResult: .", Revision: modern, Method: "tools/call", Want: "asked for input", Send: func(t *testing.T) string {
			return postID(askingInResult(t), caller("tid:oid"), "tools/call", `"name":"l_x"`).Body.String()
		}},
		{Site: "refuseResult: .", Revision: modern, Method: "resources/read", Want: "asked for input", Send: func(t *testing.T) string {
			return postID(askingInResult(t), caller("tid:oid"), "resources/read", `"uri":"l+file:///x"`).Body.String()
		}},
		{Site: "refuseResult: .", Revision: legacy, Method: "tools/call", Want: "asked for input", Send: func(t *testing.T) string {
			g := askingInResult(t)
			return legacyPost(g, "tid:oid", initialized(t, g, "tid:oid"), `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"l_x"}}`).Body.String()
		}},
		{Site: "withID: map", Revision: modern, Method: "tools/call", Want: "refused", Send: func(t *testing.T) string {
			g, _ := newGateway(t, time.Now, items())
			a := items()
			setUpstreams(g, Upstream{Name: "a", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Mcp-Method") == "tools/call" {
					rpcError(w, http.StatusOK, json.RawMessage(subID), -32000, "refused")
					return
				}
				a.ServeHTTP(w, r)
			})})
			return postID(g, caller("alice"), "tools/call", `"name":"a_x"`).Body.String()
		}},
		{Site: "route: Invalid params: a", Revision: modern, Method: "tools/call", Want: "is required", Send: at20260728("tools/call", "")},
		{Site: "route: Invalid params: a", Revision: legacy, Method: "tools/call", Want: "is required", Send: at20251125("tools/call", "")},
		{Site: "unknown: Unknown", Revision: modern, Method: "tools/call", Want: "Unknown tool", Send: at20260728("tools/call", `"name":"a_zz"`)},
		{Site: "unknown: Unknown", Revision: legacy, Method: "tools/call", Want: "Unknown tool", Send: at20251125("tools/call", `"name":"a_zz"`)},
		{Site: "unknown: Resource not found", Revision: modern, Method: "resources/read", Want: "Resource not found", Send: at20260728("resources/read", `"uri":"a+file:///zz"`)},
		{Site: "unknown: Resource not found", Revision: legacy, Method: "resources/read", Want: "Resource not found", Send: at20251125("resources/read", `"uri":"a+file:///zz"`)},
		{Site: "unavailable: The upstream", Revision: modern, Method: "tools/call", Want: "temporarily unavailable", Send: at20260728("tools/call", `"name":"b_y"`)},
		{Site: "unavailable: The upstream", Revision: modern, Method: "prompts/get", Want: "temporarily unavailable", Send: at20260728("prompts/get", `"name":"b_q"`)},

		// a call that waits for its client's answer
		{Site: "hold: map", Revision: modern, Method: "tools/call", Want: "input_required", Send: parked(nil)},
		{Site: "resume: Invalid params: inputResponses lacks the", Revision: modern, Method: "tools/call", Want: "inputResponses lacks", Send: parked(func(g *Gateway, state string) *httptest.ResponseRecorder {
			return postID(g, caller("alice"), "tools/call", `"name":"l_x","requestState":"`+state+`"`, elicits(`{}`))
		})},
		{Site: "stateError: Invalid or expired requestState", Revision: modern, Method: "tools/call", Want: "expired requestState", Send: parked(func(g *Gateway, state string) *httptest.ResponseRecorder {
			return postID(g, caller("bob"), "tools/call", resumeParams(state, "1"), elicits(`{}`))
		})},
		{Site: "unavailableRan: The upstream", Revision: modern, Method: "tools/call", Want: "the call may have run", Send: func(t *testing.T) string {
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { panic(http.ErrAbortHandler) }}, withParks(t, clock))
			return postID(g, caller("alice"), "tools/call", resumeParams(park(t, g, "alice"), "1"), elicits(`{}`)).Body.String()
		}},

		// listens, and a 2025-11-25 client's stream
		{Site: "serveListen: Invalid params: notifications", Revision: modern, Method: "subscriptions/listen", Want: "Invalid params: notifications", Send: at20260728("subscriptions/listen", `"notifications":"tools"`)},
		{Site: "serveListen: Method not found", Revision: modern, Method: "subscriptions/listen", Want: "Method not found", Send: at20260728("subscriptions/listen", "")}, // newGateway has no hub
		{Site: "serveListen: map", Revision: modern, Method: "subscriptions/listen", Want: "acknowledged", Send: listened},
		{Site: "serveListen: ListenComplete", Revision: modern, Method: "subscriptions/listen", Want: `"complete"`, Send: listened},
		{Site: "notices: map", Revision: modern, Method: "subscriptions/listen", Want: "tools/list_changed", Send: listened},
		{Site: "notices: map", Revision: legacy, Method: "initialize", Want: "tools/list_changed", Send: func(t *testing.T) string {
			g, _ := legacyGateway(t, legacyRing(t), time.Now, items())
			g.c.Changes = NewHub()
			sid := initialized(t, g, "alice")
			data := openStream(t, streamServer(t, g, time.Hour), "alice", sid)
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 })
			g.changed("user\x00alice", "a", Tools)
			return next(t, data)
		}},

		// the groups add-on
		{Site: "serveAddOn: Error", Revision: modern, Method: "groups/get", Want: "Group not found", Send: at20260728("groups/get", `"name":"zz"`)},
		{Site: "serveAddOn: writeResult", Revision: modern, Method: "groups/list", Want: `"groups"`, Breaks: notMCPs, Send: at20260728("groups/list", "")},
		{Site: "Serve: map", Revision: modern, Method: "groups/list", Want: `"groups"`, Breaks: notMCPs, Send: at20260728("groups/list", "")},
		{Site: "Serve: map #2", Revision: modern, Method: "groups/get", Want: `"a_x"`, Breaks: notMCPs, Send: at20260728("groups/get", `"name":"a"`)},

		// what byward sends an upstream
		{Site: "request: map", Revision: modern, Want: `"tools/call"`, Send: gotModern("tools/call", callsA)},
		{Site: "request: map", Revision: modern, Want: `"tools/list"`, Send: gotModern("tools/list", callsA)},
		{Site: "request: map", Revision: modern, Want: `"server/discover"`, Send: gotModern("server/discover", callsA)},
		{Site: "request: map", Revision: modern, Want: `"subscriptions/listen"`, Send: gotModern("subscriptions/listen", func(t *testing.T, g *Gateway) {
			listen(t, streamServer(t, g, time.Hour), "alice", allLists)
		})},
		{Site: "initialize: map", Revision: legacy, Want: `"initialize"`, Send: func(t *testing.T) string {
			var init string // fakelegacy keeps no initialize
			callsL()(t, legacyUpGateway(t, fakeclock.New(time.Now()), bywardAnswers(&fakelegacy.Upstream{}, func(_ http.ResponseWriter, _ *http.Request, body []byte) bool {
				if strings.Contains(string(body), `"initialize"`) {
					init = string(body)
				}
				return false
			})))
			return init
		}},
		{Site: "initialize: literal", Revision: legacy, Want: `"notifications/initialized"`, Send: got(&fakelegacy.Upstream{}, callsL())},
		{Site: "call: map", Revision: legacy, Want: `"tools/call"`, Send: got(&fakelegacy.Upstream{}, callsL())},
		{Site: "answer: map", Revision: legacy, Method: "elicitation/create", Want: `"accept"`, Send: got(&fakelegacy.Upstream{Ask: "elicitation/create"}, func(t *testing.T, g *Gateway) {
			served(g, "alice", "tools/call", resumeParams(park(t, g, "alice"), "1"), elicits(`{}`))
		})},
		{Site: "cancelLater: map", Revision: legacy, Want: `"notifications/cancelled"`, Send: got(&fakelegacy.Upstream{Hold: make(chan struct{}), HoldOn: "tools/call", Entered: entered}, func(t *testing.T, g *Gateway) {
			callsL(givenUpOnce(entered))(t, g)
			g.states["l"].closing.Wait()
		})},
		{Site: "refuse: Invalid Request: ambiguous message", Revision: legacy, Method: "elicitation/create", Want: "ambiguous message",
			Send: got(&fakelegacy.Upstream{Ask: "elicitation/create", AskID: `7`, RawAsk: strings.Replace(ask, `"id":7`, `"id":7,"id":7`, 1)}, callsL(elicits(`{}`)))},
		{Site: "refuse: Pong", Revision: legacy, Method: "ping", Want: `"result":{}`, Send: got(&fakelegacy.Upstream{Ask: "ping"}, callsL())},
		{Site: "refuse: Invalid params: the client has too many calls waiting for an answer", Revision: legacy, Method: "elicitation/create", Want: "too many calls", Send: got(&fakelegacy.Upstream{Ask: "elicitation/create"}, func(t *testing.T, g *Gateway) {
			park(t, g, "alice")
			served(g, "alice", "tools/call", `"name":"l_x"`, elicits(`{}`))
		}, func(c *Config) { c.Parks.PerCaller = 1 })},
		{Site: "refuse: Invalid params: an elicitation is answered only within the call it belongs to", Revision: legacy, Method: "elicitation/create", Want: "only within the call", Send: func(t *testing.T) string {
			l := &fakelegacy.Upstream{Notices: make(chan string)}
			return got(l, func(t *testing.T, g *Gateway) {
				callsL()(t, g)
				l.Notify(t, "s1", ask)
				waitFor(t, func() bool { return len(l.Answered()) == 1 })
			}, func(c *Config) { c.Changes = NewHub() })(t)
		}},
		{Site: "refuse: Invalid params: the client declared no elicitation capability for this request", Revision: legacy, Method: "elicitation/create", Want: "declared no elicitation", Send: got(&fakelegacy.Upstream{Ask: "elicitation/create"}, callsL())},
		{Site: "refuse: Method not found", Revision: legacy, Method: "roots/list", Want: "Method not found", Send: got(&fakelegacy.Upstream{Ask: "roots/list"}, callsL())},
		{Site: "refuse: Method not found #2", Revision: legacy, Method: "x/unknown", Want: "Method not found", Send: got(&fakelegacy.Upstream{Ask: "x/unknown"}, callsL())},
	})
}
