package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// sseEvents are the JSON messages of an event stream's data lines, in order.
func sseEvents(t *testing.T, w *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	for v := range ssedata.Read(w.Body) {
		var m map[string]any
		if err := json.Unmarshal([]byte(v), &m); err != nil {
			t.Fatalf("event %q: %v", v, err)
		}
		out = append(out, m)
	}
	return out
}

// askedCall starts a 2025-11-25 client's call to l_x at g, for subject in session sid, whose upstream
// asks during it; the call's answer comes on the channel once the upstream has had its answer.
func askedCall(g http.Handler, subject, sid string, edit ...func(*http.Request)) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- legacyPost(g, subject, sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`, edit...)
	}()
	return done
}

// #978, ADR-0036 §3's last build step: an elicitation/create a 2025-11-25 upstream sends in a sealed
// session during a 2025-11-25 client's call reaches the client on its POST stream, its ID namespaced
// by the upstream's name: "<upstream>.<the upstream's ID, base64url>". The client's answer, posted to
// another replica, gets 202 there and reaches the upstream with the upstream's own ID, byte for
// byte, a number still a number; the call then ends, as the stream's last event. An ask in URL mode
// passes on too, to a client that declared it.
func TestAnElicitationReachesTheClientsStreamAndItsAnswerTheUpstreamAtAnyReplica(t *testing.T) {
	for _, c := range []struct{ name, askID, seen, mode, caps string }{
		{"a string ID", `"up-1"`, "l.InVwLTEi", "", `{"elicitation":{}}`},
		{"a number ID", `7`, "l.Nw", "", `{"elicitation":{}}`},
		{"a negative number ID", `-15`, "l.LTE1", "", `{"elicitation":{}}`},
		{"URL mode, which the client declared", `"up-1"`, "l.InVwLTEi", "url", `{"elicitation":{"form":{},"url":{}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: "elicitation/create", AskID: c.askID, Mode: c.mode}
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			var logs bytes.Buffer // the replica taking the answer logs at DEBUG: nothing of the answer, which may be sensitive (§3)
			rc := g.c
			rc.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			replica := New(rc)
			sid := legacyPost(g, "tid:oid", "", initializeDeclaring(c.caps)).Header().Get("Mcp-Session-Id")
			call := askedCall(g, "tid:oid", sid)
			answer := `{"jsonrpc":"2.0","id":"` + c.seen + `","result":{"action":"accept","content":{"name":"ada-canary-51c3"}}}`
			if w := legacyPost(replica, "tid:oid", sid, answer); w.Code != http.StatusAccepted {
				t.Fatalf("the client's answer at another replica: %d %s, want 202", w.Code, w.Body)
			}
			w := <-call
			if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
				t.Fatalf("the call's answer is %q: %s; want an event stream", ct, w.Body)
			}
			events := sseEvents(t, w)
			if len(events) != 2 || events[0]["method"] != "elicitation/create" || events[0]["id"] != c.seen {
				t.Fatalf("events %v; want the upstream's request with ID %s, then the call's answer", events, c.seen)
			}
			if params, _ := events[0]["params"].(map[string]any); c.mode != "" && params["mode"] != c.mode {
				t.Errorf("the request passed on has params %v, want mode %s", params, c.mode)
			}
			if text := answerText(events[1]); !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"id":`+c.askID+`,`) || !strings.Contains(text, `"name":"ada-canary-51c3"`) {
				t.Errorf("the call ended with %s; want it to end once the upstream got the client's answer to %s", text, c.askID)
			}
			if strings.Contains(logs.String(), "canary-51c3") {
				t.Errorf("the replica taking the answer logged it: %s", logs.String())
			}
		})
	}
}

// A client's answer to an upstream's elicitation carries the query and address of the request that brought it, which can
// be another client's of the same user than the one whose request opened the session (#1321).
func TestAnElicitationsAnswerCarriesItsOwnClientsQueryAndAddress(t *testing.T) {
	from := func(query, remote string) func(*http.Request) {
		return func(r *http.Request) { r.URL.RawQuery, r.RemoteAddr = query, remote }
	}
	opener, answerer := from("a=1", "192.0.2.1:1000"), from("b=2#c", "192.0.2.2:2000")
	for _, c := range []struct {
		client string
		ask    func(t *testing.T, l http.Handler) // has the upstream ask in opener's call, and answerer answer
	}{
		{"2026-07-28", func(t *testing.T, l http.Handler) {
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, l, withParks(t, clock))
			state := inputRequired(t, served(g, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{}`), opener))
			served(g, "tid:oid", "tools/call", resumeOf(`"name":"l_x"`, state, "1"), elicits(`{}`), answerer)
		}},
		{"2025-11-25", func(t *testing.T, l http.Handler) {
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", initializeBody, opener).Header().Get("Mcp-Session-Id")
			call := askedCall(g, "tid:oid", sid, opener)
			if w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":"l.InVwLTEi","result":{"action":"decline"}}`, answerer); w.Code != http.StatusAccepted {
				t.Fatalf("the client's answer: %d %s, want 202", w.Code, w.Body)
			}
			<-call
		}},
	} {
		t.Run(c.client, func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: "elicitation/create", AskID: `"up-1"`}
			c.ask(t, l)
			l.Lock()
			defer l.Unlock()
			if len(l.Answers) != 1 {
				t.Fatalf("the upstream got the answers %q, want one", l.Answers)
			}
			got := l.Calls[slices.Index(l.Bodies, l.Answers[0])]
			if got.URL.RawQuery != "b=2#c" || got.RemoteAddr != "192.0.2.2:2000" {
				t.Errorf("the answer reached the upstream with the query %q from %s, want its own client's", got.URL.RawQuery, got.RemoteAddr)
			}
		})
	}
}

// relayID names the upstream before the upstream's own ID, so two upstreams asking with one ID are
// told apart; parseRelayID gives back the ID byte for byte, and refuses any ID relayID did not make.
func TestARelayedRequestsIDNamesItsUpstream(t *testing.T) {
	for _, c := range []struct{ upstream, id, want string }{
		{"l", `7`, `"l.Nw"`},
		{"m", `7`, `"m.Nw"`},
		{"l", `"up-1"`, `"l.InVwLTEi"`},
		{"l", `"~~"`, `"l.In5-Ig"`}, // the URL alphabet: '-' where standard base64 has '+'
	} {
		got := relayID(c.upstream, json.RawMessage(c.id))
		if string(got) != c.want {
			t.Errorf("relayID(%s, %s) = %s, want %s", c.upstream, c.id, got, c.want)
		}
		if u, raw, ok := parseRelayID(got); !ok || u != c.upstream || string(raw) != c.id {
			t.Errorf("parseRelayID(%s) = %s %s %v", got, u, raw, ok)
		}
	}
	// a number, no upstream, no ID, not base64url, {}, null, and IDs that are not JSON: 07, "abc, 7}
	for _, id := range []string{`7`, `"l"`, `".Nw"`, `"l.!!"`, `"l.e30"`, `"l.bnVsbA"`, `null`, `"l.MDc"`, `"l.ImFiYw"`, `"l.N30"`, `"l.MTIz!"`} { // the last: base64url for 123, then a byte outside it
		if _, _, ok := parseRelayID(json.RawMessage(id)); ok {
			t.Errorf("parseRelayID(%s) accepted", id)
		}
	}
}

// In a sealed session of a client that declared elicitation, sampling and roots, only an
// elicitation/create reaches the client: the upstream's ping gets its empty result from byward, and
// sampling or roots, which byward never offers, get -32601, as in a session of the replica's own (§3).
func TestOnlyAnElicitationIsRelayedToTheClient(t *testing.T) {
	declared := initializeDeclaring(`{"elicitation":{},"sampling":{},"roots":{}}`)
	for _, c := range []struct{ ask, want string }{
		{"ping", `"result":{}`},
		{"sampling/createMessage", `"code":-32601`},
		{"roots/list", `"code":-32601`},
	} {
		t.Run(c.ask, func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: c.ask}
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", declared).Header().Get("Mcp-Session-Id")
			w := <-askedCall(g, "tid:oid", sid)
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("the call's answer is %q: %s; want no stream, nothing relayed", ct, w.Body)
			}
			if text := answerText(decoded(t, w)); !strings.Contains(text, c.want) {
				t.Errorf("the upstream's %s got %s, want %s", c.ask, text, c.want)
			}
		})
	}
}

// The replica a client's answer reaches adopts the sealed session to post it, then releases it, so
// such sessions count toward MaxSessions and are forgotten past it, as a call's are
// (TestAdoptedSessionsPastMaxSessionsAreForgottenWithoutADelete).
func TestSessionsAdoptedForAnAnswerStayWithinMaxSessions(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) { c.MaxSessions = 1 })
	replica := New(g.c)
	for _, subject := range []string{"tid:a", "tid:b", "tid:c"} {
		sid := initialized(t, g, subject)
		if w := legacyPost(replica, subject, sid, `{"jsonrpc":"2.0","id":"l.Nw","result":{"action":"decline"}}`); w.Code != http.StatusAccepted {
			t.Fatalf("%s's answer: %d %s, want 202", subject, w.Code, w.Body)
		}
		replica.states["l"].mu.Lock()
		n := len(replica.states["l"].sessions)
		replica.states["l"].mu.Unlock()
		if n != 1 {
			t.Errorf("after %s's answer: %d sessions held, want MaxSessions, 1", subject, n)
		}
	}
}

// A session sealed for a 2025-11-25 client declares to its upstream the client's own elicitation,
// each form or url mode it declared as {}, and nothing else: never sampling or roots (§3), nor the
// client's own value for a mode, which a strict upstream could refuse and so drop the era verdict
// every caller shares (#1205). A client that declared no elicitation gets a session that declares none.
func TestASealedSessionDeclaresOnlyTheClientsElicitation(t *testing.T) {
	for _, c := range []struct{ client, want string }{
		{`{"elicitation":{"form":{},"url":{},"other":{}},"sampling":{},"roots":{"listChanged":true}}`, `{"elicitation":{"form":{},"url":{}}}`},
		{`{"elicitation":{}}`, `{"elicitation":{}}`},
		{`{"sampling":{}}`, `{}`},
		{`{"elicitation":null}`, `{}`},
		{`{"elicitation":{"form":"junk","url":{"x":[1]}}}`, `{"elicitation":{"form":{},"url":{}}}`},
		{`{"elicitation":{"form":null,"url":true}}`, `{"elicitation":{"form":{},"url":{}}}`},
	} {
		l := &fakelegacy.Upstream{}
		g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
		legacyPost(g, "tid:oid", "", initializeDeclaring(c.client))
		l.Lock()
		got := slices.Clone(l.Caps)
		l.Unlock()
		if !slices.Equal(got, []string{c.want}) {
			t.Errorf("client capabilities %s: the upstream was declared %v, want %s", c.client, got, c.want)
		}
	}
}

// ADR-0036 §3 as amended (#976, #978): one rule for what a session with a legacy upstream declares,
// and its key carries it. One caller's sessions of the replica's own are keyed by the variant its
// clients declare, none or form, a client declaring form and url sharing the form one, which declares
// form only; a session sealed for a 2025-11-25 client that declared form and url declares both, under
// a key of its own sealed ID, so no form-only session's client is ever sent a URL-mode ask.
func TestEachSessionsKeyCarriesWhatItDeclares(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), clock, l, withParks(t, clock))
	served(g, "tid:oid", "tools/call", `"name":"l_x"`)
	served(g, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{}`))
	served(g, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{"form":{},"url":{}}`))
	legacyPost(g, "tid:oid", "", initializeDeclaring(`{"elicitation":{"form":{},"url":{}}}`))
	st := g.c.Upstreams[0].st
	l.Lock()
	caps := slices.Clone(l.Caps)
	l.Unlock()
	got := map[string]string{}
	st.mu.Lock()
	for k, s := range st.sessions {
		n, err := strconv.Atoi(strings.TrimPrefix(s.id, "s"))
		if err != nil || n < 1 || n > len(caps) {
			t.Fatalf("session %q under %q: not one the upstream opened", s.id, k)
		}
		got[k] = caps[n-1]
	}
	st.mu.Unlock()
	want := map[string]string{
		"user\x00tid:oid":                 `{}`,
		"user\x00tid:oid\x00elicitation":  `{"elicitation":{}}`,
		adoptKey("user\x00tid:oid", "s3"): `{"elicitation":{"form":{},"url":{}}}`,
	}
	if !maps.Equal(got, want) {
		t.Errorf("sessions by key %q, want %q", got, want)
	}
}

// ADR-0036 §3 as amended (#978): a call waiting on a passed-on elicitation counts toward its caller's
// cap of parked calls, until it ends, so one caller who never answers cannot hold every in-flight
// slot. Past the cap the upstream's ask gets -32602, and the call ends with the upstream's own
// answer: byward does not fail it. Another caller's ask still passes on.
func TestAPassedOnElicitationCountsTowardItsCallersCap(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create"} // asks up-1, up-2, up-3 in turn
	clock := fakeclock.New(time.Now())
	g, ev := sealingGatewayEvents(t, legacyRing(t), clock, l, func(c *Config) { c.Parks.PerCaller = 1 })
	sidA, sidB := legacyPost(g, "a", "", initializeBody).Header().Get("Mcp-Session-Id"), legacyPost(g, "b", "", initializeBody).Header().Get("Mcp-Session-Id")
	st := g.c.Upstreams[0].st
	waiting := func(caller string) func() bool {
		return func() bool { st.mu.Lock(); defer st.mu.Unlock(); return st.parked["user\x00"+caller] == 1 }
	}
	first := askedCall(g, "a", sidA)
	waitFor(t, waiting("a"))
	over := <-askedCall(g, "a", sidA)
	if ct := over.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("a's call past the cap answered %q, want JSON: its ask is not passed on", ct)
	}
	if text := answerText(decoded(t, over)); !strings.Contains(text, `"id":"up-2"`) || !strings.Contains(text, `"code":-32602`) || !strings.Contains(text, "too many calls waiting") {
		t.Errorf("a's call past the cap ended with %s; want the upstream's own answer, its ask up-2 refused -32602", text)
	}
	other := askedCall(g, "b", sidB)
	waitFor(t, waiting("b"))
	for _, c := range []struct{ subject, sid, id string }{{"a", sidA, `"up-1"`}, {"b", sidB, `"up-3"`}} {
		answer := `{"jsonrpc":"2.0","id":` + string(relayID("l", json.RawMessage(c.id))) + `,"result":{"action":"decline"}}`
		if w := legacyPost(g, c.subject, c.sid, answer); w.Code != http.StatusAccepted {
			t.Fatalf("%s's answer: %d %s, want 202", c.subject, w.Code, w.Body)
		}
	}
	for _, call := range []<-chan *httptest.ResponseRecorder{first, other} {
		if events := sseEvents(t, <-call); len(events) != 2 || events[0]["method"] != "elicitation/create" {
			t.Errorf("events %v; want the passed-on ask, then the call's answer", events)
		}
	}
	waitFor(t, func() bool { st.mu.Lock(); defer st.mu.Unlock(); return len(st.parked) == 0 })
	if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l elicitation/create park_cap"}) {
		t.Errorf("refusals told %v, want a's second ask, past the cap", got)
	}
}

// An elicitation nothing can carry is refused, -32602, and never dropped: the call goes on and ends
// with the upstream's own answer, as JSON. Nothing carries it for a client that declared no
// elicitation, for one that cannot read an event stream, or in a session of the replica's own (here,
// one whose ID could not be sealed), whose ID the client's answer could not name at another replica;
// that session declares no capability. Nor for an ask in a mode the client did not declare, which
// an upstream that keeps to its session's capabilities never sends: as a session of the replica's own
// refuses it. Each refusal is told to AskRefused.
func TestAnElicitationNothingCarriesIsRefusedNotDropped(t *testing.T) {
	for _, c := range []struct {
		name   string
		caps   string
		mode   string
		prefix string
		edit   func(*http.Request)
	}{
		{"no elicitation declared", `{}`, "", "", nil},
		{"no event stream accepted", `{"elicitation":{}}`, "", "", func(r *http.Request) { r.Header.Set("Accept", "application/json") }},
		{"a session of the replica's own", `{"elicitation":{}}`, "", strings.Repeat("x", maxSealedSessionID), nil},
		{"URL mode, which a form-only client did not declare", `{"elicitation":{}}`, "url", "", nil},
		{"form mode, which a URL-only client did not declare", `{"elicitation":{"url":{}}}`, "form", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Mode: c.mode, Prefix: c.prefix}
			g, ev := sealingGatewayEvents(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", initializeDeclaring(c.caps)).Header().Get("Mcp-Session-Id")
			var edit []func(*http.Request)
			if c.edit != nil {
				edit = append(edit, c.edit)
			}
			w := <-askedCall(g, "tid:oid", sid, edit...)
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("the call's answer is %q, want JSON", ct)
			}
			if text := answerText(decoded(t, w)); !strings.Contains(text, `"id":"up-1"`) || !strings.Contains(text, `"code":-32602`) {
				t.Errorf("the call ended with %s; want it to end once the upstream got -32602 for up-1", text)
			}
			if c.prefix != "" {
				l.Lock()
				caps := slices.Clone(l.Caps)
				l.Unlock()
				if caps[len(caps)-1] != `{}` {
					t.Errorf("the replica's own session declared %s, want {}", caps[len(caps)-1])
				}
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l elicitation/create not_declared"}) {
				t.Errorf("refusals told %v, want the one elicitation, not declared", got)
			}
		})
	}
}

// Invariants 13 and 21 (#978): the client's answer goes only into a session sealed for it, for the
// upstream its ID names, at that upstream's URL. An ID that names an upstream with no session sealed
// for this client, an upstream the gateway has not, one removed or whose URL changed since, or no
// upstream at all is refused, 400 -32600, and the answer is sent to no upstream.
func TestAnAnswerNamingNoSealedSessionOfTheClientIsRefusedAndSentNowhere(t *testing.T) {
	for _, c := range []struct {
		name string
		id   string
		url  string // l's URL at the replica the answer reaches; lURL when "", l gone when "-", and l no longer serving the caller when "unserved"
	}{
		{"an upstream with no sealed session", `"a.Nw"`, ""},
		{"an upstream the gateway has not", `"zz.Nw"`, ""},
		{"removed since", `"l.Nw"`, "-"},
		{"another URL since", `"l.Nw"`, "https://elsewhere.example/mcp"},
		{"no longer serving the caller", `"l.Nw"`, "unserved"},
		{"no upstream", `7`, ""},
		{"an ID that is not JSON inside", `"l.MDc"`, ""}, // 07
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", initializeBody).Header().Get("Mcp-Session-Id")
			cfg := g.c
			switch c.url {
			case "":
			case "-":
				cfg.Upstreams = slices.DeleteFunc(slices.Clone(cfg.Upstreams), func(u Upstream) bool { return u.Name == "l" })
			case "unserved":
				cfg.Serves = func(_ *http.Request, upstream string) bool { return upstream != "l" }
			default:
				cfg.Upstreams = slices.Clone(cfg.Upstreams)
				cfg.Upstreams[0].URL = c.url
			}
			var logs bytes.Buffer // nothing of the refused answer is logged either, even at DEBUG (§3)
			cfg.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			replica := New(cfg)
			before := len(l.SentFrom(0))
			w := legacyPost(replica, "tid:oid", sid, `{"jsonrpc":"2.0","id":`+c.id+`,"result":{"action":"accept","content":{"secret":"canary-0d27"}}}`)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":-32600`) {
				t.Errorf("the answer: %d %s, want 400 -32600", w.Code, w.Body)
			}
			if sent := l.SentFrom(before); len(sent) != 0 {
				t.Errorf("l got %d requests after the answer, want none: %v", len(sent), sent)
			}
			if strings.Contains(logs.String(), "canary-0d27") {
				t.Errorf("the refused answer is logged: %s", logs.String())
			}
		})
	}
}

// failingWrites is a client that has gone: nothing written to it arrives.
type failingWrites struct{ http.ResponseWriter }

func (failingWrites) Write([]byte) (int, error) { return 0, errors.New("the client has gone") }

// An elicitation that cannot be written to the client's stream is refused, never dropped: the
// upstream gets -32602 rather than waiting for an answer that cannot come.
func TestAnElicitationTheClientsStreamCannotTakeIsRefused(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid := legacyPost(g, "tid:oid", "", initializeBody).Header().Get("Mcp-Session-Id")
	gone := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeHTTP(failingWrites{w}, r) })
	legacyPost(gone, "tid:oid", sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`)
	l.Lock()
	defer l.Unlock()
	if len(l.Answers) != 1 || !strings.Contains(l.Answers[0], `"code":-32602`) {
		t.Errorf("the upstream got %v, want one -32602", l.Answers)
	}
}

// Invariant 13 (#978): another caller presenting a client's session ID gets 404, and its answer never
// reaches the client's upstream session.
func TestAnotherCallersAnswerNeverReachesTheClientsUpstreamSession(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid := legacyPost(g, "tid:oid", "", initializeBody).Header().Get("Mcp-Session-Id")
	before := len(l.SentFrom(0))
	if w := legacyPost(g, "tid:other", sid, `{"jsonrpc":"2.0","id":"l.Nw","result":{"action":"accept"}}`); w.Code != http.StatusNotFound {
		t.Errorf("another caller's answer: %d %s, want 404", w.Code, w.Body)
	}
	if sent := l.SentFrom(before); len(sent) != 0 {
		t.Errorf("l got %v after another caller's answer, want nothing", sent)
	}
}

// An answer the upstream does not take is 502, never 404, which would tell a 2025-11-25 client its own
// session ended: the upstream refuses it (404), ended the session at an earlier call, or breaks off.
// The WARN names the upstream and holds nothing of the answer, which may be sensitive (§3).
func TestAnAnswerTheUpstreamDoesNotTakeIs502AndNeverLogged(t *testing.T) {
	const canary = "canary-7f3a9e"
	for _, c := range []struct {
		name  string
		since func(l *fakelegacy.Upstream, down *atomic.Bool, g http.Handler, sid string)
	}{
		{"it answers 404", func(l *fakelegacy.Upstream, _ *atomic.Bool, _ http.Handler, _ string) {
			l.Lock()
			l.Always = true // every request in a session now gets 404: the upstream ended it
			l.Unlock()
		}},
		{"it ended the session at an earlier call", func(l *fakelegacy.Upstream, _ *atomic.Bool, g http.Handler, sid string) {
			l.Lock()
			l.Always = true
			l.Unlock()
			legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`) // its 404 marks the session gone
			l.Lock()
			l.Always = false // so only the gone mark can refuse the answer
			l.Unlock()
		}},
		{"it breaks off", func(_ *fakelegacy.Upstream, down *atomic.Bool, _ http.Handler, _ string) { down.Store(true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			l := &fakelegacy.Upstream{}
			var down atomic.Bool
			up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if down.Load() && bytes.Contains(b, []byte(`"result"`)) {
					panic(http.ErrAbortHandler)
				}
				r.Body = io.NopCloser(bytes.NewReader(b))
				l.ServeHTTP(w, r)
			})
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), up, func(c *Config) {
				c.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			})
			sid := legacyPost(g, "tid:oid", "", initializeBody).Header().Get("Mcp-Session-Id")
			c.since(l, &down, g, sid)
			w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":"l.Nw","result":{"action":"accept","content":{"secret":"`+canary+`"}}}`)
			if w.Code != http.StatusBadGateway {
				t.Errorf("the answer: %d %s, want 502", w.Code, w.Body)
			}
			if !strings.Contains(logs.String(), "upstream=l") || strings.Contains(logs.String(), canary) {
				t.Errorf("the log %q: want a line naming upstream l, and nothing of the answer", logs.String())
			}
		})
	}
}

// Once the client's answer to its request has begun, nothing more is relayed on it: an upstream's
// request after that is refused. The answer begins when its header is taken (writeJSON sets it
// unlocked, then writes): a relay after that would write the same map, or put events in an
// application/json body.
func TestNothingIsRelayedOnceTheClientsAnswerHasBegun(t *testing.T) {
	const answer = `{"jsonrpc":"2.0","id":1,"result":{}}`
	for name, begin := range map[string]func(*clientStream){
		"its header taken": func(cs *clientStream) { cs.Header().Set("Content-Type", "application/json") },
		"its header sent":  func(cs *clientStream) { cs.WriteHeader(http.StatusOK) },
		"its body sent":    func(cs *clientStream) { _, _ = cs.Write([]byte(answer)) },
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			cs := &clientStream{w: w, ctx: context.Background(), id: json.RawMessage(`1`), every: time.Hour}
			begin(cs)
			if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err == nil {
				t.Error("relayed after the answer began")
			}
			_, _ = cs.Write([]byte(answer))
			if body := w.Body.String(); strings.Contains(body, "elicitation") || strings.Contains(body, "event:") {
				t.Errorf("the answer %q holds the late request or events", body)
			}
		})
	}
}

// lockedRecorder is an http.ResponseWriter whose body may be read while another goroutine writes it.
type lockedRecorder struct {
	mu     sync.Mutex
	header http.Header
	body   strings.Builder
}

func (w *lockedRecorder) Header() http.Header { return w.header }
func (w *lockedRecorder) WriteHeader(int)     {}
func (w *lockedRecorder) Flush()              {}

func (w *lockedRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}

func (w *lockedRecorder) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.String()
}

// While the client answers a passed-on elicitation, its stream is quiet for as long as the person
// takes: it gets a keep-alive each period, so no proxy's idle timeout ends it before the call's
// answer; once that answer is written, they stop.
func TestAStreamWaitingOnTheClientsAnswerIsKeptAlive(t *testing.T) {
	w := &lockedRecorder{header: http.Header{}}
	cs := &clientStream{w: w, ctx: context.Background(), id: json.RawMessage(`1`), every: time.Millisecond}
	if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.Count(w.String(), ":\r\n") >= 2 })
	if _, err := cs.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); err != nil {
		t.Fatal(err)
	}
	answered := w.String()
	time.Sleep(20 * time.Millisecond) // twenty periods: a keep-alive still running would write
	if got := w.String(); got != answered || !strings.HasSuffix(got, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n") {
		t.Errorf("the stream after its answer: %q; want it to end with the answer, nothing after", got)
	}
}

// A passed-on call the upstream asks twice counts once toward its caller's cap: with a cap of one,
// both asks reach the client, and the call ends with the upstream's answer, nothing refused.
func TestACallAskedTwiceCountsOnceTowardItsCallersCap(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2, AskID: `"up-1"`}
	g, ev := sealingGatewayEvents(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) { c.Parks.PerCaller = 1 })
	sid := legacyPost(g, "a", "", initializeBody).Header().Get("Mcp-Session-Id")
	st := g.c.Upstreams[0].st
	call := askedCall(g, "a", sid)
	waitFor(t, func() bool { st.mu.Lock(); defer st.mu.Unlock(); return st.parked["user\x00a"] == 1 })
	for _, id := range []string{`"up-1"`, `"up-2"`} {
		answer := `{"jsonrpc":"2.0","id":` + string(relayID("l", json.RawMessage(id))) + `,"result":{"action":"decline"}}`
		if w := legacyPost(g, "a", sid, answer); w.Code != http.StatusAccepted {
			t.Fatalf("the answer to %s: %d %s, want 202", id, w.Code, w.Body)
		}
	}
	if events := sseEvents(t, <-call); len(events) != 3 || events[0]["method"] != "elicitation/create" || events[1]["method"] != "elicitation/create" {
		t.Errorf("events %v; want both asks, then the call's answer", events)
	}
	if got := ev.recorded(&ev.refused); len(got) != 0 {
		t.Errorf("refusals told %v, want none", got)
	}
}

// The gateway's own period (Config.keepAlive) reaches a client's stream: a call waiting on the client's
// answer, read as it is written, gets keep-alives before the answer.
func TestTheGatewaysKeepAlivePeriodReachesAClientsStream(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) { c.keepAlive = 10 * time.Millisecond })
	sid := legacyPost(g, "tid:oid", "", initializeBody).Header().Get("Mcp-Session-Id")
	meta := resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}
	srv := httptest.NewServer(resource.Guard(meta, fixedIdentity(caller("tid:oid")), nil, typed(g)))
	t.Cleanup(srv.Close)
	r, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer client-token") // as legacyPostID: fixedIdentity stands for the token's check
	r.Header.Set(mcpsession.Header, sid)
	r.Header.Set("MCP-Protocol-Version", LegacyVersion)
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("the call: %d %s", resp.StatusCode, b)
	}
	buf := make([]byte, 0, 1024)
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(string(buf), ":\r\n"); {
		if time.Now().After(deadline) {
			t.Fatalf("no keep-alive in %q", buf)
		}
		p := make([]byte, 256)
		n, err := resp.Body.Read(p)
		if err != nil {
			t.Fatalf("%v after %q", err, buf)
		}
		buf = append(buf, p[:n]...)
	}
	if w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":"l.InVwLTEi","result":{"action":"decline"}}`); w.Code != http.StatusAccepted {
		t.Fatalf("the answer: %d %s, want 202", w.Code, w.Body)
	}
	rest, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(rest), `"id":9`) {
		t.Errorf("the stream after the keep-alives: %q; want the call's answer", rest)
	}
}

// Once the call's answer is written, the stream's keep-alives end: their goroutine is gone, not left
// ticking for each elicitation ever passed on.
func TestAStreamsKeepAlivesEndWithItsAnswer(t *testing.T) {
	w := &lockedRecorder{header: http.Header{}}
	cs := &clientStream{w: w, ctx: context.Background(), id: json.RawMessage(`1`), every: time.Hour}
	if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		buf := make([]byte, 1<<20)
		return !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "(*clientStream).keepAlive")
	})
}

// On a stream, an answer that is not a JSON message (an HTTP error's text, which the core writes as
// such) becomes the client request's -32603, its stream's last event: the client always gets a
// JSON-RPC answer.
func TestAnAnswerThatIsNotJSONOnAStreamIsAnInternalError(t *testing.T) {
	w := &lockedRecorder{header: http.Header{}}
	cs := &clientStream{w: w, ctx: context.Background(), id: json.RawMessage(`1`), every: time.Hour}
	if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Write([]byte("Bad Gateway\n")); err != nil {
		t.Fatal(err)
	}
	if got := w.String(); !strings.HasSuffix(got, "data: {\"error\":{\"code\":-32603,\"message\":\"Internal error\"},\"id\":1,\"jsonrpc\":\"2.0\"}\n\n") {
		t.Errorf("the stream %q; want it to end with -32603 for request 1", got)
	}
}
