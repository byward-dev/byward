package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/token"
)

// lURL is the URL of legacyUpGateway's legacy upstream "l" in a sealingGateway.
const lURL = "https://l.example/mcp"

// sealingGateway is legacyUpGateway, with "l" at lURL, serving 2025-11-25 clients of resource "g",
// its sessions sealed with ring: it seals its clients' sessions with l into theirs (§10).
func sealingGateway(t *testing.T, ring *token.KeyRing, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) *Gateway {
	t.Helper()
	g, _ := sealingGatewayEvents(t, ring, clock, l, edit...)
	return g
}

// sealingGatewayEvents is sealingGateway and the events its gateway tells, as legacyUpGatewayEvents.
func sealingGatewayEvents(t *testing.T, ring *token.KeyRing, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) (*Gateway, *events) {
	t.Helper()
	sessions, _ := legacyGateway(t, ring, clock.Now)
	sealing := func(c *Config) {
		c.Resource, c.Sessions = sessions.c.Resource, sessions.c.Sessions
		c.Upstreams[0].URL = lURL
	}
	return legacyUpGatewayEvents(t, clock, l, append([]func(*Config){sealing}, edit...)...)
}

// sealedState is the state sid holds, as g opens it.
func sealedState(t *testing.T, g *Gateway, sid string) sessionState {
	t.Helper()
	var st sessionState
	if err := g.c.Sessions.Box.OpenJSON(strings.TrimPrefix(sid, mcpsession.Prefix), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// legacyCall is the text of a 2025-11-25 client's call to tool, for subject in session sid.
func legacyCall(t *testing.T, g http.Handler, subject, sid, tool string) string {
	t.Helper()
	return answerText(decoded(t, legacyPost(g, subject, sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"`+tool+`","arguments":{}}}`)))
}

// #969, ADR-0036 §3 as amended and §10 (P5-1, P5-5): a 2025-11-25 client's session with a 2025-11-25
// upstream is opened at its initialize and sealed into its session ID, and any replica adopts it: no
// initialize at another replica, the replicas' request IDs in the one upstream session never collide
// (the fake refuses a reused ID), even once a replica forgot it while idle and adopted it again, and
// no replica sends it a DELETE, idle or at shutdown.
func TestALegacyClientsUpstreamSessionIsOpenedAtInitializeAndAdoptedByAnyReplica(t *testing.T) {
	ring := legacyRing(t)
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g1, g2 := sealingGateway(t, ring, clock, l), sealingGateway(t, ring, clock, l)
	sid := initialized(t, g1, "tid:oid")
	if inits, _, _ := l.Record(); len(inits) != 1 {
		t.Fatalf("%d upstream sessions opened at initialize, want 1", len(inits))
	}
	if got, want := sealedState(t, g1, sid).Up, map[string]sealedSession{"l": {ID: "s1", URLHash: hashURL(lURL)}}; !maps.Equal(got, want) {
		t.Errorf("sealed upstream sessions %v, want %v: l's alone, none for the 2026-07-28 a", got, want)
	}
	for i, g := range []*Gateway{g2, g1, g2, g1} {
		if got := legacyCall(t, g, "tid:oid", sid, "l_x"); got != "s1:x" {
			t.Errorf("call %d: %q, want s1:x, in the sealed session", i, got)
		}
	}
	if inits, _, _ := l.Record(); len(inits) != 1 {
		t.Errorf("%d upstream sessions opened, want only the sealed one", len(inits))
	}
	clock.Advance(20 * time.Minute) // past SessionIdle, within the client session's Lifetime: each replica forgets s1, and adopts it again
	for _, g := range []*Gateway{g1, g2} {
		if got := legacyCall(t, g, "tid:oid", sid, "l_x"); got != "s1:x" {
			t.Errorf("a call once the replica adopted s1 again: %q, want s1:x, under request IDs s1 never had", got)
		}
	}
	clock.Advance(20 * time.Minute)
	for _, g := range []*Gateway{g1, g2} {
		postAs(g, "user", "modern", "tools/call", `"name":"l_x"`, time.Time{}) // expires the idle sessions
		if err := g.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if _, deletes, _ := l.Record(); slices.ContainsFunc(deletes, func(d string) bool { return strings.HasPrefix(d, "s1/") }) {
		t.Errorf("DELETEs %v: the sealed session s1 was ended", deletes)
	}
}

// #969, invariant 21: a sealed session is sent only to the upstream whose name and URL it was sealed
// for. An upstream given another URL since, or a state whose sessions sit under each other's names,
// falls back to a session of the replica's own, and the sealed ID never reaches the other server.
func TestASealedSessionIsSentOnlyToTheUpstreamItWasOpenedWith(t *testing.T) {
	const mURL = "https://m.example/mcp"
	ring := legacyRing(t)
	clock := fakeclock.New(time.Now())
	l, m := &fakelegacy.Upstream{}, &fakelegacy.Upstream{Prefix: "m"}
	withM := func(c *Config) { c.Upstreams = append(c.Upstreams, Upstream{Name: "m", Handler: m, URL: mURL}) }
	g := sealingGateway(t, ring, clock, l, withM)
	sid := initialized(t, g, "tid:oid")
	st := sealedState(t, g, sid)
	if st.Up["l"].ID != "s1" || st.Up["m"].ID != "ms1" {
		t.Fatalf("sealed %v, want l's s1 and m's ms1", st.Up)
	}
	st.Up["l"], st.Up["m"] = st.Up["m"], st.Up["l"]
	swapped, err := g.c.Sessions.Box.SealJSON(st, clock.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		g    *Gateway
		sid  string
	}{
		{"an upstream given another URL", sealingGateway(t, ring, clock, l, withM, func(c *Config) { c.Upstreams[0].URL = "https://elsewhere.example/mcp" }), sid},
		{"sessions under each other's names", g, mcpsession.Prefix + swapped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ls, ms := len(l.SentFrom(0)), len(m.SentFrom(0))
			if got := legacyCall(t, tc.g, "tid:oid", tc.sid, "l_x"); got == "s1:x" || !strings.HasSuffix(got, ":x") {
				t.Errorf("l_x answered %q, want an answer in a session of the replica's own", got)
			}
			if sent := l.SentFrom(ls); slices.Contains(sent, "s1") || slices.Contains(sent, "ms1") {
				t.Errorf("l got sessions %v: one sealed for another URL or another upstream", sent)
			}
			if sent := m.SentFrom(ms); slices.Contains(sent, "s1") { // m is listed too, in a session of its own
				t.Errorf("m got sessions %v: l's", sent)
			}
		})
	}
}

// ADR-0036 §14, #971: a stdio upstream (no URL) is never in a 2025-11-25 client's sealed session. It
// is not opened at the client's initialize, where a session would start a process no other replica
// can end, and a state that holds it anyway, under the hash every URL-less upstream shares, is not
// adopted: the client is served in a session of the replica's own.
func TestAStdioUpstreamsSessionIsNeverSealed(t *testing.T) {
	ring := legacyRing(t)
	clock := fakeclock.New(time.Now())
	l, s := &fakelegacy.Upstream{}, &fakelegacy.Upstream{Prefix: "s"}
	g := sealingGateway(t, ring, clock, l, func(c *Config) { c.Upstreams = append(c.Upstreams, Upstream{Name: "s", Handler: s}) })
	sid := initialized(t, g, "tid:oid")
	if inits, _, _ := s.Record(); len(inits) != 0 {
		t.Fatalf("%d sessions opened with the stdio upstream at initialize, want none", len(inits))
	}
	st := sealedState(t, g, sid)
	if got, want := st.Up, map[string]sealedSession{"l": {ID: "s1", URLHash: hashURL(lURL)}}; !maps.Equal(got, want) {
		t.Fatalf("sealed upstream sessions %v, want %v: l's alone", got, want)
	}
	st.Up["s"] = sealedSession{ID: "forged", URLHash: hashURL("")}
	forged, err := g.c.Sessions.Box.SealJSON(st, clock.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := legacyCall(t, g, "tid:oid", mcpsession.Prefix+forged, "s_x"); !strings.HasPrefix(got, "ss") || !strings.HasSuffix(got, ":x") {
		t.Errorf("s_x answered %q, want an answer in a session of the replica's own", got)
	}
	if sent := s.SentFrom(0); slices.Contains(sent, "forged") {
		t.Errorf("the stdio upstream got sessions %v: the sealed one", sent)
	}
}

// #969: an upstream that ended a sealed session (404) serves the client in a session of the replica's
// own from then on: the sealed ID cannot be replaced, so it is not sent again.
func TestAnUpstreamThatEndedASealedSessionServesItInTheReplicasOwn(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid := initialized(t, g, "tid:oid")
	l.Lock()
	delete(l.Live, "s1")
	l.Unlock()
	n := len(l.SentFrom(0))
	for i := range 2 {
		if got := legacyCall(t, g, "tid:oid", sid, "l_x"); got != "s2:x" {
			t.Errorf("call %d: %q, want s2:x", i, got)
		}
	}
	if sent := l.SentFrom(n); slices.Index(sent, "s1") != 0 || slices.Contains(sent[1:], "s1") {
		t.Errorf("sessions sent %v: s1 more than once after the upstream ended it", sent)
	}
}

// #969, ADR-0036 §5, §10: one upstream that hangs delays the client's initialize by ListTimeout at
// most, and is left out of its session; the others are sealed.
func TestAHangingUpstreamDelaysInitializeByListTimeoutAndIsLeftOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Hold: make(chan struct{}), HoldOn: "initialize"}
		m := &fakelegacy.Upstream{Prefix: "m"}
		g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) {
			c.Upstreams = append(c.Upstreams, Upstream{Name: "m", Handler: m, URL: "https://m.example/mcp"})
		})
		start := time.Now()
		sid := initialized(t, g, "tid:oid")
		if took := time.Since(start); took != g.c.ListTimeout {
			t.Errorf("initialize took %v, want ListTimeout, %v", took, g.c.ListTimeout)
		}
		if got := sealedState(t, g, sid).Up; len(got) != 1 || got["m"].ID != "ms1" {
			t.Errorf("sealed %v, want m's session alone", got)
		}
		close(l.Hold)
		if err := g.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

// #969, invariant 13: a session ID replayed by another caller, or at another resource, adopts none of
// its upstream sessions: it gets 404 before any upstream is reached.
func TestAReplayedSessionAdoptsNoUpstreamSession(t *testing.T) {
	ring := legacyRing(t)
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, ring, clock, l)
	sid := initialized(t, g, "tid:oid")
	other := sealingGateway(t, ring, clock, l, func(c *Config) { c.Resource = "other" })
	for _, tc := range []struct {
		name, subject string
		g             *Gateway
	}{
		{"another caller", "tid:other", g},
		{"another resource", "tid:oid", other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := len(l.SentFrom(0))
			w := legacyPost(tc.g, tc.subject, sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`)
			if w.Code != http.StatusNotFound {
				t.Errorf("%d %s, want 404", w.Code, w.Body)
			}
			if sent := l.SentFrom(n); len(sent) != 0 {
				t.Errorf("the upstream got %d requests, sessions %v", len(sent), sent)
			}
		})
	}
}

// #969: an upstream session ID too long to seal (over maxSealedSessionID) is ended at once, left out
// of the client's session, and the client is served in a session of the replica's own.
func TestAnUpstreamSessionTooLongToSealIsEndedAndLeftOut(t *testing.T) {
	long := strings.Repeat("p", maxSealedSessionID)
	l := &fakelegacy.Upstream{Prefix: long}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid := initialized(t, g, "tid:oid")
	g.states["l"].closing.Wait()
	if got := sealedState(t, g, sid).Up; len(got) != 0 {
		t.Errorf("sealed %v, want none", got)
	}
	if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{long + "s1/tid:oid"}) {
		t.Errorf("DELETEs %v, want the unsealed session's", deletes)
	}
	if got := legacyCall(t, g, "tid:oid", sid, "l_x"); got != long+"s2:x" {
		t.Errorf("l_x answered %q, want it in the replica's own session", got)
	}
}

// #969, ADR-0036 §10 (P5-4): with 10 legacy upstreams, each with a 64-character name and a session ID
// at maxSealedSessionID, and a client info near its own bound, the client's Mcp-Session-Id stays
// within the 8 KB header budget.
func TestTenSealedUpstreamSessionsStayWithinTheHeaderBudget(t *testing.T) {
	var ups []Upstream
	for i := range 10 {
		name := fmt.Sprintf("%02d", i) + strings.Repeat("u", 62)
		ups = append(ups, Upstream{Name: name, Handler: &fakelegacy.Upstream{Prefix: strings.Repeat("p", maxSealedSessionID-2)}, URL: "https://" + name + ".example/mcp"})
	}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{}, func(c *Config) { c.Upstreams = ups })
	body := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"` + strings.Repeat("n", 1900) + `","version":"1"}}}`
	w := legacyPost(g, "tid:oid", "", body)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || sid == "" {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	if got := sealedState(t, g, sid).Up; len(got) != 10 {
		t.Fatalf("%d upstream sessions sealed, want 10", len(got))
	}
	if n := len(mcpsession.Header) + len(": ") + len(sid); n > 8<<10 {
		t.Errorf("the session header is %d bytes, over the 8 KB budget", n)
	}
}

// #969: an upstream's session ID is sealed only when the upstream gave none, or 1 to
// maxSealedSessionID visible ASCII characters (2025-11-25 transport); any other is not sealed.
func TestOnlyAVisibleASCIISessionIDWithinTheBoundIsSealed(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"", true},
		{"!", true},
		{"~", true},
		{strings.Repeat("p", maxSealedSessionID), true},
		{strings.Repeat("p", maxSealedSessionID+1), false},
		{"a b", false},
		{"a\tb", false},
		{"a\x7f", false},
		{"a\x00", false},
		{"a\r\nX-Injected: 1", false},
		{"\u00e9", false},
	} {
		if got := sealable(tc.id); got != tc.want {
			t.Errorf("sealable(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

// #969: one caller's two client sessions each use the upstream session sealed into their own, never
// each other's (two MCP clients of one user).
func TestEachClientSessionOfOneCallerUsesItsOwnSealedUpstreamSession(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid1, sid2 := initialized(t, g, "tid:oid"), initialized(t, g, "tid:oid")
	for i, tc := range []struct{ sid, want string }{{sid1, "s1:x"}, {sid2, "s2:x"}, {sid1, "s1:x"}, {sid2, "s2:x"}} {
		if got := legacyCall(t, g, "tid:oid", tc.sid, "l_x"); got != tc.want {
			t.Errorf("call %d: %q, want %q", i, got, tc.want)
		}
	}
}

// #969, invariant 13: a replica holds an adopted session per caller and sealed ID: two callers never
// share one, not even for an upstream that gave no session ID.
func TestAnAdoptedSessionIsHeldPerCallerAndSessionID(t *testing.T) {
	st := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), &fakelegacy.Upstream{}).states["l"]
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	adopted := func(caller, id string) *legacySession {
		s, err := st.adopt(request{r: r, caller: caller}, id)
		if err != nil {
			t.Fatal(err)
		}
		st.release(s)
		return s
	}
	a := adopted("A", "")
	if adopted("B", "") == a || adopted("A", "x") == a || adopted("A", "") != a {
		t.Errorf("an adopted session shared by two callers or two session IDs, or not held for its own")
	}
}

// #969: adopted sessions count toward MaxSessions: past it one is forgotten,
// with no DELETE, since another replica may be using it.
func TestAdoptedSessionsPastMaxSessionsAreForgottenWithoutADelete(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) { c.MaxSessions = 1 })
	sids := []string{initialized(t, g, "tid:a"), initialized(t, g, "tid:b")}
	for i, subject := range []string{"tid:a", "tid:b", "tid:a"} {
		if got, want := legacyCall(t, g, subject, sids[i%2], "l_x"), fmt.Sprintf("s%d:x", i%2+1); got != want {
			t.Errorf("call %d: %q, want %q", i, got, want)
		}
		g.states["l"].mu.Lock()
		n := len(g.states["l"].sessions)
		g.states["l"].mu.Unlock()
		if n != 1 {
			t.Errorf("call %d: %d sessions held, want MaxSessions, 1", i, n)
		}
	}
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); len(deletes) != 0 {
		t.Errorf("DELETEs %v of adopted sessions", deletes)
	}
}

// lateInitialized holds l's initialized notification until release, deaf to its sender giving up, so
// l's session opens only after the client's initialize stopped waiting for it.
type lateInitialized struct {
	l       *fakelegacy.Upstream
	release chan struct{}
}

func (h lateInitialized) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if bytes.Contains(body, []byte(`"notifications/initialized"`)) {
		<-h.release
		r = r.WithContext(context.WithoutCancel(r.Context()))
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	h.l.ServeHTTP(w, r)
}

// #969: a session that opens only after ListTimeout is left out of the client's session, and ended.
func TestASessionThatOpensPastListTimeoutIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{}
		late := lateInitialized{l, make(chan struct{})}
		g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), late)
		sid := initialized(t, g, "tid:oid")
		if got := sealedState(t, g, sid).Up; len(got) != 0 {
			t.Errorf("sealed %v, want none", got)
		}
		close(late.release)
		synctest.Wait()
		if err := g.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if inits, deletes, _ := l.Record(); len(inits) != 1 || !slices.Equal(deletes, []string{"s1/tid:oid"}) {
			t.Errorf("initializes %v, DELETEs %v: want the late session s1 opened once and ended", inits, deletes)
		}
	})
}
