//go:build linux || darwin

package stdio

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// modernBody is a 2026-07-28 request: id and method, extra _meta fields (JSON, may be empty), and
// extra params fields (JSON, may be empty).
func modernBody(id, method, meta, params string) string {
	m := `"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}`
	if meta != "" {
		m += "," + meta
	}
	p := `"_meta":{` + m + `}`
	if params != "" {
		p += "," + params
	}
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{` + p + `}}`
}

// modernHeaders are the request metadata headers a compliant client sends for body: the protocol
// version, the method, and Mcp-Name where the method mirrors params.name or params.uri.
func modernHeaders(body string) []string {
	var m struct {
		Method string
		Params struct{ Name, URI *string }
	}
	_ = json.Unmarshal([]byte(body), &m)
	h := []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", m.Method}
	switch {
	case (m.Method == "tools/call" || m.Method == "prompts/get") && m.Params.Name != nil:
		h = append(h, "Mcp-Name", *m.Params.Name)
	case m.Method == "resources/read" && m.Params.URI != nil:
		h = append(h, "Mcp-Name", *m.Params.URI)
	}
	return h
}

// modern posts a 2026-07-28 request as user, with the headers a compliant client sends.
func (b *bridgeHarness) modern(t *testing.T, user, body string) *http.Response {
	t.Helper()
	return b.modernCtx(t, context.Background(), user, body)
}

func (b *bridgeHarness) modernCtx(t *testing.T, ctx context.Context, user, body string) *http.Response {
	t.Helper()
	return b.do(t, ctx, http.MethodPost, user, "", body, modernHeaders(body)...)
}

func newModernBridge(t *testing.T, edit func(*Config)) *bridgeHarness {
	t.Helper()
	return newBridge(t, func(c *Config) {
		c.Command = []string{fakeBin, "-modern"}
		if edit != nil {
			edit(c)
		}
	})
}

// lastResult is the JSON-RPC result of the last event, with its id.
func lastResult(t *testing.T, events []string) (id string, result json.RawMessage) {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no events")
	}
	var m struct {
		ID     json.RawMessage
		Result json.RawMessage
	}
	if err := json.Unmarshal([]byte(events[len(events)-1]), &m); err != nil {
		t.Fatalf("last event %q: %v", events[len(events)-1], err)
	}
	return string(m.ID), m.Result
}

// fetch posts body as alice and returns the SSE data lines; it never calls t.Fatal, so goroutines
// may use it.
func (b *bridgeHarness) fetch(body string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.srv.URL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	setHeaders(req.Header, "alice", "", modernHeaders(body)...)
	res, err := b.srv.Client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	var events []string
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			events = append(events, d)
		}
	}
	return events, sc.Err()
}

// waitEnded waits, bounded by guard, until c's process has ended and its cleanup has run.
func waitEnded(t *testing.T, c *userConn) {
	t.Helper()
	select {
	case <-c.ended:
	case <-time.After(guard):
		t.Fatal("the userConn of a stopped process never ended")
	}
}

// stops counts the "stopping upstream process" records with reason.
func (b *bridgeHarness) stops(reason string) int {
	n := 0
	for _, r := range b.log.with("stopping upstream process") {
		if r.attrs["reason"] == reason {
			n++
		}
	}
	return n
}

func TestModernRequestsOfAUserShareOneUpstreamProcessUnderTheirOwnIDs(t *testing.T) {
	b := newModernBridge(t, nil)
	for i, id := range []string{`1`, `"a"`, `1`} {
		got := readEvents(t, b.modern(t, "alice", modernBody(id, "echo", "", fmt.Sprintf(`"n":%d`, i))))
		gotID, res := lastResult(t, got)
		if gotID != id || !strings.Contains(string(res), fmt.Sprintf(`"n":%d`, i)) {
			t.Fatalf("request %d: id %s, result %s; want the client's own id and its echo", i, gotID, res)
		}
	}
	if b.m.Len() != 1 {
		t.Fatalf("Len = %d after three requests by one user, want 1", b.m.Len())
	}
	readEvents(t, b.modern(t, "bob", modernBody(`1`, "echo", "", "")))
	if b.m.Len() != 2 {
		t.Fatalf("Len = %d with two users, want one process each", b.m.Len())
	}
}

func TestConcurrentClientsOfOneUserGetOnlyTheirOwnResponsesAndProgress(t *testing.T) {
	// Every client uses the same id and the same progress token: only the proxy's rewriting keeps
	// them apart on the shared process. The first requests also race the probe.
	b := newModernBridge(t, nil)
	const clients, rounds = 8, 5
	errs := make(chan error, clients*rounds)
	var wg sync.WaitGroup
	for c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				tag := fmt.Sprintf("client-%d-round-%d", c, r)
				events, err := b.fetch(modernBody(`1`, "progress", `"progressToken":"p"`, `"tag":"`+tag+`"`))
				switch {
				case err != nil:
					errs <- fmt.Errorf("%s: %w", tag, err)
				case len(events) != 4:
					errs <- fmt.Errorf("%s: %d events, want 3 progress and a result: %q", tag, len(events), events)
				default:
					for _, e := range events[:3] {
						if !strings.Contains(e, `"progressToken":"p"`) || !strings.Contains(e, `"message":"`+tag+`"`) {
							errs <- fmt.Errorf("%s got another stream's progress, or a proxy token: %s", tag, e)
						}
					}
					if last := events[3]; !strings.Contains(last, `"id":1`) || !strings.Contains(last, tag) {
						errs <- fmt.Errorf("%s got the result %s", tag, last)
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if b.m.Len() != 1 {
		t.Fatalf("Len = %d, want one process for the user", b.m.Len())
	}
	if _, n := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`9`, "discovers", "", "")))); string(n) != "1" {
		t.Fatalf("the upstream was probed %s times, want once", n)
	}
}

func TestProgressWrittenJustBeforeTheResultIsNeverLost(t *testing.T) {
	b := newModernBridge(t, nil)
	for i := range 20 {
		events := readEvents(t, b.modern(t, "alice", modernBody(`1`, "burst", `"progressToken":7`, `"n":10`)))
		if len(events) != 11 || !strings.Contains(events[10], `"result":"done"`) {
			t.Fatalf("round %d: %d events, want 10 progress then the result: %q", i, len(events), events)
		}
	}
}

func TestModernRequestsToALegacyOnlyUpstreamGetTheFallback400AfterOneProbe(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} }) // answers no server/discover
	fallback := func(what string) {
		t.Helper()
		res := b.modern(t, "alice", modernBody(`1`, "tools/list", "", ""))
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "start a session with initialize") {
			t.Fatalf("%s: status %d, body %s; want the 400 dual-era clients fall back on", what, res.StatusCode, body)
		}
	}
	fallback("first request")
	eventually(t, "the probed process to be stopped", func() bool { return b.m.Len() == 0 })
	fallback("second request")
	if n := b.stops("not_modern"); n != 1 {
		t.Fatalf("%d probe processes were stopped, want 1: the verdict was not kept", n)
	}
	if s := b.initialize(t, "alice"); s == "" { // the legacy era still works on the same upstream
		t.Fatal("no MCP session")
	}
}

// One user's process decides the era for that user alone (#1323): a process answers what its user
// makes it answer, so another user's is asked for itself, whichever way the first one answered, and
// the first user keeps their own verdict.
func TestAUsersProcessDecidesTheEraForThatUserOnly(t *testing.T) {
	const fallback, served = http.StatusBadRequest, http.StatusOK
	for _, tc := range []struct {
		name, server, other string // other is whose process answers as the other era
		alice, app, bob     int
	}{
		{"a modern server, alice's processes answer as a legacy one", "-modern", alice.Subject, fallback, fallback, served},
		{"a legacy server, alice's processes answer as a modern one", "-mcp", alice.Subject, served, served, fallback},
		{"a modern server, the process of an app with alice's subject answers as a legacy one", "-modern", alice.Subject + " client", served, fallback, served},
		{"a legacy server, the process of an app with alice's subject answers as a modern one", "-mcp", alice.Subject + " client", fallback, served, fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-otherera=" + tc.other, tc.server} })
			for range 2 {
				for _, r := range []struct {
					user string
					want int
				}{{"alice", tc.alice}, {"app", tc.app}, {"bob", tc.bob}} {
					res := b.modern(t, r.user, modernBody(`1`, "echo", "", ""))
					body, _ := io.ReadAll(res.Body)
					if res.StatusCode != r.want {
						t.Fatalf("%s: status %d, body %s; want %d", r.user, res.StatusCode, body, r.want)
					}
				}
			}
		})
	}
}

// While a user has a live legacy-era session, their "not modern" verdict holds past its time, also as
// another user's is set: a probe's process counts against the user's cap, and would evict one of
// their idle sessions every legacyVerdictTTL. Once the last session has ended, the next request probes.
func TestAUserWithALiveLegacySessionIsNotProbedAgain(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Pool, c.IdleTimeout = NewPool(64, 2), 100*legacyVerdictTTL })
	ask := func(user string) {
		t.Helper()
		if res := b.modern(t, user, modernBody(`1`, "tools/list", "", "")); res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s's modern request: status %d, want the fallback 400", user, res.StatusCode)
		}
	}
	ask("alice")
	eventually(t, "the probed process to be stopped", func() bool { return b.m.Len() == 0 })
	sessions := []string{b.initialize(t, "alice"), b.initialize(t, "alice")} // at the cap
	for range 2 {
		b.clk.Advance(legacyVerdictTTL)
		ask("bob") // sets his own verdict, which drops those that no longer hold
		ask("alice")
	}
	for i, s := range sessions {
		if res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":9,"method":"ping"}`); res.StatusCode != http.StatusOK {
			t.Errorf("alice's session %d: status %d, want it still live", i+1, res.StatusCode)
		}
	}
	if got := b.stops("not_modern"); got != 3 {
		t.Errorf("%d probed processes stopped, want 3: alice's first and bob's two, as he has no session", got)
	}
	for _, s := range sessions {
		b.endSession(t, s)
	}
	eventually(t, "alice's sessions to end", func() bool { return !b.bridge.inSession(alice.user()) })
	ask("alice")
	if got := b.stops("not_modern"); got != 4 {
		t.Errorf("%d probed processes stopped once alice's sessions had ended, want 4", got)
	}
}

// A server that restarted as a 2026-07-28 one refuses a 2025-11-25 client's initialize: the user's
// next 2026-07-28 request asks their new process, and is served, instead of getting the fallback 400
// for the rest of legacyVerdictTTL (#1409), or past it while another session of theirs lives on an old
// process.
func TestAUsersRefusedInitializeEndsTheirNotModernVerdict(t *testing.T) {
	for _, liveSession := range []bool{false, true} {
		t.Run(fmt.Sprintf("live session %v", liveSession), func(t *testing.T) {
			upgraded := filepath.Join(t.TempDir(), "upgraded")
			b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-modernif=" + upgraded, "-mcp"} })
			list := func(user string, want int) {
				t.Helper()
				if res := b.modern(t, user, modernBody(`1`, "tools/list", "", "")); res.StatusCode != want {
					t.Fatalf("%s's 2026-07-28 request: status %d, want %d", user, res.StatusCode, want)
				}
			}
			list("alice", http.StatusBadRequest)
			list("bob", http.StatusBadRequest)
			age := legacyVerdictFloor
			if liveSession { // all that keeps the verdicts at this age
				b.initialize(t, "alice")
				b.initialize(t, "bob")
				age = legacyVerdictTTL
			}
			if err := os.WriteFile(upgraded, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			b.clk.Advance(age)
			list("alice", http.StatusBadRequest) // nothing has shown the change yet
			b.serve(context.Background(), http.MethodPost, "alice", "", initialize)
			list("alice", http.StatusOK)
			list("bob", http.StatusBadRequest) // her process decides nothing for him
		})
	}
}

// Which answers to initialize end a "not modern" verdict (#1409): any JSON-RPC error, since the code a
// 2026-07-28 server refuses initialize with is its own choice, and that version or a later
// one as the one negotiated. Any other result, and no answer at all, say nothing new. A verdict younger than
// legacyVerdictFloor, the 30 seconds the docs give, stays,
// so a server that refuses every initialize is not probed at each one. It has ended by the time the client
// reads the answer, as the client may send its request again at once.
func TestWhatInitializeIsAnsweredDecidesWhetherANotModernVerdictStays(t *testing.T) {
	for _, c := range []struct {
		name string
		flag string
		age  time.Duration
		kept bool
	}{
		{"an error", "-init=error", 30 * time.Second, false},
		{"another error code, after a notification", "-init=lognerror", 30 * time.Second, false},
		{"version 2026-07-28", "-version=2026-07-28", 30 * time.Second, false},
		{"a later version", "-version=2027-03-30", 30 * time.Second, false},
		{"an error, the verdict just short of the floor", "-init=error", 30*time.Second - 1, true},
		{"version 2025-11-25", "-version=2025-11-25", 30 * time.Second, true},
		{"no version", "-version=none", 30 * time.Second, true},
		{"its process exits", "-init=exit", 30 * time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBridge(t, func(cfg *Config) { cfg.Command = []string{fakeBin, c.flag, "-mcp"} })
			e := &b.bridge.eras
			e.set(alice.user(), false)
			b.clk.Advance(c.age)
			kept := !c.kept // at the answer's last write
			w := onWrite{httptest.NewRecorder(), func() { kept = e.legacy(alice.user()) }}
			b.bridge.ServeHTTP(w, b.request(context.Background(), http.MethodPost, "alice", "", initialize))
			if kept != c.kept {
				t.Errorf("not modern kept as the answer was written: %v, want %v", kept, c.kept)
			}
			if kept := e.legacy(alice.user()); kept != c.kept {
				t.Errorf("not modern kept after the answer: %v, want %v", kept, c.kept)
			}
		})
	}
}

// onWrite calls f before each write of a response's body.
// The gateway's tests have two like it, for one message each: changeOnAck and endsAtKeepAlive.
type onWrite struct {
	*httptest.ResponseRecorder
	f func()
}

func (w onWrite) Write(p []byte) (int, error) {
	w.f()
	return w.ResponseRecorder.Write(p)
}

// A refused initialize ends no modern verdict: a 2026-07-28 server refuses every one.
func TestARefusedInitializeKeepsAModernVerdict(t *testing.T) {
	b := newModernBridge(t, nil)
	e := &b.bridge.eras
	e.set(alice.user(), true)
	b.clk.Advance(modernVerdictTTL - 1) // old enough for eras.refuted to drop, were it not modern
	b.serve(context.Background(), http.MethodPost, "alice", "", initialize)
	if modern, known := e.of(alice.user()); !known || !modern {
		t.Errorf("modern %v, known %v, want the modern verdict kept", modern, known)
	}
}

// Among other users' sessions, one live session of the user's own keeps their "not modern" verdict; an
// app-only caller with the same subject is another principal, whose verdict it does not keep. A modern
// verdict expires in its time, session or not.
func TestOnlyTheUsersOwnSessionKeepsOnlyTheirNotModernVerdict(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Pool, c.IdleTimeout = NewPool(64, 64), 100*modernVerdictTTL })
	e, app := &b.bridge.eras, alice
	app.PrincipalType = "client"
	for range 8 {
		b.initialize(t, "bob")
	}
	b.initialize(t, "alice")
	e.set(alice.user(), false)
	e.set(app.user(), false)
	b.clk.Advance(legacyVerdictTTL)
	for range 20 { // the sessions come in random order
		if !e.legacy(alice.user()) {
			t.Fatal("alice's verdict expired while she has a session")
		}
	}
	if e.legacy(app.user()) {
		t.Error("alice's session kept the verdict of an app with her subject")
	}
	e.set(alice.user(), true)
	b.clk.Advance(modernVerdictTTL)
	if _, known := e.of(alice.user()); known {
		t.Error("alice's session kept her modern verdict past its time")
	}
}

// A user's modern verdict outlives the process that gave it, so their next process, which may be slow
// to start, is not asked again; past modernVerdictTTL it is. The process in use is asked once in its life.
func TestAUsersNextProcessKeepsTheirModernVerdictUntilItExpires(t *testing.T) {
	b := newModernBridge(t, func(c *Config) { c.IdleTimeout = 100 * modernVerdictTTL })
	probes := func() string {
		t.Helper()
		_, got := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "discovers", "", ""))))
		return string(got)
	}
	restart := func() {
		t.Helper()
		p, release := b.lease(t, userProcessKey(alice), alice)
		release()
		p.stop(stopIdle)
		eventually(t, "the process to end", func() bool { return b.m.Len() == 0 })
	}
	if got := probes(); got != "1" {
		t.Fatalf("the first process answered %s probes, want 1", got)
	}
	b.clk.Advance(modernVerdictTTL)
	if got := probes(); got != "1" {
		t.Errorf("the same process past the verdict's time answered %s probes, want still 1", got)
	}
	restart()
	if got := probes(); got != "1" { // the verdict had expired
		t.Errorf("a new process with no fresh verdict answered %s probes, want 1", got)
	}
	restart()
	if got := probes(); got != "0" {
		t.Errorf("a new process within the verdict's time answered %s probes, want none", got)
	}
}

// The verdicts of users who have stopped coming are dropped as another user's is set.
func TestExpiredEraVerdictsAreDropped(t *testing.T) {
	b := newModernBridge(t, nil)
	e := &b.bridge.eras
	e.set("legacy", false)
	e.set("modern", true)
	b.clk.Advance(legacyVerdictTTL)
	e.set("another", true)
	if _, kept := e.byUser["modern"]; !kept || len(e.byUser) != 2 {
		t.Errorf("kept %v, want modern and another", e.byUser)
	}
	b.clk.Advance(modernVerdictTTL)
	e.set("last", false)
	if len(e.byUser) != 1 {
		t.Errorf("kept %v, want last alone", e.byUser)
	}
}

func TestLegacyVerdictExpiresAndTheUpstreamIsProbedAgain(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
	b.modern(t, "alice", modernBody(`1`, "tools/list", "", ""))
	eventually(t, "the probed process to be stopped", func() bool { return b.m.Len() == 0 })
	b.clk.Advance(legacyVerdictTTL)
	b.modern(t, "alice", modernBody(`2`, "tools/list", "", ""))
	eventually(t, "a second probe", func() bool { return b.stops("not_modern") == 2 })
}

// Only a server/discover probe that the process answers, or does not answer in time, decides the
// era of its user's processes: answered as a modern server, modern; answered otherwise (the
// official SDKs answer an unknown request with a JSON-RPC error) or not in time, not modern, that
// process is stopped (not_modern) and its user gets the fallback 400 until the verdict expires. The
// next user's process is probed on its own (#1323). A probe that cannot be written to the process, or
// whose process exits before answering, says nothing about the server (#568): the request is answered 502 and logged as a failure, no verdict
// of either kind is cached and the probe stops nothing, so the user's next request is answered the
// same way. Before #568 a failed probe of any kind cached the upstream as legacy.
// Lifecycle cells modern request, completes, upstream gone and timeout / awaiting headers (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestOnlyAProbeTheProcessAnswersOrLetsTimeOutDecidesItsUsersEra(t *testing.T) {
	const requests = 2 // alice's: on a live process the second shares the first's probe (the write fails); else a verdict or a new process answers it
	for _, c := range []struct {
		name         string
		command      []string
		prepare      func(*testing.T, *bridgeHarness) // before the bridge probes alice's process
		probeTimeout time.Duration                    // longer than guard where the probe is answered, so an unanswered one fails the row
		bound        time.Duration                    // how long each request may take, if not guard: 100 times a probeTimeout it waits out
		alice        int                              // the status of each of alice's requests
		stopReasons  []string                         // logged, once bob has been answered too: his process is probed as alice's was
		bob          int                              // the next user's status
		bobProbes    string                           // then, where bob's process is modern, the probes it answered
		cause        string                           // what the first 502's WARN error says where only the probe says it: not a relayed request's error
	}{
		{name: "answered as a modern server", command: []string{fakeBin, "-modern"}, probeTimeout: time.Minute,
			alice: http.StatusOK, bob: http.StatusOK, bobProbes: "1"},
		{name: "it cannot be written", command: []string{fakeBin, "-modern"}, prepare: closeStdin,
			alice: http.StatusBadGateway, bob: http.StatusOK, bobProbes: "1"}, // a failed write reads as any Send's // on this base, nothing stops a process whose write wrote nothing
		{name: "its process exits before answering", command: []string{fakeBin, "-exitondiscover", "-modern"},
			alice: http.StatusBadGateway, bob: http.StatusBadGateway, cause: "exited before answering server/discover"}, // each exits: none is stopped
		{name: "answered Method not found, as the TypeScript and Go SDKs do", command: []string{fakeBin, "-mcp"}, probeTimeout: time.Minute,
			alice: http.StatusBadRequest, stopReasons: []string{"not_modern", "not_modern"}, bob: http.StatusBadRequest},
		// The same code path as Method not found: it pins that any error answer is a verdict.
		{name: "answered Invalid request parameters, as the Python SDK does", command: []string{fakeBin, "-mcp", "-invaliddiscover"}, probeTimeout: time.Minute,
			alice: http.StatusBadRequest, stopReasons: []string{"not_modern", "not_modern"}, bob: http.StatusBadRequest},
		{name: "refused, as by a server of later versions only", command: []string{fakeBin, `-refusediscover={"supported":["2027-03-30"]}`, "-modern"}, probeTimeout: time.Minute,
			alice: http.StatusOK, bob: http.StatusOK, bobProbes: "1"},
		{name: "refused, as by a Go SDK server of older versions only", command: []string{fakeBin, "-mcp", `-refusediscover={"supported":["2025-11-25","2025-06-18"]}`}, probeTimeout: time.Minute,
			alice: http.StatusBadRequest, stopReasons: []string{"not_modern", "not_modern"}, bob: http.StatusBadRequest},
		// The timeout also covers sending the probe: one that runs out first is no verdict, a 502, so
		// it is 500 ms, which a stalled machine does not spend before the send (#672).
		{name: "not answered in time", command: []string{fakeBin, "-mcp", "-silentdiscover"}, probeTimeout: 500 * time.Millisecond, bound: 50 * time.Second,
			alice: http.StatusBadRequest, stopReasons: []string{"not_modern", "not_modern"}, bob: http.StatusBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBridge(t, func(cfg *Config) { cfg.Command = c.command })
			if c.probeTimeout != 0 {
				b.bridge.probeTimeout = c.probeTimeout
			}
			if c.prepare != nil {
				c.prepare(t, b)
			}
			status := func(user string) int { // bounded: a request that waits on a stopping process fails the row, not the package
				ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(c.bound, guard))
				defer cancel()
				res := b.modernCtx(t, ctx, user, modernBody(`1`, "echo", "", ""))
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
				return res.StatusCode
			}
			for i := range requests {
				if got := status("alice"); got != c.alice {
					t.Fatalf("alice's request %d: status %d, want %d", i+1, got, c.alice)
				}
			}
			failures := b.log.with("relaying to the upstream process failed")
			want := 0 // each 502 is logged as a failure of the process; a verdict is not
			if c.alice == http.StatusBadGateway {
				want = requests
			}
			if len(failures) != want {
				t.Fatalf("%d \"relaying to the upstream process failed\" records, want %d (one per 502): %v", len(failures), want, failures)
			}
			for i, rec := range failures {
				got := fmt.Sprint(rec.attrs["error"])
				if rec.level != slog.LevelWarn || !strings.Contains(got, ErrExited.Error()) {
					t.Fatalf("logged at %v with error %q, want WARN with %q", rec.level, got, ErrExited)
				}
				if rec.attrs["user_key"] != alice.Subject || rec.attrs["process"] == nil {
					t.Fatalf("logged with %v; want alice's process and user_key", rec.attrs)
				}
				// Only the first: a later request may lease the same process after it exited but before
				// its exit is recorded, on a new userConn whose probe's write then fails instead.
				if i == 0 && !strings.Contains(got, c.cause) {
					t.Fatalf("first 502 logged error %q, want the probe's own cause, %q", got, c.cause)
				}
			}
			if got := status("bob"); got != c.bob {
				t.Fatalf("bob, next: status %d, want %d", got, c.bob)
			}
			if c.bobProbes != "" { // his own process is asked once, and that is kept
				if _, got := lastResult(t, readEvents(t, b.modern(t, "bob", modernBody(`2`, "discovers", "", "")))); string(got) != c.bobProbes {
					t.Fatalf("bob's process answered %s probes, want %s", got, c.bobProbes)
				}
			}
			var stopReasons []string
			for _, rec := range b.log.with("stopping upstream process") {
				stopReasons = append(stopReasons, fmt.Sprint(rec.attrs["reason"]))
			}
			if !slices.Equal(stopReasons, c.stopReasons) {
				t.Fatalf("stop reasons %v, want %v", stopReasons, c.stopReasons)
			}
		})
	}
}

// closeStdin has alice's modern process close its stdin before the bridge has probed it, so the
// probe's write fails.
func closeStdin(t *testing.T, b *bridgeHarness) {
	t.Helper()
	p, release := b.lease(t, userProcessKey(alice), alice)
	defer release()
	if got := call(t, p, `{"jsonrpc":"2.0","id":1,"method":"closestdin"}`); !strings.Contains(got, `"result":"closed"`) {
		t.Fatalf("closestdin answered %s", got)
	}
}

// A request that has ended, whose probe cannot be written, is answered by how it ended and logged as
// no failure: the process's own failure is not why the request ended (#568). No verdict is kept for its
// user, so their next process is probed.
func TestAnEndedRequestWhoseProbeCannotBeWrittenIsAnsweredByHowItEnded(t *testing.T) {
	for _, e := range lifecycle.ContextEndings {
		t.Run(e.Ending.String(), func(t *testing.T) {
			b := newModernBridge(t, nil)
			closeStdin(t, b)
			ctx, end := e.Start(context.Background())
			end()
			body := modernBody(`1`, "echo", "", "")
			e.Answered(t, b.serve(ctx, http.MethodPost, "alice", "", body, modernHeaders(body)...))
			b.noFailureLogged(t)
			if modern, known := b.bridge.eras.of(alice.user()); known {
				t.Fatalf("a verdict was kept for alice, modern %v; want none", modern)
			}
		})
	}
}

// A request that ends while its process's server/discover probe is out, by its MCP client going
// away or by the proxy shutting down, decides nothing about the server by ending: the probe still
// waits for its answer, bounded only by its own timeout, and that answer decides (#578). Had the
// request's end ended the probe, it would have read as a probe not answered in time, kept the user
// as legacy and stopped the process as not_modern. The fake holds its answer until the test has ended
// the request.
// Lifecycle cells modern request, client gone and shutdown / awaiting headers (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestARequestThatEndsDuringTheProbeDecidesNothing(t *testing.T) {
	for _, e := range lifecycle.ContextEndings {
		t.Run(e.Ending.String(), func(t *testing.T) {
			b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-holddiscover", "-modern"} })
			b.bridge.probeTimeout = time.Minute // longer than guard: no stall reads as the probe's timeout
			ctx, end := e.Start(context.Background())
			body := modernBody(`1`, "echo", "", "")
			answered := make(chan *httptest.ResponseRecorder, 1)
			go func() { answered <- b.serve(ctx, http.MethodPost, "alice", "", body, modernHeaders(body)...) }()
			b.saidOnStderr(t, "holding discover") // the probe is out
			end()
			p, release := b.lease(t, userProcessKey(alice), alice)
			if err := syscall.Kill(p.PID(), syscall.SIGUSR1); err != nil { // the process answers, as a modern server
				t.Fatalf("releasing the probe's answer: %v", err)
			}
			release()
			select {
			case w := <-answered:
				e.Answered(t, w)
			case <-time.After(guard):
				t.Fatal("alice's request was never answered")
			}
			b.noFailureLogged(t)
			if n := b.stops("not_modern"); n != 0 {
				t.Fatalf("%d not_modern stops, want none", n)
			}
			nextCtx, cancel := context.WithTimeout(context.Background(), guard) // another probe would hold
			defer cancel()
			if res := b.modernCtx(t, nextCtx, "alice", body); res.StatusCode != http.StatusOK {
				t.Fatalf("alice's next request: status %d, want 200 from the modern verdict her process's probe found", res.StatusCode)
			}
			if modern, known := b.bridge.eras.of(alice.user()); !modern || !known { // her process kept its own; this is for her next one
				t.Fatalf("alice's kept verdict: modern %v, known %v; want modern", modern, known)
			}
		})
	}
}

// What the probe has by the time its wait returns decides it, whichever ready case the wait saw
// first: an answer the process wrote counts even if it then ended or the deadline came, and a
// process that ended gives no verdict even at the deadline; only then is it a timeout. Each round
// readies the cases before the wait, so every round is a fresh draw among them. An answer that is
// no DiscoverResult, valid JSON of another shape say, is not modern.
func TestAProbeAnswerOrProcessEndAlreadyThereDecidesOverTheOtherCases(t *testing.T) {
	modern := []byte(`{"jsonrpc":"2.0","id":"byw-probe","result":{"supportedVersions":["2026-07-28"]}}`)
	notModern := []byte(`{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32601,"message":"Method not found"}}`)
	laterOnly := []byte(`{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32022,"message":"no","data":{"supported":["2027-03-30"]}}}`)
	notAResult := func(result string) []byte { // valid JSON, not a DiscoverResult
		return []byte(`{"jsonrpc":"2.0","id":"byw-probe","result":` + result + `}`)
	}
	for _, c := range []struct {
		name       string
		answer     []byte // waiting, if any
		ended      bool   // the process has ended
		deadline   bool   // the deadline has come
		wantModern bool
		wantErr    bool // no verdict (ErrExited)
	}{
		{name: "a modern answer, and the process ended", answer: modern, ended: true, wantModern: true},
		{name: "a modern answer, at the deadline", answer: modern, deadline: true, wantModern: true},
		{name: "a modern answer, the process ended, at the deadline", answer: modern, ended: true, deadline: true, wantModern: true},
		{name: "a refusal that lists a later version, and the process ended", answer: laterOnly, ended: true, wantModern: true},
		{name: "an error answer, and the process ended", answer: notModern, ended: true},
		{name: "an error answer, the process ended, at the deadline", answer: notModern, ended: true, deadline: true},
		{name: "the process ended, at the deadline", ended: true, deadline: true, wantErr: true},
		{name: "the deadline alone", deadline: true},
		{name: "a result that is no DiscoverResult", answer: notAResult(`"ok"`)},
		{name: "a DiscoverResult with no versions", answer: notAResult(`{"supportedVersions":[]}`)},
		{name: "a DiscoverResult with a version that is no string", answer: notAResult(`{"supportedVersions":["2026-07-28",1]}`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for i := range 64 {
				uc := &userConn{probe: make(chan []byte, 1), ended: make(chan struct{})}
				deadline := make(chan struct{})
				if c.answer != nil {
					uc.probe <- c.answer
				}
				if c.ended {
					close(uc.ended)
				}
				if c.deadline {
					close(deadline)
				}
				modern, err := uc.awaitProbe(deadline)
				if modern != c.wantModern || (err != nil) != c.wantErr || (err != nil && !errors.Is(err, ErrExited)) {
					t.Fatalf("round %d: awaitProbe = %v, %v; want modern %v, no verdict %v", i, modern, err, c.wantModern, c.wantErr)
				}
			}
		})
	}
}

func TestAmbiguousModernRequestsAreRefusedBeforeAnyProcessStarts(t *testing.T) {
	// Which messages are ambiguous is mcpmessage.Locate's business (locate_test.go); this checks the wiring.
	b := newModernBridge(t, nil)
	for name, body := range map[string]string{
		"id repeated":                                  `{"jsonrpc":"2.0","id":1,"id":2,"method":"echo","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"id in another case":                           `{"jsonrpc":"2.0","ID":1,"method":"echo","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"object progressToken":                         modernBody(`1`, "echo", `"progressToken":{"a":1}`, ""),
		"method also in another case":                  `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","METHOD":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"method also in another case, initialize last": `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"method repeated, initialize last":             `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"method repeated":                              `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			res := b.post(t, "alice", "", body)
			raw, _ := io.ReadAll(res.Body)
			// The ambiguity refusal, not the fallback: that would send the client to initialize.
			if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != mcpmessage.CodeInvalidRequest || !strings.Contains(string(raw), "ambiguous") {
				t.Fatalf("status %d, body %s; want 400 -32600 naming the ambiguity", res.StatusCode, raw)
			}
		})
	}
	if b.m.Len() != 0 {
		t.Fatalf("Len = %d, want no process for refused requests", b.m.Len())
	}
}

// What a process's answer to the probe says of its era. An error says modern only when it is -32022 and
// every version it lists is a modern one (#1204): a server that lists an older version too takes
// initialize, which every client of an older version can use.
func TestOnlyADiscoverResultOrARefusalThatListsModernVersionsAloneIsAModernAnswer(t *testing.T) {
	refused := func(data string) string {
		return `{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32022,"message":"no","data":` + data + `}}`
	}
	for name, tc := range map[string]struct {
		answer string
		modern bool
	}{
		"a DiscoverResult":                        {`{"jsonrpc":"2.0","id":"byw-probe","result":{"supportedVersions":["2026-07-28"]}}`, true},
		"a DiscoverResult with an older version":  {`{"jsonrpc":"2.0","id":"byw-probe","result":{"supportedVersions":["2025-11-25","2026-07-28"]}}`, true},
		"a DiscoverResult of a later version":     {`{"jsonrpc":"2.0","id":"byw-probe","result":{"supportedVersions":["2027-03-30"]}}`, true},
		"a result without versions":               {`{"jsonrpc":"2.0","id":"byw-probe","result":{"supportedVersions":[]}}`, false},
		"a later version":                         {refused(`{"supported":["2027-03-30"],"requested":"2026-07-28"}`), true},
		"2026-07-28 itself":                       {refused(`{"supported":["2026-07-28"]}`), true},
		"two later versions":                      {refused(`{"supported":["2028-01-01","2027-03-30"]}`), true},
		"an older version":                        {refused(`{"supported":["2025-11-25"]}`), false},
		"a later version, then an older":          {refused(`{"supported":["2027-03-30","2025-11-25"]}`), false},
		"an older version, then a later":          {refused(`{"supported":["2025-11-25","2027-03-30"]}`), false},
		"a version that is no date":               {refused(`{"supported":["draft"]}`), false},
		"a later version and one that is no date": {refused(`{"supported":["2027-03-30","draft"]}`), false},
		"no versions":                             {refused(`{"supported":[]}`), false},
		"versions that are no list":               {refused(`{"supported":"2027-03-30"}`), false},
		"a version that is no string":             {refused(`{"supported":["2027-03-30",1]}`), false},
		"no list":                                 {refused(`{}`), false},
		"no data":                                 {`{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32022,"message":"no"}}`, false},
		"another error that lists a later one":    {`{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32601,"message":"no","data":{"supported":["2027-03-30"]}}}`, false},
		"a missing capability (ADR-0003 §4)":      {`{"jsonrpc":"2.0","id":"byw-probe","error":{"code":-32021,"message":"no"}}`, false},
	} {
		if got := answersModern([]byte(tc.answer)); got != tc.modern {
			t.Errorf("%s: modern %v, want %v", name, got, tc.modern)
		}
	}
}

// A client of a later version reaches a process that speaks that version only and so refuses byward's
// probe, which asks for 2026-07-28 (#1204). Before, it got the 400 that sends a client to initialize.
func TestAClientOfALaterVersionReachesAProcessThatSpeaksOnlyThat(t *testing.T) {
	b := newBridge(t, func(c *Config) {
		c.Command = []string{fakeBin, `-refusediscover={"supported":["2027-03-30"],"requested":"2026-07-28"}`, "-modern"}
	})
	body := strings.ReplaceAll(modernBody(`1`, "echo", "", `"tag":"later"`), modernVersion, "2027-03-30")
	res := b.do(t, context.Background(), http.MethodPost, "alice", "", body, "MCP-Protocol-Version", "2027-03-30", "Mcp-Method", "echo")
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"tag":"later"`) {
		t.Fatalf("status %d, body %s; want the process's own answer", res.StatusCode, raw)
	}
}

func TestRequestIDsAndProgressTokensMustBeStringsOrIntegers(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"string id and token":  {modernBody(`"a"`, "x", `"progressToken":"t"`, ""), true},
		"integer id and token": {modernBody(`1`, "x", `"progressToken":-2`, ""), true},
		"no token":             {modernBody(`1`, "x", "", ""), true},
		"fractional token":     {modernBody(`1`, "x", `"progressToken":1.5`, ""), false},
		"boolean token":        {modernBody(`1`, "x", `"progressToken":true`, ""), false},
		"null token":           {modernBody(`1`, "x", `"progressToken":null`, ""), false},
		"no id":                {`{"jsonrpc":"2.0","method":"x","params":{}}`, false},
		"fractional id":        {modernBody(`1.5`, "x", "", ""), false},
		"boolean id":           {modernBody(`true`, "x", "", ""), false},
		"null id":              {modernBody(`null`, "x", "", ""), false},
	} {
		meta, err := readMeta([]byte(tc.body))
		if err == nil {
			err = meta.checkRequest([]byte(tc.body))
		}
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted %v", name, err, tc.ok)
		}
	}
}

func TestARequestEndedWithoutAnAnswerGetsItsQueuedAnswerElseAnErrorOrForAListenBywardEndedACompletion(t *testing.T) {
	const answered = `{"jsonrpc":"2.0","id":7,"result":"answered"}`
	const complete = `{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
	const exited = `{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"upstream process exited"}}`
	cases := []struct {
		name             string
		listen, chosen   bool
		queued, wantBody string
		byward           bool   // marked as byward's own answer in the process's place (answer.WatchProxyAnswer)
		failed           string // why the request failed (answer.WatchFailure, #1261)
	}{
		{name: "a request whose process crashed", wantBody: exited, byward: true, failed: "upstream_exited"},
		{name: "a request whose process byward stopped", chosen: true, wantBody: exited, byward: true},
		{name: "a listen whose process crashed", listen: true, wantBody: exited, byward: true, failed: "upstream_exited"},
		{name: "a listen byward ended (its process retired, or byward draining)", listen: true, chosen: true, wantBody: complete},
		{name: "a queued answer goes first", listen: true, chosen: true, queued: answered, wantBody: answered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := &modernRequest{id: []byte(`7`), listen: tc.listen, final: make(chan []byte, 1)}
			if tc.queued != "" {
				q.final <- []byte(tc.queued)
			}
			ctx, byward := answer.WatchProxyAnswer(t.Context())
			ctx, failure := answer.WatchFailure(ctx)
			got := exitAnswer(ctx, q, tc.chosen)
			if byward() != tc.byward || failure() != tc.failed {
				t.Errorf("marked as byward's own: %v, failed as %q; want %v, %q", byward(), failure(), tc.byward, tc.failed)
			}
			if tc.queued != "" { // the upstream's own answer goes out unchanged, byte for byte
				if string(got) != tc.wantBody {
					t.Fatalf("got %s, want %s", got, tc.wantBody)
				}
				return
			}
			if !sameJSON(t, got, tc.wantBody) {
				t.Fatalf("got %s, want %s", got, tc.wantBody)
			}
		})
	}
}

func TestProxyIDsNeverRepeatAcrossTheUsersUpstreamProcesses(t *testing.T) {
	// A respawned upstream process gets a new userConn; its ids must not restart where the
	// previous one's began.
	b := newModernBridge(t, nil)
	key := userProcessKey(alice)
	conn := func() *userConn {
		t.Helper()
		readEvents(t, b.modern(t, "alice", modernBody(`1`, "echo", "", "")))
		b.bridge.mu.Lock()
		defer b.bridge.mu.Unlock()
		return b.bridge.users[key]
	}
	first := conn()
	a := first.register([]byte(`1`), []byte(`"t"`), false, false)
	first.p.stop("test")
	waitEnded(t, first)
	second := conn()
	if second == first {
		t.Fatal("no new userConn after the respawn, so this test proves nothing")
	}
	if c := second.register([]byte(`1`), []byte(`"t"`), false, false); a.proxyID == c.proxyID || a.proxyTok == c.proxyTok {
		t.Fatalf("ids %s/%s repeat after the respawn", c.proxyID, c.proxyTok)
	}
}

func TestARespawnedProcessGetsItsOwnUserConn(t *testing.T) {
	// The map still holds the userConn of the user's previous process: requests for the new process
	// must not go to it, or no pump would read the new process's output.
	b := newModernBridge(t, nil)
	key := userProcessKey(alice)
	stale := &userConn{p: &Process{}, ended: make(chan struct{})}
	close(stale.ended)
	b.bridge.mu.Lock()
	b.bridge.users[key] = stale
	b.bridge.mu.Unlock()
	if id, res := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`5`, "echo", "", `"n":5`)))); id != `5` || !strings.Contains(string(res), `"n":5`) {
		t.Fatalf("the request got id %s, result %s; want its own echo, not an exit error", id, res)
	}
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	if b.bridge.users[key] == stale {
		t.Fatal("the stale userConn served the new process")
	}
}

func TestReadMetaTellsTheEraFromTheProtocolVersion(t *testing.T) {
	for body, modern := range map[string]bool{
		modernBody(`1`, "x", "", ""): true,
		`{"id":1,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2027-01-01"}}}`: true,
		`{"id":1,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`: false,
		`{"id":1,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":20260728}}}`:     false,
		`{"id":1,"params":{}}`: false,
		`{"id":1}`:             false,
	} {
		meta, err := readMeta([]byte(body))
		if err != nil || meta.modern() != modern {
			t.Errorf("readMeta(%s) = modern %v, %v; want %v", body, meta.modern(), err, modern)
		}
	}
}

// upstreamCancellations is the request ids notifications/cancelled has named to the upstream so far.
func (b *bridgeHarness) upstreamCancellations(t *testing.T) []string {
	t.Helper()
	_, got := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`"c"`, "cancelled", "", ""))))
	var ids []string
	if err := json.Unmarshal(got, &ids); err != nil {
		t.Fatalf("cancelled: %s", got)
	}
	return ids
}

// awaitUpstreamCancellation waits until the upstream has seen a cancellation and returns them all.
func (b *bridgeHarness) awaitUpstreamCancellation(t *testing.T) []string {
	t.Helper()
	var ids []string
	eventually(t, "the upstream to see a cancellation", func() bool { ids = b.upstreamCancellations(t); return len(ids) > 0 })
	return ids
}

// Lifecycle cells modern request, client gone / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestClosingTheStreamCancelsTheRequestOnTheUpstream(t *testing.T) {
	b := newModernBridge(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	res := b.modernCtx(t, ctx, "alice", modernBody(`"mine"`, "hold", "", ""))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	cancel()
	if ids := b.awaitUpstreamCancellation(t); len(ids) != 1 || ids[0] == "mine" {
		t.Fatalf("upstream saw cancellations %q; want one, under the proxy's id, not the client's", ids)
	}
}

func TestAClientsCancellationNeverReachesTheUpstream(t *testing.T) {
	// Over HTTP a request is cancelled by closing its stream. A cancellation sent as a message
	// names an id that, on the shared process, could be another client's.
	b := newModernBridge(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	held := eventsOf(t, b.modernCtx(t, ctx, "alice", modernBody(`"mine"`, "hold", "", "")))
	for _, id := range []string{`"mine"`, `"byw-1"`, `"byw-2"`} {
		notif := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id +
			`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
		if res := b.post(t, "alice", "", notif); res.StatusCode != http.StatusAccepted {
			t.Fatalf("cancellation of %s: status %d, want 202", id, res.StatusCode)
		}
	}
	if ids := b.upstreamCancellations(t); len(ids) != 0 {
		t.Fatalf("upstream saw cancellations %q, want none", ids)
	}
	cancel()
	held.all()
}

func TestLogMessagesReachARequestOnlyWhenItIsTheOnlyOneAskingForThem(t *testing.T) {
	logLevel := `"io.modelcontextprotocol/logLevel":"info"`
	for name, tc := range map[string]struct {
		heldAsks  bool // the other request in flight asked for log messages too
		delivered bool
	}{
		"the only one asking, beside one that did not": {heldAsks: false, delivered: true},
		"one of two asking":                            {heldAsks: true, delivered: false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			heldMeta := ""
			if tc.heldAsks {
				heldMeta = logLevel
			}
			held := eventsOf(t, b.modernCtx(t, ctx, "alice", modernBody(`1`, "hold", heldMeta, "")))
			events := readEvents(t, b.modern(t, "alice", modernBody(`2`, "log", logLevel, `"tag":"x"`)))
			if got := len(events) == 2 && strings.Contains(events[0], "notifications/message"); got != tc.delivered {
				t.Fatalf("events %q; want the log message delivered: %v", events, tc.delivered)
			}
			if !tc.delivered {
				if recs := b.log.with("upstream notification dropped"); len(recs) != 1 || recs[0].attrs["reason"] != "log_unrouted" {
					t.Fatalf("drop records %v, want one for log_unrouted", recs)
				}
			}
			cancel()
			if got := held.all(); len(got) != 0 {
				t.Fatalf("the held request got %q", got)
			}
		})
	}
}

// The upstream's request (any method: elicitation/create as much as roots/list) never reaches the
// client: the request's only event is its result, which carries the error the upstream got.
func TestUpstreamRequestsInTheModernEraAreAnsweredWithAnError(t *testing.T) {
	b := newModernBridge(t, nil)
	events := readEvents(t, b.modern(t, "alice", modernBody(`1`, "ask", "", "")))
	_, res := lastResult(t, events)
	if len(events) != 1 || !strings.Contains(string(res), `"code":-32603`) {
		t.Fatalf("events %q; want only the result, carrying the -32603 error the upstream's request got", events)
	}
}

func TestUnroutableUpstreamMessagesAreDroppedAndLogged(t *testing.T) {
	for name, tc := range map[string]struct{ method, msg, reason string }{
		"notification for no request":                           {"stray", "upstream notification dropped", "notification_unrouted"},
		"progress for no request":                               {"strayprogress", "upstream notification dropped", "progress_unrouted"},
		"response for no waiting request":                       {"strayresponse", "upstream response for no waiting request", "response_unrouted"},
		"notification for no subscription":                      {"strayscribe", "upstream notification dropped", "subscription_unrouted"},
		"cancellation of no request":                            {"straycancel", "upstream notification dropped", "cancel_unrouted"},
		"cancellation of a request, not a subscription":         {"cancelself", "upstream notification dropped", "cancel_unrouted"},
		"subscription notification for a request, not a listen": {"scribeself", "upstream notification dropped", "subscription_unrouted"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			if events := readEvents(t, b.modern(t, "alice", modernBody(`1`, tc.method, "", ""))); len(events) != 1 {
				t.Fatalf("events %q, want only the result", events)
			}
			if recs := b.log.with(tc.msg); len(recs) != 1 || recs[0].attrs["reason"] != tc.reason {
				t.Fatalf("records %v, want one %q with reason %s", recs, tc.msg, tc.reason)
			}
		})
	}
}

func TestFullModernStreamDropsTheNotification(t *testing.T) {
	h := newHarness(t, nil)
	c := &userConn{p: h.get(t, "s1", alice), log: h.m.log}
	q := &modernRequest{out: make(chan []byte, 1)}
	q.out <- []byte(`{}`)
	c.deliver(q, []byte(`{"jsonrpc":"2.0","method":"notifications/progress"}`), "notifications/progress")
	if recs := h.log.with("upstream notification dropped"); len(recs) != 1 || recs[0].attrs["reason"] != "stream_full" {
		t.Fatalf("records %v, want one for stream_full", recs)
	}
}

// Lifecycle cells modern request and listen, upstream gone / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestUpstreamProcessCrashFailsInFlightModernRequestsUnderTheirIDsAndTheNextRequestRespawnsIt(t *testing.T) {
	b := newModernBridge(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	held := eventsOf(t, b.modernCtx(t, ctx, "alice", modernBody(`"h"`, "hold", "", "")))
	listen := b.listenModern(t, ctx, `"L"`)
	readEvents(t, b.modern(t, "alice", modernBody(`2`, "crash", "", "")))
	if got := held.all(); len(got) != 1 || !strings.Contains(got[0], "upstream process exited") || !strings.Contains(got[0], `"id":"h"`) {
		t.Fatalf("held request got %q, want -32603 under its own id", got)
	}
	// A crash is no ending the server chose: the listen gets the error too, never a completion.
	if got := listen.all(); len(got) != 1 || !strings.Contains(got[0], "upstream process exited") || strings.Contains(got[0], `"resultType":"complete"`) {
		t.Fatalf("listen got %q, want -32603 and no completion result", got)
	}
	eventually(t, "the crashed process to be gone", func() bool { return b.m.Len() == 0 })
	if id, _ := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`3`, "echo", "", "")))); id != `3` {
		t.Fatalf("the next request got id %s", id)
	}
}

func TestAnAnswerWrittenJustBeforeTheProcessExitsStillReachesTheClient(t *testing.T) {
	b := newModernBridge(t, nil)
	for i := range 10 {
		_, res := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "answerexit", "", ""))))
		if string(res) != `"answered"` {
			t.Fatalf("round %d: result %s, want the upstream's answer, not an exit error", i, res)
		}
		eventually(t, "the process to exit", func() bool { return b.m.Len() == 0 })
	}
}

func TestAnEndedProcessesPumpNeverRemovesItsSuccessor(t *testing.T) {
	// A crash, then a respawn before the old pump has finished: the old pump must leave the new
	// userConn in place, or a second pump could read the new process's output.
	b := newModernBridge(t, nil)
	readEvents(t, b.modern(t, "alice", modernBody(`1`, "echo", "", "")))
	key := userProcessKey(alice)
	b.bridge.mu.Lock()
	old := b.bridge.users[key]
	successor := &userConn{}
	b.bridge.users[key] = successor
	b.bridge.mu.Unlock()
	old.p.stop("test")
	waitEnded(t, old) // closed only after the old pump's cleanup has run
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	if b.bridge.users[key] != successor {
		t.Fatal("the ended process's pump removed its successor")
	}
}

func TestUserAtTheirCapWithEveryProcessInUseGets503ForAModernRequest(t *testing.T) {
	// The cap refuses before any probe, so a legacy fake serves the MCP session that holds the slot.
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"}; c.Pool = NewPool(0, 1) })
	s := b.initialize(t, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.listen(t, ctx, s) // the legacy MCP session's process is in use
	res := b.modern(t, "alice", modernBody(`1`, "echo", "", ""))
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != busyRetryAfter {
		t.Fatalf("status %d, Retry-After %q; want 503 and %s", res.StatusCode, res.Header.Get("Retry-After"), busyRetryAfter)
	}
	if recs := b.log.with("stdio process cap full: every process is in use"); len(recs) != 1 || recs[0].attrs["reason"] != "process_cap" {
		t.Fatalf("records %v", recs)
	}
}

func TestModernNotificationsNeedNoHeadersAndAre202AndClientResponsesAre400(t *testing.T) {
	b := newModernBridge(t, nil)
	// Sent with no MCP headers: 2026-07-28 defines none for notification POSTs.
	notif := `{"jsonrpc":"2.0","method":"notifications/x","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	if res := b.post(t, "alice", "", notif); res.StatusCode != http.StatusAccepted {
		t.Fatalf("notification: status %d, want 202", res.StatusCode)
	}
	resp := `{"jsonrpc":"2.0","id":1,"result":{},"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	if res := b.post(t, "alice", "", resp); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("client response: status %d, want 400", res.StatusCode)
	}
}

func TestCheckHeadersRequiresTheHeadersToMirrorTheBody(t *testing.T) {
	// The bridge is the server here: the upstream never sees headers (ADR-0004 §3, amended).
	call := modernBody(`1`, "tools/call", "", `"name":"weather"`)
	read := modernBody(`2`, "resources/read", "", `"uri":"file:///a"`)
	prompt := modernBody(`3`, "prompts/get", "", `"name":"greet"`)
	meteo := modernBody(`4`, "tools/call", "", `"name":"météo"`)
	for name, tc := range map[string]struct {
		body   string
		header [][2]string // added in order, so a name may repeat
		ok     bool
	}{
		"tools/call mirrored":                                      {call, hdr("tools/call", "weather"), true},
		"resources/read mirrors the uri":                           {read, hdr("resources/read", "file:///a"), true},
		"prompts/get mirrored":                                     {prompt, hdr("prompts/get", "greet"), true},
		"Base64 sentinel":                                          {call, hdr("tools/call", "=?base64?d2VhdGhlcg==?="), true},
		"Base64 sentinel of non-ASCII":                             {meteo, hdr("tools/call", "=?base64?bcOpdMOpbw==?="), true},
		"no params.name, no Mcp-Name":                              {modernBody(`5`, "tools/call", "", ""), hdr("tools/call", ""), true},
		"other method, any params.name":                            {modernBody(`6`, "echo", "", `"name":{"x":1}`), hdr("echo", ""), true},
		"params.name also in another case":                         {modernBody(`7`, "tools/call", "", `"name":"weather","NAME":"evil"`), hdr("tools/call", "weather"), false},
		"params.name also in another case, header names the other": {modernBody(`7`, "tools/call", "", `"name":"weather","NAME":"evil"`), hdr("tools/call", "evil"), false}, // refused whichever value a resolver would pick
		"version missing":                                          {call, without(hdr("tools/call", "weather"), "MCP-Protocol-Version"), false},
		"version not the body's":                                   {call, with(hdr("tools/call", "weather"), "MCP-Protocol-Version", "2027-01-01"), false},
		"version repeated":                                         {call, append(hdr("tools/call", "weather"), [2]string{"MCP-Protocol-Version", "2026-07-28"}), false},
		"method missing":                                           {call, without(hdr("tools/call", "weather"), "Mcp-Method"), false},
		"method not the body's":                                    {call, with(hdr("tools/call", "weather"), "Mcp-Method", "tools/list"), false},
		"method in another case":                                   {call, with(hdr("tools/call", "weather"), "Mcp-Method", "Tools/Call"), false},
		"name missing":                                             {call, hdr("tools/call", ""), false},
		"name not the body's":                                      {call, hdr("tools/call", "news"), false},
		"name repeated":                                            {call, append(hdr("tools/call", "weather"), [2]string{"Mcp-Name", "news"}), false},
		"prompts/get name missing":                                 {prompt, hdr("prompts/get", ""), false},
		"prompts/get name not the body's":                          {prompt, hdr("prompts/get", "farewell"), false},
		"uri not the body's":                                       {read, hdr("resources/read", "file:///b"), false},
		"Base64 sentinel of another name":                          {call, hdr("tools/call", "=?base64?bmV3cw==?="), false},
		"malformed Base64 sentinel":                                {call, hdr("tools/call", "=?base64?!!?="), false},
		"sentinel without its ?=":                                  {call, hdr("tools/call", "=?base64?d2VhdGhlcg=="), false},
		"params.name not a string":                                 {modernBody(`7`, "tools/call", "", `"name":7`), hdr("tools/call", "7"), false},
		"sentinel for Mcp-Method":                                  {call, with(hdr("tools/call", "weather"), "Mcp-Method", "=?base64?dG9vbHMvY2FsbA==?="), false},
		"sentinel for the version":                                 {call, with(hdr("tools/call", "weather"), "MCP-Protocol-Version", "=?base64?MjAyNi0wNy0yOA==?="), false},
		"raw non-ASCII Mcp-Name":                                   {meteo, hdr("tools/call", "météo"), false},
	} {
		h := http.Header{}
		for _, kv := range tc.header {
			h.Add(kv[0], kv[1])
		}
		var env mcpmessage.Envelope
		if err := json.Unmarshal([]byte(tc.body), &env); err != nil {
			t.Fatalf("%s: the body does not parse: %v", name, err)
		}
		meta, err := readMeta([]byte(tc.body))
		if err != nil {
			t.Fatalf("%s: readMeta: %v; only CheckMirrored may decide a case", name, err)
		}
		if err := mcpheader.CheckMirrored(h, env.Method, meta.version, []byte(tc.body)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted %v", name, err, tc.ok)
		}
	}
}

// hdr is the headers of a request for method; name, when not empty, is its Mcp-Name.
func hdr(method, name string) [][2]string {
	h := [][2]string{{"MCP-Protocol-Version", "2026-07-28"}, {"Mcp-Method", method}}
	if name != "" {
		h = append(h, [2]string{"Mcp-Name", name})
	}
	return h
}

func with(h [][2]string, name, value string) [][2]string {
	out := append([][2]string(nil), h...)
	for i := range out {
		if out[i][0] == name {
			out[i][1] = value
		}
	}
	return out
}

func without(h [][2]string, name string) [][2]string {
	var out [][2]string
	for _, kv := range h {
		if kv[0] != name {
			out = append(out, kv)
		}
	}
	return out
}

func TestModernRequestWithMirroredHeadersIsServed(t *testing.T) {
	b := newModernBridge(t, nil)
	call := modernBody(`1`, "tools/call", "", `"name":"weather"`)
	if res := b.modern(t, "alice", call); res.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", res.StatusCode)
	}
}

func TestModernRequestWhoseHeadersDoNotMirrorTheBodyIsRefusedBeforeAnyProcessStarts(t *testing.T) {
	b := newModernBridge(t, nil)
	call := modernBody(`1`, "tools/call", "", `"name":"weather"`)
	res := b.do(t, context.Background(), http.MethodPost, "alice", "", call,
		"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call", "Mcp-Name", "news")
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != -32020 || !strings.Contains(string(raw), `"id":1`) { // HeaderMismatch, a spec value
		t.Fatalf("status %d, body %s; want 400 with HeaderMismatch (-32020) under the request's id", res.StatusCode, raw)
	}
	if b.m.Len() != 0 {
		t.Fatal("a process started for a request refused on its headers")
	}
}

func TestUpstreamResponsesThatAreUnusualButRoutableAlwaysAnswerTheClient(t *testing.T) {
	b := newModernBridge(t, nil)
	if got := readEvents(t, b.modern(t, "alice", modernBody(`1`, "dupresult", "", ""))); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}` {
		t.Fatalf("a result with a repeated key: %q, want it relayed under the client's id", got)
	}
	got := readEvents(t, b.modern(t, "alice", modernBody(`2`, "dupid", "", "")))
	if len(got) != 1 || !strings.Contains(got[0], `"id":2`) || !strings.Contains(got[0], "ambiguous response") || strings.Contains(got[0], "byw-") {
		t.Fatalf("a response with its id repeated: %q, want an error under the client's id, never the proxy's", got)
	}
}

// listenModern opens a subscriptions/listen stream as alice under the client id id and returns
// its events after the acknowledgement, which it checks.
func (b *bridgeHarness) listenModern(t *testing.T, ctx context.Context, id string) *events {
	t.Helper()
	ev := eventsOf(t, b.modernCtx(t, ctx, "alice", modernBody(id, "subscriptions/listen", "", `"notifications":{"toolsListChanged":true}`)))
	if got, _ := ev.next(); !strings.Contains(got, "notifications/subscriptions/acknowledged") || !strings.Contains(got, `"io.modelcontextprotocol/subscriptionId":`+id) {
		t.Fatalf("first event %s, want the acknowledgement under the client's own id", got)
	}
	return ev
}

func TestSubscriptionNotificationsReachOnlyTheirOwnListenStreamUnderTheClientsID(t *testing.T) {
	// Two clients of one user both listen under the id "L": the proxy's ids keep them apart.
	b := newModernBridge(t, nil)
	first, second := b.listenModern(t, context.Background(), `"L"`), b.listenModern(t, context.Background(), `"L"`)
	if _, n := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "notify", "", "")))); string(n) != "2" {
		t.Fatalf("notified %s listens, want 2", n)
	}
	readEvents(t, b.modern(t, "alice", modernBody(`2`, "endlistens", "", ""))) // ends both streams in order
	for name, ev := range map[string]*events{"first": first, "second": second} {
		got := ev.all()
		if len(got) != 2 || !strings.Contains(got[0], "notifications/tools/list_changed") ||
			!strings.Contains(got[0], `"io.modelcontextprotocol/subscriptionId":"L"`) || !strings.Contains(got[1], `"resultType":"complete"`) {
			t.Fatalf("%s stream got %q, want exactly its own list_changed then its completion", name, got)
		}
	}
}

func TestAListensFinalAnswerReachesItsStreamUnderTheClientsIDOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		method string
		want   []string
	}{
		"graceful end naming its own subscription": {"endlistens", []string{`"resultType":"complete"`, `"io.modelcontextprotocol/subscriptionId":"L"`}},
		"graceful end naming another id":           {"endforeign", []string{`"resultType":"complete"`, `"io.modelcontextprotocol/subscriptionId":"L"`}},
		// An error answer has no result._meta to rewrite; it is still the upstream's own answer.
		"the upstream refuses the listen":        {"refuselisten", []string{`"code":-32602`}},
		"the end's subscription id is ambiguous": {"endrepeated", []string{`"code":-32603`}},
	} {
		t.Run(name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			ev := b.listenModern(t, context.Background(), `"L"`)
			readEvents(t, b.modern(t, "alice", modernBody(`1`, tc.method, "", "")))
			got := ev.all()
			ok := len(got) == 1 && strings.Contains(got[0], `"id":"L"`) && !strings.Contains(got[0], "byw-")
			for _, w := range tc.want {
				ok = ok && strings.Contains(got[0], w)
			}
			if !ok {
				t.Fatalf("events %q, want one answer under the client's id with %q and no proxy id", got, tc.want)
			}
		})
	}
}

// teardownNotices is how many list_changed fakestdio's teardown writes before its cancellation.
const teardownNotices = 10

func TestAnUpstreamCancellingASubscriptionDeliversWhatCameBeforeThenClosesTheListenStream(t *testing.T) {
	// Over HTTP the server ends a subscription by closing its stream; notifications/cancelled is
	// stdio's, so it is not forwarded. What the upstream sent before it still is.
	b := newModernBridge(t, nil)
	ev := b.listenModern(t, context.Background(), `"L"`)
	readEvents(t, b.modern(t, "alice", modernBody(`1`, "teardown", "", "")))
	got := ev.all()
	ok := len(got) == teardownNotices
	for i := 0; ok && i < len(got); i++ {
		ok = strings.Contains(got[i], "notifications/tools/list_changed") && strings.Contains(got[i], fmt.Sprintf(`"n":%d`, i))
	}
	if !ok {
		t.Fatalf("events %q, want the %d list_changed sent before the teardown in order, then the stream closed", got, teardownNotices)
	}
	if ids := b.upstreamCancellations(t); len(ids) != 0 {
		t.Fatalf("the upstream saw cancellations %q for a subscription it ended itself", ids)
	}
}

func TestClosingAListenStreamCancelsTheSubscriptionOnTheUpstream(t *testing.T) {
	b := newModernBridge(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	b.listenModern(t, ctx, `"L"`)
	_, res := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "listens", "", ""))))
	var open []string
	if err := json.Unmarshal(res, &open); err != nil || len(open) != 1 {
		t.Fatalf("the upstream's open listens are %s (%v), want one", res, err)
	}
	cancel()
	if ids := b.awaitUpstreamCancellation(t); len(ids) != 1 || ids[0] != open[0] {
		t.Fatalf("upstream saw cancellations %q, want exactly the listen's id as it received it, %q", ids, open[0])
	}
}

// The bridge reads the headers it checks after the body (the protocol version and the mirrored
// method and name) from the header section only: a request trailer is never read as one, so it can
// neither refuse a good request nor stand in for a header the request left out.
func TestARequestTrailerIsNeverReadAsAHeader(t *testing.T) {
	body := modernBody(`1`, "tools/call", "", `"name":"weather"`)
	for _, tc := range []struct {
		name    string
		omit    string      // a mirrored header the request leaves out
		trailer http.Header // sent after the body
		want    int
		wantIn  string // in the response body
	}{
		{"a trailer contradicting the headers", "", http.Header{"Mcp-Name": {"news"}, "Mcp-Protocol-Version": {"1999-01-01"}}, http.StatusOK, `"id":1`},
		{"a trailer standing in for a missing header", "Mcp-Name", http.Header{"Mcp-Name": {"weather"}}, http.StatusBadRequest, "header Mcp-Name missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			req, err := http.NewRequest(http.MethodPost, b.srv.URL, io.NopCloser(strings.NewReader(body))) // no length: chunked, with trailers
			if err != nil {
				t.Fatal(err)
			}
			h := modernHeaders(body)
			for i := 0; i+1 < len(h); i += 2 {
				if h[i] != tc.omit {
					req.Header.Set(h[i], h[i+1])
				}
			}
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set(userHeader, "alice")
			req.Trailer = tc.trailer
			res, err := b.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = res.Body.Close() })
			if raw, _ := io.ReadAll(res.Body); res.StatusCode != tc.want || !strings.Contains(string(raw), tc.wantIn) {
				t.Fatalf("status %d, body %s; want %d with %q, the trailer unread", res.StatusCode, raw, tc.want, tc.wantIn)
			}
		})
	}
}

// Lifecycle cells modern listen, timeout / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestAQuietListensProcessIsEvictedForAnotherUserAndTheListenGetsACompletionResult(t *testing.T) {
	b := newModernBridge(t, func(c *Config) {
		c.Pool = NewPool(1, 0)
		c.StreamIdleTimeout = streamIdle
	})
	ev := b.listenModern(t, context.Background(), `"L"`)
	if res := b.modern(t, "bob", modernBody(`1`, "echo", "", "")); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("bob's request while alice's listen has been quiet under %s: status %d, want 503", streamIdle, res.StatusCode)
	}
	b.clk.Advance(streamIdle)
	if id, _ := lastResult(t, readEvents(t, b.modern(t, "bob", modernBody(`1`, "echo", "", "")))); id != "1" {
		t.Fatalf("bob's request answered under id %s, want 1", id)
	}
	// The server ended the subscription, so it says so (2026-07-28 subscriptions), under the
	// client's own id, never the proxy's.
	got := ev.all()
	if len(got) != 1 || !sameJSON(t, []byte(got[0]), `{"jsonrpc":"2.0","id":"L","result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":"L"}}}`) {
		t.Fatalf("the evicted listen got %q, want its completion result only", got)
	}
}

// Shutdown (2026-07-28 subscriptions): "When the server ends a subscription on its own initiative
// (for example, during shutdown), it SHOULD respond to the original subscriptions/listen request
// with a completion result before closing the stream."
// Lifecycle cells modern listen, shutdown / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestDrainCompletesAndCancelsUpstreamEachOpenListenUnderTheClientsIDButLeavesOtherRequestsRunning(t *testing.T) {
	b := newModernBridge(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	heldRes := b.modernCtx(t, ctx, "alice", modernBody(`"h"`, "hold", "", ""))
	if heldRes.StatusCode != http.StatusOK {
		t.Fatalf("held request: status %d", heldRes.StatusCode)
	}
	held := eventsOf(t, heldRes)
	listens := map[string]*events{`"L"`: b.listenModern(t, context.Background(), `"L"`), `9`: b.listenModern(t, context.Background(), `9`)}
	_, res := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "listens", "", ""))))
	var open []string // the listens' ids as the upstream received them
	if err := json.Unmarshal(res, &open); err != nil || len(open) != 2 {
		t.Fatalf("the upstream's open listens are %s (%v), want two", res, err)
	}
	b.bridge.Drain()
	b.bridge.Drain() // a second call is harmless
	for id, ev := range listens {
		got := ev.all()
		want := `{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":` + id + `}}}`
		if len(got) != 1 || !sameJSON(t, []byte(got[0]), want) {
			t.Fatalf("listen %s got %q, want its completion result only, under its own id", id, got)
		}
	}
	// Both subscriptions are cancelled on the upstream; the held request is not, and its process
	// keeps running until Shutdown.
	var ids []string
	eventually(t, "the upstream to see both cancellations", func() bool { ids = b.upstreamCancellations(t); return len(ids) >= 2 })
	slices.Sort(ids)
	slices.Sort(open)
	if !slices.Equal(ids, open) {
		t.Fatalf("upstream saw cancellations %q, want exactly the listens' %q", ids, open)
	}
	// The held request is still running: released, it gets the upstream's own answer.
	readEvents(t, b.modern(t, "alice", modernBody(`2`, "release", "", "")))
	if got := held.all(); len(got) != 1 || !sameJSON(t, []byte(got[0]), `{"jsonrpc":"2.0","id":"h","result":"released"}`) {
		t.Fatalf("held request got %q, want only its own answer after Drain: Drain must not end it", got)
	}
}

// sameJSON reports whether got and want are the same JSON value, whatever the key order.
func sameJSON(t *testing.T, got []byte, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("not JSON: %s", got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("want is not JSON: %s", want)
	}
	return reflect.DeepEqual(g, w)
}

func TestAModernRequestInFlightKeepsItsProcessBesideAQuietListen(t *testing.T) {
	b := newModernBridge(t, func(c *Config) {
		c.Pool = NewPool(1, 0)
		c.StreamIdleTimeout = streamIdle
	})
	b.listenModern(t, context.Background(), `"L"`)
	held := b.modern(t, "alice", modernBody(`"h"`, "hold", "", "")) // never answered: a request lease
	if held.StatusCode != http.StatusOK {
		t.Fatalf("the held request: status %d, want its stream open", held.StatusCode)
	}
	b.clk.Advance(streamIdle)
	if res := b.modern(t, "bob", modernBody(`1`, "echo", "", "")); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("bob's request past the timeout with alice's request in flight: status %d, want 503", res.StatusCode)
	}
}

// A modern message the upstream process cannot take while its request is still live is a failure of
// the process: it is logged at WARN and answered 502, a notification as a request (#550). On main a
// notification was answered 502 with nothing logged. The process has closed its stdin but is still
// running, so byward still leases it and the Send itself fails.
func TestAModernMessageThatCannotReachItsProcessWhileItsRequestIsLiveIsLoggedAsAFailureAndAnswered502(t *testing.T) {
	for _, c := range []struct{ name, body string }{
		{"a notification", modernNotification},
		{"a request", modernBody(`2`, "echo", "", "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			if _, res := lastResult(t, readEvents(t, b.modern(t, "alice", modernBody(`1`, "closestdin", "", "")))); string(res) != `"closed"` {
				t.Fatalf("closestdin: result %s, want \"closed\"", res)
			}
			res := b.modern(t, "alice", c.body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d, want 502", res.StatusCode)
			}
			var failures []record
			for _, rec := range b.log.warnings() {
				if rec.msg == "relaying to the upstream process failed" {
					failures = append(failures, rec)
				}
			}
			if len(failures) != 1 {
				t.Fatalf("logged at WARN or above %v; want one \"relaying to the upstream process failed\"", b.log.warnings())
			}
			if got := fmt.Sprint(failures[0].attrs["error"]); !strings.Contains(got, ErrExited.Error()) {
				t.Fatalf("logged error %q, want the Send's cause, %q", got, ErrExited)
			}
			if attrs := failures[0].attrs; attrs["user_key"] != alice.Subject || attrs["process"] == nil {
				t.Fatalf("logged with %v; want alice's process and user_key", attrs)
			}
		})
	}
}
