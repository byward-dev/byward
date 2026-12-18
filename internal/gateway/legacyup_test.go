package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

// legacyUpstream is a 2025-11-25 upstream with sessions: it refuses server/discover outside a
// session with 400 (probe, when set, answers it instead), opens a session at initialize, answers
// 404 for a session it does not hold, refuses a request ID used before in the session with 400 (as
// 2025-11-25 requires; go-sdk refuses an in-flight duplicate), and ends one at DELETE. tools/list
// lists x; tools/call answers "<session>:<tool>", first asking ask (a request of its own) on the
// call's stream when it is set, and waiting for the answer (rounds times, each ask with an ID of its
// own: up-1, up-2, ... across the upstream's calls). listPad and callPad pad those answers;
// trail writes that many bytes of SSE comment after the call's answer, in its write. It records what it was
// sent, and which requests were byward's own (Own). A GET is answered 405, as by a server that offers
// no GET stream, unless notices is set (get); a second GET stream in a session gets 409, as the
// go-sdk answers it (mcp/streamable.go, v1.9.0).
type legacyUpstream struct {
	notices chan string     // when set, a GET in a live session is a stream of what it is sent; "" ends it
	gets    []string        // "<session>/<subject> own=<Own>" of each GET stream opened
	tries   int             // GETs, streams or not
	open    int             // GET streams open now
	held    map[string]bool // the sessions with a GET stream open
	release time.Duration   // how long after its sender gives up a GET stream is freed: an upstream sees the end late
	noGet   int             // when set, the status every GET gets (404: as from a server with no GET route)
	script  []int           // when set, the status of each next GET in turn, before noGet; 200 for a stream
	probe   func(http.ResponseWriter)
	ask     string        // a method the upstream asks during a call
	rounds  int           // how many times it asks ask in one call; once when 0
	stall   bool          // after the last answer, it answers the call never, until byward cancels it
	mode    string        // the mode of each ask, in its params; none when ""
	burst   bool          // its first ask comes with a second one in the same write, which it never waits for
	listAsk bool          // tools/list asks ask too, once, before it lists
	failAck int           // when set, the status byward's answers to its requests get, unread by the call
	version string        // what initialize answers; LegacyVersion when ""
	prefix  string        // of the session IDs it gives: "<prefix>s<n>"
	always  bool          // answer 404 to every request in a session but the initialized notification
	hold    chan struct{} // when set, a request holdOn names waits for it, or for its sender to give up
	holdOn  string        // a method, or "<method> <subject>"
	entered chan string   // when set, told the method of each request that waits for hold
	listPad int
	callPad int
	trail   int
	mu      sync.Mutex
	n       int
	live    map[string]bool
	ids     map[string]bool // "<session>/<id>" of each request
	inits   []string        // the subject of each initialize
	caps    []string        // the capabilities each initialize declared
	deletes []string        // "<session>/<subject>" of each DELETE
	probes  int
	calls   []*http.Request
	bodies  []string
	answers []string               // what byward answered the upstream's requests
	outside int                    // answers that were not WithinCall: each would need an in-flight slot of its own
	asked   int                    // asks sent so far, for their IDs
	waiting map[string]chan string // by the ID of each ask a call waits on, for byward's answer to it
	owns    []string               // the method of each request that was byward's own ("answer" for an answer, DELETE)
	cancels []string               // the requestId of each notifications/cancelled
	running int                    // calls whose handler has not returned
	sent    []string               // the Mcp-Session-Id of every request it got, as sent, refused ones too
}

// get answers a GET: 405 without notices; else, in a live session, an event stream of each message
// notices is sent, until the GET's sender gives up, or 409 while the session's stream is open.
func (f *legacyUpstream) get(w http.ResponseWriter, r *http.Request, id resource.Identity) {
	f.mu.Lock()
	session := r.Header.Get("Mcp-Session-Id")
	notices, live, held := f.notices, f.live[session], f.held[session]
	f.tries++
	noGet := f.noGet
	if len(f.script) > 0 {
		noGet, f.script = f.script[0], f.script[1:]
		if noGet == http.StatusOK {
			noGet = 0
		}
	}
	switch {
	case noGet != 0:
	case notices != nil && live && held:
	case notices != nil && live:
		f.gets = append(f.gets, fmt.Sprintf("%s/%s own=%v", session, id.Subject, Own(r.Context())))
		f.open++
		if f.held == nil {
			f.held = map[string]bool{}
		}
		f.held[session] = true
		free := func() { f.mu.Lock(); f.open--; delete(f.held, session); f.mu.Unlock() }
		defer func() {
			if f.release > 0 {
				time.AfterFunc(f.release, free)
				return
			}
			free()
		}()
	}
	f.mu.Unlock()
	switch {
	case noGet != 0:
		http.Error(w, http.StatusText(noGet), noGet)
		return
	case notices == nil:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	case !live:
		http.Error(w, "session not found", http.StatusNotFound)
		return
	case held:
		http.Error(w, "stream ID conflicts with ongoing stream", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-notices:
			if msg == "" {
				return
			}
			if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (f *legacyUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	id, _ := resource.IdentityFrom(r.Context())
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name         string          `json:"name"`
			Capabilities json.RawMessage `json:"capabilities"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	if r.Method == http.MethodGet {
		f.get(w, r, id)
		return
	}
	f.mu.Lock()
	if Own(r.Context()) {
		label := m.Method
		switch {
		case r.Method == http.MethodDelete:
			label = http.MethodDelete
		case label == "":
			label = "answer"
		}
		f.owns = append(f.owns, label)
	}
	if f.hold != nil && r.Method == http.MethodPost && (m.Method == f.holdOn || m.Method+" "+id.Subject == f.holdOn) && f.wait(r, m.Method) {
		return // f.mu is unlocked
	}
	if f.live == nil {
		f.live, f.ids = map[string]bool{}, map[string]bool{}
	}
	session := r.Header.Get("Mcp-Session-Id")
	f.sent = append(f.sent, session)
	switch {
	case r.Context().Err() != nil: // a request its sender gave up on never arrives, as at a real transport
		f.mu.Unlock()
		return
	case r.Method == http.MethodDelete:
		f.deletes = append(f.deletes, session+"/"+id.Subject)
		delete(f.live, session)
		f.mu.Unlock()
		return
	case m.Method == "server/discover":
		f.probes++
		probe := f.probe
		f.mu.Unlock()
		if probe != nil {
			probe(w)
			return
		}
		http.Error(w, "Bad Request: Missing session ID", http.StatusBadRequest)
		return
	case m.Method == "initialize" && session != "" && !f.live[session]:
		f.mu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	case m.Method == "initialize":
		f.n++
		s := fmt.Sprint(f.prefix, "s", f.n)
		f.live[s] = true
		f.inits = append(f.inits, id.Subject)
		f.caps = append(f.caps, string(m.Params.Capabilities))
		version := f.version
		f.mu.Unlock()
		if version == "" {
			version = LegacyVersion
		}
		w.Header().Set("Mcp-Session-Id", s)
		writeMsg(w, m.ID, map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "legacy", "version": "1"}})
		return
	case !f.live[session] || f.always && m.Method != "notifications/initialized":
		f.mu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if key := session + "/" + string(m.ID); m.Method != "" && m.ID != nil {
		if f.ids[key] {
			f.mu.Unlock()
			http.Error(w, "duplicate request ID "+string(m.ID), http.StatusBadRequest)
			return
		}
		f.ids[key] = true
	}
	f.calls, f.bodies = append(f.calls, r.Clone(context.Background())), append(f.bodies, string(body))
	if m.Method == "" { // byward's answer to the upstream's request
		f.answers = append(f.answers, string(body))
		if !WithinCall(r.Context()) {
			f.outside++
		}
		ch, fail := f.waiting[strings.Trim(string(m.ID), `"`)], f.failAck
		f.mu.Unlock()
		if fail != 0 {
			w.WriteHeader(fail)
			return
		}
		if ch != nil {
			ch <- string(body)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ask := f.ask
	f.mu.Unlock()
	switch m.Method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "notifications/cancelled":
		var n struct {
			Params struct {
				RequestID json.RawMessage `json:"requestId"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &n)
		f.mu.Lock()
		f.cancels = append(f.cancels, string(n.Params.RequestID))
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		tools := map[string]any{"tools": []map[string]any{{"name": "x", "description": strings.Repeat("d", f.listPad), "inputSchema": map[string]any{"type": "object"}}}}
		if !f.listAsk {
			writeMsg(w, m.ID, tools)
			return
		}
		id, ch := f.nextAsk()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, f.askEvent(id, ask, 1))
		w.(http.Flusher).Flush()
		select {
		case <-ch:
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": tools})
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
	case "tools/call":
		text := session + ":" + m.Params.Name
		if ask == "" && f.trail == 0 {
			writeMsg(w, m.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": text + strings.Repeat("p", f.callPad)}}})
			return
		}
		if ask == "" { // the answer, then more than the bound in a comment, in one write: as a proxy copies a stream
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n: %s\n\n", b, strings.Repeat("c", f.trail))
			return
		}
		f.mu.Lock()
		f.running++
		rounds := max(f.rounds, 1)
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.running--; f.mu.Unlock() }()
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 1; i <= rounds; i++ {
			id, ch := f.nextAsk()
			events := f.askEvent(id, ask, i)
			if f.burst && i == 1 { // in the same write, so byward has read it before the call ends
				extra, _ := f.nextAsk()
				events += f.askEvent(extra, ask, i)
			}
			_, _ = io.WriteString(w, events)
			w.(http.Flusher).Flush()
			select {
			case got := <-ch:
				text += ":" + got
			case <-r.Context().Done(): // byward cancelled the call
				return
			case <-time.After(5 * time.Second):
				text += ":no answer"
			}
		}
		if f.stall {
			<-r.Context().Done()
			return
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}})
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
	}
}

// nextAsk is the ID of the upstream's next ask, and where byward's answer to it arrives.
func (f *legacyUpstream) nextAsk() (string, chan string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	id, ch := fmt.Sprint("up-", f.asked), make(chan string, 1)
	if f.waiting == nil {
		f.waiting = map[string]chan string{}
	}
	f.waiting[id] = ch
	return id, ch
}

// askEvent is the SSE event of ask, request id of round, in f.mode.
func (f *legacyUpstream) askEvent(id, ask string, round int) string {
	params := map[string]any{"message": fmt.Sprint("round ", round)}
	if f.mode != "" {
		params["mode"] = f.mode
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": ask, "params": params})
	return "event: message\ndata: " + string(b) + "\n\n"
}

// cancelled is the requestId of each notifications/cancelled the upstream got, and whether every
// call's handler has returned.
func (f *legacyUpstream) cancelled() ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cancels), f.running == 0
}

// wait holds r while f.hold is set, until hold is closed or r's sender gives up; f.mu is held, and
// unlocked while it waits. It reports whether r was given up on, with f.mu unlocked; else f.mu is
// held again.
func (f *legacyUpstream) wait(r *http.Request, method string) bool {
	hold, entered := f.hold, f.entered
	if hold == nil {
		return false
	}
	f.mu.Unlock()
	if entered != nil {
		entered <- method
	}
	select {
	case <-hold:
		f.mu.Lock()
		return false
	case <-r.Context().Done():
		return true
	}
}

func writeMsg(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	_, _ = w.Write(b)
}

func (f *legacyUpstream) record() (inits, deletes []string, probes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.inits), slices.Clone(f.deletes), f.probes
}

// legacyUpGateway is newGateway over one legacy HTTP upstream "l", then a 2026-07-28 one "a", on clock.
func legacyUpGateway(t *testing.T, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) *Gateway {
	t.Helper()
	g, _ := legacyUpGatewayEvents(t, clock, l, edit...)
	return g
}

// legacyUpGatewayEvents is legacyUpGateway and the events its gateway tells.
func legacyUpGatewayEvents(t *testing.T, clock *fakeclock.Clock, l http.Handler, edit ...func(*Config)) (*Gateway, *events) {
	t.Helper()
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
	l := &legacyUpstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	_, list := post(g, "tools/list", "", time.Time{})
	if names := listed(t, Tools, list); !slices.Equal(names, []string{"l_x", "a_x"}) {
		t.Fatalf("tools %v, want l_x and a_x", names)
	}
	_, out := post(g, "tools/call", `"name":"l_x","arguments":{}`, time.Time{}, func(r *http.Request) {
		r.Header.Set("Mcp-Param-Q", "v")
		b, _ := io.ReadAll(r.Body) // a _meta key of the client's own, beside 2026-07-28's
		b = bytes.Replace(b, []byte(`"_meta":{`), []byte(`"_meta":{"example.com/trace":"t1",`), 1)
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	})
	if text := answerText(out); text != "s1:x" {
		t.Errorf("l_x answered %q, want s1:x", text)
	}
	if res, _ := out["result"].(map[string]any); res["resultType"] != "complete" {
		t.Errorf("the result %v has no resultType complete", res)
	}
	l.mu.Lock()
	calls, bodies := slices.Clone(l.calls), slices.Clone(l.bodies)
	l.mu.Unlock()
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
	if inits, _, _ := l.record(); len(inits) != 1 {
		t.Errorf("%d sessions opened, want 1", len(inits))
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
			l := &legacyUpstream{probe: c.probe}
			clock := fakeclock.New(time.Now())
			ev := &events{}
			g := legacyUpGateway(t, clock, l, func(c *Config) {
				c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
			})
			_, list := post(g, "tools/list", "", time.Time{})
			if names := listed(t, Tools, list); !slices.Equal(names, []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: unavailable"}) {
				t.Fatalf("tools %v, omitted %v; want a_x alone, and l unavailable", names, ev.omitted)
			}
			if inits, _, _ := l.record(); len(inits) != 0 {
				t.Errorf("a session was opened without a verdict")
			}
			l.mu.Lock()
			l.probe = nil // it is up: a 2025-11-25 server's 400
			l.mu.Unlock()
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
	for _, c := range []struct {
		name   string
		probe  func(http.ResponseWriter)
		legacy bool
	}{
		{"a 400", status(http.StatusBadRequest), true},
		{"a 404", status(http.StatusNotFound), true},
		{"a 405", status(http.StatusMethodNotAllowed), true},
		{"a JSON-RPC error", answer(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`), true},
		{"versions without 2026-07-28", answer(`{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2099-01-01"]}}`), true},
		{"no versions", answer(`{"jsonrpc":"2.0","id":1,"result":{}}`), true},
		{"versions with 2026-07-28", answer(`{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2025-11-25","2026-07-28"]}}`), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &legacyUpstream{probe: c.probe}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
			_, list := post(g, "tools/list", "", time.Time{})
			names := listed(t, Tools, list)
			inits, _, _ := l.record()
			if legacy := slices.Contains(names, "l_x") && len(inits) == 1; legacy != c.legacy {
				t.Errorf("tools %v, %d sessions opened; want spoken to as 2025-11-25: %v", names, len(inits), c.legacy)
			}
		})
	}
}

// A verdict is kept for EraFor, then asked again.
func TestAVerdictIsKeptForEraForThenAskedAgain(t *testing.T) {
	l := &legacyUpstream{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) { c.EraFor = 5 * time.Minute })
	post(g, "tools/list", "", time.Time{})
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if _, _, probes := l.record(); probes != 1 {
		t.Errorf("%d probes within EraFor, want 1", probes)
	}
	clock.Advance(5 * time.Minute)
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if _, _, probes := l.record(); probes != 2 {
		t.Errorf("%d probes once EraFor ran out, want 2", probes)
	}
}

// Upstream sessions are keyed by the principal type, the user, the resource and the upstream: never
// shared between users, nor between a user and an app with the same subject (ADR-0022), nor between
// two gateway resources that share one upstream URL (§3).
func TestUpstreamSessionsAreTheCallersAndTheResourcesOwn(t *testing.T) {
	l := &legacyUpstream{}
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
	inits, _, _ := l.record()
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
	l := &legacyUpstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	postAs(g, "user", "u2", "tools/call", `"name":"l_x"`, time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, deletes, _ := l.record()
	slices.Sort(deletes)
	if want := []string{"s1/u1", "s2/u2"}; !slices.Equal(deletes, want) {
		t.Errorf("DELETEs %v, want %v", deletes, want)
	}
}

// A session unused for SessionIdle gets a DELETE, and so does the least recently used one past
// MaxSessions; a session a request is using is never ended under it.
func TestIdleAndEvictedSessionsGetADelete(t *testing.T) {
	l := &legacyUpstream{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) { c.SessionIdle, c.MaxSessions = time.Minute, 2 })
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	clock.Advance(30 * time.Second)
	postAs(g, "user", "u2", "tools/call", `"name":"l_x"`, time.Time{})
	postAs(g, "user", "u3", "tools/call", `"name":"l_x"`, time.Time{}) // past MaxSessions: u1's is the oldest
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.record(); !slices.Equal(deletes, []string{"s1/u1"}) {
		t.Errorf("DELETEs %v, want the evicted s1/u1", deletes)
	}
	clock.Advance(time.Minute)
	postAs(g, "user", "u4", "tools/call", `"name":"l_x"`, time.Time{}) // u2 and u3 are idle past a minute
	g.states["l"].closing.Wait()
	_, deletes, _ := l.record()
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
			l := &legacyUpstream{}
			clock := fakeclock.New(time.Now())
			g := legacyUpGateway(t, clock, l, withParks(t, clock, false))
			post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...) // opens s1 with the list
			l.mu.Lock()
			delete(l.live, "s1") // the upstream restarted
			l.mu.Unlock()
			if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...); answerText(out) != "s2:x" {
				t.Errorf("after a 404: %s, want s2:x", answerText(out))
			}
			l.mu.Lock()
			l.always = true
			l.mu.Unlock()
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}, tc.client...)
			if res, _ := out["result"].(map[string]any); res == nil || res["isError"] != true {
				t.Errorf("a 404 to every session: %v, want the proxy's isError answer", out)
			}
			if inits, _, _ := l.record(); len(inits) != 3 {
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
			l := &legacyUpstream{ask: c.ask}
			g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), l)
			_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{})
			text := answerText(out)
			if !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"id":"up-1"`) || !strings.Contains(text, c.want) {
				t.Errorf("the call answered %s; want it to end after the upstream got %s for its request up-1", text, c.want)
			}
			if got := ev.refusals(); !slices.Equal(got, c.recorded) {
				t.Errorf("refusals told %q, want %q", got, c.recorded)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.outside != 0 { // each travels on its call's own in-flight slot
				t.Errorf("%d answers outside their call's slot, want none", l.outside)
			}
		})
	}
}

// An upstream that answers initialize with another version is unavailable: its session is ended.
func TestAnUpstreamThatAnswersAnotherVersionIsUnavailable(t *testing.T) {
	l := &legacyUpstream{version: "2025-06-18"}
	ev := &events{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	_, list := post(g, "tools/list", "", time.Time{})
	if names := listed(t, Tools, list); !slices.Equal(names, []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: unavailable"}) {
		t.Errorf("tools %v, omitted %v; want a_x alone, and l unavailable", names, ev.omitted)
	}
	if _, deletes, _ := l.record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("DELETEs %v, want the refused session s1 ended", deletes)
	}
}

// Concurrent calls of one caller share the one session: it is opened once, never twice in a race.
func TestConcurrentCallsOfOneCallerOpenOneSession(t *testing.T) {
	l := &legacyUpstream{}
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
	if inits, _, _ := l.record(); len(inits) != 1 {
		t.Errorf("%d sessions opened, want 1", len(inits))
	}
}

// A request waits for another request's opening of the caller's session only within its own
// context: a list gives up at ListTimeout and leaves that upstream out, listing the others (§5),
// however long the upstream holds the initialize a call of the same caller sent.
func TestARequestWaitsForAnotherOpeningOnlyWithinItsOwnTime(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	l := &legacyUpstream{}
	ev := &events{}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l, func(c *Config) {
		c.ListTimeout = 200 * time.Millisecond
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	post(g, "tools/list", "", time.Time{}) // s1 opens, and the lists are cached
	l.mu.Lock()
	delete(l.live, "s1") // the upstream restarted
	l.hold, l.holdOn, l.entered = hold, "initialize", entered
	l.mu.Unlock()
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
	l := &legacyUpstream{hold: hold, holdOn: "notifications/initialized", entered: entered}
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, l)
	post(g, "tools/list", "", time.Time{}, givenUpOnce(entered))
	if _, deletes, _ := l.record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("DELETEs %v, want s1 ended", deletes)
	}
	l.mu.Lock()
	l.hold = nil
	l.mu.Unlock()
	clock.Advance(g.c.CacheFor)
	if _, list := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, list), []string{"l_x", "a_x"}) {
		t.Fatalf("the next request: tools %v, want l_x and a_x in a new session", listed(t, Tools, list))
	}
	clock.Advance(g.c.SessionIdle) // as freed does, but the DELETEs exactly
	postAs(g, "user", "u9", "tools/list", "", time.Time{})
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.record(); !slices.Equal(deletes, []string{"s1/tid:oid", "s2/tid:oid"}) {
		t.Errorf("DELETEs %v, want s1, then the idle s2, ended", deletes)
	}
}

// A session a request is using is never ended under it: not as the least recently used past
// MaxSessions, nor as idle past SessionIdle.
func TestASessionInUseIsNeverEnded(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	l := &legacyUpstream{hold: hold, holdOn: "tools/call u1", entered: entered}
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
	if _, deletes, _ := l.record(); slices.Contains(deletes, "s1/u1") {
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
	g := legacyUpGateway(t, fakeclock.New(time.Now()), &legacyUpstream{listPad: 2000}, func(c *Config) {
		c.MaxListBytes = 1000
		c.Omitted = func(_ *http.Request, _ *Kind, u, reason string) { ev.add(&ev.omitted, u+": "+reason) }
	})
	if _, list := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, list), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"l: over_bound"}) {
		t.Errorf("a list over the bound: tools %v, omitted %v; want a_x alone, and l over_bound", listed(t, Tools, list), ev.omitted)
	}
	g = legacyUpGateway(t, fakeclock.New(time.Now()), &legacyUpstream{callPad: 2000}, func(c *Config) { c.MaxCallBytes = 1000 })
	if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}); out["result"].(map[string]any)["isError"] != true {
		t.Errorf("a call over the bound: %v, want the proxy's isError answer", out)
	}
	g = legacyUpGateway(t, fakeclock.New(time.Now()), &legacyUpstream{trail: 3000}, func(c *Config) { c.MaxCallBytes = 1000 })
	if _, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}); answerText(out) != "s1:x" {
		t.Errorf("an answer, then more than the bound: %s, want s1:x", answerText(out))
	}
}

// A call its caller gave up on is cancelled at the upstream: under 2025-11-25 a closed stream is no
// cancellation, so byward sends notifications/cancelled for the call's request ID in its session.
func TestACallItsCallerGaveUpOnIsCancelledAtTheUpstream(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan string, 1)
	t.Cleanup(func() { close(hold) })
	l := &legacyUpstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/list", "", time.Time{}) // s1 opens: initialize is request 1, tools/list 2
	l.mu.Lock()
	l.hold, l.holdOn, l.entered = hold, "tools/call", entered
	l.mu.Unlock()
	post(g, "tools/call", `"name":"l_x"`, time.Time{}, givenUpOnce(entered)) // the cached list resolves it: request 3
	g.states["l"].closing.Wait()
	l.mu.Lock()
	cancels, owns := slices.Clone(l.cancels), slices.Clone(l.owns)
	l.mu.Unlock()
	if !slices.Equal(cancels, []string{"3"}) {
		t.Errorf("cancelled %v, want the call, request 3", cancels)
	}
	if !slices.Contains(owns, "notifications/cancelled") { // so the call's audit record keeps its own assertion (§15)
		t.Errorf("marked its own: %v, want the cancellation among them", owns)
	}
}

// A request that waited for another's opening of its caller's session opens none once Close began:
// Close found the session unopened and sends it no DELETE, so one opened then would never be ended.
func TestARequestWaitingForAnOpeningOpensNoneOnceCloseBegan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // Wait: every request and Close blocked, as each step needs
		hold, entered := make(chan struct{}), make(chan string, 1)
		defer close(hold)
		l := &legacyUpstream{hold: hold, holdOn: "initialize", entered: entered}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
		ctx, cancel := context.WithCancel(context.Background()) // the first request is given up on below, by hand
		first := make(chan struct{})
		go func() { // its initialize is held
			defer close(first)
			post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		}()
		<-entered
		l.mu.Lock()
		l.hold = nil // the held initialize stays held; a later one is answered
		l.mu.Unlock()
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
		if inits, _, _ := l.record(); len(inits) != 0 {
			t.Errorf("sessions opened for %v once Close began, want none", inits)
		}
	})
}

// Once Close ended the sessions, none opens: Close would never end it.
func TestNoSessionOpensOnceCloseBegan(t *testing.T) {
	l := &legacyUpstream{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/list", "", time.Time{})
	if err := g.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}) // its session ended at Close
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] != true {
		t.Errorf("a call after Close: %v, want the proxy's isError answer", out)
	}
	if inits, deletes, _ := l.record(); len(inits) != 1 || !slices.Equal(deletes, []string{"s1/tid:oid"}) {
		t.Errorf("sessions opened for %v, DELETEs %v; want only s1, ended", inits, deletes)
	}
}

// What byward sends of its own in a session is marked as its own, so the call's audit record keeps
// the call's assertion (§15): the probe, initialize, the initialized notification, its answer to the
// upstream's request and the DELETE; never the list or the call it routes.
func TestTheGatewaysOwnRequestsAreMarkedItsOwn(t *testing.T) {
	l := &legacyUpstream{ask: "roots/list"}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
	post(g, "tools/call", `"name":"l_x"`, time.Time{})
	if err := g.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	l.mu.Lock()
	owns := slices.Clone(l.owns)
	l.mu.Unlock()
	if want := []string{"server/discover", "initialize", "notifications/initialized", "answer", http.MethodDelete}; !slices.Equal(owns, want) {
		t.Errorf("marked its own: %v, want %v", owns, want)
	}
}
