// Package fakelegacy is a test upstream that speaks MCP 2025-11-25's streamable HTTP transport, with
// sessions, a GET stream and requests of its own during a call, for the gateway's and the server's
// tests (#1051).
package fakelegacy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// Version is the protocol version Upstream answers initialize with when its Version is "".
const Version = "2025-11-25"

// Upstream is a 2025-11-25 upstream with sessions: it refuses server/discover outside a session with
// 400 (Probe, when set, answers it instead), opens a session at initialize, answers 404 for a session
// it does not hold, refuses a request ID used before in the session with 400 (as 2025-11-25
// requires; go-sdk refuses an in-flight duplicate), and ends one at DELETE. tools/list lists Tool,
// as prompts/list does, and resources/list lists file:///<Tool>; tools/call answers
// "<session>:<tool>", and prompts/get and resources/read "<session>:<name or URI>", each in its own
// result shape, first asking Ask (a request of its own) on the call's stream when it is set, and
// waiting for the answer (Rounds times, each ask with an ID of its own: up-1, up-2, ... across the
// upstream's calls). ListPad pads tools/list's answer, CallPad each call's result but the one Trail
// follows; Trail writes that many bytes of SSE comment after the call's answer, in its write. It records what
// it was sent, and which requests were the proxy's own (Own). A GET is answered 405, as by a server
// that offers no GET stream, unless Notices is set (get); a second GET stream in a session gets 409,
// as the go-sdk answers it (mcp/streamable.go, v1.9.0).
//
// Set its configuration before it serves, or under its lock; read what it recorded under its lock.
type Upstream struct {
	sync.Mutex
	Tool    string                    // the one tool it lists and calls; x when ""
	Notices chan string               // when set, a GET in a live session is a stream of what it is sent, and of Notify's; "" ends it
	Release time.Duration             // how long after its sender gives up a GET stream is freed: an upstream sees the end late
	NoGet   int                       // when set, the status every GET gets (404: as from a server with no GET route)
	Script  []int                     // when set, the status of each next GET in turn, before NoGet; 200 for a stream
	Probe   func(http.ResponseWriter) // answers server/discover outside a session, instead of 400
	Ask     string                    // a method the upstream asks during a call
	Rounds  int                       // how many times it asks Ask in one call; once when 0
	Stall   bool                      // after the last answer, it answers the call never, until the proxy cancels it
	Working func()                    // when set, run after the last answer, before it answers the call: a tool that works on
	Mode    string                    // the mode of each ask, in its params; none when ""
	Burst   bool                      // its first ask comes with a second one in the same write, which it never waits for
	ListAsk bool                      // tools/list asks Ask too, once, before it lists
	FailAck int                       // when set, the status the proxy's answers to its requests get, unread by the call
	RawAsk  string                    // each ask's message as sent, in place of the one built of Ask, Mode and its ID: give AskID the ID in it
	AskID   string                    // its first ask's ID, raw JSON; up-1 when "". Set, an answer that comes before its ask is held for it
	Version string                    // what initialize answers; Version when ""
	Prefix  string                    // of the session IDs it gives: "<Prefix>s<n>"
	Always  bool                      // answer 404 to every request in a session but the initialized notification
	Hold    chan struct{}             // when set, a request HoldOn names waits for it, or for its sender to give up
	HoldOn  string                    // a method, or "<method> <subject>"
	Entered chan string               // when set, told the method of each request that waits for Hold
	ListPad int
	CallPad int
	Members map[string]any // members each call's result has beside its own
	Trail   int
	// Init, when set, answers initialize, given its ID, instead: no session opens.
	Init func(http.ResponseWriter, json.RawMessage)
	// Own reports whether a request is the proxy's own rather than a caller's; when nil, Owns and
	// Gets record none as own.
	Own func(context.Context) bool
	// WithinCall reports whether an answer to the upstream's request was sent within the call that
	// carried the request; when nil, Outside counts none.
	WithinCall func(context.Context) bool

	Gets    []string        // "<session>/<subject> own=<Own>" of each GET stream opened
	Tries   int             // GETs, streams or not
	Open    int             // GET streams open now
	Held    map[string]bool // the sessions with a GET stream open
	Inits   []string        // the subject of each initialize
	Caps    []string        // the capabilities each initialize declared
	Deletes []string        // "<session>/<subject>" of each DELETE
	Probes  int
	Calls   []*http.Request
	Bodies  []string
	Answers []string // what the proxy answered the upstream's requests
	Outside int      // answers that were not WithinCall: each would need an in-flight slot of its own
	Running int      // calls whose handler has not returned
	Owns    []string // the method of each request that was the proxy's own ("answer" for an answer, DELETE)
	Cancels []string // the requestId of each notifications/cancelled
	Sent    []string // the Mcp-Session-Id of every POST and DELETE it got, as sent, refused ones too
	GETs    []string // the Mcp-Session-Id of every GET it got, as sent, refused ones too
	Live    map[string]bool

	n       int
	ids     map[string]bool        // "<session>/<id>" of each request
	asked   int                    // asks sent so far, for their IDs
	waiting map[string]chan string // by the ID of each ask a call waits on, for the proxy's answer to it
	streams map[string]chan string // by session, while its GET stream is open: Notify's
}

// own reports whether r is the proxy's own; f's lock is held.
func (f *Upstream) own(r *http.Request) bool {
	return f.Own != nil && f.Own(r.Context())
}

// get answers a GET: 405 without Notices; else, in a live session, an event stream of each message
// Notices is sent, and each Notify sends that session, until the GET's sender gives up, or 409 while
// the session's stream is open.
func (f *Upstream) get(w http.ResponseWriter, r *http.Request, id resource.Identity) {
	f.Lock()
	session := r.Header.Get("Mcp-Session-Id")
	notices, live, held := f.Notices, f.Live[session], f.Held[session]
	f.Tries++
	f.GETs = append(f.GETs, session)
	noGet := f.NoGet
	if len(f.Script) > 0 {
		noGet, f.Script = f.Script[0], f.Script[1:]
		if noGet == http.StatusOK {
			noGet = 0
		}
	}
	var mine chan string
	switch {
	case noGet != 0:
	case notices != nil && live && held:
	case notices != nil && live:
		f.Gets = append(f.Gets, fmt.Sprintf("%s/%s own=%v", session, id.Subject, f.own(r)))
		f.Open++
		if f.Held == nil {
			f.Held = map[string]bool{}
		}
		f.Held[session] = true
		if f.streams == nil {
			f.streams = map[string]chan string{}
		}
		mine = make(chan string)
		f.streams[session] = mine
		free := func() { f.Lock(); f.Open--; delete(f.Held, session); f.Unlock() }
		defer func() {
			f.Lock()
			delete(f.streams, session)
			f.Unlock()
			if f.Release > 0 {
				time.AfterFunc(f.Release, free)
				return
			}
			free()
		}()
	}
	f.Unlock()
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
		var msg string
		select {
		case <-r.Context().Done():
			return
		case msg = <-notices:
			if msg == "" {
				return
			}
		case msg = <-mine:
		}
		if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg); err != nil {
			return
		}
		_ = rc.Flush()
	}
}

// Notify writes msg on session's GET stream, once one is open, failing t if none opens, or none
// takes msg, within 10s.
func (f *Upstream) Notify(t testing.TB, session, msg string) {
	t.Helper()
	var ch chan string
	poll.Until(t, "a GET stream in session "+session, 10*time.Second, 10*time.Millisecond, func() bool {
		f.Lock()
		defer f.Unlock()
		ch = f.streams[session]
		return ch != nil
	})
	select {
	case ch <- msg:
	case <-time.After(10 * time.Second):
		t.Fatalf("session %s's GET stream ended before it took %s", session, msg)
	}
}

func (f *Upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	id, _ := resource.IdentityFrom(r.Context())
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name         string          `json:"name"`
			URI          string          `json:"uri"`
			Capabilities json.RawMessage `json:"capabilities"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	if r.Method == http.MethodGet {
		f.get(w, r, id)
		return
	}
	f.Lock()
	if f.own(r) {
		label := m.Method
		switch {
		case r.Method == http.MethodDelete:
			label = http.MethodDelete
		case label == "":
			label = "answer"
		}
		f.Owns = append(f.Owns, label)
	}
	if f.Hold != nil && r.Method == http.MethodPost && (m.Method == f.HoldOn || m.Method+" "+id.Subject == f.HoldOn) && f.wait(r, m.Method) {
		return // f is unlocked
	}
	if f.Live == nil {
		f.Live, f.ids = map[string]bool{}, map[string]bool{}
	}
	session := r.Header.Get("Mcp-Session-Id")
	f.Sent = append(f.Sent, session)
	switch {
	case r.Context().Err() != nil: // a request its sender gave up on never arrives, as at a real transport
		f.Unlock()
		return
	case r.Method == http.MethodDelete:
		f.Deletes = append(f.Deletes, session+"/"+id.Subject)
		delete(f.Live, session)
		f.Unlock()
		return
	case m.Method == "server/discover":
		f.Probes++
		probe := f.Probe
		f.Unlock()
		if probe != nil {
			probe(w)
			return
		}
		http.Error(w, "Bad Request: Missing session ID", http.StatusBadRequest)
		return
	case m.Method == "initialize" && session != "" && !f.Live[session]:
		f.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	case m.Method == "initialize" && f.Init != nil:
		f.Inits = append(f.Inits, id.Subject)
		f.Caps = append(f.Caps, string(m.Params.Capabilities))
		answer := f.Init
		f.Unlock()
		answer(w, m.ID)
		return
	case m.Method == "initialize":
		f.n++
		s := fmt.Sprint(f.Prefix, "s", f.n)
		f.Live[s] = true
		f.Inits = append(f.Inits, id.Subject)
		f.Caps = append(f.Caps, string(m.Params.Capabilities))
		version := f.Version
		f.Unlock()
		if version == "" {
			version = Version
		}
		w.Header().Set("Mcp-Session-Id", s)
		writeMsg(w, m.ID, map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "legacy", "version": "1"}})
		return
	case !f.Live[session] || f.Always && m.Method != "notifications/initialized":
		f.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if key := session + "/" + string(m.ID); m.Method != "" && m.ID != nil {
		if f.ids[key] {
			f.Unlock()
			http.Error(w, "duplicate request ID "+string(m.ID), http.StatusBadRequest)
			return
		}
		f.ids[key] = true
	}
	f.Calls, f.Bodies = append(f.Calls, r.Clone(context.Background())), append(f.Bodies, string(body))
	if m.Method == "" { // the proxy's answer to the upstream's request
		f.Answers = append(f.Answers, string(body))
		if f.WithinCall != nil && !f.WithinCall(r.Context()) {
			f.Outside++
		}
		ch, fail := f.waiting[strings.Trim(string(m.ID), `"`)], f.FailAck
		if ch == nil && f.AskID != "" { // an answer posted at another replica may come before its ask is registered
			ch = f.waitOn(string(m.ID))
		}
		f.Unlock()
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
	ask, tool := f.Ask, f.Tool
	f.Unlock()
	if tool == "" {
		tool = "x"
	}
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
		f.Lock()
		f.Cancels = append(f.Cancels, string(n.Params.RequestID))
		f.Unlock()
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		tools := map[string]any{"tools": []map[string]any{{"name": tool, "description": strings.Repeat("d", f.ListPad), "inputSchema": map[string]any{"type": "object"}}}}
		if !f.ListAsk {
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
	case "prompts/list":
		writeMsg(w, m.ID, map[string]any{"prompts": []map[string]any{{"name": tool}}})
	case "resources/list":
		writeMsg(w, m.ID, map[string]any{"resources": []map[string]any{{"uri": "file:///" + tool, "name": tool}}})
	case "tools/call", "prompts/get", "resources/read":
		text := session + ":" + m.Params.Name + m.Params.URI
		if ask == "" && f.Trail == 0 {
			writeMsg(w, m.ID, f.callResult(m.Method, m.Params.URI, text+strings.Repeat("p", f.CallPad)))
			return
		}
		if ask == "" { // the answer, then more than the bound in a comment, in one write: as a proxy copies a stream
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": f.callResult(m.Method, m.Params.URI, text)})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n: %s\n\n", b, strings.Repeat("c", f.Trail))
			return
		}
		f.Lock()
		f.Running++
		rounds := max(f.Rounds, 1)
		f.Unlock()
		defer func() { f.Lock(); f.Running--; f.Unlock() }()
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 1; i <= rounds; i++ {
			id, ch := f.nextAsk()
			events := f.askEvent(id, ask, i)
			if f.Burst && i == 1 { // in the same write, so the proxy has read it before the call ends
				extra, _ := f.nextAsk()
				events += f.askEvent(extra, ask, i)
			}
			_, _ = io.WriteString(w, events)
			w.(http.Flusher).Flush()
			select {
			case got := <-ch:
				text += ":" + got
			case <-r.Context().Done(): // the proxy cancelled the call
				return
			case <-time.After(5 * time.Second):
				text += ":no answer"
			}
		}
		if f.Stall {
			<-r.Context().Done()
			return
		}
		if f.Working != nil {
			f.Working()
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": f.callResult(m.Method, m.Params.URI, text+strings.Repeat("p", f.CallPad))})
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
	}
}

// callResult is the upstream's result of a call of method, with text: a tool's content, a prompt's
// message, or the contents of the resource uri; and Members beside it.
func (f *Upstream) callResult(method, uri, text string) map[string]any {
	res := map[string]any{}
	switch method {
	case "prompts/get":
		res["messages"] = []map[string]any{{"role": "user", "content": map[string]any{"type": "text", "text": text}}}
	case "resources/read":
		res["contents"] = []map[string]any{{"uri": uri, "text": text}}
	default:
		res["content"] = []map[string]any{{"type": "text", "text": text}}
	}
	maps.Copy(res, f.Members)
	return res
}

// nextAsk is the ID of the upstream's next ask (AskID, raw, for the first when set), and where the
// proxy's answer to it arrives.
func (f *Upstream) nextAsk() (any, chan string) {
	f.Lock()
	defer f.Unlock()
	f.asked++
	if f.AskID != "" && f.asked == 1 {
		return json.RawMessage(f.AskID), f.waitOn(f.AskID)
	}
	id := fmt.Sprint("up-", f.asked)
	return id, f.waitOn(id)
}

// waitOn is where the proxy's answer to the ask raw (a JSON ID, or one without its quotes) arrives;
// f's lock is held.
func (f *Upstream) waitOn(raw string) chan string {
	if f.waiting == nil {
		f.waiting = map[string]chan string{}
	}
	id := strings.Trim(raw, `"`)
	if f.waiting[id] == nil {
		f.waiting[id] = make(chan string, 1)
	}
	return f.waiting[id]
}

// askEvent is the SSE event of ask, request id (a string, or raw JSON) of round, in f.Mode.
func (f *Upstream) askEvent(id any, ask string, round int) string {
	if f.RawAsk != "" {
		return "event: message\ndata: " + f.RawAsk + "\n\n"
	}
	params := map[string]any{"message": fmt.Sprint("round ", round)}
	if f.Mode != "" {
		params["mode"] = f.Mode
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": ask, "params": params})
	return "event: message\ndata: " + string(b) + "\n\n"
}

// Cancelled is the requestId of each notifications/cancelled the upstream got, and whether every
// call's handler has returned.
func (f *Upstream) Cancelled() ([]string, bool) {
	f.Lock()
	defer f.Unlock()
	return slices.Clone(f.Cancels), f.Running == 0
}

// wait holds r while f.Hold is set, until Hold is closed or r's sender gives up; f is locked, and
// unlocked while it waits. It reports whether r was given up on, with f unlocked; else f is locked
// again.
func (f *Upstream) wait(r *http.Request, method string) bool {
	hold, entered := f.Hold, f.Entered
	if hold == nil {
		return false
	}
	f.Unlock()
	if entered != nil {
		entered <- method
	}
	select {
	case <-hold:
		f.Lock()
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

// Record is the subject of each initialize, "<session>/<subject>" of each DELETE, and how many
// server/discover probes it got.
func (f *Upstream) Record() (inits, deletes []string, probes int) {
	f.Lock()
	defer f.Unlock()
	return slices.Clone(f.Inits), slices.Clone(f.Deletes), f.Probes
}

// SentOutside is Outside, read under f's lock.
func (f *Upstream) SentOutside() int {
	f.Lock()
	defer f.Unlock()
	return f.Outside
}

// Answered is what the proxy answered the upstream's requests, so far.
func (f *Upstream) Answered() []string {
	f.Lock()
	defer f.Unlock()
	return slices.Clone(f.Answers)
}

// SentFrom is the Mcp-Session-Id of each POST and DELETE it got, from the nth on.
func (f *Upstream) SentFrom(n int) []string {
	f.Lock()
	defer f.Unlock()
	return slices.Clone(f.Sent[n:])
}

// GETSessions is the Mcp-Session-Id of each GET it got.
func (f *Upstream) GETSessions() []string {
	f.Lock()
	defer f.Unlock()
	return slices.Clone(f.GETs)
}
