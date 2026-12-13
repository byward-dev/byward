package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
)

// eraTTL is how long an upstream's era is kept before it is probed again.
const eraTTL = 10 * time.Minute

// maxResponseBytes bounds what is read of one sub-response that is not a list (a call's result).
// SPIKE (#907): the list bound is Config.MaxListBytes; calls share this one.
const maxResponseBytes = 8 << 20

// conn is the gateway's side of one upstream: its era and, for a 2025-11-25 upstream, the sessions
// the core holds with it (§3). An upstream session ID never leaves the core.
type conn struct {
	name string
	h    http.Handler
	log  *slog.Logger
	ids  atomic.Int64
	// changed is told a caller's list of this upstream changed: the upstream said so (§5, §10).
	changed func(caller string)

	mu       sync.Mutex
	modern   bool
	eraAt    time.Time // zero until probed
	sessions map[string]*legacySession
}

// legacySession is one 2025-11-25 session with the upstream, for one caller and one set of client
// capabilities (§3); never shared across users.
type legacySession struct {
	id, version string
	stop        context.CancelFunc // ends its GET stream
}

func newConn(u Upstream, log *slog.Logger, changed func(upstream, caller string)) *conn {
	return &conn{name: u.Name, h: u.Handler, log: log, sessions: map[string]*legacySession{},
		changed: func(caller string) { changed(u.Name, caller) }}
}

type fanOutKey struct{}

// FanOut reports whether ctx is a sub-request of a fan-out (a list), which gets no single audit
// field of its own (§15, #917 G4).
func FanOut(ctx context.Context) bool { return ctx.Value(fanOutKey{}) != nil }

// send sends one request to the upstream for req's caller and returns its result or its JSON-RPC
// error. An upstream's request to the client on the way is refused. An error is the upstream being
// unavailable: it could not be reached, answered no response, or was over a bound.
func (c *conn) send(ctx context.Context, req request, method string, params json.RawMessage, name string, fanOut bool) (result, rpcErr json.RawMessage, err error) {
	out, err := c.call(ctx, req, method, params, name, fanOut, false)
	if err != nil {
		return nil, nil, err
	}
	return out.msg.Result, out.msg.Error, nil
}

// outcome is a call's: its response, or, when the caller may be asked, the upstream's request to
// the client with the call's stream held open (a parked call, §3).
type outcome struct {
	msg   message
	asked *message
	park  *parkedStream
}

// parkedStream is a call to a 2025-11-25 upstream held open while its request to the client waits
// for the answer.
type parkedStream struct {
	c      *conn
	req    request
	sess   *legacySession
	st     *stream
	want   json.RawMessage // the call's own id
	cancel context.CancelFunc
	ctx    context.Context
}

// call is send, which may also park: with canAsk, an upstream's request to the client ends the read
// and is returned with the stream held open; without it, the request is refused and the read goes on.
func (c *conn) call(ctx context.Context, req request, method string, params json.RawMessage, name string, fanOut, canAsk bool) (outcome, error) {
	if fanOut {
		ctx = context.WithValue(ctx, fanOutKey{}, true)
	}
	modern, err := c.era(ctx, req)
	if err != nil {
		return outcome{}, err
	}
	if modern { // a 2026-07-28 upstream asks within its result (input_required): nothing to park
		h := c.headers(modernVersion)
		h.Set("Mcp-Method", method)
		if name != "" {
			h.Set("Mcp-Name", headerValue(name))
		}
		if !fanOut { // Mcp-Param-* go only to the routed upstream (#917 G1)
			for k, v := range req.r.Header {
				if strings.HasPrefix(k, "Mcp-Param-") {
					h[k] = v
				}
			}
		}
		msg, _, err := c.roundTrip(ctx, req, h, c.request(method, withMeta(params, req.meta)))
		return outcome{msg: msg}, err
	}
	for attempt := 0; ; attempt++ {
		s, err := c.session(ctx, req, attempt > 0)
		if err != nil {
			return outcome{}, err
		}
		body := c.request(method, params)
		var want message
		_ = json.Unmarshal(body, &want)
		// A call outlives its client request only once parked; until then the client's end ends it.
		base, cancel := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, cancel)
		st, err := c.open(base, req, http.MethodPost, c.sessionHeaders(s), body)
		if err != nil {
			stop()
			cancel()
			if st != nil && st.status == http.StatusNotFound && s.id != "" && attempt == 0 { // the upstream ended it: open another, once
				c.dropSession(req, s)
				continue
			}
			return outcome{}, err
		}
		p := &parkedStream{c: c, req: req, sess: s, st: st, want: want.ID, cancel: cancel, ctx: base}
		out, err := p.read(canAsk)
		if out.park == nil {
			stop()
			cancel()
			st.close()
		} else {
			stop() // parked: the client's request has ended, the call has not
		}
		return out, err
	}
}

// read reads the call's stream until its response, or an upstream request: parked with canAsk,
// refused without.
func (p *parkedStream) read(canAsk bool) (outcome, error) {
	for {
		msg, err := p.st.next(p.want, p.c.notified(p.req.caller))
		if err != nil {
			return outcome{}, err
		}
		if msg.Method == "" {
			return outcome{msg: msg}, nil
		}
		if canAsk && msg.Method == "elicitation/create" { // §3 offers no roots or sampling, so elicitation alone is parked
			return outcome{asked: &msg, park: p}, nil
		}
		// An elicitation/create the client's capabilities, as declared to the upstream, did not offer:
		// -32602, as 2025-11-25 tells a client to answer (phase-5 research Q4); anything else -32601.
		code := codeMethodNotFound
		if msg.Method == "elicitation/create" {
			code = codeInvalidParams
		}
		refusal, _ := json.Marshal(map[string]any{"code": code, "message": "The client cannot be asked through the gateway"})
		if err := p.answer(message{JSONRPC: "2.0", ID: msg.ID, Error: refusal}); err != nil {
			return outcome{}, err
		}
	}
}

// resume answers the upstream's request with the client's answer and reads on.
func (p *parkedStream) resume(answer json.RawMessage, id json.RawMessage) (outcome, error) {
	if err := p.answer(message{JSONRPC: "2.0", ID: id, Result: answer}); err != nil {
		p.end()
		return outcome{}, err
	}
	out, err := p.read(true)
	if out.park == nil {
		p.end()
	}
	return out, err
}

// end gives up a parked call: its stream is closed and its sub-request cancelled.
func (p *parkedStream) end() {
	p.st.close()
	p.cancel()
}

// answer sends a response to the upstream's request in the call's session.
func (p *parkedStream) answer(m message) error {
	b, _ := json.Marshal(m)
	_, _, err := p.c.roundTrip(p.ctx, p.req, p.c.sessionHeaders(p.sess), b)
	if errors.Is(err, errNoMessage) {
		return nil
	}
	return err
}

// notified handles a notification on an upstream stream: a changed tool list invalidates the
// caller's list and tells their sessions (§5, §10).
func (c *conn) notified(caller string) func(message) {
	return func(m message) {
		if m.Method == "notifications/tools/list_changed" && c.changed != nil {
			c.changed(caller)
		}
	}
}

// era reports whether the upstream speaks 2026-07-28, probing it with server/discover when its last
// verdict is older than eraTTL.
func (c *conn) era(ctx context.Context, req request) (bool, error) {
	c.mu.Lock()
	modern, at := c.modern, c.eraAt
	c.mu.Unlock()
	if !at.IsZero() && time.Since(at) < eraTTL {
		return modern, nil
	}
	probe := context.WithValue(ctx, fanOutKey{}, true)
	h := c.headers(modernVersion)
	h.Set("Mcp-Method", "server/discover")
	msg, status, err := c.roundTrip(probe, req, h, c.request("server/discover", withMeta(json.RawMessage(`{}`), req.meta)))
	if err != nil && (status == 0 || status >= http.StatusInternalServerError) {
		return false, err // not reached, or failing: no verdict, or a down upstream would be taken for legacy
	}
	var res struct {
		Versions []string `json:"supportedVersions"`
	}
	modern = err == nil && json.Unmarshal(msg.Result, &res) == nil && slices.Contains(res.Versions, modernVersion)
	c.mu.Lock()
	c.modern, c.eraAt = modern, time.Now()
	c.mu.Unlock()
	return modern, nil
}

// sessionKey keys req's session with the upstream here: a 2025-11-25 client session's sealed one by
// its ID, else the caller's with the client's capabilities.
func (c *conn) sessionKey(req request) (string, *upSession) {
	for i := range req.ups {
		if req.ups[i].Name == c.name {
			return req.caller + "\x00s" + req.ups[i].ID, &req.ups[i]
		}
	}
	return req.caller + "\x00c" + string(req.meta.Caps), nil
}

// session is req's session with the 2025-11-25 upstream: the one held here; else the client
// session's sealed one, adopted, with a GET listener of this replica's own (§10); else, or when
// fresh (the upstream ended the one held), a new one, kept here under the same key.
func (c *conn) session(ctx context.Context, req request, fresh bool) (*legacySession, error) {
	key, sealed := c.sessionKey(req)
	c.mu.Lock()
	s := c.sessions[key]
	if s == nil && sealed != nil && !fresh {
		s = &legacySession{id: sealed.ID, version: sealed.Version}
		listen, stop := context.WithCancel(context.WithValue(context.WithoutCancel(ctx), fanOutKey{}, true))
		s.stop = stop
		c.sessions[key] = s
		go c.listen(listen, req, s)
	}
	c.mu.Unlock()
	if s != nil {
		return s, nil
	}
	return c.legacySession(ctx, req)
}

// upstreamCaps are the client's capabilities as declared to a 2025-11-25 upstream: never roots nor
// sampling (§3), and elicitation only for a 2026-07-28 client, whose answers a parked call carries;
// a 2025-11-25 client's pass-through is not built (SPIKE #907).
func upstreamCaps(caps json.RawMessage, modernClient bool) json.RawMessage {
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(caps, &m)
	delete(m, "roots")
	delete(m, "sampling")
	if !modernClient {
		delete(m, "elicitation")
	}
	b, _ := json.Marshal(m)
	return b
}

// legacySession opens req's caller's session with a 2025-11-25 upstream, with initialize and the
// client's own capabilities as upstreamCaps passes them, and keeps it here. Once open, the core
// listens on its GET stream.
func (c *conn) legacySession(ctx context.Context, req request) (*legacySession, error) {
	key, _ := c.sessionKey(req)
	caps, info := upstreamCaps(req.meta.Caps, req.meta.Version >= modernVersion), req.meta.Info
	if len(info) == 0 {
		info = json.RawMessage(`{"name":"byward-gateway","version":"0"}`)
	}
	params, _ := json.Marshal(map[string]json.RawMessage{"protocolVersion": json.RawMessage(`"` + legacyVersion + `"`), "capabilities": caps, "clientInfo": info})
	msg, hdr, err := c.roundTripHeader(ctx, req, c.headers(""), c.request("initialize", params))
	if err != nil {
		return nil, err
	}
	var res struct {
		Version string `json:"protocolVersion"`
	}
	if msg.Error != nil || json.Unmarshal(msg.Result, &res) != nil || res.Version == "" {
		return nil, errors.New("it refused initialize")
	}
	s := &legacySession{id: hdr.Get("Mcp-Session-Id"), version: res.Version}
	if _, _, err := c.roundTrip(ctx, req, c.sessionHeaders(s), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil && !errors.Is(err, errNoMessage) {
		return nil, err
	}
	// SPIKE (#907): the GET stream outlives the client request that opened the session, with its
	// identity; it holds one of the upstream's stream slots, and nothing expires it yet (§3 finding).
	listen, stop := context.WithCancel(context.WithValue(context.WithoutCancel(ctx), fanOutKey{}, true))
	s.stop = stop
	c.mu.Lock()
	if old := c.sessions[key]; old != nil && old.stop != nil {
		old.stop()
	}
	c.sessions[key] = s
	c.mu.Unlock()
	if s.id != "" {
		go c.listen(listen, req, s)
	}
	return s, nil
}

// listen reads the session's GET stream, where a 2025-11-25 upstream sends what it says outside a
// request: a changed tool list among it.
func (c *conn) listen(ctx context.Context, req request, s *legacySession) {
	h := c.sessionHeaders(s)
	h.Del("Content-Type")
	h.Set("Accept", "text/event-stream")
	st, err := c.open(ctx, req, http.MethodGet, h, nil)
	if err != nil {
		return // no GET stream (405) or unreachable: nothing to hear
	}
	defer st.close()
	_, _ = st.next(nil, c.notified(req.caller))
}

// closeSessions forgets every session held here and stops their GET listeners.
func (c *conn) closeSessions() {
	c.mu.Lock()
	sessions := c.sessions
	c.sessions = map[string]*legacySession{}
	c.mu.Unlock()
	for _, s := range sessions {
		if s.stop != nil {
			s.stop()
		}
	}
}

func (c *conn) dropSession(req request, s *legacySession) {
	key, _ := c.sessionKey(req)
	c.mu.Lock()
	if c.sessions[key] == s {
		delete(c.sessions, key)
	}
	c.mu.Unlock()
	if s.stop != nil {
		s.stop()
	}
}

// headers are a sub-request's: set from the core's values, never copied from the client's request
// (#917 G1), so it never carries the client's token, session ID or prefixed name.
func (c *conn) headers(version string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	if version != "" {
		h.Set("Mcp-Protocol-Version", version)
	}
	return h
}

// sessionHeaders are headers for a request in s.
func (c *conn) sessionHeaders(s *legacySession) http.Header {
	h := c.headers(s.version)
	if s.id != "" {
		h.Set("Mcp-Session-Id", s.id)
	}
	return h
}

// request is a JSON-RPC request with an id of the gateway's own.
func (c *conn) request(method string, params json.RawMessage) []byte {
	id := c.ids.Add(1)
	b, _ := json.Marshal(message{JSONRPC: "2.0", ID: json.RawMessage(strconv.FormatInt(id, 10)), Method: method, Params: params})
	return b
}

// withMeta is params with the caller's metadata in _meta, as a 2026-07-28 upstream reads it.
func withMeta(params json.RawMessage, meta clientMeta) json.RawMessage {
	p := map[string]json.RawMessage{}
	_ = json.Unmarshal(params, &p)
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(p["_meta"], &m)
	m["io.modelcontextprotocol/protocolVersion"] = json.RawMessage(`"` + modernVersion + `"`)
	info, caps := meta.Info, meta.Caps
	if len(info) == 0 {
		info = json.RawMessage(`{"name":"byward-gateway","version":"0"}`)
	}
	if len(caps) == 0 {
		caps = json.RawMessage(`{}`)
	}
	m["io.modelcontextprotocol/clientInfo"], m["io.modelcontextprotocol/clientCapabilities"] = info, caps
	p["_meta"], _ = json.Marshal(m)
	b, _ := json.Marshal(p)
	return b
}

var errNoMessage = errors.New("it answered no message")

// roundTrip sends body and reads the response to it; status is the HTTP status, 0 when none came.
func (c *conn) roundTrip(ctx context.Context, req request, h http.Header, body []byte) (message, int, error) {
	msg, st, err := c.exchange(ctx, req, h, body)
	if st == nil {
		return msg, 0, err
	}
	return msg, st.status, err
}

func (c *conn) roundTripHeader(ctx context.Context, req request, h http.Header, body []byte) (message, http.Header, error) {
	msg, st, err := c.exchange(ctx, req, h, body)
	if st == nil {
		return msg, nil, err
	}
	return msg, st.header, err
}

// exchange is one request and its response, the stream closed once read. A request from the
// upstream on the way is refused (it cannot be asked of anyone here).
func (c *conn) exchange(ctx context.Context, req request, h http.Header, body []byte) (message, *stream, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := c.open(ctx, req, http.MethodPost, h, body)
	if err != nil {
		return message{}, st, err
	}
	defer st.close()
	var want message
	_ = json.Unmarshal(body, &want)
	for {
		msg, err := st.next(want.ID, c.notified(req.caller))
		if err != nil || msg.Method == "" {
			return msg, st, err
		}
	}
}

// stream is an open sub-response: its status and headers, and its body as it streams.
type stream struct {
	status int
	header http.Header
	sse    bool
	br     *bufio.Reader
	close  func()
}

// open runs one sub-request through the adapter, as the client's request would: the adapter sets
// the upstream's URL, strips, credential and assertion (invariants 1, 16, 22). It returns once the
// response's head is in; the stream is nil only when none came. A status other than 200 is an
// error, with the stream (closed) for its status. ctx ends the sub-request.
func (c *conn) open(ctx context.Context, req request, method string, h http.Header, body []byte) (*stream, error) {
	ctx, cancel := context.WithCancel(subContext(ctx))
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	sub, err := http.NewRequestWithContext(ctx, method, req.r.URL.String(), rd)
	if err != nil {
		cancel()
		return nil, err
	}
	sub.Header, sub.Host, sub.RemoteAddr, sub.Proto, sub.ProtoMajor, sub.ProtoMinor = h, req.r.Host, req.r.RemoteAddr, req.r.Proto, req.r.ProtoMajor, req.r.ProtoMinor
	pr, pw := io.Pipe()
	w := &subWriter{header: http.Header{}, head: make(chan subHead, 1), pw: pw}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				c.log.ErrorContext(ctx, "gateway upstream adapter panicked", "upstream", c.name, "panic", fmt.Sprint(v))
			}
			w.WriteHeader(http.StatusOK)
			_ = pw.Close()
		}()
		c.h.ServeHTTP(w, sub)
	}()
	var once sync.Once
	closeFn := func() { once.Do(func() { cancel(); _ = pr.Close(); <-done }) }
	var head subHead
	select {
	case head = <-w.head:
	case <-ctx.Done():
		closeFn()
		return nil, context.Cause(ctx)
	}
	limit := int64(maxResponseBytes)
	if FanOut(ctx) {
		limit = 4 << 20 // SPIKE (#907): Config.MaxListBytes is not threaded here yet
	}
	ct, _, _ := mime.ParseMediaType(head.header.Get("Content-Type"))
	st := &stream{status: head.status, header: head.header, sse: ct == "text/event-stream",
		br: bufio.NewReader(&boundedReader{r: pr, left: limit}), close: closeFn}
	switch head.status {
	case http.StatusOK:
		return st, nil
	case http.StatusAccepted:
		closeFn()
		return st, errNoMessage
	}
	closeFn()
	return st, fmt.Errorf("it answered HTTP %d", head.status)
}

// next reads the stream until the response with id want, or a request from the upstream; each
// notification on the way goes to notify. A body that is not a stream is one message.
func (s *stream) next(want json.RawMessage, notify func(message)) (message, error) {
	if !s.sse {
		b, err := io.ReadAll(s.br)
		if err != nil {
			return message{}, err
		}
		var msg message
		if json.Unmarshal(b, &msg) != nil || (msg.Result == nil && msg.Error == nil) {
			return message{}, errNoMessage
		}
		return msg, nil
	}
	var data []string
	for {
		line, err := s.br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(after, " "))
		} else if line == "" && len(data) > 0 {
			var msg message
			if json.Unmarshal([]byte(strings.Join(data, "\n")), &msg) == nil {
				switch {
				case msg.Method != "" && msg.ID == nil:
					notify(msg)
				case msg.Method != "":
					return msg, nil
				case want != nil && bytes.Equal(msg.ID, want):
					return msg, nil
				}
			}
			data = nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return message{}, errNoMessage
			}
			return message{}, err
		}
	}
}

var errOverBound = errors.New("its response is over the byte bound")

// boundedReader fails once more than left bytes are read (#917 G7).
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errOverBound
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// subHead is a sub-response's status and headers, as they were when it was written.
type subHead struct {
	status int
	header http.Header
}

// subWriter is the http.ResponseWriter of a sub-request: its body flows through a pipe to the core.
// It has no Unwrap: the server's writer is the client's, which a sub-request never writes to.
type subWriter struct {
	header http.Header
	once   sync.Once
	head   chan subHead
	pw     *io.PipeWriter
}

func (w *subWriter) Header() http.Header { return w.header }

func (w *subWriter) WriteHeader(code int) {
	if code < 200 { // an informational answer is not the response
		return
	}
	w.once.Do(func() { w.head <- subHead{status: code, header: w.header.Clone()} })
}

func (w *subWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.pw.Write(p)
}

func (w *subWriter) Flush() {}

// EnableFullDuplex accepts: the sub-request's body is already whole.
func (w *subWriter) EnableFullDuplex() error { return nil }

// headerValue is v as a mirrored header carries it: as it is when plain ASCII, else in the Base64
// sentinel form. SPIKE (#907): the gateway is the proxy's first encoder; mcpheader.Encode's doc says
// the proxy never encodes. A tool name that passed §6's check is always plain.
func headerValue(v string) string {
	for _, c := range []byte(v) {
		if c < 0x21 || c > 0x7e {
			return mcpheader.Encode(v)
		}
	}
	if strings.HasPrefix(v, "=?base64?") {
		return mcpheader.Encode(v)
	}
	return v
}
