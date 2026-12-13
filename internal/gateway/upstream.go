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

	mu       sync.Mutex
	modern   bool
	eraAt    time.Time // zero until probed
	sessions map[string]*legacySession
}

// legacySession is one 2025-11-25 session with the upstream, for one caller and one set of client
// capabilities (§3); never shared across users.
type legacySession struct {
	id, version string
}

func newConn(u Upstream, log *slog.Logger) *conn {
	return &conn{name: u.Name, h: u.Handler, log: log, sessions: map[string]*legacySession{}}
}

type fanOutKey struct{}

// FanOut reports whether ctx is a sub-request of a fan-out (a list), which gets no single audit
// field of its own (§15, #917 G4).
func FanOut(ctx context.Context) bool { return ctx.Value(fanOutKey{}) != nil }

// send sends one request to the upstream for req's caller, in the upstream's era, and returns its
// result or its JSON-RPC error. name is the tool's own name for Mcp-Name, "" for none. An error is
// the upstream being unavailable: it could not be reached, answered no response, or was over a bound.
func (c *conn) send(ctx context.Context, req request, method string, params json.RawMessage, name string, fanOut bool) (result, rpcErr json.RawMessage, err error) {
	if fanOut {
		ctx = context.WithValue(ctx, fanOutKey{}, true)
	}
	modern, err := c.era(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if modern {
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
		if err != nil {
			return nil, nil, err
		}
		return msg.Result, msg.Error, nil
	}
	for attempt := 0; ; attempt++ {
		s, err := c.legacySession(ctx, req)
		if err != nil {
			return nil, nil, err
		}
		h := c.headers(s.version)
		if s.id != "" {
			h.Set("Mcp-Session-Id", s.id)
		}
		msg, status, err := c.roundTrip(ctx, req, h, c.request(method, params))
		if status == http.StatusNotFound && s.id != "" && attempt == 0 { // the upstream ended it: open another, once
			c.dropSession(req, s)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		return msg.Result, msg.Error, nil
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
	if err != nil && status == 0 {
		return false, err // not reached: no verdict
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

// legacySession is req's caller's session with a 2025-11-25 upstream, opened with initialize and the
// client's own capabilities when there is none yet.
func (c *conn) legacySession(ctx context.Context, req request) (*legacySession, error) {
	key := req.caller + "\x00" + string(req.meta.Caps)
	c.mu.Lock()
	s := c.sessions[key]
	c.mu.Unlock()
	if s != nil {
		return s, nil
	}
	caps, info := req.meta.Caps, req.meta.Info
	if len(caps) == 0 {
		caps = json.RawMessage(`{}`)
	}
	if len(info) == 0 {
		info = json.RawMessage(`{"name":"byward-gateway","version":"0"}`)
	}
	// SPIKE (#907): §3 forbids offering roots or sampling to a legacy upstream by default, and the
	// client's capabilities are passed as given here.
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
	s = &legacySession{id: hdr.Get("Mcp-Session-Id"), version: res.Version}
	h := c.headers(s.version)
	if s.id != "" {
		h.Set("Mcp-Session-Id", s.id)
	}
	if _, _, err := c.roundTrip(ctx, req, h, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil && !errors.Is(err, errNoMessage) {
		return nil, err
	}
	c.mu.Lock()
	c.sessions[key] = s
	c.mu.Unlock()
	return s, nil
}

func (c *conn) dropSession(req request, s *legacySession) {
	key := req.caller + "\x00" + string(req.meta.Caps)
	c.mu.Lock()
	if c.sessions[key] == s {
		delete(c.sessions, key)
	}
	c.mu.Unlock()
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

// roundTrip sends body through the upstream's adapter and reads the response to it; status is the
// HTTP status, 0 when none came.
func (c *conn) roundTrip(ctx context.Context, req request, h http.Header, body []byte) (message, int, error) {
	msg, status, _, err := c.exchange(ctx, req, h, body)
	return msg, status, err
}

func (c *conn) roundTripHeader(ctx context.Context, req request, h http.Header, body []byte) (message, http.Header, error) {
	msg, _, hdr, err := c.exchange(ctx, req, h, body)
	return msg, hdr, err
}

// exchange runs one sub-request through the adapter, as the client's request would: the adapter
// sets the upstream's URL, strips, credential and assertion (invariants 1, 16, 22). The response is
// read as it streams, so a stream's events are seen as they come.
func (c *conn) exchange(ctx context.Context, req request, h http.Header, body []byte) (message, int, http.Header, error) {
	ctx, cancel := context.WithCancel(subContext(ctx))
	defer cancel()
	sub, err := http.NewRequestWithContext(ctx, http.MethodPost, req.r.URL.String(), bytes.NewReader(body))
	if err != nil {
		return message{}, 0, nil, err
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
	defer func() { cancel(); _ = pr.Close(); <-done }()
	var head subHead
	select {
	case head = <-w.head:
	case <-ctx.Done():
		return message{}, 0, nil, context.Cause(ctx)
	}
	switch {
	case head.status == http.StatusAccepted:
		return message{}, head.status, head.header, errNoMessage
	case head.status != http.StatusOK:
		return message{}, head.status, head.header, fmt.Errorf("it answered HTTP %d", head.status)
	}
	var want message
	_ = json.Unmarshal(body, &want)
	limited := &boundedReader{r: pr, left: maxResponseBytes}
	if FanOut(ctx) {
		limited.left = 4 << 20 // SPIKE (#907): Config.MaxListBytes is not threaded here yet
	}
	ct, _, _ := mime.ParseMediaType(head.header.Get("Content-Type"))
	if ct == "text/event-stream" {
		msg, err := readEvents(limited, want.ID)
		return msg, head.status, head.header, err
	}
	b, err := io.ReadAll(limited)
	if err != nil {
		return message{}, head.status, head.header, err
	}
	var msg message
	if json.Unmarshal(b, &msg) != nil || (msg.Result == nil && msg.Error == nil) {
		return message{}, head.status, head.header, errNoMessage
	}
	return msg, head.status, head.header, nil
}

// readEvents reads an SSE stream until the response with id. SPIKE (#907): the upstream's requests
// and notifications on it are dropped; phase 2 parks an elicitation here.
func readEvents(r io.Reader, id json.RawMessage) (message, error) {
	br := bufio.NewReader(r)
	var data []string
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(after, " "))
		} else if line == "" && len(data) > 0 {
			var msg message
			if json.Unmarshal([]byte(strings.Join(data, "\n")), &msg) == nil && msg.Method == "" && bytes.Equal(msg.ID, id) {
				return msg, nil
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
