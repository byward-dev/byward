package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Defaults for a Config that leaves the legacy upstream bounds unset.
const (
	defaultEraFor      = 10 * time.Minute
	defaultSessionIdle = 10 * time.Minute
	defaultMaxSessions = 1000
)

// maxControlBytes bounds an answer to a message of the adapter's own: the probe, initialize, the
// initialized notification, an answer to the upstream's request, and a DELETE.
const maxControlBytes = 1 << 20

// maxSealedSessionID bounds an upstream's session ID sealed into a 2025-11-25 client's session:
// past it, or with a character outside visible ASCII, the session is not sealed, so ten upstreams
// stay well within §10's 8 KB header budget.
const maxSealedSessionID = 256

// closeTimeout bounds the DELETE of a session that expired or was evicted, which nothing waits for.
const closeTimeout = 10 * time.Second

// era is what an upstream speaks, as its probe found.
type era int

const (
	eraUnknown era = iota
	eraModern
	eraLegacy
)

// upstreamState is one upstream's side of the adapter: its era, and the legacy sessions held for
// it (ReplicaLocal). It belongs to one gateway resource, so a session is never shared between two
// resources, even two that name the same upstream URL: with the caller's key, a session is the
// principal type's, the user's, the resource's and the upstream's (§3).
type upstreamState struct {
	c               conn
	eraFor, idleFor time.Duration
	maxSessions     int
	now             func() time.Time
	// Of the sessions' GET listeners (listener.go): what they hear goes to heard; they back off from
	// retryFirst up to retryMax, end with lifetime, and stop for a caller revoked by now; contended is
	// told each GET the upstream refused because another replica holds it.
	heard                func(caller string, k *Kind)
	contended            func(upstream string)
	retryFirst, retryMax time.Duration
	lifetime             context.Context
	revoked              func(resource.Identity) bool
	mu                   sync.Mutex
	verdict              era
	verdictAt            time.Time
	sessions             map[string]*legacySession // by caller (callerOf), or adoptKey for an adopted one
	urlHash              string                    // hashURL of the upstream's URL, which binds its sealed sessions
	shut                 bool                      // Close began: no session opens, and what is sent later goes at once
	closing              sync.WaitGroup            // what is sent later: DELETEs of sessions that expired or were evicted, cancellations
	listeners            sync.WaitGroup            // the sessions' GET listeners, each stopped when its session ends
}

// legacySession is one caller's session with a 2025-11-25 upstream.
type legacySession struct {
	opening  chan struct{} // a one-slot lock, held while it opens: a request waits for it only within its own context
	open     bool
	id       string // the upstream's Mcp-Session-Id; "" when it gave none
	used     time.Time
	inUse    int
	ids      atomic.Int64       // the last request ID: 2025-11-25 never reuses one in a session
	identity *resource.Identity // the caller's newest, for a DELETE and a GET outside its requests; holds no credential
	url      string
	host     string
	remote   string
	// adopted is a session sealed into a 2025-11-25 client's session (§10): any replica may be using
	// it, so this one never sends it a DELETE, and numbers its requests under a random prefix drawn when
	// it adopts it: an adoption after this replica forgot the session never reuses an ID. gone is
	// one the upstream ended: the caller's requests take a session of this replica's own instead.
	adopted, gone bool
	idPrefix      string
	listener      *listener // its GET listener, while one runs
	noStream      bool      // the upstream answered its GET 405 or 404: it offers no GET stream
}

// isLegacy reports whether the upstream speaks LegacyVersion, probing it when no verdict is kept.
// A probe that gets no answer, an HTTP 5xx or an answer that says nothing of the era gives no
// verdict, and is an error: the request finds the upstream unavailable, and the next one probes
// again (§3 as amended: a verdict from an upstream that was down is never kept).
func (st *upstreamState) isLegacy(c conn, req request) (bool, error) {
	st.mu.Lock()
	v, at := st.verdict, st.verdictAt
	st.mu.Unlock()
	if v != eraUnknown && st.now().Sub(at) < st.eraFor {
		return v == eraLegacy, nil
	}
	v, err := st.probe(c, req)
	if err != nil {
		return false, err
	}
	st.mu.Lock()
	st.verdict, st.verdictAt = v, st.now()
	st.mu.Unlock()
	return v == eraLegacy, nil
}

// probe sends a Version server/discover. A result that lists Version is a modern upstream. A
// JSON-RPC error, a result without Version, or HTTP 400, 404 or 405 (a 2025-11-25 server refusing a
// request outside a session) is a legacy one. Anything else gives no verdict: a 401, 403 or 429
// says nothing of the era. The stdio bridge's probe (stdio.userConn.awaitProbe) takes any
// supportedVersions for modern; the gateway speaks Version alone to a modern upstream, so it needs
// Version among them.
func (st *upstreamState) probe(c conn, req request) (era, error) {
	params := map[string]json.RawMessage{}
	if meta, ok := req.params["_meta"]; ok {
		params["_meta"] = meta
	}
	sub, err := c.request(req, "server/discover", params, "")
	if err != nil {
		return eraUnknown, err
	}
	w, err := c.captured(sub.WithContext(own(sub.Context())), maxControlBytes)
	if err != nil {
		return eraUnknown, fmt.Errorf("its era is unknown: %w", err)
	}
	switch w.status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return eraLegacy, nil
	default:
		return eraUnknown, fmt.Errorf("its era is unknown: it answered server/discover with HTTP %d", w.status)
	}
	res, err := readAnswer(w.header.Get("Content-Type"), &w.body, subID, nil)
	if err != nil {
		return eraUnknown, fmt.Errorf("its era is unknown: %w", err)
	}
	var d struct {
		SupportedVersions []string `json:"supportedVersions"`
	}
	if res.Error == nil && json.Unmarshal(res.Result, &d) == nil && slices.Contains(d.SupportedVersions, Version) {
		return eraModern, nil
	}
	return eraLegacy, nil
}

// send sends method with params to the legacy upstream in req's caller's session, opening it first
// if need be. An upstream that answers 404 has ended the session: it is opened again once, and the
// request sent again once, never more (2025-11-25 transport: a client starts a new session on 404).
//
// A 2025-11-25 client's session may hold a session with this upstream, sealed at its initialize
// (§10): it is adopted, never opened again, when it names this upstream's URL. One the upstream
// ended falls back to a session of this replica's own, since the sealed one cannot be replaced.
func (st *upstreamState) send(c conn, req request, method string, params map[string]json.RawMessage, limit int64) (response, error) {
	if e, ok := req.sealed[c.u.Name]; ok && e.URLHash == st.urlHash {
		s, err := st.adopt(req, e.ID)
		if err != nil {
			return response{}, err
		}
		if s != nil {
			res, gone, err := st.call(c, req, s, method, params, limit)
			st.release(s)
			if !gone {
				return res, err
			}
			st.mu.Lock()
			s.gone = true
			st.mu.Unlock()
		}
	}
	for reopened := false; ; reopened = true {
		s, err := st.session(c, req)
		if err != nil {
			return response{}, err
		}
		res, gone, err := st.call(c, req, s, method, params, limit)
		st.release(s)
		if !gone {
			return res, err
		}
		st.forget(req.caller, s)
		if reopened {
			return response{}, errors.New("it ended the reopened session too")
		}
	}
}

// session is req's caller's open session, opened when there is none. Sessions idle past idleFor
// are closed first, and the least recently used one when the cap is reached.
func (st *upstreamState) session(c conn, req request) (*legacySession, error) {
	st.mu.Lock()
	if st.shut { // Close would never end it
		st.mu.Unlock()
		return nil, errShut
	}
	ended := st.expire()
	s := st.sessions[req.caller]
	if s == nil {
		s = &legacySession{opening: make(chan struct{}, 1)}
		st.sessions[req.caller] = s
		if len(st.sessions) > st.maxSessions {
			ended = append(ended, st.evict(s)...)
		}
	}
	s.used = st.now()
	s.inUse++
	s.usedBy(req)
	st.mu.Unlock()
	st.closeLater(ended)
	select { // another request of the caller's may be opening it, and the upstream not answering
	case s.opening <- struct{}{}:
	case <-req.r.Context().Done():
		st.release(s)
		return nil, context.Cause(req.r.Context())
	}
	defer func() { <-s.opening }()
	if !s.open { // one that failed to open stays, unopened, for the next request to open
		st.mu.Lock()
		shut := st.shut
		st.mu.Unlock()
		if shut { // Close found it unopened, and sends it no DELETE
			st.release(s)
			return nil, errShut
		}
		if err := st.initialize(c, req, s); err != nil {
			st.release(s)
			return nil, err
		}
	}
	st.listen(s, req.caller, req.caller)
	return s, nil
}

// adopt is the session id sealed into req's client session, held on this replica for req's caller;
// nil when the upstream ended it. Nothing is sent to adopt it: it was opened at the client's
// initialize, maybe at another replica. Its lookup, expiry and eviction are a second copy of
// session's.
func (st *upstreamState) adopt(req request, id string) (*legacySession, error) {
	st.mu.Lock()
	if st.shut {
		st.mu.Unlock()
		return nil, errShut
	}
	ended := st.expire()
	key := adoptKey(req.caller, id)
	s := st.sessions[key]
	if s == nil {
		s = &legacySession{opening: make(chan struct{}, 1), open: true, id: id, adopted: true, idPrefix: randomID() + ".",
			url: req.r.URL.String(), host: req.r.Host, remote: req.r.RemoteAddr}
		st.sessions[key] = s
		if len(st.sessions) > st.maxSessions {
			ended = append(ended, st.evict(s)...)
		}
	}
	s.used = st.now()
	if s.gone {
		s = nil
	} else {
		s.inUse++
		s.usedBy(req)
	}
	st.mu.Unlock()
	st.closeLater(ended)
	if s != nil {
		st.listen(s, key, req.caller)
	}
	return s, nil
}

// usedBy keeps req's identity as s's newest, for its DELETE and its GET listener, which are sent
// outside the caller's requests; st.mu is held, or s is not yet shared.
func (s *legacySession) usedBy(req request) {
	if id, ok := resource.IdentityFrom(req.r.Context()); ok {
		id.Audit = nil // its first-use record is the request's own, written once
		s.identity = &id
	}
}

// adoptKey keys an adopted session by its caller and its ID, apart from the caller's own session.
func adoptKey(caller, id string) string { return "\x01" + caller + "\x00" + id }

// open opens a session with the upstream for req's caller, to be sealed into a 2025-11-25 client's
// session (§10); nil for an upstream that speaks Version.
func (st *upstreamState) open(c conn, req request) (*legacySession, error) {
	if legacy, err := st.isLegacy(c, req); err != nil || !legacy {
		return nil, err
	}
	s := &legacySession{opening: make(chan struct{}, 1)}
	s.usedBy(req) // for its DELETE, should it not be sealed
	if err := st.initialize(c, req, s); err != nil {
		return nil, err
	}
	return s, nil
}

// sealable reports whether an upstream's session ID may be sealed into a client's session: none, or
// 1 to maxSealedSessionID visible ASCII characters (2025-11-25 transport: "MUST only contain visible
// ASCII characters").
func sealable(id string) bool {
	if len(id) > maxSealedSessionID {
		return false
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// hashURL binds a sealed session to its upstream's URL: 8 bytes of its SHA-256, so an upstream
// renamed or pointed elsewhere is never sent another server's session (invariant 21).
func hashURL(u string) string {
	h := sha256.Sum256([]byte(u))
	return base64.RawURLEncoding.EncodeToString(h[:8])
}

// errShut is a request after Close began: no session opens for it.
var errShut = errors.New("the gateway is shutting down")

// nextID is the session's next request ID, never one it used before (2025-11-25 basic: "The request
// ID MUST NOT have been previously used by the requestor within the same session").
// In an adopted session, which several replicas share, and this one may forget and adopt again, an
// ID is a string under the prefix drawn at its adoption.
func (s *legacySession) nextID() string {
	n := strconv.FormatInt(s.ids.Add(1), 10)
	if s.idPrefix == "" {
		return n
	}
	return `"` + s.idPrefix + n + `"`
}

// expire removes the sessions idle past idleFor that no request is using; st.mu is held.
func (st *upstreamState) expire() []*legacySession {
	var ended []*legacySession
	for k, s := range st.sessions {
		if s.inUse == 0 && st.now().Sub(s.used) >= st.idleFor {
			delete(st.sessions, k)
			ended = append(ended, s)
		}
	}
	return ended
}

// evict removes the least recently used session that no request is using, other than keep; st.mu
// is held.
func (st *upstreamState) evict(keep *legacySession) []*legacySession {
	var oldest string
	for k, s := range st.sessions {
		if s != keep && s.inUse == 0 && (oldest == "" || s.used.Before(st.sessions[oldest].used)) {
			oldest = k
		}
	}
	if oldest == "" {
		return nil
	}
	s := st.sessions[oldest]
	delete(st.sessions, oldest)
	return []*legacySession{s}
}

func (st *upstreamState) release(s *legacySession) {
	st.mu.Lock()
	s.inUse--
	st.mu.Unlock()
}

// forget removes s, if it is still caller's session.
func (st *upstreamState) forget(caller string, s *legacySession) {
	st.mu.Lock()
	if st.sessions[caller] == s {
		delete(st.sessions, caller)
	}
	st.mu.Unlock()
	st.unlisten(s, nil)
}

// initialize opens s for req's caller: initialize at LegacyVersion, offering no roots, sampling or
// elicitation, so the upstream has no reason to send a request of its own (§3), then the
// initialized notification. An upstream that answers another version is unavailable.
func (st *upstreamState) initialize(c conn, req request, s *legacySession) error {
	s.url, s.host, s.remote = req.r.URL.String(), req.r.Host, req.r.RemoteAddr
	init := map[string]any{"protocolVersion": LegacyVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "byward-gateway", "version": "1"}}
	id := s.nextID()
	w, err := st.post(c, req.r.Context(), s, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "method": "initialize", "params": init}))
	if err != nil {
		return err
	}
	if w.status != http.StatusOK {
		return fmt.Errorf("it answered initialize with HTTP %d", w.status)
	}
	s.id = w.header.Get(mcpsession.Header)
	res, err := readAnswer(w.header.Get("Content-Type"), &w.body, id, nil)
	if err == nil && res.Error != nil {
		err = errors.New("it answered initialize with an error")
	}
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err == nil && (json.Unmarshal(res.Result, &r) != nil || r.ProtocolVersion != LegacyVersion) {
		err = fmt.Errorf("it answered initialize with protocol version %q, not %s", r.ProtocolVersion, LegacyVersion)
	}
	if err == nil {
		w, err = st.post(c, req.r.Context(), s, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
		if err == nil && w.status != http.StatusAccepted && w.status != http.StatusOK {
			err = fmt.Errorf("it answered notifications/initialized with HTTP %d", w.status)
		}
	}
	if err != nil { // ended even when the caller gave up, which may be why it failed (§3 as amended)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(req.r.Context()), closeTimeout)
		st.end(c, ctx, s)
		cancel()
		s.id = ""
		return err
	}
	s.open = true
	return nil
}

// call sends one request in s and reads its answer as it streams, answering any request the
// upstream sends on the way (refuse). gone is a 404 for a session with an ID: the upstream ended it.
func (st *upstreamState) call(c conn, req request, s *legacySession, method string, params map[string]json.RawMessage, limit int64) (res response, gone bool, err error) {
	id := s.nextID()
	body := answer.Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "method": method, "params": legacyParams(params)})
	sub, err := legacyRequest(req.r.Context(), s, http.MethodPost, body)
	if err != nil {
		return response{}, false, err
	}
	defer func() { // after the stream's handler stopped
		if err != nil && req.r.Context().Err() != nil {
			st.cancelLater(c, req.r.Context(), s, id)
		}
	}()
	ctx, cancel := context.WithCancel(sub.Context())
	sw := newStream(limit)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sw.end(c.serve(sw, sub.WithContext(ctx)))
	}()
	defer func() { // the handler stops: its next write fails, its context ends
		sw.abandon()
		cancel()
		<-done
	}()
	<-sw.ready
	switch {
	case sw.status == http.StatusNotFound && s.id != "":
		return response{}, true, nil
	case sw.status == 0:
		return response{}, false, errNoAnswer
	case sw.status != http.StatusOK:
		return response{}, false, fmt.Errorf("it answered HTTP %d", sw.status)
	}
	res, err = readAnswer(sw.header.Get("Content-Type"), sw, id, func(msg []byte) { st.refuse(c, req.r.Context(), s, msg) })
	if err != nil {
		if sw.over.Load() { // an answer read within the bound stands, whatever the upstream writes after it
			return response{}, false, fmt.Errorf("%w: its answer is over %d bytes", errOverLimit, limit)
		}
		return response{}, false, err
	}
	if res.Result != nil {
		res.Result = complete(res.Result)
	}
	return res, false, nil
}

// refuse answers a request the upstream sent during a call. A ping gets its empty result
// (2025-11-25 ping: "The receiver MUST respond promptly with an empty response"). byward declared
// no capability toward the upstream: an elicitation/create gets -32602, as 2025-11-25 tells a client
// to answer a request its declared capabilities do not cover (§3 as amended); any other request
// gets -32601.
func (st *upstreamState) refuse(c conn, ctx context.Context, s *legacySession, msg []byte) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(msg, &m)
	var body []byte
	switch m.Method {
	case "ping":
		body = response{Result: json.RawMessage(`{}`)}.withID(m.ID)
	case "elicitation/create":
		body = answer.Error(m.ID, mcpmessage.CodeInvalidParams, "Invalid params: the client declared no elicitation capability")
	default:
		body = answer.Error(m.ID, mcpmessage.CodeMethodNotFound, "Method not found")
	}
	w, err := st.post(c, ctx, s, body)
	if err == nil && w.status != http.StatusAccepted && w.status != http.StatusOK {
		err = fmt.Errorf("it answered HTTP %d", w.status)
	}
	if err != nil {
		c.log.WarnContext(ctx, "gateway upstream refused the answer to its request", "upstream", c.u.Name, "method", m.Method, "error", err)
	}
}

// post sends one message of the adapter's own in s and reads the whole answer.
func (st *upstreamState) post(c conn, ctx context.Context, s *legacySession, body []byte) (*capture, error) {
	sub, err := legacyRequest(own(ctx), s, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	return c.captured(sub, maxControlBytes)
}

// end sends s's DELETE, in ctx with the caller's identity, so it carries what the caller's requests
// carry (§3 as amended: sessions get a DELETE). A session without an ID has nothing to end, and an
// upstream that does not allow a DELETE (405) is no failure. An adopted session is never ended:
// another replica may be using it, and the upstream expires it (P5-5).
func (st *upstreamState) end(c conn, ctx context.Context, s *legacySession) {
	st.unlisten(s, nil)
	if s.id == "" || s.adopted {
		return
	}
	if s.identity != nil {
		ctx = resource.WithIdentity(ctx, *s.identity)
	}
	sub, err := legacyRequest(own(ctx), s, http.MethodDelete, nil)
	var w *capture
	if err == nil {
		w, err = c.captured(sub, maxControlBytes)
	}
	if err == nil && w.status >= 300 && w.status != http.StatusMethodNotAllowed && w.status != http.StatusNotFound {
		err = fmt.Errorf("it answered HTTP %d", w.status)
	}
	if err != nil {
		c.log.WarnContext(ctx, "gateway upstream session not ended", "upstream", c.u.Name, "error", err)
	}
}

// cancelLater tells the upstream that the caller of request id gave up on it. Under Version a
// closed stream is the cancellation; under LegacyVersion it is not ("Disconnection SHOULD NOT be
// interpreted as the client cancelling its request"), so the caller's leaving is sent as
// notifications/cancelled, as the stdio bridge does (stdio.userConn.cancel; ADR-0018 §7). The
// request is built now, in s as it is; it is sent later, within closeTimeout, as byward's own.
func (st *upstreamState) cancelLater(c conn, ctx context.Context, s *legacySession, id string) {
	body := answer.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": json.RawMessage(id), "reason": "the client cancelled the request"}})
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	sub, err := legacyRequest(own(ctx), s, http.MethodPost, body)
	if err != nil {
		cancel()
		return
	}
	st.later(func() {
		defer cancel()
		if _, err := c.captured(sub, maxControlBytes); err != nil {
			c.log.WarnContext(ctx, "gateway upstream not told of a cancelled request", "upstream", c.u.Name, "error", err)
		}
	})
}

// closeLater ends sessions in the background, each within closeTimeout; Close waits for them.
func (st *upstreamState) closeLater(ended []*legacySession) {
	for _, s := range ended {
		st.later(func() {
			ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
			defer cancel()
			st.end(st.c, ctx, s)
		})
	}
}

// later runs f in the background, where close waits for it; once close began, at once, so nothing
// joins closing while close waits on it.
func (st *upstreamState) later(f func()) {
	st.mu.Lock()
	if st.shut {
		st.mu.Unlock()
		f()
		return
	}
	st.closing.Go(f)
	st.mu.Unlock()
}

// close ends every session, at once, within ctx, after those already ending.
func (st *upstreamState) close(ctx context.Context) {
	st.mu.Lock()
	st.shut = true
	ended := slices.Collect(maps.Values(st.sessions))
	clear(st.sessions)
	st.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range ended {
		wg.Go(func() {
			select { // one still opening finishes first, within ctx
			case s.opening <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-s.opening }()
			if s.open {
				st.end(st.c, ctx, s)
			}
		})
	}
	wg.Wait()
	st.closing.Wait()
	st.listeners.Wait()
}

// Close ends every legacy upstream session the gateway holds with a DELETE, at shutdown, once no
// request needs them (§3 as amended), and waits for the background retries, which end with the
// gateway's lifetime. It returns ctx's error when ctx ends first.
func (g *Gateway) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for _, st := range g.states {
			wg.Go(func() { st.close(ctx) })
		}
		wg.Go(g.stopRetries)
		wg.Wait()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ownKey marks a sub-request of the gateway's own (Own).
type ownKey struct{}

func own(ctx context.Context) context.Context { return context.WithValue(ctx, ownKey{}, true) }

// Own reports whether ctx is a sub-request of the gateway's own, not the client's request: the era
// probe, and a legacy session's initialize, initialized notification, answer to an upstream request,
// cancellation and DELETE. Its identity assertion is not the client request's, so the audit record keeps the
// assertion of the call it routed (ADR-0036 §15: a call to one upstream keeps assertion_id).
func Own(ctx context.Context) bool {
	v, _ := ctx.Value(ownKey{}).(bool)
	return v
}

// legacyRequest is a request in s: the LegacyVersion header and the session's ID, and no MCP header
// of the client's (invariant 1). Mcp-Method and Mcp-Name are Version's, so it sends neither.
func legacyRequest(ctx context.Context, s *legacySession, method string, body []byte) (*http.Request, error) {
	sub, err := http.NewRequestWithContext(subContext(ctx), method, s.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	sub.Host, sub.RemoteAddr = s.host, s.remote
	if body != nil {
		sub.Header.Set("Content-Type", "application/json")
	}
	sub.Header.Set("Accept", "application/json, text/event-stream")
	sub.Header.Set(mcpheader.ProtocolVersion, LegacyVersion)
	if s.id != "" {
		sub.Header.Set(mcpsession.Header, s.id)
	}
	return sub, nil
}

// legacyParams is params without the _meta keys of Version (io.modelcontextprotocol/...): the
// caller's protocol version, info and capabilities are not what byward declared to the upstream.
func legacyParams(params map[string]json.RawMessage) map[string]json.RawMessage {
	p := maps.Clone(params)
	raw, ok := p["_meta"]
	if !ok {
		return p
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(raw, &meta) != nil {
		delete(p, "_meta")
		return p
	}
	maps.DeleteFunc(meta, func(k string, _ json.RawMessage) bool { return strings.HasPrefix(k, "io.modelcontextprotocol/") })
	if len(meta) == 0 {
		delete(p, "_meta")
	} else {
		p["_meta"] = answer.Encode(meta)
	}
	return p
}

// complete is a legacy result in Version's terms: with resultType "complete", which 2025-11-25 has
// no word for. A result that is not an object, or names a resultType, is left as it is.
func complete(result json.RawMessage) json.RawMessage {
	var r map[string]json.RawMessage
	if json.Unmarshal(result, &r) != nil || r == nil {
		return result
	}
	if _, ok := r["resultType"]; ok {
		return result
	}
	r["resultType"] = json.RawMessage(`"complete"`)
	return answer.Encode(r)
}

// stream is a call's ResponseWriter, read as it is written: the upstream may wait for an answer to
// its own request before it sends the call's.
type stream struct {
	header    http.Header
	status    int
	ready     chan struct{} // closed once the status is known, or the handler returned without one
	readyOnce sync.Once
	pr        *io.PipeReader
	pw        *io.PipeWriter
	limit, n  int64
	over      atomic.Bool
}

func newStream(limit int64) *stream {
	pr, pw := io.Pipe()
	return &stream{header: http.Header{}, ready: make(chan struct{}), pr: pr, pw: pw, limit: limit}
}

func (w *stream) Header() http.Header { return w.header }

func (w *stream) WriteHeader(status int) {
	if status >= 200 { // an informational (1xx) response is not the answer
		w.readyOnce.Do(func() { w.status = status; close(w.ready) })
	}
}

func (w *stream) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.n+int64(len(b)) > w.limit {
		w.over.Store(true)
		if k := w.limit - w.n; k > 0 { // what fits is read: an answer within the bound stands, in the write that goes past it too
			w.n = w.limit
			_, _ = w.pw.Write(b[:k])
		}
		_ = w.pw.CloseWithError(errOverLimit)
		return 0, errOverLimit
	}
	w.n += int64(len(b))
	return w.pw.Write(b)
}

// Flush is a no-op: every write reaches the reader as it happens.
func (w *stream) Flush() {}

// Read is the body as the handler writes it.
func (w *stream) Read(p []byte) (int, error) { return w.pr.Read(p) }

// end is the handler's return: the body ends, with err if it broke off.
func (w *stream) end(err error) {
	w.readyOnce.Do(func() { close(w.ready) })
	_ = w.pw.CloseWithError(err)
}

// abandon makes the handler's next write fail, once the reader has what it needs.
func (w *stream) abandon() { _ = w.pr.CloseWithError(errAbandoned) }

var errAbandoned = errors.New("gateway: the answer was read")
