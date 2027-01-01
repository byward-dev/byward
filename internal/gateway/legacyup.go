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
	"net/url"
	"os"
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

// eraDropFloor is how long after one drop of a 2025-11-25 verdict (dropLegacyVerdict) no other
// counts: an upstream that refuses every initialize is probed at most once per floor (a stdio one
// once for each caller, eraOf) rather than at every request (#1205). It is fixed, not a backoff:
// unlike Config.RetryMax, which bounds the waits of failing retries (retry.go), it times no retry.
const eraDropFloor = 30 * time.Second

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
	// retryFirst up to retryMax, end with lifetime, and ask for no GET while their caller's token is refused; contended is
	// told each GET the upstream refused because another replica holds it.
	heard                func(caller string, k *Kind)
	contended            func(upstream string)
	retryFirst, retryMax time.Duration
	lifetime             context.Context
	revoked              func(resource.Identity) bool
	mu                   sync.Mutex
	eraState                                                          // an HTTP upstream's, shared by its callers; see eraOf
	stdioEras            map[string]*eraState                         // a stdio upstream's, by caller (callerOf)
	sessions             map[string]*legacySession                    // by caller (callerOf), and whether it declared elicitation (legacySession.key), or adoptKey for an adopted one
	urlHash              string                                       // hashURL of the upstream's URL, which binds its sealed sessions
	elicit               bool                                         // parks are on (Parks): a client that answers elicitation gets a session that declares it
	perCaller            int                                          // the most calls one caller may have parked on this upstream (Parks.PerCaller)
	parked               map[string]int                               // each caller's parked calls on this upstream
	refused              func(r *http.Request, method, reason string) // Config.AskRefused, for this upstream
	shut                 bool                                         // Close began: no session opens, and what is sent later goes at once
	closing              sync.WaitGroup                               // what is sent later: DELETEs of sessions that expired or were evicted, cancellations
	listeners            sync.WaitGroup                               // the sessions' GET listeners, each stopped when its session ends, and the upstream listens
	// Of a 2026-07-28 upstream's listens (upstreamlisten.go): each caller's, by caller; detach drops
	// from a listen's context what belongs to the stream that started it (Config.Detach); keepAlive is
	// how often an open one, or a session's open GET stream (endWith), asks the deny list.
	listens   map[string]*upstreamListen
	detach    func(context.Context) context.Context
	keepAlive time.Duration
}

// eraState is what the gateway has learned of an upstream's era. The stdio bridge keeps its own record
// per user (stdio.eras).
type eraState struct {
	verdict   era
	verdictAt time.Time
	droppedAt time.Time // the last drop of a 2025-11-25 verdict that counted
	probing   *eraProbe // the probe running, which the requests that find no verdict meanwhile wait for
}

// eraOf is the era state req's caller shares: every caller's for an HTTP upstream, which is one
// server, and the caller's own for a stdio one, whose processes each serve one user and so never
// decide for another (#1323). A new caller's entry clears those that hold nothing any more. st.mu is held.
func (st *upstreamState) eraOf(req request) *eraState {
	if !st.c.u.stdio() {
		return &st.eraState
	}
	if e := st.stdioEras[req.caller]; e != nil {
		return e
	}
	now := st.now()
	for caller, e := range st.stdioEras {
		if e.probing == nil && now.Sub(e.verdictAt) >= st.eraFor && now.Sub(e.droppedAt) >= eraDropFloor {
			delete(st.stdioEras, caller)
		}
	}
	e := &eraState{}
	st.stdioEras[req.caller] = e
	return e
}

// legacySession is one caller's session with a 2025-11-25 upstream.
type legacySession struct {
	opening  chan struct{} // a one-slot lock, held while it opens: a request waits for it only within its own context
	open     bool
	id       string // the upstream's Mcp-Session-Id; "" when it gave none
	used     time.Time
	inUse    int
	ids      atomic.Int64       // the last request ID: 2025-11-25 never reuses one in a session
	identity *resource.Identity // the caller's sign-in the upstream answered last (usedBy), for a DELETE and a GET outside its requests; holds no credential
	key      string             // its key in upstreamState.sessions: the caller's, and whether it declared elicitation
	elicit   bool               // it declared elicitation: its client answers one, and a routed call may park on it (park.go)
	url      url.URL            // of the request that opened or adopted it, as host and remote are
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

// eraProbe is one probe of an upstream's era, which the requests that find no verdict while it runs
// wait for rather than each probing (#1205); done closes once v and err are set. The pattern is
// downstream.call's, idp.KeySet.running's and registration.cimdCall's, run here on the first
// caller's own request rather than detached: the probe goes through that caller's admission and
// token exchange, so only its verdict is shared, never its error.
type eraProbe struct {
	done chan struct{}
	v    era
	err  error
}

// errNoProbeAnswer is a probe's error until it ends: one that panicked never set another.
var errNoProbeAnswer = errors.New("its era is unknown: the probe ended without an answer")

// isLegacy reports whether the upstream speaks LegacyVersion, probing it when no verdict is kept (eraOf).
// A probe that gets no answer, an HTTP 5xx or an answer that says nothing of the era gives no
// verdict, and is an error: the request finds the upstream unavailable, and the next one probes
// again (§3 as amended: a verdict from an upstream that was down is never kept). One probe runs at
// a time: a request that finds one running waits for it, within its own context, and takes its
// verdict. A probe that failed says nothing to the requests waiting for it: its caller may have
// given up, or been refused on its own account (the probe goes through its admission and token
// exchange), so each probes on its own, as every request did before #1205.
func (st *upstreamState) isLegacy(c conn, req request) (bool, error) {
	st.mu.Lock()
	e := st.eraOf(req)
	v, at, p := e.verdict, e.verdictAt, e.probing
	if v != eraUnknown && st.now().Sub(at) < st.eraFor {
		st.mu.Unlock()
		return v == eraLegacy, nil
	}
	if p != nil {
		st.mu.Unlock()
		select {
		case <-p.done:
		case <-req.r.Context().Done():
			return false, fmt.Errorf("its era is unknown: %w", context.Cause(req.r.Context()))
		}
		if p.err == nil {
			return p.v == eraLegacy, nil
		}
		p = &eraProbe{done: make(chan struct{}), err: errNoProbeAnswer} // on its own: never e.probing
	} else {
		p = &eraProbe{done: make(chan struct{}), err: errNoProbeAnswer}
		e.probing = p
		st.mu.Unlock()
	}
	st.runProbe(c, req, e, p)
	return p.v == eraLegacy, p.err
}

// runProbe probes for p, stores its verdict in e, and ends p, even when the probe panics: the requests
// waiting for p then probe on their own.
func (st *upstreamState) runProbe(c conn, req request, e *eraState, p *eraProbe) {
	defer func() {
		st.mu.Lock()
		if p.err == nil {
			e.verdict, e.verdictAt = p.v, st.now()
		}
		if e.probing == p {
			e.probing = nil
		}
		st.mu.Unlock()
		close(p.done)
	}()
	p.v, p.err = st.probe(c, req)
}

// refusedOutsideSession reports whether an HTTP status is how a 2025-11-25 server refuses a request
// outside a session, 400, 404 or 405: the probe reads it as that era, and a 2025-11-25 initialize or
// a Version request answered so as the other era's (initialize, conn.send).
func refusedOutsideSession(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return false
}

// gatewayInfo is the client info of the gateway's own requests to an upstream: its probe and its
// 2025-11-25 initialize.
var gatewayInfo = json.RawMessage(`{"name":"byward-gateway","version":"1"}`)

// probeMeta is the _meta of the probe: byward's own, never the caller's, which an upstream may refuse
// and so be taken for 2025-11-25 for every caller (#1168). It is the _meta modernParams gives a
// 2025-11-25 caller's requests, with gatewayInfo; the stdio bridge's probe (stdio.probeRequest) sends
// the same keys. An upstream listen sends it too (upstreamListenParams).
var probeMeta = modernParams(nil, sessionState{Info: gatewayInfo})["_meta"]

// probe sends a Version server/discover, with probeMeta. A result that lists Version is a modern upstream. A
// JSON-RPC error, a result without Version, or HTTP 400, 404 or 405 (a 2025-11-25 server refusing a
// request outside a session) is a legacy one, a 400 with a 2026-07-28 error such as -32022 too: the
// specification has that say modern, but byward speaks no later version, and initialize, which reaches a
// server that speaks 2025-11-25 as well, can correct a wrong verdict (#1204). Anything else gives no verdict: a 401, 403 or 429
// says nothing of the era. The stdio bridge's probe (stdio.answersModern) takes any
// supportedVersions for modern, and a -32022 that lists only versions from Version on; the gateway speaks Version alone to a modern upstream, so it needs
// Version among them.
func (st *upstreamState) probe(c conn, req request) (era, error) {
	sub, err := c.request(req, "server/discover", map[string]json.RawMessage{"_meta": probeMeta}, "")
	if err != nil {
		return eraUnknown, err
	}
	// The caller's query stays off the probe: it is not the caller's request, and an upstream may
	// refuse a query, which would make it 2025-11-25 for every caller (#1205).
	sub.URL.RawQuery, sub.URL.ForceQuery = "", false // ForceQuery is a bare "?"
	w, err := c.asked(sub.WithContext(own(sub.Context())))
	if err != nil { // errProxyAnswered too, a refusal of its caller's, the upstream's own 401 or 403 among them, or a timeout: nothing that tells its era
		return eraUnknown, fmt.Errorf("its era is unknown: %w", err)
	}
	switch {
	case w.status == http.StatusOK:
	case refusedOutsideSession(w.status):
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
// (§10): it is adopted, never opened again, when it names this upstream's URL, which a stdio upstream
// has none of. One the upstream ended falls back to a session of this replica's own, since the
// sealed one cannot be replaced.
func (st *upstreamState) send(c conn, req request, method string, params map[string]json.RawMessage, limit int64) (response, error) {
	if e, ok := c.u.sealedIn(req.sealed); ok {
		s, err := st.adopt(req, e.ID)
		if err != nil {
			return response{notRun: true}, err
		}
		if s != nil {
			res, gone, err := st.callIn(c, req, s, method, params, limit)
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
		if err != nil { // not sent, or only in a session that had ended: a 404 did not run it
			return response{notRun: true}, err
		}
		res, gone, err := st.callIn(c, req, s, method, params, limit)
		if !gone {
			return res, err
		}
		st.forget(s)
		if reopened {
			return response{notRun: true}, errors.New("it ended the reopened session too")
		}
	}
}

// callIn is call in s, which session or adopt counted in use. It is released once the call is over,
// after a panic too: a session left in use is never expired nor evicted. A call that parked keeps it
// in use until it ends (exchange.close).
func (st *upstreamState) callIn(c conn, req request, s *legacySession, method string, params map[string]json.RawMessage, limit int64) (res response, gone bool, err error) {
	defer func() {
		if res.asked != nil {
			res.asked.held = true
			return
		}
		st.release(s)
	}()
	return st.call(c, req, s, method, params, limit)
}

// session is req's caller's open session, opened when there is none, and counted in use. Sessions idle past idleFor
// are closed first, and the least recently used one when the cap is reached. A caller has at most two:
// one that declared elicitation, for requests whose client answers one, and one that did not, so a
// client that cannot answer is never asked (Q1 of #976).
func (st *upstreamState) session(c conn, req request) (opened *legacySession, err error) {
	st.mu.Lock()
	if st.shut { // Close would never end it
		st.mu.Unlock()
		return nil, errShut
	}
	ended := st.expire()
	elicit := st.elicit && canElicit(req.params)
	key := req.caller
	if elicit {
		key += "\x00elicitation"
	}
	s := st.sessions[key]
	if s == nil {
		s = &legacySession{opening: make(chan struct{}, 1), key: key, elicit: elicit}
		st.sessions[key] = s
		if len(st.sessions) > st.maxSessions {
			ended = append(ended, st.evict(s)...)
		}
	}
	s.used = st.now()
	s.inUse++
	s.usedBy(req, false)
	st.mu.Unlock()
	defer func() {
		if opened == nil { // it failed, or panicked
			st.release(s)
		}
	}()
	st.closeLater(ended)
	select { // another request of the caller's may be opening it, and the upstream not answering
	case s.opening <- struct{}{}:
	case <-req.r.Context().Done():
		return nil, context.Cause(req.r.Context())
	}
	defer func() { <-s.opening }()
	if !s.open { // one that failed to open stays, unopened, for the next request to open
		st.mu.Lock()
		shut := st.shut
		st.mu.Unlock()
		if shut { // Close found it unopened, and sends it no DELETE
			return nil, errShut
		}
		if err := st.initialize(c, req, s, nil); err != nil {
			return nil, err
		}
		st.mu.Lock()
		s.usedBy(req, true)
		st.mu.Unlock()
	}
	st.listen(s, key, req.caller)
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
		s = &legacySession{opening: make(chan struct{}, 1), key: key, open: true, id: id, adopted: true, idPrefix: randomID() + ".",
			url: *req.r.URL, host: req.r.Host, remote: req.r.RemoteAddr}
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
		s.usedBy(req, false)
	}
	st.mu.Unlock()
	st.closeLater(ended)
	if s != nil {
		st.listen(s, key, req.caller)
	}
	return s, nil
}

// usedBy keeps req's identity as s's, for its DELETE and its GET listener, which are sent
// outside the caller's requests; st.mu is held, or s is not yet shared. Until the upstream has answered req,
// another of the caller's sign-ins that s already has stays: req's may be refused its downstream token,
// and s's GET would be refused with it (#1310). changed: req's took another one's place.
func (s *legacySession) usedBy(req request, answered bool) (changed bool) {
	if id, ok := resource.IdentityFrom(req.r.Context()); ok && (answered || s.identity == nil || s.identity.GrantID == id.GrantID) {
		id.Audit = nil // its first-use record is the request's own, written once
		changed = s.identity != nil && s.identity.GrantID != id.GrantID
		s.identity = &id
	}
	return changed
}

// adoptKey keys an adopted session by its caller and its ID, apart from the caller's own session.
func adoptKey(caller, id string) string { return "\x01" + caller + "\x00" + id }

// open opens a session with the upstream for req's caller, to be sealed into a 2025-11-25 client's
// session (§10), declaring caps, the client's own that byward carries (upstreamCaps); nil for an
// upstream that speaks Version.
func (st *upstreamState) open(c conn, req request, caps map[string]json.RawMessage) (*legacySession, error) {
	if legacy, err := st.isLegacy(c, req); err != nil || !legacy {
		return nil, err
	}
	s := &legacySession{opening: make(chan struct{}, 1)}
	s.usedBy(req, false) // for its DELETE, should it not be sealed
	if err := st.initialize(c, req, s, caps); err != nil {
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

// forget removes s, if it is still held under its key.
func (st *upstreamState) forget(s *legacySession) {
	st.mu.Lock()
	if st.sessions[s.key] == s {
		delete(st.sessions, s.key)
	}
	st.mu.Unlock()
	st.unlisten(s, nil)
}

// initialize opens s for req's caller: initialize at LegacyVersion, declaring caps, then the
// initialized notification. caps are a sealed session's, its 2025-11-25 client's own elicitation
// (upstreamCaps), whose requests its POST streams carry; nil for a session of the replica's own,
// which offers no roots or sampling (§3), and elicitation only when its key's client answers one, its
// calls parking on it (§3 as amended). An upstream that answers another version is unavailable.
// An answer a 2026-07-28 server gives 2025-11-25's initialize drops the era verdict (dropLegacyVerdict).
func (st *upstreamState) initialize(c conn, req request, s *legacySession, caps map[string]json.RawMessage) error {
	s.url, s.host, s.remote = *req.r.URL, req.r.Host, req.r.RemoteAddr
	if caps == nil {
		caps = map[string]json.RawMessage{}
		if s.elicit {
			caps["elicitation"] = json.RawMessage(`{}`) // form mode, as 2025-11-25 reads an empty one
		}
	}
	init := map[string]any{"protocolVersion": LegacyVersion, "capabilities": caps, "clientInfo": gatewayInfo}
	id := s.nextID()
	w, err := st.post(c, req.r.Context(), s, nil, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "method": "initialize", "params": init}))
	if err != nil { // errProxyAnswered too, as the probe's: nothing that tells the upstream refused a 2025-11-25 initialize as such
		return fmt.Errorf("initialize: %w", err)
	}
	if w.status != http.StatusOK {
		if refusedOutsideSession(w.status) {
			st.dropLegacyVerdict(req)
			return fmt.Errorf("%w: HTTP %d", errAnsweredAsVersion, w.status)
		}
		return fmt.Errorf("it answered initialize with HTTP %d", w.status)
	}
	s.id = w.header.Get(mcpsession.Header)
	res, err := readAnswer(w.header.Get("Content-Type"), &w.body, id, nil)
	if err == nil && res.Error != nil {
		switch code := errorCode(res.Error); {
		case code == mcpmessage.CodeMethodNotFound, code == mcpmessage.CodeInvalidParams, code == mcpmessage.CodeUnsupportedVersion, // a method, params or a version it does not take
			c.u.stdio(): // any code: 2026-07-28 leaves it to a stdio server, and the bridge counts it so too (stdio.eras.refuted); one byward wrote itself is post's err
			st.dropLegacyVerdict(req)
			err = fmt.Errorf("%w: a JSON-RPC error %d", errAnsweredAsVersion, code)
		default:
			err = errors.New("it answered initialize with an error")
		}
	}
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err == nil && (json.Unmarshal(res.Result, &r) != nil || r.ProtocolVersion != LegacyVersion) {
		version := "another protocol version" // not quoted unless it is a date, as MCP's are: it is the upstream's own text (#1304)
		if _, notDate := time.Parse(time.DateOnly, r.ProtocolVersion); notDate == nil {
			version = "protocol version " + r.ProtocolVersion
		}
		err = fmt.Errorf("it answered initialize with %s, not %s", version, LegacyVersion)
		if r.ProtocolVersion == Version {
			st.dropLegacyVerdict(req)
			err = fmt.Errorf("%w: version %s", errAnsweredAsVersion, Version)
		}
	}
	if err == nil {
		if err = st.postAck(c, req.r.Context(), s, nil, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
			err = fmt.Errorf("notifications/initialized: %w", err)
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

// dropLegacyVerdict drops a 2025-11-25 verdict, so the next request probes again (#1168): initialize
// got an answer a 2026-07-28 server gives a 2025-11-25 request (HTTP 400, 404 or 405, a JSON-RPC
// error for a method, params or a version it does not take, or Version), so the upstream may have been taken
// for 2025-11-25 by mistake, and is not kept so for the rest of EraFor. HTTP 400 (the 2026-07-28
// compatibility matrix) and 404 (a method it does not serve) are what a 2026-07-28 server gives, and
// -32022 what go-sdk's gives when it speaks no older version; 405, as probe reads it, the other JSON-RPC
// errors and the version are defensive. Over stdio that matrix leaves the
// error code to the server, so any counts there (#1409): a 2025-11-25 server that refused one initialize
// for another reason is only asked again, and found 2025-11-25 again, since a modern verdict takes a
// DiscoverResult. A failure that says nothing of the era (the caller giving up, no answer, another HTTP
// status, another JSON-RPC error of an HTTP upstream's, another version, a refused initialized notification)
// keeps it: one caller's failure cannot make every caller's next request probe, and fail when that
// probe gets no verdict. A modern verdict another request stored meanwhile is kept.
//
// The refusal comes through the caller's own admission and token exchange, and a deploy can refuse
// for a moment, while an HTTP upstream's verdict is every caller's (#1205; a stdio one's is req's
// caller's own, eraOf). So the request whose initialize it
// answered is sent as Version instead, within that request (errAnsweredAsVersion, conn.send), and
// the verdict is dropped at once the first time, then at most once per eraDropFloor: an upstream
// that refuses every initialize is so probed once per floor, and no caller fails a request because
// another caller's probe found a verdict its own initialize contradicts.
func (st *upstreamState) dropLegacyVerdict(req request) {
	st.mu.Lock()
	e := st.eraOf(req)
	if now := st.now(); e.verdict == eraLegacy && now.Sub(e.droppedAt) >= eraDropFloor {
		e.verdict, e.droppedAt = eraUnknown, now
	}
	st.mu.Unlock()
}

// errProxyAnswered is a request of the gateway's own that byward answered itself, not the upstream
// (answer.WatchProxyAnswer).
var errProxyAnswered = errors.New("byward answered it itself")

// errAnsweredAsVersion is a 2025-11-25 initialize answered as a 2026-07-28 server answers one
// (dropLegacyVerdict). The request it was opening a session for is sent as Version instead
// (conn.send), which runs nothing twice: the request was not sent at all, or once, in a session the
// upstream answered 404 for, as ended, and so did not run it (send). Without the refusal that request
// would have been sent again too, in the session reopened.
var errAnsweredAsVersion = errors.New("it answered initialize as a 2026-07-28 server")

// sealedIn is u's entry in a 2025-11-25 client's sealed sessions (sessionState.Up, request.sealed),
// when it names u's URL as it is now: a session sealed for another URL is never sent to u, and a
// stdio upstream, with no URL, has none (§10, §14). upstreamState.send adopts it, and answerUpstream
// routes a client's answer into it.
func (u Upstream) sealedIn(sealed map[string]sealedSession) (sealedSession, bool) {
	e, ok := sealed[u.Name]
	return e, ok && !u.stdio() && u.st != nil && e.URLHash == u.st.urlHash
}

// call sends one request in s and reads its answer as it streams, passing on or answering any request
// the upstream sends on the way (exchange.read). gone is a 404 for a session with an ID: the upstream
// ended it. A routed call in a session that declared elicitation may park: when the upstream asks for
// an elicitation, res.asked is the exchange, held open for the client's answer, and res.ask the
// request (park.go). In a sealed session the upstream's elicitation passes to the client instead
// (req.relay).
func (st *upstreamState) call(c conn, req request, s *legacySession, method string, params map[string]json.RawMessage, limit int64) (res response, gone bool, err error) {
	id := s.nextID()
	body := answer.Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "method": method, "params": legacyParams(params)})
	mayPark := s.elicit && parkable(method)
	base := req.r.Context()
	if mayPark { // it may outlive req, parked: until then it ends with req (exchange.unbind)
		base = context.WithoutCancel(base)
	}
	ctx, cancel := context.WithCancel(base)
	sub, err := legacyRequest(ctx, s, http.MethodPost, body)
	if err != nil {
		cancel()
		return response{notRun: true}, false, err
	}
	sentFor(sub, req.r)
	watched, failure := answer.WatchFailure(sub.Context()) // this request's own, never one sent on its way (postAck)
	watched, notRun := answer.WatchNotRun(watched)
	sub = sub.WithContext(watched)
	x := &exchange{st: st, failure: failure, notRun: notRun, c: c, s: s, id: id, method: method, caller: req.caller, r: req.r, ctx: ctx, cancel: cancel, client: req.r.Context(), unbind: func() bool { return false },
		limit: limit, events: make(chan event, 2), resume: make(chan struct{}, 1)}
	if mayPark {
		x.unbind = context.AfterFunc(req.r.Context(), cancel)
	}
	if s.adopted {
		x.relay = req.relay
	}
	x.sw, x.handled = c.streamed(sub, limit)
	<-x.sw.ready
	switch {
	case x.sw.status == http.StatusNotFound && s.id != "":
		x.close(nil)
		return response{}, true, nil
	case x.sw.status == 0:
		res, err = x.finish(event{err: errNoAnswer})
		return res, false, err
	case x.sw.status != http.StatusOK:
		res, err = x.finish(event{err: fmt.Errorf("it answered HTTP %d", x.sw.status)})
		return res, false, err
	}
	if failure() == "" { // the upstream's own answer
		st.mu.Lock()
		changed := s.usedBy(req, true)
		st.mu.Unlock()
		if changed { // a listener that ended with the earlier sign-in starts again
			st.listen(s, s.key, req.caller)
		}
	}
	go func() {
		if err := contain(x.ctx, c.log, c.u.Name, func() { x.read(mayPark) }); err != nil {
			x.events <- event{err: err} // read ended without its answer, so there is room
		}
	}()
	ev := x.next()
	if ev.ask != nil {
		return response{asked: x, ask: ev.ask}, false, nil
	}
	res, err = x.finish(ev)
	return res, false, err
}

// exchange is one call's stream from a legacy upstream, read on a goroutine of its own, so a call
// parked on the upstream's elicitation outlives the request that started it (park.go). While its
// upstream's handler runs, the call holds its in-flight slot (§3 as amended: until it is resumed or
// its park time ends).
type exchange struct {
	st      *upstreamState
	c       conn
	s       *legacySession
	id      string                                  // the call's request ID in s
	method  string                                  // the call's method
	caller  string                                  // its caller (callerOf), whose parked calls are capped (Parks.PerCaller)
	r       *http.Request                           // the request bound to it now: its client's answer carries its query and address, and a request of the upstream's refused is recorded with it
	relay   func(upstream string, msg []byte) error // passes an elicitation on to the client, in a sealed session (req.relay); nil in one of the replica's own
	parked  bool                                    // it waits for its client's answer, parked or passed on, counted in st.parked; under st.mu
	ctx     context.Context                         // the call's: it ends with the request bound to it (unbind), or when the call ends
	cancel  context.CancelFunc                      //
	client  context.Context                         // the request bound to it now
	unbind  func() bool                             // unbinds the request: the call is parked
	held    bool                                    // the session is held for it (callIn): freed when it ends
	sw      *stream
	limit   int64
	failure func() string // why byward answered it in the upstream's place (answer.WatchFailure)
	notRun  func() bool   // whether its upstream is known not to have run it (answer.WatchNotRun)
	handled chan struct{} // closed once the upstream's handler returned
	events  chan event    // the reader's: an ask, then the answer; room for both, so the reader never blocks on a call that ended
	resume  chan struct{} // the client's answer went to the upstream: the reader goes on
}

// event is what the reader found: the call's answer (res or err), or an elicitation/create to park
// on (ask).
type event struct {
	res response
	ask []byte
	err error
}

// read reads the call's answer, answering the upstream's other requests (refuse). In a sealed
// session, an elicitation/create passes to the 2025-11-25 client on its POST stream (x.relay), which
// any replica's answer reaches (§3 as amended): refused, never dropped, when the stream cannot take it.
// When mayPark, a form elicitation/create (the mode the session declared) is handed to next as an ask,
// and the reader waits for the client's answer. A call waiting on either counts in its caller's cap
// of parked calls, past which the elicitation is refused.
func (x *exchange) read(mayPark bool) {
	res, err := readAnswer(x.sw.header.Get("Content-Type"), x.sw, x.id, func(msg []byte) {
		if !mcpmessage.Unambiguous(msg, askPaths...) { // the client could read another request than byward decided on
			x.st.refuse(x.c, withinCall(x.ctx), x.s, x.r, msg, AskAmbiguous)
			return
		}
		var m struct {
			Method string `json:"method"`
			Params struct {
				Mode string `json:"mode"`
			} `json:"params"`
		}
		_ = json.Unmarshal(msg, &m)
		form := m.Params.Mode == "" || m.Params.Mode == "form" // 2025-11-25: no mode is form
		if x.relay != nil && m.Method == "elicitation/create" && x.ctx.Err() == nil {
			if !x.st.startPark(x) { // counted until the call ends (close): its answer may come at another replica
				x.st.refuse(x.c, withinCall(x.ctx), x.s, x.r, msg, AskParkCap)
			} else if x.relay(x.c.u.Name, msg) != nil {
				x.st.refuse(x.c, withinCall(x.ctx), x.s, x.r, msg, AskNotDeclared)
			}
			return
		}
		if !mayPark || m.Method != "elicitation/create" || !form {
			x.st.refuse(x.c, withinCall(x.ctx), x.s, x.r, msg, AskNotDeclared)
			return
		}
		if x.ctx.Err() != nil { // the call ended: a request still in the stream parks nothing
			return
		}
		if !x.st.startPark(x) {
			x.st.refuse(x.c, withinCall(x.ctx), x.s, x.r, msg, AskParkCap)
			return
		}
		x.events <- event{ask: msg} // at most this one unread, and the answer below: events holds both
		select {
		case <-x.resume:
		case <-x.ctx.Done():
		}
	})
	x.events <- event{res: res, err: err}
}

// startPark counts x as parked for its caller, once however many times it is asked; false when the
// caller has PerCaller calls parked on this upstream already, so one caller who never answers cannot
// hold all of its in-flight slots.
func (st *upstreamState) startPark(x *exchange) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if x.parked {
		return true
	}
	if st.parked[x.caller] >= st.perCaller {
		return false
	}
	st.parked[x.caller]++
	x.parked = true
	return true
}

// endPark counts x as parked no more: its answer came, or it ended.
func (st *upstreamState) endPark(x *exchange) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !x.parked {
		return
	}
	x.parked = false
	if st.parked[x.caller]--; st.parked[x.caller] == 0 {
		delete(st.parked, x.caller)
	}
}

// next is the reader's next event.
func (x *exchange) next() event { return <-x.events }

// answer sends the client's answer, result, to the upstream's elicitation request id, then lets the
// reader go on.
func (x *exchange) answer(id, result json.RawMessage) error {
	x.st.endPark(x)
	err := x.st.postAck(x.c, withinCall(x.ctx), x.s, x.r, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}))
	if err == nil {
		x.resume <- struct{}{}
	}
	return err
}

// finish is the call's answer from ev, once its stream is closed.
func (x *exchange) finish(ev event) (response, error) {
	x.close(ev.err)
	res := ev.res
	res.failed = x.failure()
	if ev.err != nil {
		res.notRun = x.notRun()
		if x.sw.over.Load() { // an answer read within the bound stands, whatever the upstream writes after it
			return res, fmt.Errorf("%w: its answer is over %d bytes", errOverLimit, x.limit)
		}
		return res, ev.err
	}
	if asked := asksInResult(res.Result); asked != nil {
		refused := x.refuseResult(asked)
		refused.failed = res.failed // the upstream may have sent it with a 401 or 403
		return refused, nil
	}
	if res.Result != nil {
		res.Result = complete(x.method, res.Result)
	}
	return res, nil
}

// refuseResult is byward's answer in place of a result that asked the client for input in its own
// members, asked (invariant 27, #1389): that the call failed, whatever the client declared, since
// 2025-11-25 has no such ask and the call is over. It is told to Config.AskRefused and logged, with
// inputMembers' names only, never what the upstream wrote.
func (x *exchange) refuseResult(asked []string) response {
	if x.st.refused != nil {
		x.st.refused(x.r, "", AskNotDeclared)
	}
	x.c.log.WarnContext(x.r.Context(), "gateway upstream's result refused: it asks the client for input, which a 2025-11-25 upstream does with a request", "upstream", x.c.u.Name, "method", x.method, "reason", strings.Join(asked, ", "))
	var res response
	_ = json.Unmarshal(answer.JSONRPC(x.method, nil, cannot(x.method, asksForInput)+".", nil), &res)
	return res
}

// stop ends a parked call that got no answer: past its park time, at shutdown, when its answer
// could not be sent or was given up untaken, when the tool permissions refused its resume, or when nobody
// got its requestState (resumeRelayed). It is cancelled at the upstream.
func (x *exchange) stop() {
	x.close(nil)
	x.st.cancelLater(x.c, x.ctx, x.s, x.id)
}

// close stops the upstream's handler, which frees the call's in-flight slot, and the session held
// for it. err is how the call ended: one that failed as its client went away is cancelled at the
// upstream (cancelLater).
func (x *exchange) close(err error) {
	x.st.endPark(x)
	x.unbind()
	x.sw.abandon() // the handler's next write fails, and its context ends
	x.cancel()
	<-x.handled
	if err != nil && x.client.Err() != nil {
		x.st.cancelLater(x.c, x.ctx, x.s, x.id) // not x.client: a relayed call's names no caller, and the upstream's handler may need one
	}
	if x.held {
		x.held = false // released once, though a call that panicked while ending is ended again (proceed)
		x.st.release(x.s)
	}
}

// refuse answers a request the upstream sent during a call, or on a session's GET stream (hear). A
// ping gets its empty result (2025-11-25 ping: "The receiver MUST respond promptly with an empty
// response"). An elicitation/create byward does not park gets -32602, as 2025-11-25 tells a client to
// answer one (§3 as amended), for why: one the session's declared capabilities do not cover (none,
// or not its mode, AskNotDeclared), one past its caller's cap of parked calls (AskParkCap), or one on
// the GET stream, tied to no call (AskNoCall). One the client could read otherwise gets -32600
// (AskAmbiguous). Any other request gets -32601. Each refusal is told to
// Config.AskRefused (audited and counted), with r, the request the call is bound to, or the GET, before
// the answer is posted. Each refusal on the GET stream is also logged at WARN, by the method recorded.
func (st *upstreamState) refuse(c conn, ctx context.Context, s *legacySession, r *http.Request, msg []byte, why string) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(msg, &m)
	var body []byte
	method, reason := "", AskUnsupported // the method recorded is one of the spec's, never the upstream's text
	switch {
	case why == AskAmbiguous: // its method too may be one of two, so none is recorded
		reason = why
		body = answer.Error(m.ID, mcpmessage.CodeInvalidRequest, "Invalid Request: ambiguous message")
	case m.Method == "ping":
		method, reason = m.Method, ""
		body = answer.Pong(m.ID)
	case m.Method == "elicitation/create":
		method, reason = m.Method, why
		switch why {
		case AskParkCap:
			body = answer.Error(m.ID, mcpmessage.CodeInvalidParams, "Invalid params: the client has too many calls waiting for an answer")
			c.log.WarnContext(ctx, "gateway upstream's elicitation refused: its caller has the most parked calls allowed", "upstream", c.u.Name, "max", st.perCaller)
		case AskNoCall:
			body = answer.Error(m.ID, mcpmessage.CodeInvalidParams, "Invalid params: an elicitation is answered only within the call it belongs to")
		default: // AskNotDeclared: every elicitation refused gets an answer
			body = answer.Error(m.ID, mcpmessage.CodeInvalidParams, "Invalid params: the client declared no elicitation capability for this request")
		}
	case m.Method == "sampling/createMessage" || m.Method == "roots/list":
		method = m.Method
		body = answer.Error(m.ID, mcpmessage.CodeMethodNotFound, "Method not found")
	default:
		body = answer.Error(m.ID, mcpmessage.CodeMethodNotFound, "Method not found")
	}
	if reason != "" && st.refused != nil {
		st.refused(r, method, reason)
	}
	if reason != "" && why == AskNoCall {
		c.log.WarnContext(ctx, "gateway upstream's request on its GET stream refused: no call waits on that stream", "upstream", c.u.Name, "method", method)
	}
	if err := st.postAck(c, ctx, s, nil, body); err != nil {
		c.log.WarnContext(ctx, "gateway upstream did not take the answer to its request", "upstream", c.u.Name, "method", method, "error", err)
	}
}

// Why byward refused a request an upstream sent: Config.AskRefused's reason.
const (
	AskNotDeclared = "not_declared" // an elicitation the session's declared capabilities do not cover, or an ask in a call's result, which 2025-11-25 does not have (refuseResult)
	AskParkCap     = "park_cap"     // an elicitation past its caller's cap of parked calls (Parks.PerCaller)
	AskNoCall      = "no_call"      // an elicitation on a session's GET stream, which no call waits on
	AskAmbiguous   = "ambiguous"    // a request during a call that another reader could read as another: a key byward decides on is repeated, or in another case (askPaths)
	AskUnsupported = "unsupported"  // sampling, roots, or a method byward does not know
)

// postAck sends one message of the adapter's own in s that the upstream acknowledges (a notification,
// or an answer to its request): an answer other than HTTP 202 or 200 is an error, and so is one byward wrote itself
// (errProxyAnswered), such as the relay's 202 for a notification the upstream refused or never got (#1321).
// client is the request that brought the client's answer it sends (sentFor), or, for an answer another replica
// relayed without it (relay.go), the last one bound to the call here; nil for a message of byward's own.
func (st *upstreamState) postAck(c conn, ctx context.Context, s *legacySession, client *http.Request, body []byte) error {
	w, err := st.post(c, ctx, s, client, body)
	if err == nil && w.status != http.StatusAccepted && w.status != http.StatusOK {
		err = fmt.Errorf("it answered HTTP %d", w.status)
	}
	return err
}

// post sends one message of the adapter's own in s and reads the whole answer, as conn.asked does. client is postAck's.
func (st *upstreamState) post(c conn, ctx context.Context, s *legacySession, client *http.Request, body []byte) (*capture, error) {
	sub, err := legacyRequest(own(ctx), s, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	if client != nil {
		sentFor(sub, client)
	}
	return c.asked(sub)
}

// end sends s's DELETE, in ctx with the caller's identity, so it carries what the caller's requests
// carry (§3 as amended: sessions get a DELETE). A session without an ID has nothing to end, and an
// upstream that does not allow a DELETE (its own 405) is no failure. An adopted session is never ended:
// another replica may be using it, and the upstream expires it (P5-5).
func (st *upstreamState) end(c conn, ctx context.Context, s *legacySession) {
	st.unlisten(s, nil)
	if s.id == "" || s.adopted {
		return
	}
	st.mu.Lock()
	id := s.identity // a call still being answered may set another (usedBy)
	st.mu.Unlock()
	if id != nil {
		ctx = resource.WithIdentity(ctx, *id)
	}
	// byward's own cap refusing this DELETE is not why the request that ends s failed (answer.Unwatched)
	sub, err := legacyRequest(own(answer.Unwatched(ctx)), s, http.MethodDelete, nil)
	var w *capture
	if err == nil {
		w, err = c.asked(sub) // the relay's 405 for a refusal is not the upstream's (#1321)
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
		if _, err := c.asked(sub); err != nil {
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
		_ = contain(st.lifetime, st.c.log, st.c.u.Name, f)
		return
	}
	st.closing.Go(func() { _ = contain(st.lifetime, st.c.log, st.c.u.Name, f) })
	st.mu.Unlock()
}

// close ends every session, at once, within ctx, after what is sent later: those already ending,
// and cancellations, such as a parked call's, which must reach its session before it ends.
func (st *upstreamState) close(ctx context.Context) {
	st.mu.Lock()
	st.shut = true
	ended := slices.Collect(maps.Values(st.sessions))
	clear(st.sessions)
	for caller, l := range st.listens {
		st.endListen(caller, l)
	}
	st.mu.Unlock()
	st.closing.Wait()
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
				_ = contain(ctx, st.c.log, st.c.u.Name, func() { st.end(st.c, ctx, s) }) // the other sessions are still ended
			}
		})
	}
	wg.Wait()
	st.closing.Wait()
	st.listeners.Wait()
}

// Close ends every legacy upstream session the gateway holds with a DELETE, at shutdown, once no
// request needs them (§3 as amended), and waits for the background retries and the store relay's
// pick-up, which end with the gateway's lifetime, for each call the pick-up resumed, and for the list
// changes still to be told. It returns ctx's error when ctx ends first.
func (g *Gateway) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() { // contained: a panic would end the process while other resources, their stdio processes among them, still shut down
		defer close(done)
		_ = contain(ctx, g.c.Log, "", func() {
			if g.relayed.stop != nil {
				g.relayed.stop() // no answer is taken any more, and a call resumed from one is cancelled
			}
			g.closeParks()       // each parked call is cancelled at its upstream before the sessions end,
			g.relayed.close(ctx) // and each resumed from an answer given at another replica
			var wg sync.WaitGroup
			for name, st := range g.states {
				wg.Go(func() { _ = contain(ctx, g.c.Log, name, func() { st.close(ctx) }) })
			}
			wg.Go(func() { _ = contain(ctx, g.c.Log, "", g.stopRetries) })
			wg.Go(func() { _ = contain(ctx, g.c.Log, "", g.stopCombining) })
			wg.Go(func() { _ = contain(ctx, g.c.Log, "", g.relayed.wg.Wait) })
			wg.Wait()
			g.logDropped()
		})
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// withinKey marks byward's answer to a request an upstream sent during a call, or on a session's GET
// stream (WithinCall).
type withinKey struct{}

func withinCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, withinKey{}, true)
}

// WithinCall reports whether ctx is byward's answer to a request an upstream sent during a call, or
// on a session's GET stream (hear): it travels on the call's own in-flight slot, or the GET's stream
// slot, which the call or the GET holds while its handler runs, so admission lets it through. Else a
// parked call's answer would wait for a slot the parked calls all hold. There is at most one at a
// time per call or GET. (An upstream that ends its stream right after it asks frees the slot
// first: the answer then passes without one, once, and the call ends unavailable.)
func WithinCall(ctx context.Context) bool {
	v, _ := ctx.Value(withinKey{}).(bool)
	return v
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
	sub, err := http.NewRequestWithContext(subContext(ctx), method, "", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	u := s.url // copied, never parsed again: that would cut its query at a "#" (#1321), as conn.request does
	sub.URL, sub.Host, sub.RemoteAddr = &u, s.host, s.remote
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

// sentFor gives sub, a request in a session, the query and address of client, the client's request it is sent for, and not
// those of the one that opened or adopted the session, which can be another client's of the same user (#1321).
// byward's own requests in the session keep the opening one's.
func sentFor(sub, client *http.Request) {
	sub.URL.RawQuery, sub.URL.ForceQuery, sub.RemoteAddr = client.URL.RawQuery, client.URL.ForceQuery, client.RemoteAddr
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

// inputMembers are the members of a result with which Version asks a client for input (MRTR).
// 2025-11-25 defines none of them: its server asks with a request of its own, which byward checks
// (exchange.read).
var inputMembers = []string{"resultType", "inputRequests", "requestState"}

// asksInResult is which of inputMembers result has, in any case, when its resultType says that it asks the
// client for input; nil when it does not.
func asksInResult(result json.RawMessage) (members []string) {
	var r map[string]json.RawMessage
	if json.Unmarshal(result, &r) != nil {
		return nil
	}
	asks := false
	for _, name := range inputMembers {
		found := false
		for k, v := range r {
			if !strings.EqualFold(k, name) {
				continue
			}
			found = true
			var kind string
			asks = asks || name == "resultType" && json.Unmarshal(v, &kind) == nil && kind == "input_required"
		}
		if found {
			members = append(members, name)
		}
	}
	if !asks {
		return nil
	}
	return members
}

// complete is a legacy result of method in Version's terms: with resultType "complete", which
// 2025-11-25 has no word for, and none of inputMembers the upstream sent, which a client could act on
// (invariant 27, #1389); one that says it asks for input is refused before (asksInResult). A
// resources/read also gets the caching hints Version requires of it (2026-07-28 caching), as a result
// not to be cached or shared between callers: they replace any the upstream sent, since 2025-11-25 gives them no meaning, and a "public"
// read made as one user could be served to another. What is replaced goes in any case, as a client
// may read it in any. A result that is not an object is left as it is.
func complete(method string, result json.RawMessage) json.RawMessage {
	var r map[string]json.RawMessage
	if json.Unmarshal(result, &r) != nil || r == nil {
		return result
	}
	drop := func(names ...string) {
		maps.DeleteFunc(r, func(k string, _ json.RawMessage) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(k, n) })
		})
	}
	drop(inputMembers...)
	r["resultType"] = json.RawMessage(`"complete"`)
	if method == Resources.call {
		drop("ttlMs", "cacheScope")
		r["ttlMs"], r["cacheScope"] = json.RawMessage(`0`), json.RawMessage(`"private"`)
	}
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

// streamed runs c's handler for sub on a goroutine of its own, into a new stream of at most limit
// bytes, and returns the stream and a channel closed once the handler has returned. The caller reads
// it from <-sw.ready on, and ends it with sw.abandon, then sub's cancellation, then <-done: a call
// (call), a session's GET (hear) and an upstream listen (listenOnce).
func (c conn) streamed(sub *http.Request, limit int64) (sw *stream, done chan struct{}) {
	sw, done = newStream(limit), make(chan struct{})
	go func() {
		defer close(done)
		sw.end(c.serve(sw, sub))
	}()
	return sw, done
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

// SetWriteDeadline with a time that has passed breaks the answer off, a write its reader has not read
// included: mcpstream.WriteUntil cuts one so. Any other has no effect, as a parked call reads nothing for
// as long as its user takes.
func (w *stream) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) { // the zero time is no deadline
		_ = w.pr.CloseWithError(os.ErrDeadlineExceeded)
	}
	return nil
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
