//go:build linux || darwin

package stdio

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// sessionHeader is the MCP session header (2025-11-25 transports, Session Management).
const sessionHeader = "Mcp-Session-Id"

// headerProtocolVersion is the MCP-Protocol-Version header, which both eras read: on every legacy
// request after initialize it carries the negotiated version; on every modern request it mirrors
// the body's _meta protocolVersion (mcpheader.CheckMirrored).
const headerProtocolVersion = "MCP-Protocol-Version"

const (
	// streamBuffer is how many upstream messages wait for one slow HTTP stream; past it a
	// notification is dropped and a request is answered by byward (undeliverable).
	streamBuffer = 64
	// maxOpenQuestions is how many unanswered questions of the upstream's one request keeps by id
	// (stream.asked), so an upstream that floods them does not grow byward.
	maxOpenQuestions = 64
	// maxQuestionKey is the longest id, in bytes of its key (idKey), that is kept: an id is the
	// upstream's own text, as long as a stdout line may be.
	maxQuestionKey = 256
	// maxQueued notifications wait for the client to open a stream; past it the oldest is dropped.
	maxQueued = 256
	// writeTimeout bounds a message of byward's own to the process (outbox), as it bounds each write to an HTTP stream.
	writeTimeout = mcpstream.WriteTimeout
	// busyRetryAfter is the Retry-After, in seconds, when a process cap is full.
	busyRetryAfter = "10"
)

// BridgeConfig is what NewBridge needs.
type BridgeConfig struct {
	Manager *Manager
	// Identity is the signed-in user of a request; false when there is none.
	Identity func(*http.Request) (Identity, bool)
	Log      *slog.Logger
	// RequestTimeout bounds the wait for the upstream to read a request and send its first answer, and
	// the write of any other message (stdio-request-timeout); 0 never times one.
	RequestTimeout time.Duration
	// AnswerPings has the bridge answer every ping of the upstream's itself, for a gateway resource,
	// whose core reads no stream of a parked call (#1272). Without it, a ping goes to
	// the client, and the bridge answers only one that no stream can take.
	AnswerPings bool
	// Read is told the method, and the name or URI (namedIn), each POST's body gives, before any other
	// check, for the request's audit record. Nil, for a gateway resource, whose core tells its own: none.
	Read func(r *http.Request, method, name string)
	// TokenEnd ends a GET stream and a subscriptions/listen once it says their token has ended; any other
	// request in flight finishes. Nil: never, for a gateway resource, whose core ends its
	// clients' streams, and without authentication.
	TokenEnd *resource.TokenEnd
}

// Bridge serves a stdio upstream as an MCP Streamable HTTP endpoint for the legacy era (2025-11-25):
// each `initialize` starts a process for a new session, and JSON-RPC is relayed between the HTTP
// requests of that session and the process unchanged (ADR-0003 §3). The proxy issues the session
// ID; binding it to the user is the job of the layer in front (mcpsession).
type Bridge struct {
	c BridgeConfig

	mu       sync.Mutex
	sessions map[string]*session  // legacy era, by session ID
	users    map[string]*userConn // modern era, by user
	eras     eras                 // whether each user's processes speak the modern era
	next     atomic.Uint64        // proxy ids and tokens, unique across every userConn

	probeTimeout time.Duration // bounds the server/discover probe; tests shorten it

	draining  chan struct{} // closed by Drain
	drainOnce sync.Once
}

// NewBridge returns the bridge for c.Manager's upstream.
func NewBridge(c BridgeConfig) *Bridge {
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	b := &Bridge{c: c, sessions: map[string]*session{}, users: map[string]*userConn{},
		probeTimeout: defaultProbeTimeout, draining: make(chan struct{})}
	b.eras = eras{clock: c.Manager.cfg.Clock, inSession: b.inSession, byUser: map[string]eraVerdict{}}
	return b
}

// inSession reports whether user (Identity.user) has a live legacy-era MCP session. eras calls it with
// its own lock held, so nothing that holds b.mu may call eras.
func (b *Bridge) inSession(user string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.sessions {
		if s.user == user {
			return true
		}
	}
	return false
}

// Drain tells open streams that byward is shutting down: each subscriptions/listen ends with its
// completion result, as a subscription the server chose to end (2026-07-28 subscriptions), and is
// cancelled on the upstream. Call it before the requests' contexts are cancelled, which would
// close the streams without one. Other requests and the processes keep running.
func (b *Bridge) Drain() { b.drainOnce.Do(func() { close(b.draining) }) }

// newSessionID is 32 random bytes, base64url: visible ASCII, as the transport requires.
func newSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := b.c.Identity(r)
	if !ok {
		http.Error(w, "not authenticated", http.StatusUnauthorized)
		return
	}
	ids := r.Header.Values(sessionHeader)
	if len(ids) > 1 {
		http.Error(w, "send one "+sessionHeader, http.StatusBadRequest)
		return
	}
	key := ""
	if len(ids) == 1 {
		key = ids[0]
	}
	switch r.Method {
	case http.MethodPost:
		b.post(w, r, id, key)
	case http.MethodGet:
		b.get(w, r, id, key)
	case http.MethodDelete:
		b.delete(w, r, id, key)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// namedIn is the name or URI msg, a request of method, gives (mcpheader.BodyName), as its process reads it:
// "" when msg gives it twice, or in another case, as the process gets msg as sent and could read another
// one than byward does.
func namedIn(msg []byte, method string) string {
	field, ok := mcpheader.MirroredName(method)
	if !ok || !mcpmessage.Unambiguous(msg, mcpmessage.Path{"params", field}) {
		return ""
	}
	var p struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(msg, &p) // parseMessage has read it; params of another shape give no name
	return mcpheader.BodyName(method, p.Params)
}

func (b *Bridge) post(w http.ResponseWriter, r *http.Request, id Identity, key string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if shutdown.AnswerIfEnded(w, r) { // the read failed as its MCP client went away, or at shutdown (#672)
			return
		}
		http.Error(w, "cannot read the request body", http.StatusBadRequest)
		return
	}
	msg, env, rpcErr := parseMessage(body)
	if rpcErr != nil {
		writeRPCError(w, nil, rpcErr.Code, rpcErr.Message)
		return
	}
	if b.c.Read != nil {
		b.c.Read(r, env.Method, namedIn(msg, env.Method))
	}
	var s *session
	var release func()
	if key == "" && env.Method != "initialize" {
		if meta, err := readMeta(msg); err == nil && meta.modern() {
			b.modernPost(w, r, id, msg, env, meta)
			return
		} else if err != nil && looksModern(msg) {
			writeRPCError(w, nil, mcpmessage.CodeInvalidRequest, "Invalid Request: "+err.Error())
			return
		}
	}
	if key == "" {
		if env.Method != "initialize" || env.Kind() != mcpmessage.KindRequest {
			legacyFallback(w, r)
			return
		}
		if s, release = b.start(w, r, id); s == nil {
			return
		}
	} else if s, release = b.session(w, r, id, key, requestLease); s == nil {
		return
	}
	defer release()
	switch env.Kind() {
	case mcpmessage.KindRequest:
		s.request(w, r, msg, env.ID, env.Method, key == "")
	case mcpmessage.KindNotification, mcpmessage.KindResponse:
		if env.Kind() == mcpmessage.KindResponse {
			s.answered(env.ID) // before the upstream reads it: it may ask again at once
		}
		if err := sendWithin(r.Context(), s.p, s.timeout, msg, nil); err != nil {
			s.sendFailed(w, r, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

func (b *Bridge) get(w http.ResponseWriter, r *http.Request, id Identity, key string) {
	if key == "" {
		// Only a legacy MCP session has a GET stream or a DELETE; the modern era has neither
		// (2026-07-28 transports).
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed without "+sessionHeader, http.StatusMethodNotAllowed)
		return
	}
	s, release := b.session(w, r, id, key, streamLease)
	if s == nil {
		return
	}
	defer release()
	if shutdown.AnswerIfEnded(w, r) { // an ended GET never replaces the session's live GET stream
		return
	}
	s.listen(w, r, b.c.TokenEnd)
}

func (b *Bridge) delete(w http.ResponseWriter, r *http.Request, id Identity, key string) {
	if key == "" {
		// Only a legacy MCP session has a GET stream or a DELETE; the modern era has neither
		// (2026-07-28 transports).
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed without "+sessionHeader, http.StatusMethodNotAllowed)
		return
	}
	s, release := b.session(w, r, id, key, requestLease)
	if s == nil {
		return
	}
	release()
	b.c.Manager.Stop(s.key)
	s.end() // open streams finish now, not when the process is gone
	w.WriteHeader(http.StatusNoContent)
}

// startFailed answers a request whose process could not be had: 503 with Retry-After when every
// process under the caps is in use; nothing logged for a request that ended while it waited
// (shutdown.AnswerIfEnded: its client went away, or the proxy is shutting down); else 502.
func (b *Bridge) startFailed(w http.ResponseWriter, r *http.Request, id Identity, err error) {
	if errors.Is(err, errBusy) {
		b.c.Log.WarnContext(r.Context(), "stdio process cap full: every process is in use", "reason", "process_cap", "user_key", id.Subject)
		answer.Busy(w, r, busyRetryAfter)
		return
	}
	answer.MarkNotRun(r.Context())
	upstreamFailed(w, r, b.c.Log, "cannot start the upstream process", err)
}

// relayFailed is what a request is logged as when its upstream process failed as byward relayed to
// it: its message, or the server/discover probe before it, could not be sent or was not answered.
const relayFailed = "relaying to the upstream process failed"

// upstreamFailed answers a request that failed on its upstream process: by how the request ended,
// if it did, with nothing logged (shutdown.AnswerIfEnded), as that is not the process's failure;
// else it logs `what` at WARN with err and answers 502.
func upstreamFailed(w http.ResponseWriter, r *http.Request, log *slog.Logger, what string, err error) {
	if shutdown.AnswerIfEnded(w, r) {
		return
	}
	log.WarnContext(r.Context(), what, "error", err)
	http.Error(w, "upstream unavailable", http.StatusBadGateway)
}

// start spawns the process of a new session. On failure it has answered the request and returns
// nil.
func (b *Bridge) start(w http.ResponseWriter, r *http.Request, id Identity) (*session, func()) {
	key, err := newSessionID()
	if err != nil {
		b.c.Log.ErrorContext(r.Context(), "cannot create a session ID", "error", err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return nil, nil
	}
	p, release, err := b.c.Manager.Get(r.Context(), key, id)
	if err != nil {
		b.startFailed(w, r, id, err)
		return nil, nil
	}
	s := &session{key: key, user: id.user(), p: p, eras: &b.eras, log: b.c.Log.With("process", p.PID(), "user_key", id.Subject), byID: map[string]*stream{}, byToken: map[string]*stream{}, timeout: b.c.RequestTimeout, answerPings: b.c.AnswerPings}
	b.mu.Lock()
	b.sessions[key] = s
	b.mu.Unlock()
	go func() {
		s.pump()
		b.mu.Lock()
		delete(b.sessions, key)
		b.mu.Unlock()
	}()
	return s, release
}

// session finds the live session for key and leases its process with a lease of the given kind
// (a stream lease for the GET stream). A session that does not exist,
// has ended or serves another user gets 404, after which the client starts a new one (2025-11-25
// transports, Session Management rules 3 and 4); a request that has itself ended is answered by how
// it ended instead (shutdown.AnswerIfEnded, #552). A request whose MCP-Protocol-Version the session
// refuses (versionProblem) gets 400. In each case it returns nil, with nothing leased.
func (b *Bridge) session(w http.ResponseWriter, r *http.Request, id Identity, key string, kind leaseKind) (*session, func()) {
	b.mu.Lock()
	s := b.sessions[key]
	b.mu.Unlock()
	if s == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return nil, nil
	}
	release, err := b.c.Manager.leaseKey(r.Context(), key, id, kind)
	if err != nil {
		if errors.Is(err, ErrUserMismatch) {
			// The binding in front makes this unreachable; it is checked again where the process is.
			b.c.Log.WarnContext(r.Context(), "session of another user", "reason", "session_user_mismatch", "user_key", id.Subject)
		} else if shutdown.AnswerIfEnded(w, r) { // its process is stopping, and the request ended too
			return nil, nil
		}
		http.Error(w, "session not found", http.StatusNotFound)
		return nil, nil
	}
	if problem := s.versionProblem(r.Header); problem != "" {
		release()
		writeRPCError(w, nil, mcpmessage.CodeInvalidRequest, problem)
		return nil, nil
	}
	return s, release
}

// versionProblem is why a legacy-era request's MCP-Protocol-Version is refused, or "" if it is not.
// The upstream never sees headers, so the transport's rule is ours (2025-11-25 transports, Protocol
// Version Header): an unsupported version is refused, and no header, or an empty one, passes. A
// repeated header is refused whatever its values, as the modern path's mcpheader.CheckMirrored refuses it: an
// intermediary could read another copy than this check does.
func (s *session) versionProblem(h http.Header) string {
	switch vals := h.Values(headerProtocolVersion); {
	case len(vals) > 1:
		return "Bad Request: repeated " + headerProtocolVersion
	case len(vals) == 1 && vals[0] != "" && !s.speaks(vals[0]):
		return "Bad Request: unsupported " + headerProtocolVersion + "; this MCP session negotiated " + s.negotiated()
	}
	return ""
}

// speaks reports whether v is the version this MCP session negotiated. Before one is known (an
// InitializeResult without it), any version passes: the upstream decides.
func (s *session) speaks(v string) bool {
	n := s.negotiated()
	return n == "" || v == n
}

func (s *session) negotiated() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// recordVersion keeps the protocol version from an InitializeResult.
func (s *session) recordVersion(result json.RawMessage) {
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(result, &r) == nil {
		s.mu.Lock()
		s.version = r.ProtocolVersion
		s.mu.Unlock()
	}
}

// session is one MCP session: its process and the HTTP streams its messages go out on.
type session struct {
	key         string
	user        string // Identity.user
	p           *Process
	eras        *eras // the bridge's
	log         *slog.Logger
	lines       outputLog     // the lines about what the process writes
	timeout     time.Duration // BridgeConfig.RequestTimeout
	answerPings bool          // BridgeConfig.AnswerPings

	mu        sync.Mutex
	posts     []*stream          // in-flight requests' streams, oldest first
	byID      map[string]*stream // the same, by JSON-RPC request id
	byToken   map[string]*stream // the same, by the progress token the request sent (progressKey)
	getStream *stream            // the GET stream, if one is open
	queue     []*parcel          // notifications waiting for a stream
	ended     bool
	version   string // the protocol version the upstream's InitializeResult negotiated; "" until then
}

// stream is one SSE response: a request's (POST) or the session's GET stream.
type stream struct {
	id    json.RawMessage // the request's id; nil for the GET stream
	token string          // the request's progress token (progressKey); "" when it sent none
	out   chan *parcel    // messages to write
	final chan *parcel    // the request's response; nil for the GET stream
	heard chan struct{}   // the upstream pinged, and the bridge answered (session.heard); nil for the GET stream
	done  chan struct{}   // closed when the stream must end: the session ended or a newer GET replaced it
	once  sync.Once

	// asked are the upstream's questions this request's stream carried that the client has not
	// answered yet, by id (idKey); route gives the next one to a request without any (#1271). A question
	// past maxOpenQuestions, or whose id is over maxQuestionKey, sets askedMore instead, which no answer
	// clears: the request then counts as asked until it ends. A question the upstream cancels stays
	// here too, as a gateway's parked call goes on waiting for its client. Under session.mu.
	asked     map[string]struct{}
	askedMore bool
}

func newStream(id json.RawMessage) *stream {
	st := &stream{id: id, out: make(chan *parcel, streamBuffer), done: make(chan struct{})}
	if id != nil {
		st.final = make(chan *parcel, 1)
		st.heard = make(chan struct{}, 1)
	}
	return st
}

// hasOpenQuestion reports whether the client still owes an answer on st. Under session.mu.
func (st *stream) hasOpenQuestion() bool { return len(st.asked) > 0 || st.askedMore }

// ask records a question st carries to the client. Under session.mu.
func (st *stream) ask(id json.RawMessage) {
	key := idKey(id)
	if len(st.asked) == maxOpenQuestions || len(key) > maxQuestionKey {
		st.askedMore = true
		return
	}
	if st.asked == nil {
		st.asked = map[string]struct{}{}
	}
	st.asked[key] = struct{}{}
}

func (st *stream) end() { st.once.Do(func() { close(st.done) }) }

// requestEnded is an initialize's reason when its request ended before the answer was written: not a
// failure of the process, so it is never logged.
const requestEnded = "request_ended"

// request relays one client request and streams what the upstream sends for it, ending with its
// response. For the initialize that started the session, nothing is written until the upstream
// sends something, so an initialize it fails or never answers gets no session ID (2025-11-25
// transports, Session Management: the ID goes on the response carrying the InitializeResult), and
// never a 404 the client would read as a legacy HTTP+SSE server (backwards compatibility). If the
// upstream sent other messages first, the stream has already started with the ID; it is not held
// back, since in direct mode an upstream may wait for its client to answer a ping. Either way, an
// initialize that ends without a result stops the process, so the ID leads nowhere: the client gets
// 404 and starts again.
func (s *session) request(w http.ResponseWriter, r *http.Request, msg []byte, id json.RawMessage, method string, initialize bool) {
	// For initialize, every way out but a written result stops the process, unless the process is
	// already ending or Send has armed its stop (stop says so), which keeps a crash logged as a crash.
	succeeded, stop, reason := false, true, "client_disconnected"
	if initialize {
		defer func() {
			if !succeeded {
				if stop {
					s.p.stop(stopInitializeFailed)
				}
				// A request that ended (its MCP client went away, or the proxy is shutting down)
				// is not a failure of the upstream process, so it is not logged as one (#529). Each
				// way out that sees the request end says so with requestEnded.
				if reason != requestEnded {
					s.log.WarnContext(r.Context(), "initialize failed: no MCP session", "reason", reason)
				}
			}
		}()
	}
	began := s.p.clock.Now()
	st := newStream(id)
	st.token = progressKey(msg, pathToken)
	if !s.addPost(st) {
		switch {
		case s.isEnded() && initialize: // the process ended before its initialize could go out
			stop, reason = false, "session_ended"
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		case s.isEnded():
			http.Error(w, "session not found", http.StatusNotFound)
		default:
			writeRPCError(w, id, mcpmessage.CodeInvalidRequest, "a request with this id is already in flight")
		}
		return
	}
	defer s.discard(st)
	var out *mcpstream.Writer // started on the first message, so initialize can still go without a session ID
	begin := func() {
		if out == nil {
			if initialize {
				w.Header().Set(sessionHeader, s.key)
			}
			started := mcpstream.Start(r.Context(), w)
			out = &started
		}
	}
	// send writes m; a message that cannot be written is handled as undeliverable. A write that fails
	// because the request ended is not a failure of the process, whatever else went wrong (#549). Of a
	// process stopped for what byward holds nothing more goes out: m is dropped, so the stream can end with why.
	send := func(m *parcel) (ok, dropped bool) {
		if s.p.full.Err() != nil {
			m.free()
			return true, true
		}
		begin()
		if out.WriteUntil(s.p.full, m.msg) != nil {
			reason = s.cutReason()
			s.undeliverable(m, reason)
			if r.Context().Err() != nil {
				reason = requestEnded
			} else if s.p.full.Err() != nil && !initialize { // cut with its process's stop: for the audit, unless net/http ended the request with the write
				answer.MarkProxyAnswer(r.Context(), answer.FailedExited)
			}
			return false, false
		}
		m.free()
		return true, false
	}
	// exited ends a started stream whose process ended before its answer.
	exited := func() {
		answer.MarkProxyAnswer(r.Context(), exitFailure(s.p.endedByChoice()))
		_ = out.Write(answer.Error(id, mcpmessage.CodeInternalError, "upstream process exited"))
	}
	// sessionEnded answers a request whose process ended, or was stopped, before its answer went out.
	sessionEnded := func() {
		stop, reason = false, "session_ended"
		if initialize && out == nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		s.discard(st) // before a write that may take long
		begin()
		exited()
	}
	// unanswered says why a request whose stream can take no answer failed, when its process has exited:
	// its sender may still read it, as the gateway does of a parked call (#1261).
	unanswered := func() {
		if !initialize && s.isEnded() {
			answer.MarkProxyAnswer(r.Context(), exitFailure(s.p.endedByChoice()))
		}
	}
	// timedOut answers a request the upstream sent nothing for in time, or did not read: the relay's
	// timeout answer is the stream's last message, and the stream ends. The request leaves the session,
	// so its late answer is one for no waiting request. The process keeps serving the session, unless
	// it read only a part of the message (Send).
	timedOut := func(why string) {
		s.dropPost(st)
		s.log.ErrorContext(r.Context(), "upstream did not answer in time", "reason", why+" within "+s.timeout.String())
		answer.MarkProxyAnswer(r.Context(), answer.FailedTimeout)
		if initialize { // nothing was sent yet: a plain JSON answer, without a session ID, and no session
			reason = "upstream_timeout"
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(answer.Timeout(method, id))
			return
		}
		begin()
		if out.Write(answer.Timeout(method, id)) != nil && r.Context().Err() != nil {
			reason = requestEnded
		}
	}
	if err := sendWithin(r.Context(), s.p, s.timeout, msg, nil); err != nil {
		if errors.Is(err, errNotRead) {
			timedOut(notRead)
			return
		}
		s.dropPost(st)
		if initialize {
			if shutdown.AnswerIfEnded(w, r) {
				reason = requestEnded
			} else {
				reason = "send_failed"
				// Send stops a process that can no longer take messages once the grace period passes,
				// unless it exits first: a process that crashes at its start stays logged as a crash (#571).
				stop = !errors.Is(err, ErrExited)
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			}
			return
		}
		s.sendFailed(w, r, err)
		return
	}
	if !initialize {
		begin()
	}
	first := awaitFirstAnswer(s.p.clock, began, s.timeout, method)
	defer first.arrived()
	for {
		select {
		case m := <-st.out:
			first.arrived()
			if ok, _ := send(m); !ok {
				s.dropPost(st)
				unanswered()
				return
			}
		case <-st.heard:
			first.arrived()
		case m := <-st.final:
			answered := true
			if initialize { // only here: parsing a large result just to relay it costs for nothing
				if env, err := mcpmessage.ParseEnvelope(m.msg); err != nil || env.Error != nil {
					// Any code: a 2026-07-28 server chooses its own (2026-07-28 versioning). Before the client
					// reads the error: it may send its request again at once.
					s.eras.refuted(s.user)
					answered, reason = false, "initialize_error"
					if out == nil {
						if s.p.full.Err() != nil {
							m.free()
							sessionEnded()
							return
						}
						w.Header().Set("Content-Type", "application/json")
						_ = mcpstream.WriteWhole(s.p.full, w, m.msg)
						m.free()
						return
					}
				} else {
					s.recordVersion(env.Result) // before the result reaches the client
					if s.negotiated() >= modernVersion {
						s.eras.refuted(s.user)
					}
				}
			}
			ok := true
			for drained := false; !drained; { // what the upstream sent before the response comes first
				select {
				case o := <-st.out:
					if ok {
						ok, _ = send(o)
					} else {
						s.undeliverable(o, s.cutReason())
					}
				default:
					drained = true
				}
			}
			if !ok {
				m.free()
				return
			}
			ok, dropped := send(m)
			if dropped {
				sessionEnded()
				return
			}
			succeeded = ok && answered
			return
		case <-first.elapsed():
			timedOut(noAnswer)
			return
		case <-st.done:
			// The session ended: stdout closed (Process stops a process that does not exit by
			// itself) or DELETE stopped it.
			sessionEnded()
			return
		case <-r.Context().Done():
			// A disconnect is not a cancellation (2025-11-25 transports); the request stays with the
			// upstream, and its response, when it comes, is dropped. A request whose stream has not
			// started still records why it ended (shutdown.AnswerIfEnded); one whose stream has, keeps
			// the status it sent and is recorded as cut off (#533).
			s.dropPost(st)
			unanswered()
			if out != nil {
				logging.StreamEnded(r.Context())
				reason = requestEnded
			} else if shutdown.AnswerIfEnded(w, r) {
				reason = requestEnded
			}
			return
		}
	}
}

// listen serves the session's GET stream until the client leaves, its token ends (end), the session
// ends or a newer GET replaces it. Each message goes out on one stream only (2025-11-25 transports, Multiple
// Connections), so the newest GET stream is the one used. A stream its request's end cut off is
// recorded as such (#533), as is one a write to failed (sse).
func (s *session) listen(w http.ResponseWriter, r *http.Request, end *resource.TokenEnd) {
	st := newStream(nil)
	if !s.setListen(st) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	primed := mcpstream.Primable(r)
	tok := end.Stream(r.Context(), primed)
	defer tok.Stop()
	var held *parcel // the message in hand, not written
	reason, keep := "client_disconnected", false
	defer func() { s.clearListen(st, held, reason, keep) }()
	ended := func() bool {
		if !tok.Ended() {
			return false
		}
		reason, keep = "token_ended", !tok.Revoked()
		return true
	}
	// Before the stream starts, so a client that sees it start already has a running timer.
	q := newQuiet(s.p.clock)
	defer q.stop()
	sse := mcpstream.Start(r.Context(), w)
	if primed && sse.Prime() != nil {
		return
	}
	for {
		select {
		case m := <-st.out:
			if ended() {
				held = m
				return
			}
			q.writing()
			if sse.WriteUntil(s.p.full, m.msg) != nil {
				held, reason = m, s.cutReason()
				return
			}
			m.free()
			s.refill(st)
		case <-tok.Due():
			if ended() {
				return
			}
		case <-q.elapsed():
			q.writing()
			if sse.KeepAlive() != nil {
				return
			}
		case <-st.done:
			reason = s.cutReason()
			return
		case <-r.Context().Done():
			logging.StreamEnded(r.Context())
			return
		}
	}
}

// sendFailed answers a request whose message could not be sent: a request that ended is answered
// by how it ended, with nothing logged (shutdown.AnswerIfEnded); else 404 if the process has exited
// or can take no more messages (ErrExited), and 502 otherwise. A message the process has a part of gets
// 502 too: after a 404 a client, or a gateway, sends it again, and it could run twice (#1403).
func (s *session) sendFailed(w http.ResponseWriter, r *http.Request, err error) {
	if shutdown.AnswerIfEnded(w, r) { // first: a process stopping as the request ends is not why it ended (#552)
		return
	}
	if errors.Is(err, ErrExited) && !errors.Is(err, errPartlySent) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	upstreamFailed(w, r, s.log, relayFailed, err)
}

// cutReason is why a write to a client failed: byward cut it with the process's stop, or the client left.
func (s *session) cutReason() string {
	if s.p.full.Err() != nil {
		return string(stopMessagesFull)
	}
	return "client_disconnected"
}

func (s *session) isEnded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended
}

func (s *session) addPost(st *stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := idKey(st.id)
	if s.ended || s.byID[k] != nil {
		return false
	}
	s.byID[k] = st
	if st.token != "" && s.byToken[st.token] == nil { // tokens are unique among active requests (MCP progress)
		s.byToken[st.token] = st
	}
	s.posts = append(s.posts, st)
	return true
}

// dropPost removes a request's stream; upstream requests still waiting on it are answered.
func (s *session) dropPost(st *stream) {
	s.mu.Lock()
	s.removePostLocked(st)
	s.mu.Unlock()
	for {
		select {
		case m := <-st.out:
			s.undeliverable(m, s.cutReason())
		default:
			return
		}
	}
}

// discard removes a request's stream and frees what it still holds: route hands it messages under s.mu
// only while it is registered, so none comes after.
func (s *session) discard(st *stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removePostLocked(st)
	for {
		select {
		case m := <-st.out:
			m.free()
		case m := <-st.final:
			m.free()
		default:
			if s.ended { // pump has flushed: this request may have left out lines since
				s.lines.flush(s.log)
			}
			return
		}
	}
}

func (s *session) removePostLocked(st *stream) {
	if k := idKey(st.id); s.byID[k] == st {
		delete(s.byID, k)
	}
	if st.token != "" && s.byToken[st.token] == st {
		delete(s.byToken, st.token)
	}
	for i, p := range s.posts {
		if p == st {
			s.posts = append(s.posts[:i], s.posts[i+1:]...)
			break
		}
	}
}

func (s *session) setListen(st *stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return false
	}
	if s.getStream != nil {
		s.getStream.end()
	}
	s.getStream = st
	s.refillLocked(st)
	return true
}

// refill moves queued notifications onto the GET stream, as many as it has room for.
func (s *session) refill(st *stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getStream == st {
		s.refillLocked(st)
	}
}

func (s *session) refillLocked(st *stream) {
	for len(s.queue) > 0 && len(st.out) < cap(st.out) {
		st.out <- s.queue[0]
		s.queue[0] = nil // the array outlives it
		s.queue = s.queue[1:]
	}
}

// clearListen takes the GET stream st, which has ended, off the session. What it did not write, held (nil for
// none) and then the rest of its buffer, is undeliverable for reason. With keep, its notifications wait for the
// next GET stream instead, ahead of those already queued, unless a newer stream has replaced it. A request of the
// upstream's is never kept: as one that comes while no stream is open, it is answered at once, since the
// client may not come back and the upstream would wait.
func (s *session) clearListen(st *stream, held *parcel, reason string, keep bool) {
	var left []*parcel
	if held != nil {
		left = append(left, held)
	}
	s.mu.Lock()
	for drained := false; !drained; { // under mu, so nothing newer is queued before these are
		select {
		case m := <-st.out:
			left = append(left, m)
		default:
			drained = true
		}
	}
	if keep && s.getStream == st && !s.ended {
		var kept []*parcel
		kept, left = notifications(left)
		s.queue = append(kept, s.queue...)
	}
	for len(s.queue) > maxQueued {
		s.dropQueuedLocked("queue_full")
	}
	if s.getStream == st {
		s.getStream = nil
	}
	s.mu.Unlock()
	for _, m := range left {
		s.undeliverable(m, reason)
	}
	if s.isEnded() { // as in discard
		s.lines.flush(s.log)
	}
}

// notifications splits msgs, the upstream's, into its notifications and the rest, each in order.
func notifications(msgs []*parcel) (notes, rest []*parcel) {
	for _, m := range msgs {
		if env, err := mcpmessage.ParseHead(m.msg); err == nil && env.Kind() == mcpmessage.KindNotification {
			notes = append(notes, m)
		} else {
			rest = append(rest, m)
		}
	}
	return notes, rest
}

// pump routes every upstream message until stdout closes, or the process is stopped for what byward
// holds, then ends the session.
func (s *session) pump() {
	s.p.relay(s.route)
	s.end()
	s.lines.flush(s.log)
}

// end ends the MCP session: every open stream finishes and no new one is accepted.
func (s *session) end() {
	s.mu.Lock()
	s.ended = true
	streams := append([]*stream{}, s.posts...)
	if s.getStream != nil {
		streams = append(streams, s.getStream)
	}
	for _, m := range s.queue {
		m.free()
	}
	s.queue = nil
	s.mu.Unlock()
	for _, st := range streams {
		st.end()
	}
}

// route sends one upstream message to its stream: a response to the request waiting for it; a
// notifications/progress to the request that sent its token; any other notification to the oldest
// in-flight request; a request of the upstream's to the oldest one without an open question
// (requestStream). With no request in flight, both go to the GET stream. A ping is a request like any
// other, unless the bridge answers it (BridgeConfig.AnswerPings). The tokens are the client's
// own, and a session is one user's, so a token the upstream invents reaches no other user.
func (s *session) route(m *parcel) {
	env, err := mcpmessage.ParseHead(m.msg)
	if err != nil || env.Kind() == mcpmessage.KindInvalid {
		m.free()
		s.lines.warn(s.log, "upstream wrote a line that is not a JSON-RPC message", "reason", "invalid_upstream_message")
		return
	}
	if s.answerPings && isPing(env) {
		m.free()
		s.heard()
		s.p.pong(env.ID)
		return
	}
	s.mu.Lock()
	if env.Kind() == mcpmessage.KindResponse {
		st := s.byID[idKey(env.ID)]
		if st != nil {
			s.removePostLocked(st)
			m.route(true)
			st.final <- m // has room: a stream is found by its id once
		}
		s.mu.Unlock()
		if st == nil {
			m.free()
			s.lines.warn(s.log, "upstream response for no waiting request", "reason", "response_unrouted")
		}
		return
	}
	for !m.route(false) {
		// What waits for a GET stream that may never open gives way, but only if that makes room: beside a
		// large answer on its way out, the whole queue would be lost for nothing.
		if len(s.queue) == 0 || !s.p.load.roomWithout(s.queue) {
			s.mu.Unlock()
			s.undeliverable(m, "bytes_full")
			return
		}
		s.dropQueuedLocked("bytes_full")
	}
	var st *stream
	if env.Kind() == mcpmessage.KindNotification && env.Method == "notifications/progress" {
		st = s.byToken[progressKey(m.msg, pathProgress)] // nil for "": unknown or no token
	}
	switch {
	case st != nil:
	case len(s.posts) > 0 && env.Kind() == mcpmessage.KindRequest:
		st = s.requestStream()
	case len(s.posts) > 0:
		st = s.posts[0]
	case s.getStream != nil && (len(s.queue) == 0 || env.Kind() == mcpmessage.KindRequest): // queued notifications go first
		st = s.getStream
	}
	if st != nil {
		select {
		case st.out <- m:
			// The client answers a ping by itself, so it says nothing of whose question comes next. The
			// GET stream is no call's.
			if env.Kind() == mcpmessage.KindRequest && !isPing(env) && st != s.getStream {
				st.ask(env.ID)
			}
			s.mu.Unlock()
			return
		default:
		}
		s.mu.Unlock()
		s.undeliverable(m, "stream_full")
		return
	}
	if env.Kind() == mcpmessage.KindNotification {
		if s.getStream != nil {
			defer s.refill(s.getStream)
		}
		if len(s.queue) == maxQueued {
			s.dropQueuedLocked("queue_full")
		}
		s.queue = append(s.queue, m)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.undeliverable(m, "client_not_connected")
}

// dropQueuedLocked drops the oldest notification that waits for a GET stream. Under s.mu, with one waiting.
func (s *session) dropQueuedLocked(reason string) {
	s.queue[0].free()
	s.queue[0] = nil // the array outlives it
	s.queue = s.queue[1:]
	s.lines.warn(s.log, "upstream notification dropped", "reason", reason)
}

// requestStream is the in-flight request that a request of the upstream's most likely belongs to,
// which a 2025-11-25 stdio message does not say: the oldest without an open question, since a call
// waiting for its user's answer seldom asks again meanwhile, and in a gateway resource a parked call
// reads nothing until then (#1271). When each has one, the oldest. Under s.mu, with one in flight.
func (s *session) requestStream() *stream {
	for _, st := range s.posts {
		if !st.hasOpenQuestion() {
			return st
		}
	}
	return s.posts[0]
}

// heard gives a ping the bridge answers the one effect it has on a request: as the first message of the
// request it would have gone to, it ends that one's wait for its first answer (timeout.go), so a call
// that works in silence is not timed out on an upstream that sends keep-alives.
func (s *session) heard() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.posts) == 0 {
		return
	}
	select {
	case s.requestStream().heard <- struct{}{}:
	default: // it has one to read already
	}
}

// answered notes that the client answered the upstream's question id, whichever request carried it.
func (s *session) answered(id json.RawMessage) {
	key := idKey(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.posts {
		delete(st.asked, key)
	}
}

// undeliverable handles an upstream message no stream could take. A notification is dropped; a
// request is answered at once with an error, so the upstream never waits on it, and a ping with its
// empty result: an error could make an upstream that sends keep-alives exit (#1272).
func (s *session) undeliverable(m *parcel, reason string) {
	defer m.free()
	env, err := mcpmessage.ParseHead(m.msg)
	if err != nil {
		return
	}
	if env.Kind() != mcpmessage.KindRequest {
		s.lines.warn(s.log, "upstream notification dropped", "reason", reason, "method", shortMethod(env.Method))
		return
	}
	if isPing(env) {
		s.p.pong(env.ID)
		return
	}
	s.lines.warn(s.log, "upstream request answered with an error: no client stream", "reason", reason, "method", shortMethod(env.Method))
	s.p.answer(answer.Error(env.ID, mcpmessage.CodeInternalError, "client not connected"))
}

// progressKey is the progress token at path in msg, as the key a request is found by: idKey, so a
// token the upstream re-encodes still matches (MCP progress tokens are strings or integers, as ids
// are). It is "" when the token is absent, ambiguous or neither a string nor an integer: such
// progress keeps the oldest request's stream.
func progressKey(msg []byte, path mcpmessage.Path) string {
	at, err := mcpmessage.Locate(msg, path)
	if err != nil || at[0] == nil || mcpmessage.ScalarID(at[0].Value(msg)) != nil {
		return ""
	}
	return idKey(at[0].Value(msg))
}
