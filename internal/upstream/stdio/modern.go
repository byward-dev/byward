//go:build linux || darwin

package stdio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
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

// The modern era (2026-07-28): no sessions, every request carries its own metadata, and one
// upstream process serves all of a user's MCP clients (ADR-0003 §4). Their requests share one
// stdio channel, so the proxy rewrites each request id and progress token to one of its own and
// maps them back on the way out; nothing else in a message is touched.
const (
	// modernVersion is the first protocol version without initialize; dates compare as strings.
	modernVersion = "2026-07-28"
	// defaultProbeTimeout bounds the server/discover probe; a legacy server may never answer it.
	defaultProbeTimeout = 10 * time.Second
	// probeID is the id of the proxy's own server/discover.
	probeID = `"byw-probe"`
)

var (
	pathToken    = mcpmessage.Path{"params", "_meta", "progressToken"}
	pathLogLevel = mcpmessage.Path{"params", "_meta", "io.modelcontextprotocol/logLevel"}
	pathProgress = mcpmessage.Path{"params", "progressToken"}
	pathSub      = mcpmessage.Path{"params", "_meta", "io.modelcontextprotocol/subscriptionId"}
	pathResSub   = mcpmessage.Path{"result", "_meta", "io.modelcontextprotocol/subscriptionId"}
	pathCancelID = mcpmessage.Path{"params", "requestId"}
)

// probeRequest is the proxy's server/discover: does the upstream speak the modern era?
var probeRequest = []byte(`{"jsonrpc":"2.0","id":` + probeID + `,"method":"server/discover","params":{"_meta":{` +
	`"io.modelcontextprotocol/protocolVersion":"` + modernVersion + `",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"byward","version":"probe"},` +
	`"io.modelcontextprotocol/clientCapabilities":{}}}}`)

// requestMeta is what the proxy reads of a client message, found in one pass.
type requestMeta struct {
	id, token *mcpmessage.Span // nil when absent
	logs      bool             // _meta asks for notifications/message
	version   string           // _meta protocol version; "" when absent or not a string
}

// readMeta locates a message's id, progress token, log level and protocol version. Ambiguous JSON
// is refused: the ids are rewritten, and a wrong guess would route one client's answer to another.
func readMeta(msg []byte) (requestMeta, error) {
	// parseMessage has already refused a repeated top-level key and a method or id in another case.
	at, err := mcpmessage.Locate(msg, mcpmessage.PathID, pathToken, pathLogLevel, mcpmessage.PathVersion)
	if err != nil {
		return requestMeta{}, err
	}
	m := requestMeta{id: at[0], token: at[1], logs: at[2] != nil}
	if at[3] != nil {
		_ = json.Unmarshal(at[3].Value(msg), &m.version)
	}
	return m, nil
}

// looksModern reports whether a message readMeta refused names a modern protocol version anyway,
// so its refusal can say why instead of sending the client to initialize.
func looksModern(msg []byte) bool {
	var m struct {
		Params struct {
			Meta struct {
				Version string `json:"io.modelcontextprotocol/protocolVersion"`
			} `json:"_meta"`
		} `json:"params"`
	}
	return json.Unmarshal(msg, &m) == nil && m.Params.Meta.Version >= modernVersion
}

// modern reports whether the message asks for the modern era: a protocol version from 2026-07-28.
func (m requestMeta) modern() bool { return m.version >= modernVersion }

// checkRequest refuses a request whose id or progress token is not a string or an integer.
func (m requestMeta) checkRequest(msg []byte) error {
	if m.id == nil {
		return mcpmessage.ErrAmbiguous
	}
	if err := mcpmessage.ScalarID(m.id.Value(msg)); err != nil {
		return err
	}
	if m.token != nil {
		return mcpmessage.ScalarID(m.token.Value(msg))
	}
	return nil
}

// userConn is a user's modern-era upstream process and the requests in flight on it.
type userConn struct {
	p       *Process
	log     *slog.Logger
	timeout time.Duration // BridgeConfig.RequestTimeout

	ids      *atomic.Uint64  // the Bridge's: proxy ids never repeat across userConns
	draining <-chan struct{} // the Bridge's: closed when byward starts shutting down (a request may see shutdown first, as its context's cause)

	mu      sync.Mutex
	byID    map[string]*modernRequest // by proxy id
	byToken map[string]*modernRequest // by proxy progress token
	probe   chan []byte               // the probe's answer
	ended   chan struct{}

	probeOnce sync.Once // concurrent first requests share one probe
	modern    bool
	// probeErr is set when the probe gave no verdict: it could not be sent, or the process ended
	// before answering. Like modern, it is kept for the userConn's life.
	probeErr error
}

// modernRequest is one client request in flight on a userConn.
type modernRequest struct {
	id, token []byte // the client's own, restored on the way out; token nil when none
	proxyID   string
	proxyTok  string
	logs      bool // asked for notifications/message (io.modelcontextprotocol/logLevel)
	out       chan []byte
	final     chan []byte
	listen    bool          // a subscriptions/listen: its graceful end carries the id in result._meta too
	torn      chan struct{} // closed when the upstream tears down this subscriptions/listen
	tornOnce  sync.Once
}

// modernPost serves one session-less modern-era POST; meta is the message's, already read.
func (b *Bridge) modernPost(w http.ResponseWriter, r *http.Request, id Identity, msg []byte, env mcpmessage.Envelope, meta requestMeta) {
	if b.eras.legacy(id.user()) {
		legacyFallback(w, r)
		return
	}
	switch env.Kind() {
	case mcpmessage.KindResponse: // the modern era has no server-to-client requests to answer (MRTR instead)
		writeRPCError(w, nil, mcpmessage.CodeInvalidRequest, "Invalid Request: no request awaits a client response")
		return
	case mcpmessage.KindNotification:
		if env.Method == "notifications/cancelled" {
			// Over HTTP, closing the response stream cancels; an id here could be any client's.
			w.WriteHeader(http.StatusAccepted)
			return
		}
	case mcpmessage.KindRequest:
		if err := meta.checkRequest(msg); err != nil { // refused before any process starts
			writeRPCError(w, nil, mcpmessage.CodeInvalidRequest, "Invalid Request: "+err.Error())
			return
		}
		if err := mcpheader.CheckMirrored(r.Header, env.Method, meta.version, msg); err != nil {
			writeRPCError(w, meta.id.Value(msg), mcpmessage.CodeHeaderMismatch, "Header mismatch: "+err.Error())
			return
		}
	}
	key := userProcessKey(id)
	// A subscriptions/listen is a stream lease: its process can be evicted once it has been quiet.
	listen := env.Kind() == mcpmessage.KindRequest && env.Method == mcpmessage.MethodListen
	kind := requestLease
	if listen {
		kind = streamLease
	}
	p, release, err := b.c.Manager.get(r.Context(), key, id, kind)
	if err != nil {
		b.startFailed(w, r, id, err)
		return
	}
	defer release()
	c := b.connFor(key, p, id)
	modern, err := b.speaksModern(r.Context(), c, id.user())
	if err != nil { // the probe never reached a verdict: a failure of the process, as for any Send
		answer.MarkNotRun(r.Context())
		upstreamFailed(w, r, c.log, relayFailed, err)
		return
	}
	if !modern { // the probe runs on its own context, its verdict shared: the request may have ended meanwhile
		legacyFallback(w, r)
		return
	}
	if env.Kind() == mcpmessage.KindNotification {
		if err := sendWithin(r.Context(), p, c.timeout, msg, nil); err != nil {
			upstreamFailed(w, r, c.log, relayFailed, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	c.request(w, r, msg, env.Method, listen, meta, b.c.TokenEnd)
}

// userProcessKey is the Manager key of a user's modern-era upstream process: one per user.
func userProcessKey(id Identity) string { return "user:" + id.user() }

// legacyFallback is the answer to a modern request the upstream cannot serve: no modern error
// code, so a dual-era client falls back to initialize (2026-07-28 transports, backwards
// compatibility). A request that ended first, as its body was read or as the era probe ran, is
// answered by how it ended instead (shutdown.AnswerIfEnded, #672).
func legacyFallback(w http.ResponseWriter, r *http.Request) {
	if shutdown.AnswerIfEnded(w, r) {
		return
	}
	writeRPCError(w, nil, mcpmessage.CodeInvalidRequest,
		"Bad Request: this server speaks MCP 2025-11-25; start a session with initialize")
}

// connFor returns the userConn of the user's process p, creating it (and its pump) for a new
// process.
func (b *Bridge) connFor(key string, p *Process, id Identity) *userConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c := b.users[key]; c != nil && c.p == p {
		return c
	}
	c := &userConn{p: p, ids: &b.next, draining: b.draining, timeout: b.c.RequestTimeout, log: b.c.Log.With("process", p.PID(), "user_key", id.Subject),
		byID: map[string]*modernRequest{}, byToken: map[string]*modernRequest{}, probe: make(chan []byte, 1), ended: make(chan struct{})}
	b.users[key] = c
	go func() {
		c.pump()
		b.mu.Lock()
		if b.users[key] == c { // a successor for a respawned process stays
			delete(b.users, key)
		}
		b.mu.Unlock()
		close(c.ended) // after the map is settled, so whoever sees it ended sees that too
	}()
	return c
}

// speaksModern decides the era of c, user's process, once: modern when an earlier process of the same
// user was (eras), else as its own probe finds. The verdict is kept for that user alone (#1323). A process
// that answers the probe as no modern server, or does not answer it in time, is stopped, and that
// verdict is kept for legacyVerdictTTL, and on while the user has a legacy-era MCP session, unless a
// refused initialize ends it (eras.refuted). A probe that could not be sent, or whose process ended
// before answering, says nothing about the era (#568): it returns the error and sets no verdict,
// so the user's next process's probe decides. On such an error it stops nothing itself: a process that
// cannot take the probe can take no request either; until it ends, each request on it fails as
// the probe did.
func (b *Bridge) speaksModern(ctx context.Context, c *userConn, user string) (bool, error) {
	c.probeOnce.Do(func() {
		if modern, known := b.eras.of(user); known && modern {
			c.modern = true
			return
		}
		if c.modern, c.probeErr = c.discover(ctx, b.probeTimeout); c.probeErr != nil {
			return
		}
		b.eras.set(user, c.modern)
		if !c.modern {
			c.p.stop(stopNotModern)
		}
	})
	return c.modern, c.probeErr
}

// discover asks the process server/discover: its answer says whether it speaks the modern era
// (answersModern), and none within timeout that it does not (awaitProbe). A probe that could not be
// sent, a write the timeout cuts short included, is an error: no verdict.
func (c *userConn) discover(ctx context.Context, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if err := c.p.Send(ctx, probeRequest); err != nil {
		return false, err
	}
	return c.awaitProbe(ctx.Done())
}

// answersModern reports whether m, a process's answer to the probe, is a modern server's: a
// DiscoverResult, whatever versions it lists, or a refusal of the probe's version (-32022) that lists
// versions, each of them modern and a date, as gateway's upstreamState.initialize reads a version too.
// A server that lists an older version too is taken for a legacy one, though the specification has any
// -32022 say modern: it takes initialize, and a client may stop at that error without trying it
// (ADR-0003 §4, #1204).
func answersModern(m []byte) bool {
	var res struct {
		Result struct {
			SupportedVersions []string `json:"supportedVersions"`
		} `json:"result"`
		Error struct {
			Code int `json:"code"`
			Data struct {
				Supported []string `json:"supported"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(m, &res) != nil {
		return false
	}
	if res.Error.Code != mcpmessage.CodeUnsupportedVersion {
		return len(res.Result.SupportedVersions) > 0
	}
	return len(res.Error.Data.Supported) > 0 && !slices.ContainsFunc(res.Error.Data.Supported, func(v string) bool {
		_, err := time.Parse(time.DateOnly, v)
		return err != nil || v < modernVersion
	})
}

// awaitProbe waits for the probe's answer until the process ends or deadline is closed. An answer
// is the verdict (answersModern). A process that ended before
// answering is an error: no verdict. A deadline alone is the verdict not modern.
func (c *userConn) awaitProbe(deadline <-chan struct{}) (bool, error) {
	select {
	case m := <-c.probe:
		return answersModern(m), nil
	case <-c.ended:
	case <-deadline:
	}
	// The process ended, or the deadline came; both may have, with an answer too, and a select
	// picks among ready cases at random. So, in order: an answer already written still counts, a
	// process that ended gives no verdict even at the deadline, and only then is it a timeout. An
	// answer is delivered before the end is signalled, so one that came as the process ended is
	// read here too.
	select {
	case m := <-c.probe:
		return answersModern(m), nil
	default:
	}
	select {
	case <-c.ended:
		select { // only a race reaches this: an answer delivered between the two checks above
		case m := <-c.probe:
			return answersModern(m), nil
		default:
			return false, fmt.Errorf("%w before answering server/discover", ErrExited)
		}
	default:
		return false, nil
	}
}

// request relays one modern-era request under proxy-chosen ids; listen marks a
// subscriptions/listen, which ends once its token does (end).
func (c *userConn) request(w http.ResponseWriter, r *http.Request, msg []byte, method string, listen bool, meta requestMeta, end *resource.TokenEnd) {
	var token []byte
	if meta.token != nil {
		token = meta.token.Value(msg)
	}
	began := c.p.clock.Now()
	q := c.register(meta.id.Value(msg), token, meta.logs, listen)
	defer c.unregister(q)
	// timedOut logs that the upstream sent nothing in time, and is the relay's timeout answer.
	timedOut := func(why string) []byte {
		c.log.ErrorContext(r.Context(), "upstream did not answer in time", "reason", why+" within "+c.timeout.String())
		answer.MarkProxyAnswer(r.Context(), answer.FailedTimeout)
		return answer.Timeout(method, q.id)
	}
	if err := sendWithin(r.Context(), c.p, c.timeout, mcpmessage.Replace(msg, mcpmessage.Edit{At: meta.id, Val: []byte(q.proxyID)}, mcpmessage.Edit{At: meta.token, Val: []byte(q.proxyTok)}), func() { c.cancel(q) }); err != nil {
		if errors.Is(err, errNotRead) { // the upstream never had the whole request: nothing to cancel there
			out := mcpstream.Start(r.Context(), w)
			_ = out.Write(timedOut(notRead))
			return
		}
		upstreamFailed(w, r, c.log, relayFailed, err)
		return
	}
	var silence *quiet            // only a listen stream is long-lived enough to need a keep-alive
	var draining <-chan struct{}  // nil, never ready, but for a listen
	var tok *resource.TokenStream // nil, never ended, but for a listen
	if q.listen {
		silence = newQuiet(c.p.clock) // before the stream starts, as for the GET stream
		draining = c.draining
		tok = end.Stream(r.Context(), false)
	}
	defer silence.stop()
	defer tok.Stop()
	out := mcpstream.Start(r.Context(), w) // a write that fails records the stream as cut off (#533)
	drain := func() {                      // what the upstream sent before the end goes out first
		for {
			select {
			case o := <-q.out:
				_ = out.Write(o)
			default:
				return
			}
		}
	}
	finish := func(m []byte) { drain(); _ = out.Write(m) }
	// endListen ends a listen byward chose to end with its completion result and cancels it upstream.
	endListen := func() { finish(exitAnswer(r.Context(), q, true)); c.cancel(q) }
	// endToken ends one whose token has ended the same way, but passes on nothing more of the upstream's.
	endToken := func() { _ = out.Write(answer.ListenComplete(q.id)); c.cancel(q) }
	first := awaitFirstAnswer(c.p.clock, began, c.timeout, method)
	defer first.arrived()
	for {
		select {
		case m := <-q.out:
			if tok.Ended() {
				endToken()
				return
			}
			first.arrived()
			silence.writing()
			if out.Write(m) != nil {
				c.cancel(q)
				return
			}
		case <-tok.Due():
			if tok.Ended() {
				endToken()
				return
			}
		case <-silence.elapsed():
			silence.writing()
			if out.KeepAlive() != nil { // the client is gone: as for a closed stream
				c.cancel(q)
				return
			}
		case m := <-q.final:
			finish(m)
			return
		case <-first.elapsed():
			// The upstream sent nothing in time: it is told the request is cancelled, as when the
			// client leaves, and the relay's timeout answer is the stream's last message. The process
			// keeps serving its other requests.
			c.cancel(q)
			_ = out.Write(timedOut(noAnswer))
			return
		case <-c.ended:
			finish(exitAnswer(r.Context(), q, c.p.endedByChoice()))
			return
		case <-draining:
			endListen()
			return
		case <-q.torn:
			// The upstream ended the subscription. Over HTTP that is said by closing the stream; the
			// cancellation itself is stdio's (2026-07-28 cancellation).
			drain()
			return
		case <-r.Context().Done():
			if q.listen && shutdown.ShuttingDown(r.Context()) { // shutdown cancels the request; the listen still ends cleanly
				endListen() // with its completion result: not cut off (#533)
				return
			}
			logging.StreamEnded(r.Context())
			c.cancel(q) // closing the stream cancels the request (2026-07-28 transports)
			return
		}
	}
}

// exitAnswer is what a request gets when it ends without a relayed answer (its process exited, or
// byward ends the listen): its answer, if the upstream wrote it, else an error. A
// subscriptions/listen that byward ended (its process retired, or byward draining) was ended by
// the server's choice, so it gets a completion result (2026-07-28 subscriptions: a server ending a
// subscription on its own initiative "SHOULD respond to the original subscriptions/listen request
// with a completion result before closing the stream").
func exitAnswer(ctx context.Context, q *modernRequest, chosen bool) []byte {
	select {
	case m := <-q.final:
		return m
	default:
	}
	if q.listen && chosen {
		return answer.ListenComplete(q.id)
	}
	answer.MarkProxyAnswer(ctx, exitFailure(chosen))
	return answer.Error(q.id, mcpmessage.CodeInternalError, "upstream process exited")
}

// exitFailure is why a request failed whose process ended before answering it: none when byward chose
// to end the process (retire). With a request waiting that is only the client's own DELETE of its
// session or byward's shutdown: a cap or the idle timeout never ends a process with one.
func exitFailure(chosen bool) string {
	if chosen {
		return ""
	}
	return answer.FailedExited
}

func (c *userConn) register(id, token []byte, logs, listen bool) *modernRequest {
	n := strconv.FormatUint(c.ids.Add(1), 10)
	c.mu.Lock()
	defer c.mu.Unlock()
	q := &modernRequest{id: id, proxyID: `"byw-` + n + `"`, logs: logs, listen: listen, out: make(chan []byte, streamBuffer),
		final: make(chan []byte, 1), torn: make(chan struct{})}
	c.byID[q.proxyID] = q
	if token != nil {
		q.token, q.proxyTok = token, `"byw-t`+n+`"`
		c.byToken[q.proxyTok] = q
	}
	return q
}

func (c *userConn) unregister(q *modernRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byID[q.proxyID] == q {
		delete(c.byID, q.proxyID)
	}
	if q.proxyTok != "" && c.byToken[q.proxyTok] == q {
		delete(c.byToken, q.proxyTok)
	}
}

// cancel tells the upstream to stop work on q, which nobody will read any more.
func (c *userConn) cancel(q *modernRequest) {
	c.unregister(q)
	c.p.cancel([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + q.proxyID + `}}`))
}

// pump routes every upstream message until stdout closes.
func (c *userConn) pump() {
	for msg := range c.p.Messages() {
		c.route(msg)
	}
}

// route sends one upstream message to the request it belongs to, under the client's own ids.
func (c *userConn) route(msg []byte) {
	env, err := mcpmessage.ParseEnvelope(msg)
	if err != nil || env.Kind() == mcpmessage.KindInvalid {
		c.log.Warn("upstream wrote a line that is not a JSON-RPC message", "reason", "invalid_upstream_message")
		return
	}
	switch env.Kind() {
	case mcpmessage.KindResponse:
		c.routeResponse(msg, string(compactID(env.ID)))
	case mcpmessage.KindRequest: // a modern server MUST NOT write requests to stdout (2026-07-28 stdio)
		c.log.Warn("upstream sent a request, which the modern era does not allow", "reason", "upstream_request", "method", env.Method)
		c.p.answer(answer.Error(env.ID, mcpmessage.CodeInternalError, "server-to-client requests are not part of MCP 2026-07-28"))
	case mcpmessage.KindNotification:
		c.routeNotification(msg, env.Method)
	}
}

func (c *userConn) routeResponse(msg []byte, proxyID string) {
	if proxyID == probeID {
		select {
		case c.probe <- msg:
		default:
		}
		return
	}
	q := c.byProxyID(proxyID)
	if q == nil {
		c.log.Warn("upstream response for no waiting request", "reason", "response_unrouted")
		return
	}
	paths := []mcpmessage.Path{mcpmessage.PathID}
	if q.listen { // a graceful end names the subscription in result._meta too
		paths = append(paths, pathResSub)
	}
	var out []byte
	if at, err := mcpmessage.Locate(msg, paths...); err == nil && at[0] != nil {
		// This answers q by its id, so whatever a listen's _meta names is q's subscription: every
		// located id becomes the client's, never a proxy id.
		edits := make([]mcpmessage.Edit, len(at))
		for i, s := range at {
			edits[i] = mcpmessage.Edit{At: s, Val: q.id}
		}
		out = mcpmessage.Replace(msg, edits...)
	} else {
		// Routable, but its id (or a listen's subscription id) cannot be placed with certainty: the
		// client gets an error, not silence, and never the proxy's id.
		c.log.Warn("upstream response is ambiguous", "reason", "response_ambiguous")
		out = answer.Error(q.id, mcpmessage.CodeInternalError, "the upstream sent an ambiguous response")
	}
	select {
	case q.final <- out:
	default:
	}
}

// byProxyID is the request in flight under the proxy's id, or nil.
func (c *userConn) byProxyID(id string) *modernRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byID[id]
}

func (c *userConn) routeNotification(msg []byte, method string) {
	switch method {
	case "notifications/progress":
		at, err := mcpmessage.Locate(msg, pathProgress)
		if err != nil || at[0] == nil {
			c.drop(method, "progress_unrouted")
			return
		}
		c.mu.Lock()
		q := c.byToken[string(compactID(at[0].Value(msg)))]
		c.mu.Unlock()
		if q == nil {
			c.drop(method, "progress_unrouted")
			return
		}
		c.deliver(q, mcpmessage.Replace(msg, mcpmessage.Edit{At: at[0], Val: q.token}), method)
	case "notifications/message":
		// No correlation key on stdio (2026-07-28 logging): delivered only when exactly one request
		// in flight asked for log messages; otherwise it could reach the wrong client.
		c.mu.Lock()
		var only *modernRequest
		n := 0
		for _, q := range c.byID {
			if q.logs {
				only, n = q, n+1
			}
		}
		c.mu.Unlock()
		if n != 1 {
			c.drop(method, "log_unrouted")
			return
		}
		c.deliver(only, msg, method)
	case "notifications/cancelled": // the upstream tearing down a subscriptions/listen
		at, err := mcpmessage.Locate(msg, pathCancelID)
		var q *modernRequest
		if err == nil && at[0] != nil {
			q = c.byProxyID(string(compactID(at[0].Value(msg))))
		}
		if q == nil || !q.listen { // only a subscription is the upstream's to end
			c.drop(method, "cancel_unrouted")
			return
		}
		q.tornOnce.Do(func() { close(q.torn) })
	default:
		c.routeSubscription(msg, method)
	}
}

// routeSubscription delivers a notification of a subscriptions/listen stream: its _meta names the
// listen request's id, the proxy's, which is put back to the client's.
func (c *userConn) routeSubscription(msg []byte, method string) {
	at, err := mcpmessage.Locate(msg, pathSub)
	if err != nil || at[0] == nil {
		c.drop(method, "notification_unrouted")
		return
	}
	q := c.byProxyID(string(compactID(at[0].Value(msg))))
	if q == nil || !q.listen {
		c.drop(method, "subscription_unrouted")
		return
	}
	c.deliver(q, mcpmessage.Replace(msg, mcpmessage.Edit{At: at[0], Val: q.id}), method)
}

func (c *userConn) deliver(q *modernRequest, msg []byte, method string) {
	select {
	case q.out <- msg:
	default:
		c.drop(method, "stream_full")
	}
}

func (c *userConn) drop(method, reason string) {
	c.log.Warn("upstream notification dropped", "reason", reason, "method", method)
}
