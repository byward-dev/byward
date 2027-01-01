// Package gateway is gateway mode (ADR-0036): one protected resource in front of several upstreams.
// It reads the MCP messages: it serves the client itself, fans each list of tools, prompts and
// resources out to every upstream and merges the lists under prefixed names (§6), and routes each
// tools/call, prompts/get and resources/read to its one upstream. Every list and call reads the
// caller's visible catalogue, and a name missing from it is the only path to "unknown" (§20).
//
// It serves 2026-07-28 clients statelessly, and 2025-11-25 clients through the client adapter
// (legacy.go), whose sessions are sealed in their Mcp-Session-Id (§10). Its upstreams speak 2026-07-28
// or, over HTTP, 2025-11-25: each upstream's era is probed, and a 2025-11-25 one is spoken to in a
// session of the caller's own (the upstream adapter, legacyup.go, §3), which for a 2025-11-25 client
// is opened at its initialize and sealed into its session, so any replica adopts it (§10). Each sub-request goes through
// its upstream's own handler, the relay a direct resource has, which sets the upstream's URL,
// credential, header strips and identity assertion (invariants 1, 16, 22); the core sets the MCP
// headers itself and never copies the client's (#917 G1).
package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/replica"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Version is the one protocol version this slice serves, to clients and upstreams alike (§10).
const Version = "2026-07-28"

// codeUnsupportedVersion is the JSON-RPC error for a protocol version the server does not speak
// (2026-07-28); its data names the versions it does, which a client retries its discovery with.
const codeUnsupportedVersion = -32022

// codeMissingCapability is the JSON-RPC error for a request that needs a capability its client did not
// declare (2026-07-28), such as elicitation.
const codeMissingCapability = -32021

// Upstream is one upstream of a gateway resource: its name, the prefix of its tools (§6), and its
// handler, which carries its own credential, assertion and header strips (§15).
type Upstream struct {
	Name    string
	Handler http.Handler
	// URL is where its handler sends: a 2025-11-25 session sealed into a client's session names it,
	// and opens for no other (invariant 21). "" for a stdio upstream, whose sessions are never sealed:
	// no URL binds them, and its processes live on one replica (ADR-0036 §14).
	URL string
	// SignInTokens is set when each of the caller's sign-ins sends the upstream a downstream token of its
	// own (#1310), which the IdP or the upstream may refuse one and not another: a list that failed for one
	// is not taken for the others.
	SignInTokens bool
	st           *upstreamState // its era and legacy sessions, set by New
}

// stdio reports whether u is a stdio upstream, which has no URL (ADR-0036 §14).
func (u Upstream) stdio() bool { return u.URL == "" }

// Config is a gateway resource's.
type Config struct {
	Upstreams []Upstream
	// Resource is the gateway resource's name, which its 2025-11-25 sessions are bound to (invariant 21),
	// and its parked calls' requestStates and relay rows (invariant 27).
	Resource string
	// Sessions seals its 2025-11-25 client sessions; without a Box, only 2026-07-28 clients are served.
	Sessions Sessions
	// ListTimeout bounds one upstream's tools/list, all its pages (§5: lists have their own short
	// timeout). CacheFor is how long an upstream's list is kept to resolve calls (§20).
	ListTimeout, CacheFor time.Duration
	// RetryFirst is how long after an upstream is left out its list is first retried in the
	// background, RetryMax the longest wait between retries, which double up to it (§5); an upstream
	// listen is asked again the same way (§10 as amended, listenUpstream). Lifetime
	// ends the retries; Detach drops from the context of a list the gateway asks for on its own account (a
	// retry's, or one for the links in a call's answer) what belongs to the client's request, such as its
	// audit record, and keeps the caller's identity.
	RetryFirst, RetryMax time.Duration
	Lifetime             context.Context
	Detach               func(context.Context) context.Context
	// Revoked reports whether id's token is revoked by now, as its validator's deny-list check would
	// judge it on its next use: its grant revoked, or its subject, or every subject, cut off at or
	// after its issue, or a deny list it cannot read, which may pass. A retry listing for id, a client
	// stream and an upstream listen as id then end. Nil: never.
	Revoked func(id resource.Identity) bool
	// MaxListBytes and MaxListItems bound what is read of one upstream's list, MaxCallBytes of one
	// call's answer (#917 G7).
	MaxListBytes, MaxCallBytes int64
	MaxListItems               int
	// EraFor is how long an upstream's era, as its probe found, is kept, and how long one that refused
	// a caller's listen is not asked for that caller's again while its streams are open; SessionIdle how
	// long a legacy upstream session may go unused before it gets a DELETE; MaxSessions how many legacy
	// sessions one upstream may have, past which the least recently used one is ended (§3). Zero takes a
	// default.
	EraFor, SessionIdle time.Duration
	MaxSessions         int
	// Parks configures parked calls (park.go); ParkFor is how long a call waits parked, ParkTime when
	// zero.
	Parks   Parks
	ParkFor time.Duration
	// Relay carries a parked call's answer from the replica its client's resume reached to the
	// replica holding the call, and the outcome back (relay.go); it needs Parks.Relay. Nil: one
	// replica, where every answer reaches the replica holding its call. PickupWait and RelayPoll are
	// PickupWait and RelayPoll when zero.
	Relay                 store.Relay
	PickupWait, RelayPoll time.Duration
	// AskRefused is told each request an upstream sent during a call, or on a session's GET stream, and
	// each ask in a 2025-11-25 upstream's result (refuseResult), that byward refused, by method (one of
	// the spec's, or "" for another and for an ask in a result) and reason (AskNotDeclared,
	// AskParkCap, AskNoCall, AskAmbiguous, AskUnsupported): audited and counted. r is the request the call is bound
	// to, or the GET, which carries the caller's identity.
	AskRefused func(r *http.Request, upstream, method, reason string)
	// Omitted is told each upstream left out of a list of k, and why (§5: audited and counted).
	Omitted func(r *http.Request, k *Kind, upstream, reason string)
	// Contended is told each GET listener's GET that upstream refused because another replica holds
	// its session's GET (§3 as amended: counted, and logged only at debug).
	Contended func(upstream string)
	// Hidden is told, once per kind, upstream and name, of a tool or prompt hidden for its prefixed
	// name, or a resource for its URI (§6).
	Hidden func(k *Kind, upstream, name string)
	// Listed is told the names, or a resource's URIs, of each list of k an upstream answered, by a
	// client's list or a background retry, as the upstream names them: doctor warns of an allowed
	// name no list has held (§24 point 6 as amended 2026-12-17).
	Listed func(k *Kind, upstream string, names []string)
	// Read is told a request's method and name as its body gives them, before any check, for the
	// audit, which takes these two from the body and nothing else of it (§15 as amended). Routed is
	// told the kind, the upstream and the tool's or prompt's own name, or the resource's own URI, a
	// call goes to; Unknown of a call of a kind to a name the caller's catalogue lacks (§15: a call to
	// a hidden tool is audited as refused), and FannedOut of a request sent to every upstream (§15's
	// audit fields).
	Read      func(r *http.Request, method, name string)
	Routed    func(r *http.Request, k *Kind, upstream, name, rule string)
	Unknown   func(r *http.Request, k *Kind)
	FannedOut func(r *http.Request)
	// Permit decides whether r's caller may see and use name, an item of kind k of upstream as the
	// upstream names it, and by which rule (§4, §11); nil when no upstream has tool permissions, so
	// every item is the caller's. It is asked where the caller's catalogue is built, so a list and a
	// call decide alike, and again at each resume of a parked call (§3 as amended). A refused name answers as a missing one; Refused is told of a call to it,
	// with the upstream and its own name (§15: audited as refused).
	Permit  func(r *http.Request, k *Kind, upstream, name string) (rule string, ok bool)
	Refused func(r *http.Request, k *Kind, upstream, name string)
	// StateRefused is told of a call of kind k whose requestState of byward's resumed nothing, and
	// why (a State* reason): the call reached no upstream, and is audited as request_state_<reason>
	// (#1184). Not of one whose request ended before its relayed answer was taken: that is no failure.
	StateRefused func(r *http.Request, k *Kind, reason string)
	// Failed is told of a call of kind k answered that its upstream is unavailable, and why (a Failed*
	// reason, #1252), or answered by byward in its upstream's place (an answer.Failed* reason, #1261):
	// over HTTP 200, so the audit records the failure from here (§15 as amended).
	Failed func(r *http.Request, k *Kind, reason string)
	// Changes hands list changes to this replica's open streams; Events carries them to the other
	// replicas, which Follow applies, and Replica is this replica's ID on them (§10). Nil Changes: no
	// stream hears a change. Nil Events: one replica, as without authentication, where no store is.
	Changes *Hub
	Events  store.Events
	Replica string
	// Serves reports whether upstream serves r's caller at all; nil when every upstream serves every
	// caller. An upstream it refuses is left out before any request reaches it: no list, no session at
	// initialize, so its items are unknown to the caller and a call to one answers as a missing name
	// (ADR-0036 §7: an On-Behalf-Of upstream for an app-only caller, which has no user to act for).
	Serves func(r *http.Request, upstream string) bool
	// Reaches reports whether r's caller may see anything of upstream, by the tool permissions alone,
	// never a list: the resource's instructions name only such upstreams (§23 as amended). Nil: every
	// upstream.
	Reaches func(r *http.Request, upstream string) bool
	// AddOns are the merged view's add-ons, in order (§22): each answers its own methods from the
	// caller's listed tools.
	AddOns []AddOn
	// LongName is told, once per upstream and tool, of a tool some caller may see whose prefixed name
	// is longer than a tool group's name may be, 64 characters (§23 as amended); the tool stays listed.
	LongName func(upstream, tool string)
	Log      *slog.Logger
	Now      func() time.Time
	// keepAlive is the period of a stream's keep-alives, at each of which the caller's token is
	// checked against the deny list: mcpstream.KeepAliveInterval, shorter in a test.
	keepAlive time.Duration
	// noticeStarts, nil but in a test, is called as a recovery notice starts (recovered), before it
	// reads which lists failed.
	noticeStarts func(retried string)
}

// ReplicaLocal declares the gateway's state that lives on one replica only, by the field that holds
// it (ADR-0036 §10): a walk (internal/server) checks that every field of Gateway is declared or holds
// configuration only.
var ReplicaLocal = map[string]replica.Local{
	"Gateway.lists": {Holds: "each caller's last list of each upstream, to resolve calls (§20), for listAge from its last fetch",
		Across: "a cache: another replica fetches its own, and a call to a name an upstream no longer has is refused by that upstream"},
	"Gateway.hidden": {Holds: "the tools, prompts and resources already warned about for their names (§6), at most maxWarnedNames of each upstream", Across: "a warning once per replica"},
	"Gateway.long":   {Holds: "the tools already warned about for prefixed names over 64 characters (§23), at most maxWarnedNames of each upstream", Across: "a warning once per replica"},
	"Gateway.retries": {Holds: "the background retries of left-out upstreams' lists, and when each last answered (§5)",
		Across: "each replica retries the upstreams its own callers found out, and serves only its own cached lists"},
	"Gateway.parks": {Holds: "the calls parked on a legacy upstream's elicitation, waiting for their clients' answers (§3)",
		Across: "an answer that reaches another replica goes to this one through the store relay (Config.Relay), which spends each round once across replicas"},
	"Gateway.replica": {Holds: "this replica's random ID, which each requestState it seals names (§3 as amended)",
		Across: "a state naming another replica's ID is relayed there through the store (relay.go)"},
	"Gateway.relayed": {Holds: "the goroutines resuming calls whose answers came through the store relay",
		Across: "each resumes a call parked on this replica; its outcome goes back through the store"},
	"Gateway.combined": {Holds: "the list changes upstreams sent here that wait for that upstream's next round, at most combineFor, those told here that wait for the store, and how many, recoveries included, were dropped because the store failed at shutdown (§10 as amended)",
		Across: "each replica combines what its own listeners hear; each change reaches the others through the store"},
	"Gateway.states": {Holds: "each upstream's era (a stdio upstream's for each caller, #1323), the callers' sessions with a 2025-11-25 upstream (§3), and the callers' listens to a 2026-07-28 one (§10)",
		Across: "a modern client's legacy upstream sessions are each replica's own (§3 as amended): another replica probes and opens its own; " +
			"a legacy client's are sealed into its session at initialize, and any replica adopts them, numbering its requests under a random prefix drawn at each adoption (§10); a stdio upstream's never are (§14); " +
			"each replica holds its own listens, for the callers with a stream open there, and what one hears reaches the others through the store (§10)"},
}

// Gateway is the handler of a gateway resource.
type Gateway struct {
	c        Config
	lists    *listCache
	hidden   map[string]*logging.Limiter // by upstream name, as long
	long     map[string]*logging.Limiter
	retries  *retries
	states   map[string]*upstreamState // by upstream name
	parks    *parkTable
	replica  string // this replica's random ID, which a requestState names (§3 as amended)
	relayed  *relayed
	combined *combined
}

// New is the handler of a gateway resource configured by c.
func New(c Config) *Gateway {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.RetryFirst <= 0 {
		c.RetryFirst = time.Second // admission's Retry-After for a busy upstream (§15)
	}
	if c.RetryMax < c.RetryFirst {
		c.RetryMax = max(30*time.Second, c.RetryFirst)
	}
	if c.Lifetime == nil {
		c.Lifetime = context.Background()
	}
	c.EraFor = cmp.Or(c.EraFor, defaultEraFor)
	c.SessionIdle = cmp.Or(c.SessionIdle, defaultSessionIdle)
	c.MaxSessions = cmp.Or(c.MaxSessions, defaultMaxSessions)
	c.ParkFor = cmp.Or(c.ParkFor, ParkTime)
	c.PickupWait = cmp.Or(c.PickupWait, PickupWait)
	c.RelayPoll = cmp.Or(c.RelayPoll, RelayPoll)
	c.keepAlive = cmp.Or(c.keepAlive, mcpstream.KeepAliveInterval)
	c.Upstreams = slices.Clone(c.Upstreams)
	states := map[string]*upstreamState{}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		u.st = &upstreamState{eraFor: c.EraFor, idleFor: c.SessionIdle, maxSessions: c.MaxSessions, now: c.Now, sessions: map[string]*legacySession{},
			urlHash: hashURL(u.URL), retryFirst: c.RetryFirst, retryMax: c.RetryMax, lifetime: c.Lifetime, revoked: c.Revoked, contended: c.Contended,
			elicit: c.Parks.Box != nil, perCaller: max(c.Parks.PerCaller, 1), parked: map[string]int{},
			listens: map[string]*upstreamListen{}, stdioEras: map[string]*eraState{}, detach: c.Detach, keepAlive: c.keepAlive}
		if c.AskRefused != nil {
			name := u.Name
			u.st.refused = func(r *http.Request, method, reason string) { c.AskRefused(r, name, method, reason) }
		}
		u.st.c = conn{u: *u, log: c.Log}
		states[u.Name] = u.st
	}
	g := &Gateway{c: c, lists: newListCache(c.Now), retries: newRetries(), states: states,
		parks: &parkTable{m: map[string]*parked{}}, replica: randomID(), relayed: &relayed{}, combined: newCombined()}
	g.hidden, g.long = newWarnedNames(c), newWarnedNames(c)
	if c.Relay != nil {
		if c.Parks.Relay == nil {
			panic("gateway: Config.Relay needs Parks.Relay")
		}
		g.relayed.ctx, g.relayed.stop = context.WithCancel(c.Lifetime)
		wait := newBackoff(c.RetryFirst, c.RetryMax)
		g.relayed.wg.Go(func() { // after a panic it goes on: no call parked here would get an answer given at another replica otherwise
			began := time.Now()
			for contain(g.relayed.ctx, c.Log, "", g.pickUp) != nil {
				if time.Since(began) >= c.RetryMax { // no failure in a row, as a listener's (listening)
					wait.reset()
				}
				if !pause(g.relayed.ctx, wait.failed()) {
					return
				}
				began = time.Now()
			}
		})
	}
	for _, u := range c.Upstreams {
		u.st.heard = func(caller string, k *Kind) { g.combine(caller, u.Name, k) }
	}
	return g
}

// request is one client request as the core reads it.
type request struct {
	r       *http.Request
	caller  string
	id      json.RawMessage
	method  string
	params  map[string]json.RawMessage
	version string
	sealed  map[string]sealedSession // a 2025-11-25 client's upstream sessions, by upstream name (§10)
	optIn   map[string]bool          // the add-on extensions a 2026-07-28 request opts into; none for a 2025-11-25 client's
	// relay passes a 2025-11-25 upstream's request, sent in a sealed session during the call, to the
	// 2025-11-25 client on its POST stream (§3's last build step); nil when nothing can carry it.
	relay func(upstream string, msg []byte) error
	// lift lifts the write deadline from the client's answer (clientWriter.unbounded), a 2025-11-25
	// client's between its stream's writes (clientStream.unbounded); nil in a request the gateway
	// makes itself.
	lift func()
}

// unbounded lifts the write deadline from req's answer.
func (req request) unbounded() {
	if req.lift != nil {
		req.lift()
	}
}

func (g *Gateway) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w := &clientWriter{ResponseWriter: rw}
	if r.Method == http.MethodGet && g.serveStream(w, r) { // a 2025-11-25 session's list changes (stream.go)
		return
	}
	if r.Method != http.MethodPost { // a GET without a session, and a DELETE: a sealed session cannot be ended early (legacy.go)
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if shutdown.AnswerIfEnded(w, r) { // the read failed as its client went away, or at shutdown (as the stdio bridge's)
			return
		}
		http.Error(w, "cannot read the request body", http.StatusBadRequest)
		return
	}
	msg, env, fault := mcpmessage.Parse(body) // a batch is refused here (§4)
	if fault != nil {
		writeJSON(w, http.StatusBadRequest, answer.Error(nil, fault.Code, fault.Message))
		return
	}
	var p struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(msg, &p) // Parse has read it
	if g.c.Read != nil {
		g.c.Read(r, env.Method, mcpheader.BodyName(env.Method, p.Params))
	}
	if g.legacyClient(r, env.Method) { // a 2025-11-25 client: its session, then the core (§3)
		g.legacy(w, r, env, msg)
		return
	}
	switch env.Kind() {
	case mcpmessage.KindNotification: // a cancellation or the like: no upstream holds a call open here
		w.WriteHeader(http.StatusAccepted)
		return
	case mcpmessage.KindResponse:
		writeJSON(w, http.StatusBadRequest, answer.Error(nil, mcpmessage.CodeInvalidRequest, "Invalid Request: this server sent no request to answer"))
		return
	}
	if refusedAmbiguous(w, env, msg, g.modernPaths()...) {
		return
	}
	version := versionOf(msg)
	if version != Version {
		data := map[string]any{"supported": []string{Version}, "requested": version}
		writeJSON(w, http.StatusBadRequest, answer.ErrorWithData(env.ID, codeUnsupportedVersion, "Unsupported protocol version: this gateway resource serves "+Version+" only", data))
		return
	}
	if err := mcpheader.CheckMirrored(r.Header, env.Method, version, msg); err != nil { // mirrored headers are not trusted input (§4)
		writeJSON(w, http.StatusBadRequest, answer.Error(env.ID, mcpmessage.CodeHeaderMismatch, "Header mismatch: "+err.Error()))
		return
	}
	g.dispatch(w, request{r: r, caller: callerOf(r), id: env.ID, method: env.Method, params: p.Params, version: version, optIn: g.optIns(msg), lift: w.unbounded})
}

// dispatch serves req, a request in the core's 2026-07-28 terms, whichever era's client sent it: a
// 2025-11-25 client's reaches it through the client adapter (legacy.go), which reshapes the answer.
func (g *Gateway) dispatch(w http.ResponseWriter, req request) {
	switch req.method {
	case "server/discover":
		writeResult(w, req.id, g.discoverResult(req.r))
	case "ping":
		writeResult(w, req.id, json.RawMessage(`{"resultType":"complete"}`))
	case Tools.list:
		g.serveList(w, req, Tools)
	case Prompts.list:
		g.serveList(w, req, Prompts)
	case Resources.list:
		g.serveList(w, req, Resources)
	case Tools.call:
		g.route(w, req, Tools)
	case Prompts.call:
		g.route(w, req, Prompts)
	case Resources.call:
		g.route(w, req, Resources)
	case mcpmessage.MethodListen:
		g.serveListen(w, req)
	case "resources/templates/list": // a template is not a URI, so no exact lookup could route it (§6)
		writeResult(w, req.id, json.RawMessage(`{"resultType":"complete","resourceTemplates":[],"cacheScope":"private","ttlMs":0}`))
	default:
		if a := g.addOn(req.method); a != nil {
			g.serveAddOn(w, req, a)
			return
		}
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeMethodNotFound, "Method not found"))
	}
}

// discoverResult is the gateway's own (2026-07-28 server/discover), for r's caller: its capabilities,
// and its instructions.
func (g *Gateway) discoverResult(r *http.Request) json.RawMessage {
	return answer.Encode(map[string]any{"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "supportedVersions": []string{Version},
		"capabilities": g.capabilities(), "instructions": g.instructions(r)})
}

// capabilities are the gateway's server capabilities: tools, prompts and resources, each with
// listChanged whatever its upstreams advertise (ADR-0036 §5), heard through subscriptions/listen
// (listen.go); no resource subscriptions, which no listen honours; and its add-ons' extensions, if any.
func (g *Gateway) capabilities() map[string]any {
	listed := map[string]any{"listChanged": true}
	caps := map[string]any{"tools": listed, "prompts": listed, "resources": listed}
	if exts := g.extensions(); exts != nil {
		caps["extensions"] = exts
	}
	return caps
}

// instructions are the resource's, for r's caller, built from the upstream list (§23 as amended): how
// names are prefixed, and the upstreams the caller may see anything of: those that serve it (Serves),
// and of those, the ones its tool permissions give a name, decided without a list, so every replica
// says the same before any list. An upstream's own instructions are never relayed:
// they are one more place an upstream's text reaches the model.
func (g *Gateway) instructions(r *http.Request) string {
	var names []string
	for _, u := range g.c.Upstreams {
		if g.serves(r, u.Name) && (g.c.Reaches == nil || g.c.Reaches(r, u.Name)) { // an upstream that never serves the caller is unknown to it
			names = append(names, u.Name)
		}
	}
	s := "This server gathers the tools, prompts and resources of several MCP servers, its upstreams: a tool or prompt is named <upstream>_<name>, a resource <upstream>+<uri>."
	if len(names) > 0 {
		s += " Its upstreams: " + strings.Join(names, ", ") + "."
	}
	return s
}

// versionOf is the protocol version at mcpmessage.PathVersion in msg, "" when there is none or it is
// not a string.
func versionOf(msg []byte) string {
	last := len(mcpmessage.PathVersion) - 1
	var v string
	_ = json.Unmarshal(exactly(msg, mcpmessage.PathVersion[:last])[mcpmessage.PathVersion[last]], &v)
	return v
}

// callerOf keys r's caller: the principal type and the subject (§20; the proxy has one IdP), so one
// caller's lists never serve another, and a user's never an app's. Without authentication every
// request is the one anonymous caller.
func callerOf(r *http.Request) string {
	id, ok := resource.IdentityFrom(r.Context())
	if !ok {
		return "anonymous"
	}
	return id.PrincipalType + "\x00" + id.Subject
}

// serveList answers a list of k: the caller's visible catalogue of k, as one page.
func (g *Gateway) serveList(w http.ResponseWriter, req request, k *Kind) {
	if c, ok := req.params["cursor"]; ok && string(c) != "null" { // the merged list is one page
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: unknown cursor"))
		return
	}
	cat := g.catalogue(req, k, true)
	shown := cat.listed
	if k == Tools {
		shown = g.topLevel(req, cat)
	}
	defs := make([]json.RawMessage, 0, len(shown))
	for _, e := range shown {
		defs = append(defs, e.def)
	}
	// §12: private, and never cached past a partial list nor the caller's token.
	ttl := int64(0)
	if id, ok := resource.IdentityFrom(req.r.Context()); ok && !cat.partial && !id.ExpiresAt.IsZero() {
		ttl = max(0, id.ExpiresAt.Sub(g.c.Now()).Milliseconds())
	}
	writeResult(w, req.id, answer.Encode(map[string]any{"resultType": "complete", k.field: defs, "cacheScope": "private", "ttlMs": ttl}))
}

// route answers a call of k (tools/call, prompts/get or resources/read): the client's answer to a
// parked call resumes it, and any other goes to the one upstream its prefixed name or URI resolves to
// in the caller's catalogue.
func (g *Gateway) route(w http.ResponseWriter, req request, k *Kind) {
	var name string
	if json.Unmarshal(req.params[k.key()], &name) != nil || name == "" {
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: a "+k.Noun+" "+k.key()+" is required"))
		return
	}
	// A resume, unless its state carries an upstream's own, is resolved off the catalogue path, so no
	// upstream is asked for a list to find its call (only a result holding a resource URI reads the
	// resources list, #1011), but it is a request: resume asks Permit again from the caller's current
	// token (§11, invariant 26).
	if sealed, ok := stateOf(req.params); ok { // the client's answer to a parked call, here or behind an upstream
		g.resume(w, req, k, name, sealed)
		return
	}
	g.forward(w, req, k, name, nil)
}

// forward sends req, a call of k by the name the client called, to the upstream that name resolves to
// in the caller's catalogue. carried, unless nil, is the state the client's retry came with: its
// upstream's own goes to no other upstream or item than the one that gave it (carryState).
func (g *Gateway) forward(w http.ResponseWriter, req request, k *Kind, name string, carried *stateClaims) {
	cat := g.catalogue(req, k, false)
	e, ok := cat.lookup(name)
	if !ok { // the only "unknown" path: a hidden name answers as a missing one (§11, §20)
		if r, refused := cat.refused[name]; refused && g.c.Refused != nil {
			g.c.Refused(req.r, k, r.upstream, r.original)
		} else if g.c.Unknown != nil {
			g.c.Unknown(req.r, k)
		}
		writeJSON(w, http.StatusOK, unknown(req.id, k, name))
		return
	}
	if carried != nil && (e.upstream != carried.Upstream || e.original != carried.Original) { // the name is another's now
		g.refuseState(w, req, k, StateOtherCall, hintIfAnswered) // an earlier retry may have reached the upstream
		return
	}
	if g.c.Routed != nil {
		g.c.Routed(req.r, k, e.upstream, e.original, e.rule)
	}
	if !e.live { // availability after the hit (§5 as amended)
		g.fail(w, req, k, e.upstream, failedReason(e.busy))
		return
	}
	params := maps.Clone(req.params)
	params[k.key()], _ = json.Marshal(e.original)
	req.unbounded() // the call, and a park on its answer, run as long as the upstream takes
	ctx, busy := answer.WatchBusy(req.r.Context())
	sub := req
	sub.r = req.r.WithContext(ctx)
	res, err := g.upstream(e.upstream).send(sub, k.call, params, e.original, g.c.MaxCallBytes)
	if err != nil {
		g.c.Log.WarnContext(req.r.Context(), "gateway upstream unavailable", "upstream", e.upstream, "error", err)
		g.fail(w, req, k, e.upstream, cmp.Or(res.failed, failedReason(busy())))
		return
	}
	if res.asked != nil {
		g.park(w, req, k, e, name, res.asked, res.ask)
		return
	}
	if res, err = g.carryState(req, k, e, name, res); err != nil {
		g.c.Log.WarnContext(req.r.Context(), "gateway: an upstream's requestState not carried", "upstream", e.upstream, "error", err)
		g.fail(w, req, k, e.upstream, FailedUnavailable)
		return
	}
	g.failed(req, k, res.failed)
	writeJSON(w, cmp.Or(res.status, http.StatusOK), g.prefixLinks(req, k, e.upstream, res).withID(req.id))
}

// unknown is the answer to a call of k whose name or URI the caller's catalogue lacks: -32602, with
// the 2026-07-28 spec's message for an unknown resource ("Resource not found", data its uri), and
// for a tool or prompt the tools page's "Unknown tool: <name>" form (ADR-0036 §11).
func unknown(id json.RawMessage, k *Kind, name string) []byte {
	if k == Resources {
		return answer.ErrorWithData(id, mcpmessage.CodeInvalidParams, "Resource not found", map[string]string{"uri": name})
	}
	return answer.Error(id, mcpmessage.CodeInvalidParams, "Unknown "+k.Noun+": "+name)
}

// unavailable is the proxy answer to a call of k whose upstream is left out or fails (§5,
// ADR-0025): for a tool, a result with isError, which reaches the model in every client; for a
// prompt or resource, a JSON-RPC internal error naming the upstream.
func unavailable(id json.RawMessage, k *Kind, upstream string) []byte {
	return answer.JSONRPC(k.call, id, "The upstream "+upstream+" is temporarily unavailable; try again later.", nil)
}

// unavailableRan is unavailable for a call whose client's answer went to its upstream, or may have: the
// call may have run, so its client is not told to try again (#1370).
func unavailableRan(id json.RawMessage, k *Kind, upstream string) []byte {
	return answer.JSONRPC(k.call, id, "The upstream "+upstream+" is temporarily unavailable; the call may have run: check before calling again.", nil)
}

// Why a call is answered unavailable: a closed set, for the audit's reason (§15 as amended, #1252).
const (
	FailedUnavailable = "upstream_unavailable" // its upstream failed it or was left out of the caller's list, or byward could not park it or relay its answer
	FailedBusy        = "busy"                 // byward's own cap refused it, or that list, before the upstream (OmittedBusy)
)

// failedReason is the Failed* reason of a call, busy when byward's own cap refused it.
func failedReason(busy bool) string {
	if busy {
		return FailedBusy
	}
	return FailedUnavailable
}

// fail answers req, a call of k, that upstream is unavailable, and tells Failed why.
func (g *Gateway) fail(w http.ResponseWriter, req request, k *Kind, upstream, reason string) {
	g.failed(req, k, reason)
	writeJSON(w, http.StatusOK, unavailable(req.id, k, upstream))
}

// failRan is fail for a call that may have run (unavailableRan).
func (g *Gateway) failRan(w http.ResponseWriter, req request, k *Kind, upstream, reason string) {
	g.failed(req, k, reason)
	writeJSON(w, http.StatusOK, unavailableRan(req.id, k, upstream))
}

// failed tells Failed why req, a call of k, failed; nothing for one that did not.
func (g *Gateway) failed(req request, k *Kind, reason string) {
	if g.c.Failed != nil && reason != "" {
		g.c.Failed(req.r, k, reason)
	}
}

// serves reports whether upstream serves r's caller (Config.Serves).
func (g *Gateway) serves(r *http.Request, upstream string) bool {
	return g.c.Serves == nil || g.c.Serves(r, upstream)
}

// upstream is the named upstream's side of the core; the catalogue never names another.
func (g *Gateway) upstream(name string) conn {
	for _, u := range g.c.Upstreams {
		if u.Name == name {
			return conn{u: u, log: g.c.Log}
		}
	}
	panic("gateway: the catalogue names an upstream that is not configured: " + name)
}

func writeResult(w http.ResponseWriter, id, result json.RawMessage) {
	writeJSON(w, http.StatusOK, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}))
}

func writeJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // G705: a JSON-RPC body served as application/json, never HTML
}
