package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Parks configures parked calls (ADR-0036 §3 as amended, design D): a 2025-11-25 upstream's
// elicitation/create during a call is held, the client is asked for its answer, and the client's
// answer resumes the call.
type Parks struct {
	// Box seals the requestState given to the client, under a purpose of its own
	// (token.PurposeRequestState). Nil: no call is parked, and no upstream is told of elicitation.
	Box *token.Box
	// Relay seals what the store relay carries for a parked call (token.PurposeRelay): the answer
	// to the replica holding the call, and its outcome back. Needed with Config.Relay.
	Relay *token.Box
	// PerCaller is the most calls one caller may have parked on one upstream, at least 1: past it the
	// upstream's elicitation is refused, so one caller who never answers cannot hold every in-flight
	// slot of an upstream for ParkTime.
	PerCaller int
}

// ParkTime is how long a parked call waits for its client's answer. Past it, the call is cancelled
// at the upstream, its in-flight slot and its session are freed, and its requestState is answered as
// expired.
const ParkTime = 10 * time.Minute

// statePrefix starts a requestState byward issued. An upstream's own without it passes through
// untouched; one with it, as another byward's gateway resource gives, is carried in one of this
// gateway's (carryState).
const statePrefix = "byw_rs_"

// inputKey is the key of the one input request a parked call asks its client for (MRTR: inputRequests
// keys are the server's own).
const inputKey = "elicitation"

// Why a requestState of byward's is refused: the data.reason of its -32602.
const (
	StateUnreadable  = "unreadable"   // tampered, sealed by another key, or not byward's at all
	StateOtherCaller = "other_caller" // another caller's
	StateOtherCall   = "other_tool"   // another tool's, prompt's or resource's, or another method's
	StateExpired     = "expired"      // spent, past its park time, or held by no call here
)

// What a client told that its requestState has no result should do: the data.hint of its -32602. None
// tells it to call again while the call may still run (#1370).
const (
	hintCallAgain  = "call the tool again without requestState" // the answer reached no upstream
	hintMayRun     = "the call may have run, or may still be running: check before calling the tool again"
	hintIfAnswered = "if you already answered it, the call may have run: check first; otherwise call the tool again without requestState" // nobody knows whether it was answered
)

// stateClaims are what a requestState binds: the gateway resource that parked the call, the park,
// its caller, the call's method and the name the client called, the round, the replica holding the
// call, the upstream and the item's own name there, and when the round expires. Every gateway
// resource seals with the same box, so the resource is what keeps one resource's state from resuming
// at another (invariant 27, as invariant 21 binds a session to its resource). Any replica the answer reaches decides the tool permissions
// and audits from them, without the replica holding the call (§11, invariant 26). One that carries an
// upstream's own state (Theirs) names no park, round or replica: no call waits here, so any replica
// sends the retry on.
type stateClaims struct {
	Resource string `json:"g"`
	Park     string `json:"p"`
	Caller   string `json:"c"`
	Method   string `json:"m"`
	Name     string `json:"n"`
	Round    int    `json:"r"`
	Replica  string `json:"x"`
	Upstream string `json:"u"`
	Original string `json:"o"`
	Expires  int64  `json:"e"` // Unix seconds, as the box's own expiry
	Theirs   string `json:"t,omitempty"`
}

// round is the store relay's name for the round c resumes.
func (c stateClaims) round() store.RelayRound { return store.RelayRound{Park: c.Park, Round: c.Round} }

// expires is when the round c resumes expires.
func (c stateClaims) expires() time.Time { return time.Unix(c.Expires, 0) }

// parked is a call waiting for its client's answer to the upstream's elicitation.
type parked struct {
	x                        *exchange
	id, caller, method, name string
	upstream, original       string // for the audit's Routed, on each resume
	k                        *Kind
	round                    int
	elicitID                 json.RawMessage
	timer                    *time.Timer
}

// end ends p, taken from its table: its park timer stops, and the call is cancelled at its upstream.
func (p *parked) end() {
	p.timer.Stop()
	p.x.stop()
}

// parkTable holds the calls parked on this replica (ReplicaLocal).
type parkTable struct {
	mu   sync.Mutex
	m    map[string]*parked
	shut bool
}

// put holds p under its ID; false once Close began.
func (t *parkTable) put(p *parked) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.shut {
		return false
	}
	t.m[p.id] = p
	return true
}

// take removes and returns the call parked as id at round, so an answer is spent once: nil when no
// call is parked there now.
func (t *parkTable) take(id string, round int) *parked {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.m[id]
	if p == nil || p.round != round {
		return nil
	}
	delete(t.m, id)
	return p
}

// close takes every parked call: no call parks after it.
func (t *parkTable) close() []*parked {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.shut = true
	ps := make([]*parked, 0, len(t.m))
	for id, p := range t.m {
		ps = append(ps, p)
		delete(t.m, id)
	}
	return ps
}

// canElicit reports whether the request's client declared that it answers a form elicitation: its
// clientCapabilities in _meta (2026-07-28: every request carries them) hold elicitation, empty (form,
// as 2025-11-25 reads an empty one) or with form.
func canElicit(params map[string]json.RawMessage) bool {
	var meta struct {
		Caps struct {
			Elicitation map[string]json.RawMessage `json:"elicitation"`
		} `json:"io.modelcontextprotocol/clientCapabilities"`
	}
	if json.Unmarshal(params["_meta"], &meta) != nil || meta.Caps.Elicitation == nil {
		return false
	}
	_, form := meta.Caps.Elicitation["form"]
	return len(meta.Caps.Elicitation) == 0 || form
}

// parkable reports whether method may answer with input_required (2026-07-28 MRTR: tools/call,
// prompts/get and resources/read only), so a call of it may park.
func parkable(method string) bool {
	return method == Tools.call || method == Prompts.call || method == Resources.call
}

// stateOf is the requestState of byward's that a request's params or an upstream's result carries,
// without its prefix; false when it carries none, or one without the prefix, which is an upstream's own.
func stateOf(params map[string]json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(params["requestState"], &s) != nil {
		return "", false
	}
	return strings.CutPrefix(s, statePrefix)
}

// park answers req with the upstream's elicitation ask as an input request, and holds x until the
// client answers or ParkFor passes. name is the name the client called.
func (g *Gateway) park(w http.ResponseWriter, req request, k *Kind, e *entry, name string, x *exchange, ask []byte) {
	p := &parked{x: x, id: randomID(), caller: req.caller, method: k.call, name: name, upstream: e.upstream, original: e.original, k: k}
	out, ok := g.hold(req.r.Context(), p, ask, req.id)
	if !ok { // its upstream got the call
		g.failRan(w, req, k, p.upstream, FailedUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// hold parks p on ask, the upstream's elicitation/create, for its next round, and is the answer to
// the request id: the input request with its requestState; false when p could not be parked, and ended.
func (g *Gateway) hold(ctx context.Context, p *parked, ask []byte, id json.RawMessage) ([]byte, bool) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(ask, &m) // readAnswer took it for a request
	p.x.unbind()                // the call outlives this request now
	p.round++
	p.elicitID = m.ID
	exp := g.c.Now().Add(g.c.ParkFor)
	claims := stateClaims{Resource: g.c.Resource, Park: p.id, Caller: p.caller, Method: p.method, Name: p.name, Round: p.round, Replica: g.replica,
		Upstream: p.upstream, Original: p.original, Expires: exp.Unix()}
	sealed, err := g.c.Parks.Box.SealJSON(claims, exp)
	if err == nil {
		id, round := p.id, p.round
		p.timer = time.AfterFunc(g.c.ParkFor, func() { // set before put: whoever takes p stops it
			if p := g.parks.take(id, round); p != nil {
				_ = contain(g.c.Lifetime, g.c.Log, p.upstream, p.x.stop)
			}
		})
		if !g.parks.put(p) {
			p.timer.Stop()
			err = errShut
		}
	}
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway call not parked", "upstream", p.upstream, "error", err)
		p.x.stop()
		return nil, false
	}
	params := m.Params
	if params == nil {
		params = json.RawMessage(`{}`)
	}
	return response{Result: answer.Encode(map[string]any{
		"resultType":    "input_required",
		"inputRequests": map[string]any{inputKey: map[string]any{"method": "elicitation/create", "params": params}},
		"requestState":  statePrefix + sealed,
	})}.withID(id), true
}

// carryState is res, the answer to a call of e by the name the client called, with a requestState in
// the form of byward's own replaced by one of this gateway's that carries it (#1207): the upstream may
// be another byward's gateway resource, and its state would be refused here as unreadable. The retry
// gives the upstream its own back (resume), whoever issued it. It expires a park time from now, so
// never before that of a call parked behind it. Any other answer stays as it is. hold seals a parked
// call's; this is the 2nd copy.
func (g *Gateway) carryState(req request, k *Kind, e *entry, name string, res response) (response, error) {
	var top map[string]json.RawMessage
	if g.c.Parks.Box == nil || json.Unmarshal(res.Result, &top) != nil {
		return res, nil
	}
	if _, ok := stateOf(top); !ok {
		return res, nil
	}
	exp := g.c.Now().Add(g.c.ParkFor)
	c := stateClaims{Resource: g.c.Resource, Caller: req.caller, Method: k.call, Name: name, Upstream: e.upstream, Original: e.original, Expires: exp.Unix()}
	_ = json.Unmarshal(top["requestState"], &c.Theirs) // stateOf read it as a string
	sealed, err := g.c.Parks.Box.SealJSON(c, exp)
	if err != nil {
		return response{}, err
	}
	top["requestState"] = answer.Encode(statePrefix + sealed)
	res.Result = answer.Encode(top)
	return res, nil
}

// resume answers req, a call that carries a requestState of byward's, sealed: the client's answer
// to the parked call it names, which then goes on to its result or its next round. A state that does
// not open or names another gateway resource (unreadable: it is not this resource's), names another
// caller or another call, or names no call parked here, gets -32602 with data.reason and reaches no
// upstream (§3 as amended, design D). Another resource's state is refused before its tool
// permissions, a withdrawal or the relay: this resource's permissions do not govern that call. A
// state that carries an upstream's own goes on to that upstream as a call.
func (g *Gateway) resume(w http.ResponseWriter, req request, k *Kind, name, sealed string) {
	var c stateClaims
	if g.c.Parks.Box == nil {
		g.refuseState(w, req, k, StateUnreadable, hintIfAnswered)
		return
	}
	switch err := g.c.Parks.Box.OpenJSON(sealed, &c); {
	case errors.Is(err, token.ErrBoxExpired):
		g.refuseState(w, req, k, StateExpired, hintIfAnswered)
		return
	case err != nil, c.Resource != g.c.Resource:
		g.refuseState(w, req, k, StateUnreadable, hintIfAnswered)
		return
	case c.Caller != req.caller:
		g.refuseState(w, req, k, StateOtherCaller, hintCallAgain)
		return
	case c.Method != k.call || c.Name != name:
		g.refuseState(w, req, k, StateOtherCall, hintCallAgain)
		return
	}
	if c.Theirs != "" {
		req.params = maps.Clone(req.params)
		req.params["requestState"] = answer.Encode(c.Theirs)
		g.forward(w, req, k, name, &c)
		return
	}
	var responses map[string]json.RawMessage
	_ = json.Unmarshal(req.params["inputResponses"], &responses)
	result, ok := responses[inputKey]
	var obj map[string]json.RawMessage
	if !ok || json.Unmarshal(result, &obj) != nil || obj == nil { // checked before the answer is spent
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: inputResponses lacks the "+inputKey+" answer, as an object"))
		return
	}
	rule := ""
	if g.c.Permit != nil { // a resume is a request: decided again from the caller's current token, before any spend or relay (§11, invariant 26)
		var allowed bool
		if rule, allowed = g.c.Permit(req.r, k, c.Upstream, c.Original); !allowed {
			g.withdraw(req.r.Context(), c)
			if g.c.Refused != nil {
				g.c.Refused(req.r, k, c.Upstream, c.Original)
			}
			writeJSON(w, http.StatusOK, unknown(req.id, k, name)) // as route answers a hidden name
			return
		}
	}
	req.unbounded() // the call goes on at its upstream, here or at the replica holding it
	if c.Replica != g.replica {
		if g.c.Relay == nil { // as this replica, restarted: it may have resumed the call before
			g.refuseState(w, req, k, StateExpired, hintIfAnswered)
			return
		}
		g.relayAnswer(w, req, k, c, rule, result) // relay.go
		return
	}
	if g.c.Routed != nil { // refuseState drops the routing again
		g.c.Routed(req.r, k, c.Upstream, c.Original, rule)
	}
	switch err := g.spend(req.r.Context(), c); {
	case errors.Is(err, store.ErrConsumed):
		g.refuseState(w, req, k, StateExpired, hintMayRun)
		return
	case errors.Is(err, errRoundExpired):
		g.refuseState(w, req, k, StateExpired, hintIfAnswered)
		return
	case err != nil: // as an answer the store did not take, at another replica (relayAnswer): a call still parked stays so
		g.c.Log.WarnContext(req.r.Context(), "gateway relay: a round not spent", "upstream", c.Upstream, "error", err)
		g.failRan(w, req, k, c.Upstream, FailedUnavailable) // the same requestState, sent before, may have resumed it, or its answer wait in the store
		return
	}
	p := g.parks.take(c.Park, c.Round)
	if p == nil {
		g.refuseState(w, req, k, StateExpired, hintIfAnswered) // its call ended unanswered, or, with no relay or one that was emptied, it is spent
		return
	}
	p.timer.Stop()
	links := func(res response) response { return g.prefixLinks(req, k, p.upstream, res) }
	out, failed := g.proceed(req.r.Context(), req.r, p, result, req.id, links)
	if out == nil { // never busy: the answer goes on the call's own in-flight slot (WithinCall)
		g.failRan(w, req, k, p.upstream, failed)
		return
	}
	g.failed(req, k, failed)
	writeJSON(w, http.StatusOK, out)
}

// proceed sends result, the client's answer, to p's upstream for its elicitation, and is the answer
// to the request id: the call's result or its next round's input request; nil when the upstream
// failed it or its next round could not be parked, for its caller to answer unavailable. failed is
// why the call failed, when it did, with an answer or without (route's reasons). ctx is the call's now: the resuming request's,
// or at the replica holding a call whose answer came through the store relay, the round's
// (relay.go); r is the request it is bound to, whose query and address the answer carries, and with
// which a request of the upstream's refused is recorded. links prefixes the result's resource links for the caller's request (links.go); nil
// leaves them for the replica the request reached, which has it.
func (g *Gateway) proceed(ctx context.Context, r *http.Request, p *parked, result, id json.RawMessage, links func(response) response) (out []byte, failed string) {
	x := p.x
	defer func() {
		if v := recover(); v != nil { // it goes on once the call is ended, which frees its session and in-flight slot
			p.end()
			panic(v)
		}
	}()
	x.client, x.r, x.unbind = ctx, r, context.AfterFunc(ctx, x.cancel) // the call is this request's now
	if err := x.answer(p.elicitID, result); err != nil {
		g.c.Log.WarnContext(ctx, "gateway upstream unavailable", "upstream", p.upstream, "error", err)
		x.stop()
		return nil, cmp.Or(x.failure(), FailedUnavailable) // its stdio process may have exited while it was parked
	}
	ev := x.next()
	if ev.ask != nil {
		if out, ok := g.hold(ctx, p, ev.ask, id); ok {
			return out, ""
		}
		return nil, FailedUnavailable
	}
	res, err := x.finish(ev)
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway upstream unavailable", "upstream", p.upstream, "error", err)
		return nil, cmp.Or(res.failed, FailedUnavailable) // as route: its stdio process may have exited
	}
	if links != nil {
		res = links(res)
	}
	return res.withID(id), res.failed
}

// withdraw ends the call c resumes, which the tool permissions refused: here, it is taken and
// cancelled at its upstream; at another replica, a refusal relayed there does the same, and spends
// the round.
func (g *Gateway) withdraw(ctx context.Context, c stateClaims) {
	if c.Replica != g.replica {
		if g.c.Relay != nil {
			g.relayRefusal(ctx, c) // relay.go
		}
		return
	}
	if p := g.parks.take(c.Park, c.Round); p != nil {
		p.end()
	}
}

// refuseState answers a requestState of byward's that resumes nothing: -32602 with the reason and a
// hint of what to do, over HTTP 200. Never -32020, which makes the SDKs restart the call and ask the
// user again, nor a 5xx or a 429 (§3 as amended, research Q1). StateRefused is told, for the audit.
func (g *Gateway) refuseState(w http.ResponseWriter, req request, k *Kind, reason, hint string) {
	if g.c.StateRefused != nil {
		g.c.StateRefused(req.r, k, reason)
	}
	writeJSON(w, http.StatusOK, stateError(req.id, reason, hint))
}

// stateError is the error a requestState with no result gets, for the request id, with its reason and
// what its client can do.
func stateError(id json.RawMessage, reason, hint string) []byte {
	return answer.ErrorWithData(id, mcpmessage.CodeInvalidParams, "Invalid or expired requestState",
		map[string]any{"reason": reason, "hint": hint})
}

// closeParks ends every parked call, at shutdown: each is cancelled at its upstream, the others too
// when one's end panics.
func (g *Gateway) closeParks() {
	for _, p := range g.parks.close() {
		_ = contain(g.c.Lifetime, g.c.Log, p.upstream, p.end)
	}
}
