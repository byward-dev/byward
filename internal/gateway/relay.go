package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// The store relay for parked calls (ADR-0036 §3 as amended, design D): an answer that reaches a
// replica other than the one holding its call is put in the store, addressed to that replica, which
// takes it, resumes the call, and puts back its outcome: the result, the next round's input
// request, or the upstream unavailable. Polling is the correctness path; the store's wakeups only
// make it sooner (research Q6).

// PickupWait is how long a relayed answer waits for the replica holding its call to take it. Past
// it, the answer is taken back, and the client is told to call again: that replica is gone.
const PickupWait = 5 * time.Second

// RelayPoll is how often a replica polls the store relay, for answers to the calls it holds and for
// the outcomes it waits for.
const RelayPoll = 250 * time.Millisecond

// relayTimeout bounds each read or write of the store relay. Each runs detached from the request
// (context.WithoutCancel): a take its request gave up on midway may have committed, and its row is
// then lost to everyone.
const relayTimeout = 5 * time.Second

// relayBatch is the most answers one poll takes; a full batch is followed at once by another.
const relayBatch = 16

// relayAnswer is what the relay carries to the replica holding a call: the client's answer, or that
// the tool permissions refused the resume, so the call is to be ended, and the gateway resource that
// put it, as the requestState names it. The holding gateway takes only its own resource's: every
// resource seals its rows with the same box (invariant 27).
type relayAnswer struct {
	Resource string          `json:"g"`
	Result   json.RawMessage `json:"r,omitempty"`
	Refused  bool            `json:"x,omitempty"`
}

// errOtherResource is a relayed answer another gateway resource put: it is not this resource's call
// to resume.
var errOtherResource = errors.New("a relayed answer of another gateway resource")

// relayed is the relay's pick-up and the goroutines resuming calls whose answers came through it:
// they run until ctx ends, with the gateway's lifetime or at Close (stop), and Close waits for them.
type relayed struct {
	wg   sync.WaitGroup
	ctx  context.Context
	stop context.CancelFunc
}

// relayCtx is a context for one read or write of the store relay: ctx's values, never its end, and
// relayTimeout.
func relayCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), relayTimeout)
}

// relayUntil is when the relay rows of the round c resumes expire: the round's expiry, and then the
// park time again, so a call answered late in its round may run on at the replica holding it, as a
// call resumed there itself does, and still get its outcome back (#1100). Only an answer given
// before the round's expiry is put.
func (g *Gateway) relayUntil(c stateClaims) time.Time { return c.expires().Add(g.c.ParkFor) }

// spend spends the round c resumes here, in the store relay when there is one, so an answer relayed
// at another replica cannot resume it too: ErrConsumed when it was spent already.
func (g *Gateway) spend(ctx context.Context, c stateClaims) error {
	if g.c.Relay == nil {
		return nil // one replica: the park table's take spends it
	}
	rctx, cancel := relayCtx(ctx)
	defer cancel()
	return g.c.Relay.SpendRound(rctx, c.round(), g.c.Now(), c.expires())
}

// seal seals v for the relay until exp, as the raw box: the store bounds what it holds by bytes, so
// it is not sent as base64.
func (g *Gateway) seal(plain []byte, exp time.Time) ([]byte, error) {
	s, err := g.c.Parks.Relay.Seal(plain, exp)
	if err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// open opens what seal sealed.
func (g *Gateway) open(raw []byte) ([]byte, error) {
	return g.c.Parks.Relay.Open(base64.RawURLEncoding.EncodeToString(raw))
}

// errUnpicked: the replica holding the call did not take its answer within PickupWait, and the answer
// was taken back, so it reached no upstream. errNoOutcome: that replica took the answer, and no
// outcome came before the rows expired or the request ended.
var (
	errUnpicked  = errors.New("the answer was not picked up")
	errNoOutcome = errors.New("no outcome came")
)

// relayAnswer puts the client's answer to the call c resumes, held at another replica, in the store
// relay, waits for that replica's outcome, and answers req with it. A round already spent or expired
// gets -32602 expired; so does one whose replica does not take the answer within PickupWait, one
// whose call was gone there (resumeRelayed's own refusal), and one whose outcome does not come
// before relayUntil (P5-10: that replica died after it took it). The first three reached no
// upstream, and StateRefused is told; an answer that replica took may have reached its upstream, so
// its routing stands (#1184). One whose answer the store did not take, or whose outcome does not
// open here or is no answer, is answered unavailable.
func (g *Gateway) relayAnswer(w http.ResponseWriter, req request, k *Kind, c stateClaims, rule string, result json.RawMessage) {
	ctx := req.r.Context()
	if g.c.Routed != nil { // refuseState drops the routing again
		g.c.Routed(req.r, k, c.Upstream, c.Original, rule)
	}
	err := g.putRelayed(ctx, c, relayAnswer{Result: result})
	switch {
	case errors.Is(err, store.ErrConsumed):
		g.refuseState(w, req, k, StateExpired)
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an answer not put", "upstream", c.Upstream, "error", err)
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	}
	out, err := g.awaitOutcome(ctx, c)
	switch {
	case errors.Is(err, errUnpicked):
		g.refuseState(w, req, k, StateExpired)
		return
	case errors.Is(err, errNoOutcome): // taken, so it may have reached its upstream: not a refused state
		writeJSON(w, http.StatusOK, stateRefusal(req.id, StateExpired))
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome that does not open", "upstream", c.Upstream, "error", err)
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	case bytes.Equal(out, stateRefusal(nil, StateExpired)): // resumeRelayed's, or an upstream's error that copies it byte for byte
		g.refuseState(w, req, k, StateExpired)
		return
	case bytes.Equal(out, unavailable(nil, k, c.Upstream)): // resumeRelayed's, or an upstream's answer that copies it byte for byte
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	}
	// The replica holding the call answered a request it never saw: the answer is this request's.
	// parseAnswer's rule, a result or an error (a second copy): the outcome's id is null, which
	// parseAnswer refuses.
	var res outcome
	if err := json.Unmarshal(out, &res); err != nil || (res.Result == nil) == (res.Error == nil) {
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome unreadable", "upstream", c.Upstream, "error", err)
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	}
	g.failed(req, k, res.Failed)
	writeJSON(w, http.StatusOK, g.prefixLinks(req, k, c.Upstream, response{Result: res.Result, Error: res.Error}).withID(req.id))
}

// putRelayed puts a, for the round c resumes, in the store relay, addressed to the replica holding
// the call: it spends the round. ErrConsumed, as the store's, for a round spent or expired: the
// rows outlive the round (relayUntil), but no answer is put after it.
func (g *Gateway) putRelayed(ctx context.Context, c stateClaims, a relayAnswer) error {
	now := g.c.Now()
	if !now.Before(c.expires()) {
		return store.ErrConsumed
	}
	until := g.relayUntil(c)
	a.Resource = g.c.Resource
	sealed, err := g.seal(answer.Encode(a), until)
	if err != nil {
		return err
	}
	rctx, cancel := relayCtx(ctx)
	defer cancel()
	return g.c.Relay.PutAnswer(rctx, store.RelayAnswer{RelayRound: c.round(), Owner: c.Replica, Waiter: g.replica, Sealed: sealed, Expires: until}, now)
}

// relayRefusal ends the call c resumes, held at another replica, whose resume the tool permissions
// refused: a refusal put in its place spends the round, and that replica cancels the call.
func (g *Gateway) relayRefusal(ctx context.Context, c stateClaims) {
	if err := g.putRelayed(ctx, c, relayAnswer{Refused: true}); err != nil && !errors.Is(err, store.ErrConsumed) {
		g.c.Log.WarnContext(ctx, "gateway relay: a refusal not put", "upstream", c.Upstream, "error", err)
	}
}

// awaitOutcome waits for the outcome of the round c resumes, its answer relayed, and is its body;
// errUnpicked, errNoOutcome (its rows expired, relayUntil, or ctx ended), or open's error for an
// outcome that does not open: its row was damaged, for the replica that sealed it used the key of the
// requestState this one opened.
func (g *Gateway) awaitOutcome(ctx context.Context, c stateClaims) ([]byte, error) {
	wctx, stop := context.WithCancel(ctx)
	defer stop()
	wake := g.c.Relay.Wakeups(wctx, g.replica)
	tick := time.NewTicker(g.c.RelayPoll)
	defer tick.Stop()
	pickupBy, picked := g.c.Now().Add(g.c.PickupWait), false
	for {
		rctx, cancel := relayCtx(ctx)
		raw, ok, err := g.c.Relay.TakeOutcome(rctx, c.round(), g.c.Now())
		cancel()
		if err != nil {
			g.c.Log.WarnContext(ctx, "gateway relay: an outcome not read", "upstream", c.Upstream, "error", err)
		}
		if ok {
			return g.open(raw)
		}
		now := g.c.Now()
		if !now.Before(g.relayUntil(c)) {
			return nil, errNoOutcome
		}
		if !picked && !now.Before(pickupBy) {
			rctx, cancel := relayCtx(ctx)
			back, err := g.c.Relay.TakeBack(rctx, c.round(), now)
			cancel()
			switch {
			case err != nil:
				g.c.Log.WarnContext(ctx, "gateway relay: an answer not taken back", "upstream", c.Upstream, "error", err)
			case back:
				g.c.Log.InfoContext(ctx, "gateway relay: the replica holding a parked call did not take its answer", "upstream", c.Upstream)
				return nil, errUnpicked
			default:
				picked = true // taken: its outcome comes, or its rows expire (P5-10)
			}
		}
		select {
		case <-ctx.Done():
			return nil, errNoOutcome
		case _, open := <-wake:
			if !open {
				wake = nil
			}
		case <-tick.C:
		}
	}
}

// pickUp takes the answers relayed to this replica's parked calls until the gateway's lifetime
// ends: at each wakeup, and every RelayPoll.
func (g *Gateway) pickUp() {
	ctx := g.relayed.ctx
	wake := g.c.Relay.Wakeups(ctx, g.replica)
	tick := time.NewTicker(g.c.RelayPoll)
	defer tick.Stop()
	var failing logging.Failing // as Follow's: a store down is logged once, not at every poll
	for {
		g.takeAnswers(ctx, &failing)
		select {
		case <-ctx.Done():
			return
		case _, open := <-wake:
			if !open {
				wake = nil
			}
		case <-tick.C:
		}
	}
}

// takeAnswers takes every answer relayed to this replica now, and resumes each call.
func (g *Gateway) takeAnswers(ctx context.Context, failing *logging.Failing) {
	for ctx.Err() == nil {
		rctx, cancel := relayCtx(ctx)
		as, err := g.c.Relay.TakeAnswers(rctx, g.replica, g.c.Now(), relayBatch)
		cancel()
		if err != nil {
			if ctx.Err() == nil && failing.First() {
				g.c.Log.WarnContext(ctx, "gateway relay: answers not taken", "error", err)
			}
			return
		}
		failing.Recovered()
		for _, a := range as {
			g.relayed.wg.Go(func() { g.resumeRelayed(a) })
		}
		if len(as) < relayBatch {
			return
		}
	}
}

// resumeRelayed resumes the call a relayed answer is for, and puts its outcome back. A call no
// longer parked here (ended past its park time, or at shutdown) gets the expired refusal at once,
// so its client need not wait for the round to expire; a refusal ends the call.
func (g *Gateway) resumeRelayed(a store.RelayAnswer) {
	ctx := g.relayed.ctx
	var ra relayAnswer
	plain, err := g.open(a.Sealed)
	if err == nil {
		err = json.Unmarshal(plain, &ra)
	}
	if err == nil && ra.Resource != g.c.Resource {
		err = errOtherResource
	}
	p := g.parks.take(a.Park, a.Round)
	switch {
	case p == nil:
		g.putOutcome(ctx, a, stateRefusal(nil, StateExpired))
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an answer that does not open", "upstream", p.upstream, "error", err)
		p.end()
		g.putOutcome(ctx, a, unavailable(nil, p.k, p.upstream))
		return
	case ra.Refused: // its client was answered as for a hidden name at its replica
		p.end()
		return
	}
	p.timer.Stop()
	cctx, cancel := context.WithDeadline(ctx, a.Expires)
	defer cancel()
	out, failed := g.proceed(cctx, p.x.r, p, ra.Result, nil, nil) // the waiting replica prefixes links
	switch {
	case out == nil:
		out = unavailable(nil, p.k, p.upstream) // which that replica reads as the call's failure (relayAnswer)
	case failed != "":
		out = withFailed(out, failed)
	}
	g.putOutcome(ctx, a, out)
}

// outcome is what the relay carries back: the call's JSON-RPC answer, and beside it why byward gave it
// in the upstream's place (response.failed), for the waiting replica's audit. The holding replica
// builds the message from the upstream's result or error alone (withID), so no upstream can set
// Failed; a replica of an earlier release passes it over.
type outcome struct {
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
	Failed string          `json:"byward_failed"`
}

// withFailed is out, a JSON-RPC answer of withID's, with why it failed, as outcome reads it.
func withFailed(out []byte, failed string) []byte {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(out, &m) // withID encoded it
	m["byward_failed"] = answer.Encode(failed)
	return answer.Encode(m)
}

// putOutcome puts body, the outcome of a's round, back for the replica waiting for it.
func (g *Gateway) putOutcome(ctx context.Context, a store.RelayAnswer, body []byte) {
	sealed, err := g.seal(body, a.Expires)
	if err == nil {
		rctx, cancel := relayCtx(ctx)
		err = g.c.Relay.PutOutcome(rctx, a.RelayRound, sealed, g.c.Now())
		cancel()
	}
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome not put", "error", err)
	}
}
