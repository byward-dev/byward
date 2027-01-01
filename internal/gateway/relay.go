package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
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
// it, the answer is taken back, and the client is told to call again: that replica is gone, or ends the call
// once it goes on (resumeRelayed).
const PickupWait = 5 * time.Second

// RelayPoll is how often a replica polls the store relay, for answers to the calls it holds, for the
// outcomes it waits for, and for the rounds given up of the calls it resumed.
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

// Whose answer a relayed outcome is, its member "from": the upstream's own, or byward's at the replica
// holding the call, and then which. byward alone writes it (withFrom), so an upstream's answer with
// byward's own words in it stays the upstream's (#1307).
const (
	fromUpstream       = "upstream"
	fromExpired        = "expired"         // the call was no longer parked there
	fromUnavailable    = "unavailable"     // its answer did not open there, and reached no upstream
	fromUnavailableRan = "unavailable_ran" // the call failed after its answer
)

// withFrom is body, a JSON-RPC answer byward encoded, with the member from. It stays an answer for a replica
// that does not know the member: v0.10 relays it as it is, its result not lost in a rolling upgrade.
func withFrom(body []byte, from string) []byte {
	return slices.Concat(body[:len(body)-1], []byte(`,"from":"`+from+`"}`))
}

// readOutcome is whose answer out is, the outcome of a call of kind k at upstream, and the answer when it is
// the upstream's. An error for one that is no answer, or whose from this version does not know.
func readOutcome(out []byte, k *Kind, upstream string) (from string, res response, err error) {
	var o struct {
		response
		From string `json:"from"`
	}
	if err := json.Unmarshal(out, &o); err != nil {
		return "", response{}, err
	}
	// Only for a rolling upgrade from v0.10, whose replicas told their own by the text. v0.12 removes this:
	// no v0.10 replica is then supported beside the current version.
	if o.From == "" {
		switch {
		case bytes.Equal(out, stateError(nil, StateExpired, hintCallAgain)):
			o.From = fromExpired
		case bytes.Equal(out, unavailable(nil, k, upstream)): // said of a call that ran, too
			o.From = fromUnavailableRan
		default:
			o.From = fromUpstream
		}
	}
	switch o.From {
	case fromExpired, fromUnavailable, fromUnavailableRan:
		return o.From, response{}, nil
	case fromUpstream:
		// parseAnswer's rule, a result or an error (a second copy): the outcome's id is null, which
		// parseAnswer refuses.
		if (o.Result == nil) == (o.Error == nil) {
			return "", response{}, errNoAnswer
		}
		return fromUpstream, o.response, nil
	}
	return "", response{}, fmt.Errorf("an outcome from %q", o.From)
}

// errOtherResource is a relayed answer another gateway resource put: it is not this resource's call
// to resume.
var errOtherResource = errors.New("a relayed answer of another gateway resource")

// relayed is the relay's pick-up and the goroutines resuming calls whose answers came through it:
// they run until ctx ends, with the gateway's lifetime or at Close (stop), and Close waits for them.
// calls are the calls resumed so and running now, by the round each was resumed for; shut is parkTable's.
type relayed struct {
	wg    sync.WaitGroup
	ctx   context.Context
	stop  context.CancelFunc
	mu    sync.Mutex
	calls map[store.RelayRound]relayedCall
	shut  bool // Close began: no call is resumed any more
}

// relayedCall is a call resumed for a relayed answer: cancel ends it, and done is closed once it has
// ended, its cancellation on its way to the upstream when it was cancelled.
type relayedCall struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// begin holds the call resumed for r, which cancel ends, until ended is called; false once Close began, and
// while a call resumed for r runs, as when a store that was emptied took the round twice.
func (d *relayed) begin(r store.RelayRound, cancel context.CancelFunc) (ended func(), ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, runs := d.calls[r]; d.shut || runs {
		return nil, false
	}
	done := make(chan struct{})
	if d.calls == nil {
		d.calls = map[store.RelayRound]relayedCall{}
	}
	d.calls[r] = relayedCall{cancel: cancel, done: done}
	return sync.OnceFunc(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		delete(d.calls, r)
		close(done)
	}), true
}

// running are the rounds of the calls that run now.
func (d *relayed) running() []store.RelayRound {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Collect(maps.Keys(d.calls))
}

// cancel ends the call resumed for r, if it still runs.
func (d *relayed) cancel(r store.RelayRound) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.calls[r]; ok {
		c.cancel()
	}
}

// close cancels every call, begins no other, and waits, within ctx, until each has ended.
func (d *relayed) close(ctx context.Context) {
	d.mu.Lock()
	d.shut = true
	calls := slices.Collect(maps.Values(d.calls))
	d.mu.Unlock()
	for _, c := range calls {
		c.cancel()
	}
	for _, c := range calls {
		select {
		case <-c.done:
		case <-ctx.Done():
			return
		}
	}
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
// at another replica cannot resume it too: ErrConsumed when it was spent already, errRoundExpired when
// it expired.
func (g *Gateway) spend(ctx context.Context, c stateClaims) error {
	if g.c.Relay == nil {
		return nil // one replica: the park table's take spends it
	}
	now := g.c.Now()
	if !now.Before(c.expires()) { // as putRelayed: it expired since its state was opened
		return errRoundExpired
	}
	rctx, cancel := relayCtx(ctx)
	defer cancel()
	return g.c.Relay.SpendRound(rctx, c.round(), now, c.expires())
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
// was taken back, or the request ended before that replica took it, so it reached no upstream.
// errNoOutcome: that replica took the answer, or may have, and no outcome came before the rows expired
// or the request ended. errRoundExpired: the round expired before its answer was given. errMaybePut:
// the store failed to put an answer, and may hold it all the same.
var (
	errUnpicked     = errors.New("the answer was not picked up")
	errNoOutcome    = errors.New("no outcome came")
	errRoundExpired = errors.New("the round expired")
	errMaybePut     = errors.New("the store may hold the answer")
)

// relayAnswer puts the client's answer to the call c resumes, held at another replica, in the store
// relay, waits for that replica's outcome, and answers req with it. A round already spent or expired
// gets -32602 expired; so does one whose replica does not take the answer within PickupWait or before the
// request ends, one whose call was gone there (resumeRelayed's own refusal), and one taken whose outcome
// does not come before relayUntil (P5-10: that replica died after it took it) or before the request
// ends, as at a shutdown. All but the last put no answer to an upstream, and StateRefused is told, but
// for a request that ended: that is no failure (ADR-0036 §15). The last may have reached its upstream, so
// its routing stands (#1184) and its hint is not to call again at once (#1370). One whose answer the
// store failed to put and has no outcome for, whose call failed, or whose outcome does not open here or
// is no answer, is answered unavailable, as one that may have run unless its answer is known to have
// reached no upstream.
func (g *Gateway) relayAnswer(w http.ResponseWriter, req request, k *Kind, c stateClaims, rule string, result json.RawMessage) {
	ctx := req.r.Context()
	if g.c.Routed != nil { // refuseState drops the routing again
		g.c.Routed(req.r, k, c.Upstream, c.Original, rule)
	}
	wait, waiter := g.awaitOutcome, randomID()
	err := g.putRelayed(ctx, c, waiter, relayAnswer{Result: result})
	maybePut := errors.Is(err, errMaybePut)
	switch {
	case errors.Is(err, store.ErrConsumed):
		g.refuseState(w, req, k, StateExpired, hintMayRun)
		return
	case errors.Is(err, errRoundExpired):
		g.refuseState(w, req, k, StateExpired, hintIfAnswered)
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an answer not put", "upstream", c.Upstream, "error", err)
		if !maybePut {
			g.fail(w, req, k, c.Upstream, FailedUnavailable)
			return
		}
		wait = g.abandon // it is not waited for, as it may never come
	}
	out, err := wait(ctx, c, waiter)
	switch {
	case maybePut && errors.Is(err, errUnpicked):
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	case maybePut && errors.Is(err, errNoOutcome):
		g.failRan(w, req, k, c.Upstream, FailedUnavailable)
		return
	case errors.Is(err, errUnpicked) && ctx.Err() != nil: // no failure
		writeJSON(w, http.StatusOK, stateError(req.id, StateExpired, hintCallAgain))
		return
	case errors.Is(err, errUnpicked):
		g.refuseState(w, req, k, StateExpired, hintCallAgain)
		return
	case errors.Is(err, errNoOutcome): // it may have reached its upstream: not a refused state
		writeJSON(w, http.StatusOK, stateError(req.id, StateExpired, hintMayRun))
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome that does not open", "upstream", c.Upstream, "error", err)
		g.failRan(w, req, k, c.Upstream, FailedUnavailable)
		return
	}
	from, res, err := readOutcome(out, k, c.Upstream)
	switch {
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome unreadable", "upstream", c.Upstream, "error", err)
		g.failRan(w, req, k, c.Upstream, FailedUnavailable)
		return
	case from == fromExpired:
		g.refuseState(w, req, k, StateExpired, hintIfAnswered)
		return
	case from == fromUnavailable:
		g.fail(w, req, k, c.Upstream, FailedUnavailable)
		return
	case from == fromUnavailableRan:
		g.failRan(w, req, k, c.Upstream, FailedUnavailable)
		return
	}
	// The replica holding the call answered a request it never saw: the answer is this request's.
	writeJSON(w, http.StatusOK, g.prefixLinks(req, k, c.Upstream, res).withID(req.id))
}

// putRelayed puts a, for the round c resumes, in the store relay for waiter, addressed to the replica
// holding the call: it spends the round. ErrConsumed, the store's, for a round spent; errRoundExpired for one
// expired: the rows outlive the round (relayUntil), but no answer is put after it. errMaybePut when the
// store failed and may have put it.
func (g *Gateway) putRelayed(ctx context.Context, c stateClaims, waiter string, a relayAnswer) error {
	now := g.c.Now()
	if !now.Before(c.expires()) {
		return errRoundExpired
	}
	until := g.relayUntil(c)
	a.Resource = g.c.Resource
	sealed, err := g.seal(answer.Encode(a), until)
	if err != nil {
		return err
	}
	rctx, cancel := relayCtx(ctx)
	defer cancel()
	err = g.c.Relay.PutAnswer(rctx, store.RelayAnswer{RelayRound: c.round(), Owner: c.Replica, Waiter: waiter, Sealed: sealed, Expires: until}, now)
	if err != nil && !errors.Is(err, store.ErrConsumed) && !errors.Is(err, store.ErrInvalid) {
		return fmt.Errorf("%w: %w", errMaybePut, err)
	}
	return err
}

// relayRefusal ends the call c resumes, held at another replica, whose resume the tool permissions
// refused: a refusal put in its place spends the round, and that replica cancels the call.
func (g *Gateway) relayRefusal(ctx context.Context, c stateClaims) {
	if err := g.putRelayed(ctx, c, randomID(), relayAnswer{Refused: true}); err != nil && !errors.Is(err, store.ErrConsumed) && !errors.Is(err, errRoundExpired) {
		g.c.Log.WarnContext(ctx, "gateway relay: a refusal not put", "upstream", c.Upstream, "error", err)
	}
}

// awaitOutcome waits for the outcome of the round c resumes, its answer relayed for waiter, and is its body;
// errUnpicked, errNoOutcome (its rows expired, relayUntil, or ctx ended), or open's error for an
// outcome that does not open: its row was damaged, for the replica that sealed it used the key of the
// requestState this one opened. When ctx ends, as its client leaves or this replica shuts down, the round
// is given up, unless its outcome is there already, which is then returned.
func (g *Gateway) awaitOutcome(ctx context.Context, c stateClaims, waiter string) ([]byte, error) {
	wctx, stop := context.WithCancel(ctx)
	defer stop()
	wake := g.c.Relay.Wakeups(wctx, waiter)
	tick := time.NewTicker(g.c.RelayPoll)
	defer tick.Stop()
	pickupBy, picked := g.c.Now().Add(g.c.PickupWait), false
	unsure := false // a take-back failed, and may have been done
	for {
		rctx, cancel := relayCtx(ctx)
		raw, ok, err := g.c.Relay.TakeOutcome(rctx, c.round(), waiter, g.c.Now())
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
		if ctx.Err() == nil && !picked && !now.Before(pickupBy) {
			rctx, cancel := relayCtx(ctx)
			back, err := g.c.Relay.TakeBack(rctx, c.round(), waiter, now)
			if err == nil && !back && unsure { // its replica took it, or took it empty after the one that failed: only this request withdraws it
				var up []store.RelayRound
				up, err = g.c.Relay.GivenUp(rctx, c.Replica, []store.RelayRound{c.round()}, now)
				back = len(up) != 0
			}
			cancel()
			switch {
			case err != nil:
				unsure = true
				g.c.Log.WarnContext(ctx, "gateway relay: an answer not taken back", "upstream", c.Upstream, "error", err)
			case back:
				g.c.Log.InfoContext(ctx, "gateway relay: the replica holding a parked call did not take its answer", "upstream", c.Upstream)
				return nil, errUnpicked
			default:
				picked = true // taken: its outcome comes, or its rows expire (P5-10)
			}
		}
		if ctx.Err() != nil { // the select picks at random, and the tick is due too after a slow store call
			return g.abandon(ctx, c, waiter)
		}
		select {
		case <-ctx.Done():
			return g.abandon(ctx, c, waiter)
		case _, open := <-wake:
			if !open {
				wake = nil
			}
		case <-tick.C:
		}
	}
}

// abandon gives up the round c resumes, its answer relayed for waiter: that request no longer waits for
// its outcome, and no other can have it, so the
// replica holding the call cancels it (endGivenUp, or resumeRelayed when it takes it empty). errUnpicked when that replica had not taken the
// answer, which then reaches no upstream; the outcome when it is there already, as awaitOutcome gives it;
// else errNoOutcome.
func (g *Gateway) abandon(ctx context.Context, c stateClaims, waiter string) ([]byte, error) {
	uctx, stop := relayCtx(ctx)
	defer stop()
	switch gaveUp, taken, err := g.c.Relay.GiveUp(uctx, c.round(), waiter, g.c.Now()); {
	case err != nil: // the call runs until its rows expire
		g.c.Log.WarnContext(ctx, "gateway relay: a round not given up", "upstream", c.Upstream, "error", err)
	case gaveUp && taken:
		return nil, errNoOutcome
	case gaveUp:
		return nil, errUnpicked
	}
	rctx, cancel := relayCtx(ctx)
	defer cancel()
	raw, ok, err := g.c.Relay.TakeOutcome(rctx, c.round(), waiter, g.c.Now())
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome not read", "upstream", c.Upstream, "error", err)
	}
	if !ok {
		return nil, errNoOutcome
	}
	return g.open(raw)
}

// pickUp takes the answers relayed to this replica's parked calls, and ends the calls whose rounds were
// given up, until the gateway's lifetime ends: at each wakeup, and every RelayPoll.
func (g *Gateway) pickUp() {
	ctx, cancel := context.WithCancel(g.relayed.ctx)
	defer cancel() // after a panic too: the pick-up that follows asks for wakeups of its own
	wake := g.c.Relay.Wakeups(ctx, g.replica)
	tick := time.NewTicker(g.c.RelayPoll)
	defer tick.Stop()
	var failing, failingUp logging.Failing // as Follow's: a store down is logged once, not at every poll
	for {
		g.takeAnswers(ctx, &failing)
		g.endGivenUp(ctx, &failingUp)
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
			g.relayed.wg.Go(func() { _ = contain(ctx, g.c.Log, "", func() { g.resumeRelayed(a) }) })
		}
		if len(as) < relayBatch {
			return
		}
	}
}

// endGivenUp cancels each call running here for a relayed answer whose round was given up. The store is
// asked only while such a call runs. A give-up is a state of its round's row until that expires, so one
// before its call began here is found at the next poll.
func (g *Gateway) endGivenUp(ctx context.Context, failing *logging.Failing) {
	for rounds := range slices.Chunk(g.relayed.running(), store.MaxGivenUp) {
		rctx, cancel := relayCtx(ctx)
		up, err := g.c.Relay.GivenUp(rctx, g.replica, rounds, g.c.Now())
		cancel()
		if err != nil {
			if ctx.Err() == nil && failing.First() {
				g.c.Log.WarnContext(ctx, "gateway relay: rounds given up not read", "error", err)
			}
			return
		}
		for _, r := range up {
			g.relayed.cancel(r)
		}
	}
	failing.Recovered()
}

// resumeRelayed resumes the call a relayed answer is for, and puts its outcome back. A call no
// longer parked here (ended past its park time, or at shutdown) gets the expired refusal at once,
// so its client need not wait for the round to expire; a refusal ends the call. A next round nobody can
// answer, as its outcome was not taken (its round given up or expired), is ended.
func (g *Gateway) resumeRelayed(a store.RelayAnswer) {
	ctx := g.relayed.ctx
	cctx, cancel := context.WithDeadline(ctx, a.Expires)
	defer cancel()
	ended, ok := g.relayed.begin(a.RelayRound, cancel) // before the call is taken: Close ends one parked or begun
	if !ok {
		g.putOutcome(ctx, a, fromExpired, stateError(nil, StateExpired, hintIfAnswered))
		return
	}
	defer ended()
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
		ended()
		g.putOutcome(ctx, a, fromExpired, stateError(nil, StateExpired, hintIfAnswered)) // it ended unanswered, or a store that was emptied took the round twice
		return
	case len(a.Sealed) == 0: // given up or taken back before this replica took it: nobody can answer the call any more
		p.end()
		return
	case err != nil:
		g.c.Log.WarnContext(ctx, "gateway relay: an answer that does not open", "upstream", p.upstream, "error", err)
		p.end()
		ended()
		g.putOutcome(ctx, a, fromUnavailable, unavailable(nil, p.k, p.upstream))
		return
	case ra.Refused: // its client was answered as for a hidden name at its replica
		p.end()
		return
	}
	p.timer.Stop()
	// The waiting replica prefixes links. No other reason than unavailable goes back: past its park, only
	// a stdio upstream's call has one, and only a store shared by replicas relays, which serves no stdio
	// upstream (ADR-0007 §4).
	var out []byte
	_ = contain(ctx, g.c.Log, p.upstream, func() { out, _ = g.proceed(cctx, p.x.r, p, ra.Result, nil, nil) }) // proceed ends p when it panics
	// Before each outcome is put: Close need not wait for the store.
	ended()
	from := fromUpstream
	if out == nil {
		from, out = fromUnavailableRan, unavailableRan(nil, p.k, p.upstream)
	}
	if !g.putOutcome(ctx, a, from, out) {
		if p := g.parks.take(a.Park, a.Round+1); p != nil {
			p.end()
		}
	}
}

// putOutcome puts body, the outcome of a's round and from's answer, back for the replica waiting for it; false when the
// store refused it, so that none can get it: the round was given up or expired, or the table was emptied.
func (g *Gateway) putOutcome(ctx context.Context, a store.RelayAnswer, from string, body []byte) bool {
	sealed, err := g.seal(withFrom(body, from), a.Expires)
	if err == nil {
		rctx, cancel := relayCtx(ctx)
		err = g.c.Relay.PutOutcome(rctx, a.RelayRound, sealed, g.c.Now())
		cancel()
	}
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay: an outcome not put", "error", err)
	}
	return true
}
