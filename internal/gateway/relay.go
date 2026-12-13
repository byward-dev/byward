package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Relay is the store relay of ADR-0036 §3 (design D, #907 phase 5): it carries a parked call's
// answer from the replica the client sent it to, to the replica holding the call, and that
// replica's outcome back; and it carries a changed list to every replica (§10). Rows are opaque:
// the gateway seals them with its box before they reach the relay.
type Relay interface {
	// Put stores value under key until expires, for addressee (a replica, or "" for none), and wakes
	// addressee. It reports false, storing nothing, when key is there already: spent once.
	Put(ctx context.Context, key, addressee string, value []byte, expires time.Time) (bool, error)
	// Take deletes key and returns its value; false when it is not there or has expired.
	Take(ctx context.Context, key string) ([]byte, bool, error)
	// TakeFor deletes and returns every unexpired row for addressee whose key starts with prefix.
	TakeFor(ctx context.Context, addressee, prefix string) (map[string][]byte, error)
	// Wait is a channel that is closed when a row for addressee may have arrived, or nil when the
	// relay cannot tell: then only polling finds it.
	Wait(addressee string) <-chan struct{}
	// Publish appends an event every replica reads; Events returns those after the one numbered
	// after, and the last number. after < 0 skips to the newest: nothing is returned.
	Publish(ctx context.Context, event []byte) error
	Events(ctx context.Context, after int64) ([][]byte, int64, error)
}

// Wakers wake a replica's waiters on a relay: each Wait is a channel closed by the next Wake of its
// addressee, or by WakeAll.
type Wakers struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

// Wait is the channel the next Wake of addressee closes.
func (w *Wakers) Wait(addressee string) <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = map[string]chan struct{}{}
	}
	c := w.ch[addressee]
	if c == nil {
		c = make(chan struct{})
		w.ch[addressee] = c
	}
	return c
}

// Wake wakes addressee's waiters.
func (w *Wakers) Wake(addressee string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c := w.ch[addressee]; c != nil {
		close(c)
		delete(w.ch, addressee)
	}
}

// WakeAll wakes every waiter: after a lost notification channel, so each polls at once.
func (w *Wakers) WakeAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, c := range w.ch {
		close(c)
		delete(w.ch, k)
	}
}

// statePrefix marks a requestState of the gateway's own: a parked call's, sealed. A requestState
// without it is a 2026-07-28 upstream's, which passes through (§3).
const statePrefix = "byw_rs_"

// parkState is a parked call's requestState, sealed: whose call it is, of which tool, which round,
// and the replica holding it.
type parkState struct {
	Caller string `json:"k"`
	Tool   string `json:"t"`
	Park   string `json:"p"`
	Owner  string `json:"o"`
}

// relayAnswer is an answer row: the client's answers, and the replica waiting for the outcome.
type relayAnswer struct {
	Answers json.RawMessage `json:"a"`
	ReplyTo string          `json:"r"`
}

// relayOutcome is an outcome row: the JSON-RPC result or error the waiting replica answers with.
type relayOutcome struct {
	Result json.RawMessage `json:"r,omitempty"`
	Error  json.RawMessage `json:"e,omitempty"`
}

// listEvent is a changed list, for every replica: the upstream, the caller's hash and the replica
// that heard it, which has told its own sessions already.
type listEvent struct {
	Upstream string `json:"u"`
	Caller   string `json:"k"`
	Origin   string `json:"o"`
}

// Reasons a requestState is refused, in the error's data (phase-5 research Q1: -32602 over HTTP 200,
// never -32020 nor 5xx, with a hint to call again).
const (
	reasonInvalidState = "invalid_request_state"
	reasonAnswered     = "already_answered"
)

func stateError(reason string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"code": codeInvalidParams, "message": "Invalid or expired requestState",
		"data": map[string]string{"reason": reason, "hint": "Call the tool again without requestState."}})
	return b
}

// callerHash keys a caller in the relay's events without storing who they are.
func callerHash(caller string) string {
	h := sha256.Sum256([]byte(caller))
	return hex.EncodeToString(h[:16])
}

// parkEnds is when a park starting now ends, to the box's whole second, up.
func (g *Gateway) parkEnds() time.Time {
	return time.Now().Add(g.c.ParkFor).Truncate(time.Second).Add(time.Second)
}

// sealState seals a parked call's requestState until the park ends.
func (g *Gateway) sealState(st parkState) (string, error) {
	s, err := g.c.Box.SealJSON(st, g.parkEnds())
	if err != nil {
		return "", err
	}
	return statePrefix + s, nil
}

// resumeState answers a client's answer to a parked call: at the replica holding it, directly;
// elsewhere through the relay. A requestState that does not open, or is another caller's or
// another tool's, is refused.
func (g *Gateway) resumeState(w http.ResponseWriter, req request, id json.RawMessage, name, state string, answers json.RawMessage) {
	var st parkState
	if g.c.Box == nil || g.c.Box.OpenJSON(strings.TrimPrefix(state, statePrefix), &st) != nil || st.Caller != req.caller || st.Tool != name {
		writeJSON(w, http.StatusOK, message{JSONRPC: "2.0", ID: id, Error: stateError(reasonInvalidState)})
		return
	}
	if st.Owner == g.replica { // the answer landed at the replica holding the call: no store
		writeJSON(w, http.StatusOK, g.answerParked(st.Park, answers).with(id))
		return
	}
	if g.c.Relay == nil {
		writeJSON(w, http.StatusOK, message{JSONRPC: "2.0", ID: id, Error: stateError(reasonInvalidState)})
		return
	}
	writeJSON(w, http.StatusOK, g.relayAnswer(req, st, answers).with(id))
}

// with is the outcome as the response to request id.
func (o relayOutcome) with(id json.RawMessage) message {
	return message{JSONRPC: "2.0", ID: id, Result: o.Result, Error: o.Error}
}

// answerParked resumes the parked call park, held here, with answers: its outcome, or a refusal when
// it is answered already or no longer held.
func (g *Gateway) answerParked(park string, answers json.RawMessage) relayOutcome {
	g.mu.Lock()
	pc := g.parked[park]
	answered := pc != nil && pc.answered
	if pc != nil {
		pc.answered = true
	}
	g.mu.Unlock()
	switch {
	case pc == nil:
		return relayOutcome{Error: stateError(reasonInvalidState)}
	case answered:
		return relayOutcome{Error: stateError(reasonAnswered)}
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(answers, &m)
	out, err := pc.p.resume(m[pc.key], pc.asked)
	return g.outcome(pc.req, pc.name, pc.p.c.name, out, err)
}

// relayAnswer sends the client's answer to the replica holding the call and waits for its outcome
// (design D). The answer is spent first, so a second one is refused. When the owner has not picked
// the answer up within PickupWait, the answer is taken back: the owner is gone, and the client is
// told to call again.
func (g *Gateway) relayAnswer(req request, st parkState, answers json.RawMessage) relayOutcome {
	ctx := req.r.Context()
	expires := g.parkEnds()
	unavailable := relayOutcome{Error: stateError(reasonInvalidState)}
	ok, err := g.c.Relay.Put(ctx, "spent/"+st.Park, "", nil, expires)
	if err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay unavailable", "error", err)
		return unavailable
	}
	if !ok {
		return relayOutcome{Error: stateError(reasonAnswered)}
	}
	row, err := g.c.Box.SealJSON(relayAnswer{Answers: answers, ReplyTo: g.replica}, expires)
	if err != nil {
		return unavailable
	}
	if _, err := g.c.Relay.Put(ctx, "answer/"+st.Park, st.Owner, []byte(row), expires); err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay unavailable", "error", err)
		return unavailable
	}
	pickup := time.Now().Add(g.c.PickupWait)
	picked := false
	for {
		wake := g.c.Relay.Wait(g.replica)
		if v, ok, err := g.c.Relay.Take(ctx, "result/"+st.Park); err == nil && ok {
			var o relayOutcome
			if g.c.Box.OpenJSON(string(v), &o) != nil {
				return unavailable
			}
			return o
		}
		if !picked && time.Now().After(pickup) {
			if _, back, err := g.c.Relay.Take(ctx, "answer/"+st.Park); err == nil && back {
				g.c.Log.WarnContext(ctx, "gateway parked call's replica did not pick its answer up")
				return unavailable // the owner is gone: call again
			}
			picked = true
		}
		if time.Now().After(expires) {
			return unavailable
		}
		select {
		case <-ctx.Done():
			return unavailable
		case <-wake:
		case <-time.After(g.c.PollEvery):
		}
	}
}

// serveRelay is the replica's relay loop: it picks up answers to the calls parked here, while any
// is, and reads the changed lists other replicas heard. Polling every PollEvery finds every row; a
// wake only finds it sooner.
func (g *Gateway) serveRelay(ctx context.Context) {
	_, last, err := g.c.Relay.Events(ctx, -1)
	for err != nil && ctx.Err() == nil {
		time.Sleep(g.c.PollEvery)
		_, last, err = g.c.Relay.Events(ctx, -1)
	}
	for ctx.Err() == nil {
		wake := g.c.Relay.Wait(g.replica)
		if g.holdsParked() {
			rows, err := g.c.Relay.TakeFor(ctx, g.replica, "answer/")
			if err == nil {
				for key, v := range rows {
					go g.pickUp(ctx, strings.TrimPrefix(key, "answer/"), v)
				}
			}
		}
		if events, n, err := g.c.Relay.Events(ctx, last); err == nil {
			last = n
			for _, b := range events {
				var e listEvent
				if json.Unmarshal(b, &e) == nil && e.Origin != g.replica {
					g.changedHere(e.Upstream, e.Caller)
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-time.After(g.c.PollEvery):
		}
	}
}

// pickUp resumes the call parked here with a relayed answer and writes its outcome back for the
// replica waiting on it.
func (g *Gateway) pickUp(ctx context.Context, park string, row []byte) {
	var a relayAnswer
	if g.c.Box.OpenJSON(string(row), &a) != nil {
		return
	}
	o := g.answerParked(park, a.Answers)
	b, err := g.c.Box.SealJSON(o, g.parkEnds())
	if err != nil {
		return
	}
	if _, err := g.c.Relay.Put(ctx, "result/"+park, a.ReplyTo, []byte(b), g.parkEnds()); err != nil {
		g.c.Log.WarnContext(ctx, "gateway relay unavailable", "error", err)
	}
}

func (g *Gateway) holdsParked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.parked) > 0
}
