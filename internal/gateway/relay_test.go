package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// withRelay is a Config edit: calls park as withParks has it, their states and relay rows sealed by
// ring, so another replica with the same ring opens them, and answers cross replicas through relay,
// polled every few milliseconds.
func withRelay(t *testing.T, clock *fakeclock.Clock, ring *token.KeyRing, relay store.Relay) func(*Config) {
	t.Helper()
	state, err := token.NewBox(ring, token.PurposeRequestState, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := token.NewBox(ring, token.PurposeRelay, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) {
		c.Parks = Parks{Box: state, Relay: rows, PerCaller: 16}
		c.Relay, c.RelayPoll = relay, 5*time.Millisecond // PickupWait as New gives it
	}
}

// replicas are two replicas of one gateway resource over one upstream l and one store relay: the
// first parks the calls, the second gets their answers.
func replicas(t *testing.T, clock *fakeclock.Clock, l http.Handler, relay store.Relay, edit ...func(*Config)) (owner, other *Gateway) {
	t.Helper()
	owner, other, _ = replicasEvents(t, clock, l, relay, edit...)
	return owner, other
}

// replicasEvents is replicas and the events the second, waiting replica tells.
func replicasEvents(t *testing.T, clock *fakeclock.Clock, l http.Handler, relay store.Relay, edit ...func(*Config)) (owner, other *Gateway, ev *events) {
	t.Helper()
	l = forAUser(l)
	ring := legacyRing(t)
	both := append([]func(*Config){withRelay(t, clock, ring, relay)}, edit...)
	other, ev = legacyUpGatewayEvents(t, clock, l, both...)
	return legacyUpGateway(t, clock, l, both...), other, ev
}

// forAUser is next behind a handler that fails a request with no caller's identity, as internal/server's
// does when it asserts the identity to the upstream (withAssertion).
func forAUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := resource.IdentityFrom(r.Context()); !ok {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requestID is a request edit: its JSON-RPC id is id, not postID's 7.
func requestID(id string) func(*http.Request) {
	return rewritten(`"id":7,`, `"id":`+id+`,`)
}

// ticking moves clock on by a second every millisecond until the test ends, so a waiting replica's
// deadlines (PickupWait, the round's expiry) pass within the test's own time.
func ticking(t *testing.T, clock *fakeclock.Clock) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				clock.Advance(time.Second)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}

// quiet is a store relay whose wakeups never come: the replicas find answers and outcomes by
// polling alone, as behind a pooler that drops LISTEN (§3 as amended: polling is the correctness
// path).
type quiet struct{ store.Relay }

func (quiet) Wakeups(ctx context.Context, _ string) <-chan struct{} {
	ch := make(chan struct{})
	context.AfterFunc(ctx, func() { close(ch) })
	return ch
}

// sharedRelays are the store relays two replicas share, by how each learns of what the other put.
var sharedRelays = map[string]func() store.Relay{
	"with wakeups":     func() store.Relay { return memory.New() },
	"by polling alone": func() store.Relay { return quiet{memory.New()} },
}

// The store relay's cases of §17, on two replicas: an answer that reaches the replica not holding
// its call resumes the call there, over two rounds, with wakeups and by polling alone; a second
// answer to a round, at either replica, is refused and reaches no upstream. The waiting replica
// answers its own request: the outcome carries its JSON-RPC id, never the one the replica holding
// the call answered with.
func TestAnAnswerAtAnotherReplicaResumesTheCallWhereItIsHeld(t *testing.T) {
	for name, relay := range sharedRelays {
		t.Run(name, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2}
			var mu sync.Mutex
			var routed []string
			owner, other := replicas(t, clock, l, relay(), func(c *Config) {
				c.Permit = func(*http.Request, *Kind, string, string) (string, bool) { return "rule-1", true }
				c.Routed = func(r *http.Request, _ *Kind, u, name, rule string) {
					mu.Lock()
					defer mu.Unlock()
					routed = append(routed, u+"/"+name+" "+rule+" "+r.Header.Get("X-Test-At"))
				}
			})
			first := park(t, owner, "tid:oid")
			at := func(r *http.Request) { r.Header.Set("X-Test-At", "other") }
			out := served(other, "tid:oid", "tools/call", resumeParams(first, "1"), elicits(`{}`), requestID(`"waiter-1"`), at)
			if out["id"] != "waiter-1" {
				t.Errorf("the relayed round answered id %v, want the waiting replica's own request's, waiter-1", out["id"])
			}
			mu.Lock()
			if !slices.Contains(routed, "l/x rule-1 other") {
				t.Errorf("routed %v, want the relayed resume audited at its own replica with its upstream, name and rule", routed)
			}
			mu.Unlock()
			second := inputRequired(t, out)
			sent := len(l.SentFrom(0))
			for _, g := range []*Gateway{owner, other} {
				if reason := refusedState(served(g, "tid:oid", "tools/call", resumeParams(first, "9"), elicits(`{}`))); reason != StateExpired {
					t.Errorf("round 1 answered again: reason %q, want %s", reason, StateExpired)
				}
			}
			if n := len(l.SentFrom(sent)); n != 0 {
				t.Errorf("the second answers reached the upstream %d times, want never", n)
			}
			out = served(other, "tid:oid", "tools/call", resumeParams(second, "2"), elicits(`{}`), requestID(`12`))
			text := answerText(out)
			for _, w := range []string{`s1:x:`, `"content":{"n":1}`, `"content":{"n":2}`} {
				if !strings.Contains(text, w) {
					t.Errorf("the call answered %s, want it to hold %s", text, w)
				}
			}
			if out["id"] != float64(12) {
				t.Errorf("the relayed result answered id %v, want 12", out["id"])
			}
		})
	}
}

// A resource read answered at another replica gets its uri as its caller reads it: the waiting
// replica prefixes the links of the outcome, which the replica holding the call left alone (#1011).
func TestAResourceReadAnsweredAtAnotherReplicaGetsItsLinksPrefixedOnce(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	owner, other := replicas(t, clock, l, memory.New())
	read := Resources.call
	state := inputRequired(t, served(owner, "tid:oid", read, `"uri":"l+file:///x"`, elicits(`{}`)))
	out := served(other, "tid:oid", read, resumeOf(`"uri":"l+file:///x"`, state, "1"), elicits(`{}`))
	if uri := uris(t, out, []any{"contents", 0, "uri"})[0]; uri != "l+file:///x" {
		t.Errorf("the relayed read's uri %q, want it as the caller reads it, l+file:///x", uri)
	}
}

// When the replica holding the call does not take its answer within PickupWait, it is gone: the
// answer is taken back, so a take after that gives it the round with no answer, and the client is told to call again.
func TestAnAnswerTheReplicaHoldingItsCallNeverTakesIsTakenBack(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	relay := memory.New()
	lifetime, gone := context.WithCancel(context.Background())
	t.Cleanup(gone)
	ring := legacyRing(t)
	owner := legacyUpGateway(t, clock, l, withRelay(t, clock, ring, relay), func(c *Config) { c.Lifetime = lifetime })
	t.Cleanup(func() { _ = owner.Close(context.Background()) }) // its parked call's stream
	other, ev := legacyUpGatewayEvents(t, clock, l, withRelay(t, clock, ring, relay))
	state := park(t, owner, "tid:oid")
	parkedAt := clock.Now()
	gone() // the replica holding the call takes no more answers
	owner.relayed.wg.Wait()
	ticking(t, clock)
	sent := len(l.SentFrom(0))
	answeredAt := clock.Now()
	refusal := served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
	wantHint(t, "an answer nobody took", refusal, wantCallAgain)
	if waited := clock.Now().Sub(answeredAt); waited < PickupWait || !clock.Now().Before(parkedAt.Add(ParkTime)) {
		t.Errorf("refused %v after the answer, %v after the call parked; want taken back at PickupWait, %v, within the round", waited, clock.Now().Sub(parkedAt), PickupWait)
	}
	if got, err := relay.TakeAnswers(context.Background(), owner.replica, parkedAt.Add(time.Minute), 10); err != nil || len(got) != 1 || len(got[0].Sealed) != 0 {
		t.Errorf("the replica holding the call could still take %+v (%v), want the round alone, its answer taken back", got, err)
	}
	if n := len(l.SentFrom(sent)); n != 0 {
		t.Errorf("the upstream got %d requests, want none", n)
	}
	if told := ev.takeStateRefused(); !slices.Equal(told, []string{"tool expired"}) {
		t.Errorf("StateRefused was told %q, want [tool expired]: the answer reached no upstream (#1184)", told)
	}
}

// Close ends the relay's pick-up while the gateway's lifetime goes on, as a test or a caller closing
// one gateway of several does: it does not wait for the lifetime to end (#1049's replicas test).
func TestCloseEndsTheRelaysPickUpBeforeTheLifetimeEnds(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	owner, _ := replicas(t, clock, l, memory.New())
	park(t, owner, "tid:oid")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := owner.Close(ctx); err != nil {
		t.Errorf("Close with the lifetime still on: %v, want it to end the pick-up and return", err)
	}
}

// When the replica holding the call took the answer but no outcome comes, as when it died after it
// took it (P5-10), the waiting replica waits until the relay rows expire, a park time after the
// round, then tells the client that the call may have run (#1370). The answer reached its upstream, so
// the waiting replica keeps its routing and tells StateRefused (#1184) and Failed (#1252) nothing.
func TestAnAnswerTakenWhoseOutcomeNeverComesEndsAParkTimeAfterItsRound(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true} // the call never ends after its answer
	owner, other, ev := replicasEvents(t, clock, l, memory.New())
	state := park(t, owner, "tid:oid")
	parkedAt := clock.Now()
	out := answeredAt(other, context.Background(), state)
	waitFor(t, func() bool { return len(l.Answered()) == 1 }) // taken, before PickupWait can pass
	ticking(t, clock)
	refusal := answerOf(t, out)
	wantHint(t, "an answer with no outcome", refusal, wantMayHaveRun)
	if refusal["id"] != float64(7) {
		t.Errorf("answered the request id %v, want its own, 7", refusal["id"])
	}
	if waited := clock.Now().Sub(parkedAt); waited < 2*ParkTime-time.Second || waited > 2*ParkTime+time.Minute { // the round's expiry is in whole seconds
		t.Errorf("refused %v after the call parked, want when the rows expire, %v", waited, 2*ParkTime)
	}
	if answers := len(l.Answered()); answers != 1 {
		t.Errorf("the upstream got %d answers, want the one the replica holding the call took", answers)
	}
	if routed, refused := ev.recorded(&ev.routed), ev.takeStateRefused(); !slices.Equal(routed, []string{"l/x"}) || len(refused) != 0 {
		t.Errorf("the waiting replica told Routed %q and StateRefused %q, want [l/x] and nothing", routed, refused)
	}
	if failed := ev.recorded(&ev.failed); len(failed) != 0 { // the upstream may have run the call: nobody knows (ADR-0036 §15)
		t.Errorf("Failed was told %q, want nothing", failed)
	}
}

// When the waiting replica shuts down while the call its answer resumed still runs at the replica holding
// it, its client, still there, is not told to call the tool again: that could run it twice (#1370).
func TestAClientWhoseWaitingReplicaStopsIsNotToldToCallAgain(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true} // the call still runs
	owner, other := replicas(t, fakeclock.New(time.Now()), l, memory.New())
	state := park(t, owner, "tid:oid")
	ctx, shutDown := shutdown.WithCancel(context.Background())
	defer shutDown()
	var status int
	got := make(chan map[string]any, 1)
	go func() {
		code, out := post(other, "tools/call", resumeParams(state, "1"), time.Time{}, elicits(`{}`), func(r *http.Request) { *r = *r.WithContext(ctx) })
		status = code
		got <- out
	}()
	waitFor(t, func() bool { return len(l.Answered()) == 1 }) // taken, and at its upstream
	shutDown()
	out := within(t, func() map[string]any { return <-got })
	if reason, hint := refusedState(out), stateHint(out); status != http.StatusOK || reason != StateExpired || hint != wantMayHaveRun {
		t.Errorf("HTTP %d, reason %q, hint %q; want 200, %s and %q", status, reason, hint, StateExpired, wantMayHaveRun)
	}
}

// While the store fails to say whether an answer was taken back, the replica holding its call may have
// taken it: the client is told so once the rows expire, never to call the tool again (#1370).
func TestAnAnswerTheStoreCannotTakeBackMayHaveRun(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true} // the call never ends after its answer
	owner, other := replicas(t, clock, l, &steered{Relay: memory.New(), back: func(store.Relay, context.Context, store.RelayRound, string, time.Time) (bool, error) {
		return false, errors.New("store down")
	}})
	state := park(t, owner, "tid:oid")
	parkedAt := clock.Now()
	got := answeredAt(other, context.Background(), state)
	waitFor(t, func() bool { return len(l.Answered()) == 1 }) // taken, before PickupWait can pass
	ticking(t, clock)
	out := answerOf(t, got)
	wantHint(t, "an answer the store could not take back", out, wantMayHaveRun)
	if waited := clock.Now().Sub(parkedAt); waited < 2*ParkTime-time.Second { // the round's expiry is in whole seconds
		t.Errorf("answered %v after the call parked, want when the rows expire, %v: its result could still come", waited, 2*ParkTime)
	}
}

// A call answered late in its round at another replica runs on at the replica holding it past the
// round's expiry, as a call resumed there itself does, and its result still comes back (#1100): the
// relay rows outlive the round by a park time. An answer given after the round's expiry is refused
// there and reaches no upstream.
func TestALateAnswerAtAnotherReplicaGetsItsResultPastTheRoundsExpiry(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { clock.Advance(2 * time.Minute) }}
	owner, other := replicas(t, clock, l, memory.New())
	state := park(t, owner, "tid:oid")
	clock.Advance(ParkTime - time.Minute) // a minute of the round left; the tool works two more after its answer
	out := served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
	if text := answerText(out); !strings.Contains(text, `"content":{"n":1}`) {
		t.Errorf("the late answer got %s, want the call's result holding it", text)
	}

	late := park(t, owner, "tid:oid")
	clock.Advance(ParkTime)
	if reason := refusedState(served(other, "tid:oid", "tools/call", resumeParams(late, "2"), elicits(`{}`))); reason != StateExpired {
		t.Errorf("an answer past its round: reason %q, want %s", reason, StateExpired)
	}
	if answers := len(l.Answered()); answers != 1 {
		t.Errorf("the upstream got %d answers, want only the first call's", answers)
	}
}

// An answer relayed for a call no longer parked at its replica (ended past its park time, or at
// shutdown) gets the expired refusal from that replica at once: its client does not wait for the
// round to expire. The waiting replica tells StateRefused, as for a refusal of its own: the call
// reached no upstream, though it was routed before the answer was relayed (#1184).
func TestAnAnswerForACallNoLongerParkedIsRefusedAtOnce(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	owner, other, ev := replicasEvents(t, clock, l, memory.New())
	state := park(t, owner, "tid:oid")
	owner.closeParks() // as at shutdown: the call ends, and its replica still takes answers
	refusal := within(t, func() map[string]any {
		return served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
	})
	wantHint(t, "an answer for an ended call", refusal, wantIfAnswered)
	if left := owner.relayed.running(); len(left) != 0 { // Close would wait for it
		t.Errorf("the rounds %v still count as running, want none", left)
	}
	if routed, refused := ev.recorded(&ev.routed), ev.takeStateRefused(); !slices.Equal(routed, []string{"l/x"}) || !slices.Equal(refused, []string{"tool expired"}) {
		t.Errorf("the waiting replica told Routed %q and StateRefused %q, want [l/x] and [tool expired]", routed, refused)
	}
}

// A resume is decided by the tool permissions at the replica it reaches, before anything is spent
// or relayed (invariant 26): withdrawn there, its client is answered as for a hidden name, the round
// is spent, and the call is cancelled at the replica holding it, without its answer.
func TestAResumeWithdrawnAtAnotherReplicaEndsTheCallWhereItIsHeld(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	relay := memory.New()
	var refused []string
	owner, other := replicas(t, clock, l, relay, func(c *Config) {
		c.Permit = func(r *http.Request, _ *Kind, u, name string) (string, bool) {
			return "", r.Header.Get("X-Test-Withdrawn") == "" && u == "l" && name == "x"
		}
		c.Refused = func(_ *http.Request, _ *Kind, u, name string) { refused = append(refused, u+"/"+name) }
	})
	state := park(t, owner, "tid:oid")
	out := served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`), func(r *http.Request) { r.Header.Set("X-Test-Withdrawn", "1") })
	if hidden := served(other, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{}`), func(r *http.Request) { r.Header.Set("X-Test-Withdrawn", "1") }); !reflect.DeepEqual(out, hidden) {
		t.Errorf("the withdrawn resume got %v, want what a hidden name gets, %v", out, hidden)
	}
	if !slices.Equal(refused, []string{"l/x", "l/x"}) {
		t.Errorf("refused %v, want the resume's and the hidden call's", refused)
	}
	endedAtUpstream(t, l)
	if answers := len(l.Answered()); answers != 0 {
		t.Errorf("the upstream got %d answers, want none", answers)
	}
	if reason := refusedState(served(owner, "tid:oid", "tools/call", resumeParams(state, "2"), elicits(`{}`))); reason != StateExpired {
		t.Errorf("the withdrawn round resumed again at its own replica: reason %q, want %s", reason, StateExpired)
	}
}

// A relay row names the gateway resource that put it, and the gateway holding a call takes only its
// own resource's (invariant 27). Every resource seals its rows with the same box, so a row another
// resource put for this replica's park and round, or one naming no resource (as one put by a
// replica from before rows named their resource), is not taken as the call's answer: the call ends unavailable at its
// upstream, which is never sent the answer. Another replica of the same resource still resumes the
// next call through the relay.
func TestARelayedAnswerOfAnotherGatewayResourceIsNotTaken(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	ring, relay := legacyRing(t), memory.New()
	named := func(name string) func(*Config) { return func(c *Config) { c.Resource = name } }
	owner := legacyUpGateway(t, clock, l, withRelay(t, clock, ring, relay), named("g"))
	other := legacyUpGateway(t, clock, l, withRelay(t, clock, ring, relay), named("h"))
	twin := legacyUpGateway(t, clock, l, withRelay(t, clock, ring, relay), named("g"))
	unnamed := legacyUpGateway(t, clock, l, withRelay(t, clock, ring, relay))
	for _, put := range []*Gateway{other, unnamed} {
		before, _ := l.Cancelled()
		state := park(t, owner, "tid:oid")
		c := claimsOf(t, owner, state)
		if err := put.putRelayed(t.Context(), c, "w", relayAnswer{Result: json.RawMessage(`{"action":"accept","content":{"n":1}}`)}); err != nil {
			t.Fatal(err)
		}
		out, err := put.awaitOutcome(t.Context(), c, "w")
		if want := strings.TrimSuffix(string(unavailable(nil, Tools, "l")), "}") + `,"from":"unavailable"}`; err != nil || string(out) != want {
			t.Errorf("the row of resource %q answered %s (%v), want the call unavailable: %s", put.c.Resource, out, err, want)
		}
		waitFor(t, func() bool { // the upstream told this call is cancelled, as endedAtUpstream checks a first one
			cancels, done := l.Cancelled()
			return len(cancels) == len(before)+1 && done
		})
		if answers := len(l.Answered()); answers != 0 {
			t.Errorf("after the row of resource %q, the upstream got %d answers, want none", put.c.Resource, answers)
		}
	}
	next := park(t, owner, "tid:oid")
	if text := answerText(served(twin, "tid:oid", "tools/call", resumeParams(next, "1"), elicits(`{}`))); !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"n":1`) {
		t.Errorf("the next call, answered at another replica of g, answered %s; want its result", text)
	}
}

// A round its own replica resumed is spent in the store relay, not only in that replica's table: an
// answer to it at another replica is refused by the store, and nothing is relayed (invariant 27).
func TestARoundResumedWhereItIsHeldIsSpentForEveryReplica(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2}
	var mu sync.Mutex
	var errs []error // what each PutAnswer returned
	relay := &steered{Relay: memory.New(), put: func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
		err := r.PutAnswer(ctx, a, now)
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
		return err
	}}
	owner, other := replicas(t, clock, l, relay)
	state := park(t, owner, "tid:oid")
	inputRequired(t, served(owner, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`)))
	if reason := refusedState(served(other, "tid:oid", "tools/call", resumeParams(state, "2"), elicits(`{}`))); reason != StateExpired {
		t.Errorf("round 1 answered again at another replica: reason %q, want %s", reason, StateExpired)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(errs) != 1 || !errors.Is(errs[0], store.ErrConsumed) {
		t.Errorf("the other replica's answer was put with %v, want the store to refuse it as spent", errs)
	}
}

// A round answered at once at the replica holding its call and at another resumes the call once:
// the replica holding it spends the round in the store before it resumes, so one of the two is
// refused, whichever is first.
func TestARoundAnsweredAtBothReplicasAtOnceResumesTheCallOnce(t *testing.T) {
	for range 20 {
		clock := fakeclock.New(time.Now())
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		owner, other := replicas(t, clock, l, memory.New())
		state := park(t, owner, "tid:oid")
		var wg sync.WaitGroup
		outs := make([]map[string]any, 2)
		for i, g := range []*Gateway{owner, other} {
			wg.Go(func() { outs[i] = served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`)) })
		}
		wg.Wait()
		resumed := 0
		for _, out := range outs {
			if refusedState(out) != StateExpired {
				resumed++
			}
		}
		if answers := len(l.Answered()); resumed != 1 || answers != 1 {
			t.Fatalf("answered %v: %d resumed, the upstream got %d answers; want one of each", outs, resumed, answers)
		}
	}
}

// steered is a store relay whose steps a test orders: each func, when set, is called in place of the
// method, with the relay it wraps.
type steered struct {
	store.Relay
	take    func(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error)
	spend   func(store.Relay, context.Context, store.RelayRound, time.Time, time.Time) error
	back    func(store.Relay, context.Context, store.RelayRound, string, time.Time) (bool, error)
	put     func(store.Relay, context.Context, store.RelayAnswer, time.Time) error
	giveUp  func(store.Relay, context.Context, store.RelayRound, string, time.Time) (bool, bool, error)
	givenUp func(store.Relay, context.Context, string, []store.RelayRound, time.Time) ([]store.RelayRound, error)
	outcome func(store.Relay, context.Context, store.RelayRound, []byte, time.Time) error
	read    func(store.Relay, context.Context, store.RelayRound, string, time.Time) ([]byte, bool, error)
}

func (s *steered) TakeAnswers(ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
	if s.take != nil {
		return s.take(s.Relay, ctx, owner, now, limit)
	}
	return s.Relay.TakeAnswers(ctx, owner, now, limit)
}

func (s *steered) PutAnswer(ctx context.Context, a store.RelayAnswer, now time.Time) error {
	if s.put != nil {
		return s.put(s.Relay, ctx, a, now)
	}
	return s.Relay.PutAnswer(ctx, a, now)
}

func (s *steered) GiveUp(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (gaveUp, taken bool, err error) {
	if s.giveUp != nil {
		return s.giveUp(s.Relay, ctx, r, waiter, now)
	}
	return s.Relay.GiveUp(ctx, r, waiter, now)
}

func (s *steered) GivenUp(ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
	if s.givenUp != nil {
		return s.givenUp(s.Relay, ctx, owner, rounds, now)
	}
	return s.Relay.GivenUp(ctx, owner, rounds, now)
}

func (s *steered) PutOutcome(ctx context.Context, r store.RelayRound, sealed []byte, now time.Time) error {
	if s.outcome != nil {
		return s.outcome(s.Relay, ctx, r, sealed, now)
	}
	return s.Relay.PutOutcome(ctx, r, sealed, now)
}

func (s *steered) TakeOutcome(ctx context.Context, r store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
	if s.read != nil {
		return s.read(s.Relay, ctx, r, waiter, now)
	}
	return s.Relay.TakeOutcome(ctx, r, waiter, now)
}

func (s *steered) SpendRound(ctx context.Context, r store.RelayRound, now, expires time.Time) error {
	if s.spend != nil {
		return s.spend(s.Relay, ctx, r, now, expires)
	}
	return s.Relay.SpendRound(ctx, r, now, expires)
}

func (s *steered) TakeBack(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (bool, error) {
	if s.back != nil {
		return s.back(s.Relay, ctx, r, waiter, now)
	}
	return s.Relay.TakeBack(ctx, r, waiter, now)
}

// readAs is read with each outcome taken replaced by body's.
func readAs(body func() []byte) func(store.Relay, context.Context, store.RelayRound, string, time.Time) ([]byte, bool, error) {
	return func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
		out, ok, err := r.TakeOutcome(ctx, round, waiter, now)
		if ok {
			out = body()
		}
		return out, ok, err
	}
}

// A call answered at another replica than the one holding it, and then answered unavailable, is told
// to Failed at the replica its client reached, once and with its routing, as one resumed where it is
// held is (#1252): its upstream failed it there, the store took no answer, or its outcome is unreadable or
// does not open.
func TestACallAnsweredAtAnotherReplicaThatFailsIsReportedAsFailedThere(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(relay *steered, other func() *Gateway, c *Config)
	}{
		{"its upstream failed it", func(_ *steered, _ func() *Gateway, c *Config) { c.MaxCallBytes = 1000 }},
		{"its answer was not put", func(b *steered, _ func() *Gateway, _ *Config) {
			b.put = func(store.Relay, context.Context, store.RelayAnswer, time.Time) error {
				return errors.New("the store is down")
			}
		}},
		{"its outcome is unreadable", func(b *steered, other func() *Gateway, _ *Config) {
			b.read = readAs(func() []byte { sealed, _ := other().seal([]byte(`{}`), time.Now().Add(time.Hour)); return sealed })
		}},
		{"its outcome does not open", func(b *steered, _ func() *Gateway, _ *Config) { // sealed with another key, as a damaged row reads
			rows, err := token.NewBox(legacyRing(t), token.PurposeRelay, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			b.read = readAs(func() []byte {
				sealed, _ := (&Gateway{c: Config{Parks: Parks{Relay: rows}}}).seal([]byte(`{"jsonrpc":"2.0","id":null,"result":{}}`), time.Now().Add(time.Hour))
				return sealed
			})
		}},
	} {
		for _, pk := range parkKinds {
			t.Run(tc.name+"/"+pk.k.Noun, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				l := &fakelegacy.Upstream{Ask: "elicitation/create", CallPad: 2000}
				relay := &steered{Relay: memory.New()}
				var other *Gateway
				owner, other, ev := replicasEvents(t, clock, l, relay, func(c *Config) { tc.fault(relay, func() *Gateway { return other }, c) })
				state := inputRequired(t, served(owner, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
				out := served(other, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`))
				unavailableIn(t, pk, out, ev)
				if b, _ := json.Marshal(out); !strings.Contains(string(b), "the call may have run") {
					t.Errorf("answered %s, want that the call may have run", b)
				}
				if routed, refused := ev.recorded(&ev.routed), ev.takeStateRefused(); !slices.Equal(routed, []string{"l/" + pk.own}) || len(refused) != 0 {
					t.Errorf("told Routed %q and StateRefused %q, want [l/%s] and nothing", routed, refused, pk.own)
				}
			})
		}
	}
}

// A call answered at the replica holding it, whose round the store fails to spend, is unavailable, as
// one whose answer the store does not take at another replica is, not an expired requestState: told to
// Failed with its routing. The call stays parked, so the same answer resumes it once the store is back
// (#1261).
func TestACallWhoseRoundTheStoreFailsToSpendIsUnavailableAndStaysParked(t *testing.T) {
	for _, pk := range parkKinds {
		t.Run(pk.k.Noun, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create"}
			relay := &steered{Relay: memory.New()}
			g, ev := legacyUpGatewayEvents(t, clock, l, withRelay(t, clock, legacyRing(t), relay))
			state := inputRequired(t, served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
			relay.spend = func(store.Relay, context.Context, store.RelayRound, time.Time, time.Time) error {
				return errors.New("the store is down")
			}
			out := served(g, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`))
			unavailableIn(t, pk, out, ev)
			if b, _ := json.Marshal(out); !strings.Contains(string(b), "the call may have run") { // the same answer may wait in the store, relayed
				t.Errorf("answered %s, want that the call may have run", b)
			}
			if refused := ev.takeStateRefused(); len(refused) != 0 || len(l.Answered()) != 0 {
				t.Errorf("told StateRefused %q, and the upstream got %d answers; want neither", refused, len(l.Answered()))
			}
			if routed := ev.recorded(&ev.routed); !slices.Equal(routed, []string{"l/" + pk.own, "l/" + pk.own}) {
				t.Errorf("told Routed %q, want the call and its resume", routed)
			}
			relay.spend = nil
			if out := served(g, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`)); out["result"] == nil || len(l.Answered()) != 1 {
				t.Errorf("once the store is back, answered %v after %d answers; want the call's result after one", out, len(l.Answered()))
			}
		})
	}
}

// bywardAnswers is next behind see, which looks at each request and its body first and may answer it in
// next's place, mostly as byward does; next serves the others.
func bywardAnswers(next http.Handler, see func(w http.ResponseWriter, r *http.Request, body []byte) (answered bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !see(w, r, body) {
			next.ServeHTTP(w, r)
		}
	})
}

// A parked call whose stdio process exits is told to Failed as that, once (#1261): after the client's
// answer, when the client gets the answer byward gave in the process's place, or, if the stream ends
// without one, is told the upstream is unavailable; and while the call was parked, when the answer
// cannot be passed on and the client is told the same.
func TestAResumedCallWhoseProcessExitedIsToldToFailedAsExited(t *testing.T) {
	for _, tc := range []struct {
		name               string
		parked, unanswered bool
	}{{name: "after the answer"}, {name: "after the answer, its stream unanswered", unanswered: true}, {name: "while parked", parked: true}} {
		for _, pk := range parkKinds {
			t.Run(pk.k.Noun+"/"+tc.name, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				l := &fakelegacy.Upstream{Ask: "elicitation/create"}
				var call atomic.Value // the context of the call, which the bridge marks as its process exits
				exit := func() { answer.MarkProxyAnswer(call.Load().(context.Context), answer.FailedExited) }
				if !tc.parked {
					l.Working = func() {
						exit()
						if tc.unanswered {
							panic(http.ErrAbortHandler)
						}
					}
				}
				g, ev := legacyUpGatewayEvents(t, clock, bywardAnswers(l, func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
					if bytes.Contains(body, []byte(`"`+pk.k.call+`"`)) {
						call.Store(r.Context())
					}
					return false
				}), withParks(t, clock))
				state := inputRequired(t, served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
				if failed := ev.recorded(&ev.failed); len(failed) != 0 {
					t.Fatalf("Failed was told %q of a call that parked", failed)
				}
				if tc.parked {
					exit()
					l.Lock()
					l.FailAck = http.StatusNotFound // the session ended with its process
					l.Unlock()
				}
				out := served(g, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`))
				if b, _ := json.Marshal(out); strings.Contains(string(b), "temporarily unavailable") != (tc.parked || tc.unanswered) {
					t.Errorf("answered %s; want the upstream unavailable only when nothing answered the call", b)
				}
				if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{pk.k.Noun + " upstream_exited"}) {
					t.Errorf("Failed was told %q, want the %s once, upstream_exited", failed, pk.k.Noun)
				}
			})
		}
	}
}

// A round that expires between the opening of its requestState and its spending is an expired one, at
// the replica holding the call as at another (#1261).
func TestARoundThatExpiresAsItIsSpentIsRefusedAsExpiredAtEitherReplica(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		t.Run(fmt.Sprintf("relayed %t", relayed), func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			var step time.Duration // what the permission check takes
			owner, g := replicas(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create"}, memory.New(), func(c *Config) {
				c.Permit = func(*http.Request, *Kind, string, string) (string, bool) { clock.Advance(step); return "r", true }
			})
			if !relayed {
				g = owner
			}
			state := park(t, owner, "tid:oid")
			clock.Advance(g.c.ParkFor - 2*time.Second)
			step = 2 * time.Second
			wantHint(t, "a round that expired as it was spent", served(g, "tid:oid", Tools.call, resumeParams(state, "1"), elicits(`{}`)), wantIfAnswered)
		})
	}
}

// Only the call's own request says why the call failed: an acknowledgement sent on its way that byward
// answered for the upstream (here the answer to a request of the upstream's) fails no call its
// upstream then answers (#1261).
func TestARequestSentDuringACallThatBywardAnswersFailsNoCall(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "ping"}
	var marked atomic.Int32
	g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), bywardAnswers(l, func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
		if !bytes.Contains(body, []byte(`"method"`)) {
			marked.Add(1)
			answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		}
		return false
	}))
	if out := served(g, "tid:oid", Tools.call, `"name":"l_x"`); out["result"] == nil || marked.Load() < 1 {
		t.Fatalf("answered %v with %d requests marked; want the call's result, and the ping's answer marked", out, marked.Load())
	}
	if failed := ev.recorded(&ev.failed); len(failed) != 0 {
		t.Errorf("Failed was told %q, want nothing", failed)
	}
}

// An answer byward wrote itself is not the upstream's word on a session (#1321): a notifications/initialized it answered
// leaves the session unopened, so the next request opens another, and a DELETE it answered is logged as not done.
func TestAnAnswerBywardWroteNeitherOpensNorEndsASession(t *testing.T) {
	l := &fakelegacy.Upstream{}
	var refuse atomic.Bool
	refuse.Store(true)
	var logs bytes.Buffer
	clock := fakeclock.New(time.Now())
	g := legacyUpGateway(t, clock, bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if !refuse.Load() || r.Method != http.MethodDelete && !bytes.Contains(body, []byte(`"notifications/initialized"`)) {
			return false
		}
		answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed) // as the relay answers a non-POST the upstream refused
		} else {
			w.WriteHeader(http.StatusAccepted) // as it answers a notification
		}
		return true
	}), func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	if out := served(g, "tid:oid", Tools.call, `"name":"l_x"`); out["result"] != nil {
		t.Fatalf("answered %v in a session whose initialized notification never arrived", out)
	}
	if !strings.Contains(logs.String(), "gateway upstream session not ended") {
		t.Errorf("no warning that the session was not ended:\n%s", logs.String())
	}
	refuse.Store(false)
	clock.Advance(g.c.CacheFor) // the upstream was left out of the caller's list until then
	if out := served(g, "tid:oid", Tools.call, `"name":"l_x"`); out["result"] == nil {
		t.Errorf("answered %v once byward no longer answers for the upstream, want the call's result", out)
	}
	if l.Lock(); len(l.Inits) != 2 {
		t.Errorf("%d sessions opened, want a second", len(l.Inits))
	}
	l.Unlock()
}

// A store that spends a round and then fails to say so leaves the call unavailable, and its round
// spent: the same answer again is an expired requestState, and the upstream never gets it, so no call
// runs twice (#1261).
func TestACallWhoseRoundWasSpentBeforeTheStoreFailedIsNotResumedByARetry(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	relay := &steered{Relay: memory.New()}
	g, ev := legacyUpGatewayEvents(t, clock, l, withRelay(t, clock, legacyRing(t), relay))
	state := park(t, g, "tid:oid")
	relay.spend = func(r store.Relay, ctx context.Context, round store.RelayRound, now, expires time.Time) error {
		_ = r.SpendRound(ctx, round, now, expires)
		return errors.New("the connection broke after the commit")
	}
	resume := func() map[string]any {
		return served(g, "tid:oid", Tools.call, resumeParams(state, "1"), elicits(`{}`))
	}
	unavailableIn(t, parkKinds[0], resume(), ev)
	relay.spend = nil
	if reason := refusedState(resume()); reason != StateExpired {
		t.Errorf("the same answer again was refused as %q, want %s", reason, StateExpired)
	}
	if n := len(l.Answered()); n != 0 {
		t.Errorf("the upstream got %d answers, want none", n)
	}
}

// A call byward answers in its upstream's place is told to Failed with why, for each kind and in either era: with an
// answer, which the client gets, or with a status byward cannot turn into one (a call over the relay's
// copy) or nothing at all (0), when the client is told the upstream is unavailable (#1261).
func TestACallBywardAnswersForItsUpstreamIsToldToFailedWithWhy(t *testing.T) {
	const own = `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"byward's own"}}`
	for _, modern := range []bool{false, true} {
		for _, status := range []int{http.StatusOK, http.StatusBadGateway, 0} {
			for _, pk := range parkKinds {
				t.Run(fmt.Sprintf("2026-07-28 %t/%s/%d", modern, pk.k.Noun, status), func(t *testing.T) {
					var up http.Handler = &fakelegacy.Upstream{}
					if modern {
						up = &fakeUpstream{name: "l", tools: []string{"x"}, prompts: []string{"x"}, uris: []string{"file:///x"}, strictMeta: true}
					}
					g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), bywardAnswers(up, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
						var m struct {
							ID     json.RawMessage
							Method string
						}
						if _ = json.Unmarshal(body, &m); m.Method != pk.k.call {
							return false
						}
						answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
						if status == 0 {
							panic(http.ErrAbortHandler)
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						_, _ = fmt.Fprintf(w, own, m.ID)
						return true
					}))
					out := served(g, "tid:oid", pk.k.call, pk.call)
					if b, _ := json.Marshal(out); strings.Contains(string(b), "byward's own") != (status == http.StatusOK) || strings.Contains(string(b), "temporarily unavailable") != (status != http.StatusOK) {
						t.Errorf("answered %s; want byward's answer, or without one that the upstream is unavailable", b)
					}
					if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{pk.k.Noun + " upstream_refused"}) {
						t.Errorf("Failed was told %q, want the %s, upstream_refused", failed, pk.k.Noun)
					}
				})
			}
		}
	}
}

// A call whose era probe or session's initialize byward answers in its upstream's place is only
// unavailable: the reason is the call's own request's alone (#1261).
func TestACallWhoseEraProbeOrInitializeBywardAnswersIsOnlyUnavailable(t *testing.T) {
	for _, method := range []string{"server/discover", "initialize"} {
		t.Run(method, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			var refusing atomic.Bool
			var refused atomic.Int32
			g, ev := legacyUpGatewayEvents(t, clock, bywardAnswers(&fakelegacy.Upstream{}, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if !refusing.Load() || !bytes.Contains(body, []byte(`"`+method+`"`)) {
					return false
				}
				refused.Add(1)
				answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
				w.WriteHeader(http.StatusBadGateway)
				return true
			}), withParks(t, clock), func(c *Config) { c.EraFor = time.Second })
			served(g, "tid:oid", Tools.list, "")
			clock.Advance(2 * time.Second) // the list is still fresh, so the call itself asks the era
			refusing.Store(true)
			out := served(g, "tid:oid", Tools.call, `"name":"l_x"`, elicits(`{}`)) // another session than the list's
			if refused.Load() == 0 {
				t.Fatalf("the call sent no %s", method)
			}
			unavailableIn(t, parkKinds[0], out, ev)
		})
	}
}

// failingCall writes an upstream's result as end, the member an answer has in its place: toolBroke, or another.
type failingCall struct {
	http.ResponseWriter
	end string
}

const toolBroke = `"error":{"code":-32603,"message":"the tool broke"}`

func (f failingCall) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func (f failingCall) Flush() { _ = http.NewResponseController(f.ResponseWriter).Flush() }

func (f failingCall) Write(b []byte) (int, error) {
	_, err := f.ResponseWriter.Write(bytes.Replace(b, []byte(`"result":{`), []byte(f.end+`,"was":{`), 1))
	return len(b), err
}

// A parked call that ends in its upstream's error gives the client of the other replica that error,
// and is no failure of byward's (#1261).
func TestARelayedCallThatEndsInTheUpstreamsErrorGivesTheClientThatError(t *testing.T) {
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	owner, g, ev := replicasEvents(t, fakeclock.New(time.Now()), bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if !bytes.Contains(body, []byte(`"tools/call"`)) {
			return false
		}
		l.ServeHTTP(failingCall{w, toolBroke}, r)
		return true
	}), memory.New())
	out := served(g, "tid:oid", Tools.call, resumeParams(park(t, owner, "tid:oid"), "1"), elicits(`{}`))
	if e, _ := out["error"].(map[string]any); e["message"] != "the tool broke" {
		t.Errorf("answered %v, want the upstream's error", out)
	}
	if failed := ev.recorded(&ev.failed); len(failed) != 0 {
		t.Errorf("Failed was told %q of the upstream's own answer", failed)
	}
}

// An upstream that ends a parked call in the very words byward uses for a refusal of its own is relayed to
// the client of the other replica, as any answer of its is: the call ran, so neither StateRefused nor Failed
// is told, and its routing stands (#1307).
func TestAnUpstreamsAnswerInBywardsWordsIsStillTheUpstreams(t *testing.T) {
	for name, words := range map[string][]byte{
		"expired":                   stateError(nil, StateExpired, hintIfAnswered),
		"expired, as v0.10 said it": stateError(nil, StateExpired, hintCallAgain),
		"unavailable":               unavailable(nil, Tools, "l"),
		"unavailable, may have run": unavailableRan(nil, Tools, "l"),
	} {
		t.Run(name, func(t *testing.T) {
			var want map[string]json.RawMessage
			if err := json.Unmarshal(words, &want); err != nil {
				t.Fatal(err)
			}
			member := "result"
			if want["error"] != nil {
				member = "error"
			}
			l := &fakelegacy.Upstream{Ask: "elicitation/create"}
			owner, g, ev := replicasEvents(t, fakeclock.New(time.Now()), bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if !bytes.Contains(body, []byte(`"tools/call"`)) {
					return false
				}
				l.ServeHTTP(failingCall{w, `"` + member + `":` + string(want[member])}, r)
				return true
			}), memory.New())
			out := served(g, "tid:oid", Tools.call, resumeParams(park(t, owner, "tid:oid"), "1"), elicits(`{}`))
			var ends any
			_ = json.Unmarshal(want[member], &ends)
			if _, leaked := out["from"]; !reflect.DeepEqual(out[member], ends) || leaked {
				t.Errorf("answered %v, want the upstream's %s %v and no from", out, member, ends)
			}
			routed, refused, failed := ev.recorded(&ev.routed), ev.takeStateRefused(), ev.recorded(&ev.failed)
			if !slices.Equal(routed, []string{"l/x"}) || len(refused) != 0 || len(failed) != 0 {
				t.Errorf("told Routed %q, StateRefused %q and Failed %q; want [l/x] and nothing", routed, refused, failed)
			}
		})
	}
}

// The outcome a waiting replica reads, as it lies in the store: this version's, which says whose it is, and
// v0.10's, which doesn't, in a rolling upgrade (#1307). One from a version that says what this one doesn't
// know is a failure of a call that may have run, and the log says once that it could not be read.
func TestAWaitingReplicaReadsTheOutcomesOfEachVersion(t *testing.T) {
	const ( // refusal and lUnavail as the code of the tag v0.10.0 writes them, never from what production compares with
		result     = `{"id":null,"jsonrpc":"2.0","result":{"content":[{"text":"done","type":"text"}]}`
		refusal    = `{"error":{"code":-32602,"data":{"hint":"call the tool again without requestState","reason":"expired"},"message":"Invalid or expired requestState"},"id":null,"jsonrpc":"2.0"`
		lUnavail   = `{"id":null,"jsonrpc":"2.0","result":{"content":[{"text":"The upstream l is temporarily unavailable; try again later.","type":"text"}],"isError":true,"resultType":"complete"}`
		tryLater   = "try again later"
		mayHaveRun = "the call may have run"
	)
	for _, tc := range []struct {
		name, outcome, says string
		refused, failed     []string
		warnings            int // that the outcome is unreadable
	}{
		{"the upstream's", result + `,"from":"upstream"}`, "done", nil, nil, 0},
		{"expired", refusal + `,"from":"expired"}`, wantIfAnswered, []string{"tool expired"}, nil, 0},
		{"unavailable", lUnavail + `,"from":"unavailable"}`, tryLater, nil, []string{"tool upstream_unavailable"}, 0},
		{"unavailable, may have run", lUnavail + `,"from":"unavailable_ran"}`, mayHaveRun, nil, []string{"tool upstream_unavailable"}, 0},
		{"a later version's", result + `,"from":"elsewhere"}`, mayHaveRun, nil, []string{"tool upstream_unavailable"}, 1},
		{"the upstream's, of no answer", `{"id":null,"jsonrpc":"2.0","from":"upstream"}`, mayHaveRun, nil, []string{"tool upstream_unavailable"}, 1},
		{"v0.10: the upstream's", result + `}`, "done", nil, nil, 0},
		{"v0.10: expired", refusal + `}`, wantIfAnswered, []string{"tool expired"}, nil, 0},
		{"v0.10: unavailable, which it says of a call that ran too", lUnavail + `}`, mayHaveRun, nil, []string{"tool upstream_unavailable"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay, logs := &steered{Relay: memory.New()}, &logsink.Buffer{}
			owner, other, ev := replicasEvents(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create"}, relay, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(logs, nil)) })
			relay.read = readAs(func() []byte { sealed, _ := other.seal([]byte(tc.outcome), time.Now().Add(time.Hour)); return sealed })
			out := served(other, "tid:oid", "tools/call", resumeParams(park(t, owner, "tid:oid"), "1"), elicits(`{}`))
			if b, _ := json.Marshal(out); !strings.Contains(string(b), tc.says) || out["from"] != nil {
				t.Errorf("answered %s, want %q and no from", b, tc.says)
			}
			if refused, failed := ev.takeStateRefused(), ev.recorded(&ev.failed); !slices.Equal(refused, tc.refused) || !slices.Equal(failed, tc.failed) {
				t.Errorf("told StateRefused %q and Failed %q, want %q and %q", refused, failed, tc.refused, tc.failed)
			}
			if n := strings.Count(logs.String(), "an outcome unreadable"); n != tc.warnings {
				t.Errorf("warned %d times of an unreadable outcome, want %d: %s", n, tc.warnings, logs)
			}
		})
	}
}

// The largest result a call may have still fits the relay once byward has added its own members and from, and
// sealed it, with room for the longest key ID (#1307).
func TestTheLargestOutcomeFitsTheRelaysBound(t *testing.T) {
	const maxCallBytes, longestKeyID = 16 << 20, 64 // internal/server's gatewayMaxCallBytes; the box writes the key's ID before what it seals
	rows, err := token.NewBox(legacyRing(t), token.PurposeRelay, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{c: Config{Parks: Parks{Relay: rows}}}
	const start, end = `{"content":[{"type":"text","text":"`, `"}]}`
	result := start + strings.Repeat("p", maxCallBytes-len(start)-len(end)) + end
	body := response{Result: complete(Resources.call, json.RawMessage(result))}.withID(nil) // a resource's gets the most members
	sealed, err := g.seal(withFrom(body, fromUnavailableRan), time.Now().Add(time.Hour))    // the longest from
	if err != nil {
		t.Fatal(err)
	}
	if size := len(sealed) + longestKeyID; size > store.MaxRelayOutcome {
		t.Errorf("the outcome of a result of %d bytes takes up to %d, over the relay's bound of %d", maxCallBytes, size, store.MaxRelayOutcome)
	}
}

// What a replica puts back stays the JSON-RPC answer v0.10 reads: a result or an error, beside a member it
// doesn't know, so no result is lost while both versions run (#1307).
func TestAnOutcomeIsStillAnAnswerToAReplicaOfV010(t *testing.T) {
	for _, body := range [][]byte{stateError(nil, StateExpired, hintIfAnswered), unavailable(nil, Tools, "l"), response{Result: json.RawMessage(`{"content":[]}`)}.withID(nil)} {
		var was, got struct{ Result, Error json.RawMessage } // v0.10's relayAnswer reads these two
		if err := errors.Join(json.Unmarshal(body, &was), json.Unmarshal(withFrom(body, fromUpstream), &got)); err != nil {
			t.Fatal(err)
		}
		if (got.Result == nil) == (got.Error == nil) || !reflect.DeepEqual(got, was) {
			t.Errorf("v0.10 reads %s, want %s", withFrom(body, fromUpstream), body)
		}
	}
}
