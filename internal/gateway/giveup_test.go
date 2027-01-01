package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
)

// notTaken is take for a replica that takes no answer.
func notTaken(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error) {
	return nil, nil
}

// takenOnce is take for a replica that takes no answer until ready.
func takenOnce(ready func() bool) func(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error) {
	return func(r store.Relay, ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
		if !ready() {
			return nil, nil
		}
		return r.TakeAnswers(ctx, owner, now, limit)
	}
}

// answeredAt sends the answer to state's round at g, under ctx, and is where its client's answer comes.
func answeredAt(g *Gateway, ctx context.Context, state string) <-chan map[string]any {
	out := make(chan map[string]any, 1)
	go func() {
		out <- served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`), func(r *http.Request) { *r = *r.WithContext(ctx) })
	}()
	return out
}

// answerOf is the answer that comes on out; it fails the test when none does in 10 s.
func answerOf(t *testing.T, out <-chan map[string]any) map[string]any {
	t.Helper()
	return within(t, func() map[string]any { return <-out })
}

// wantCancelled checks that l was told once that its one call is cancelled, and that the call ended: as
// endedAtUpstream, but now, since in a synctest bubble that one's wait would let 5 s pass.
func wantCancelled(t *testing.T, l *fakelegacy.Upstream) {
	t.Helper()
	synctest.Wait()
	if cancels, done := l.Cancelled(); !slices.Equal(cancels, []string{"3"}) || !done {
		t.Errorf("cancelled %v, ended %t; want request 3 once, ended", cancels, done)
	}
}

// A call resumed through another replica is cancelled at its upstream when that replica's client leaves
// or that replica shuts down, within one poll of the store, with its wakeups or without, and its session
// is free. A client still there is told that the call may have run, and so is one that sends the same
// requestState again, at either replica; the upstream gets one answer (#1370).
func TestACallWhoseRelayingReplicaLosesItsRequestIsCancelledWhereItIsHeld(t *testing.T) {
	for name, relay := range sharedRelays {
		for _, ending := range lifecycle.ContextEndings {
			t.Run(name+"/"+ending.Ending.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
					g, at := replicas(t, fakeclock.New(time.Now()), l, relay(), realTime)
					defer closeSoon(g, at)
					state := park(t, g, "tid:oid")
					ctx, end := ending.Start(context.Background())
					defer end()
					out := answeredAt(at, ctx, state)
					time.Sleep(3 * time.Second)
					if cancels, _ := l.Cancelled(); len(l.Answered()) != 1 || len(cancels) != 0 {
						t.Fatalf("answered %v, cancelled %v; want the call at its upstream", l.Answered(), cancels)
					}
					end()
					time.Sleep(time.Second) // one poll (realTime)
					wantCancelled(t, l)
					noneInUse(t, g)
					wantHint(t, "the client of the request that ended", answerOf(t, out), wantMayHaveRun)
					for name, again := range map[string]*Gateway{"the replica relaying it": at, "the replica holding it": g} {
						wantHint(t, "the same requestState again at "+name, answerOf(t, answeredAt(again, context.Background(), state)), wantMayHaveRun)
					}
					if got := l.Answered(); len(got) != 1 {
						t.Errorf("the upstream got the answers %v, want one", got)
					}
				})
			})
		}
	}
}

// When the request that relayed an answer ends before the replica holding the call took the answer, the
// answer is withdrawn: it reaches no upstream and the client is told to call again. StateRefused is not told:
// a request that ended is no failure. The same requestState sent again is spent, so the replica holding the
// call ends it once it finds the give-up: nobody could answer it, and it would hold a slot and one of its
// caller's parked calls until its park time.
func TestAnAnswerGivenUpBeforeItIsTakenReachesNoUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var takes atomic.Bool
		relay := &steered{Relay: memory.New(), take: takenOnce(takes.Load)}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 1}
		g, at, ev := replicasEvents(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, state)
		time.Sleep(time.Second)
		end()
		wantHint(t, "an answer nobody took", answerOf(t, out), wantCallAgain)
		if refused := ev.takeStateRefused(); len(refused) != 0 {
			t.Errorf("StateRefused was told %q, want nothing", refused)
		}
		wantHint(t, "the same requestState again", answerOf(t, answeredAt(at, context.Background(), state)), wantMayHaveRun)
		takes.Store(true)
		time.Sleep(2 * time.Second)
		if got := l.Answered(); len(got) != 0 {
			t.Errorf("the upstream got the answers %v, want none", got)
		}
		wantCancelled(t, l)
		noneInUse(t, g)
	})
}

// An outcome that is in the store when the request that waits for it ends is its answer: the client is
// never told that the call may have run while its result is there.
func TestAnOutcomePutBeforeItsRoundIsGivenUpIsStillTheAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gave atomic.Bool
		relay := &steered{Relay: memory.New()}
		relay.giveUp = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) (bool, bool, error) {
			gave.Store(true)
			return r.GiveUp(ctx, round, waiter, now)
		}
		relay.read = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
			if !gave.Load() { // as when it comes between the last poll and the give-up
				return nil, false, nil
			}
			return r.TakeOutcome(ctx, round, waiter, now)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(time.Second)
		end()
		if text := answerText(answerOf(t, out)); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("answered %s, want the call's result", text)
		}
	})
}

// A give-up of an earlier round, found late, ends no later round of the same call.
func TestALateGiveUpEndsNoLaterRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var late atomic.Int32
		relay := &steered{Relay: memory.New()}
		relay.givenUp = func(_ store.Relay, _ context.Context, _ string, rounds []store.RelayRound, _ time.Time) ([]store.RelayRound, error) {
			if rounds[0].Round != 2 {
				return nil, nil
			}
			late.Add(1)
			return []store.RelayRound{{Park: rounds[0].Park, Round: 1}}, nil
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2, Stall: true}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		second := inputRequired(t, answerOf(t, answeredAt(at, context.Background(), park(t, g, "tid:oid"))))
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, second)
		time.Sleep(3 * time.Second)
		if cancels, done := l.Cancelled(); len(cancels) != 0 || done {
			t.Errorf("cancelled %v, ended %t while round 2 runs; want it left alone", cancels, done)
		}
		end()
		answerOf(t, out)
		if late.Load() == 0 {
			t.Error("round 1's give-up was never found while round 2 ran")
		}
	})
}

// A requestState sent again while the first request still waits, and whose answer the store fails to
// put, ends nothing of the first's, at the same replica or at another: the first gets the call's result (#1370).
func TestARequestSentAgainThatTheStoreFailsLeavesTheFirstsCallRunning(t *testing.T) {
	for _, name := range []string{"at the same replica", "at another relaying replica", "at the replica holding the call"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				down := errors.New("the store is down")
				var puts atomic.Int32
				relay := &steered{Relay: memory.New()}
				relay.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
					if puts.Add(1) > 1 {
						return down
					}
					return r.PutAnswer(ctx, a, now)
				}
				relay.spend = func(store.Relay, context.Context, store.RelayRound, time.Time, time.Time) error { return down }
				l := &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { time.Sleep(4 * time.Second) }}
				clock, ring := fakeclock.New(time.Now()), legacyRing(t)
				replica := func() *Gateway {
					return legacyUpGateway(t, clock, forAUser(l), withRelay(t, clock, ring, relay), realTime)
				}
				g, at, third := replica(), replica(), replica()
				defer closeSoon(g, at, third)
				again := map[string]*Gateway{"at the same replica": at, "at another relaying replica": third, "at the replica holding the call": g}[name]
				state := park(t, g, "tid:oid")
				first := answeredAt(at, context.Background(), state)
				time.Sleep(2 * time.Second)
				if text := answerText(answerOf(t, answeredAt(again, context.Background(), state))); !strings.Contains(text, "the call may have run") {
					t.Errorf("the request sent again was answered %s, want that the call may have run", text)
				}
				if text := answerText(answerOf(t, first)); !strings.Contains(text, `"content":{"n":1}`) {
					t.Errorf("the first request was answered %s, want the call's result", text)
				}
				if cancels, _ := l.Cancelled(); len(cancels) != 0 {
					t.Errorf("cancelled %v, want nothing", cancels)
				}
			})
		})
	}
}

// A requestState sent again whose put fails once the call has its outcome, and before the first request
// took it, leaves that outcome to the first.
func TestARequestSentAgainThatTheStoreFailsLeavesTheFirstItsResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var first atomic.Value // the first request's waiter
		var answered atomic.Bool
		relay := &steered{Relay: memory.New()}
		relay.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
			if !first.CompareAndSwap(nil, a.Waiter) {
				return errors.New("the store is down")
			}
			return r.PutAnswer(ctx, a, now)
		}
		relay.read = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
			if waiter == first.Load() && !answered.Load() {
				return nil, false, nil
			}
			return r.TakeOutcome(ctx, round, waiter, now)
		}
		g, at := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create"}, relay, realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		out := answeredAt(at, context.Background(), state)
		time.Sleep(2 * time.Second) // the outcome is put
		noneInUse(t, g)
		if text := answerText(answerOf(t, answeredAt(at, context.Background(), state))); !strings.Contains(text, "the call may have run") {
			t.Errorf("the request sent again was answered %s, want that the call may have run", text)
		}
		answered.Store(true)
		if text := answerText(answerOf(t, out)); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("the first request was answered %s, want the call's result", text)
		}
	})
}

// An answer to a round whose call still runs, as after a crash emptied the store and the client answered
// again, takes no place of that call's: it still counts as running, so Close and a give-up find it.
func TestASecondAnswerToARunningRoundLeavesItsCallTracked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var again atomic.Pointer[store.RelayAnswer]
		var twice atomic.Bool
		relay := &steered{Relay: memory.New()}
		relay.take = func(r store.Relay, ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
			if a := again.Swap(nil); a != nil {
				twice.Store(true)
				return []store.RelayAnswer{*a}, nil
			}
			as, err := r.TakeAnswers(ctx, owner, now, limit)
			if len(as) == 1 {
				again.Store(&as[0])
			}
			return as, err
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		out := answeredAt(at, context.Background(), park(t, g, "tid:oid"))
		time.Sleep(3 * time.Second)
		if n := len(g.relayed.running()); !twice.Load() || n != 1 || len(l.Answered()) != 1 {
			t.Errorf("answered twice %t, %d calls tracked, %d answers at the upstream; want the one call tracked", twice.Load(), n, len(l.Answered()))
		}
		closeSoon(g)
		wantCancelled(t, l)
		answerOf(t, out)
	})
}

// A request that ends while the store is slow to answer gives its round up as soon as that answer is in: it
// reads and takes back nothing more first, so a shutdown is not held up. An answer nobody took is given up
// too, though its take-back was due, so its client is told to call again. 10 rounds, as a select that finds
// both the end and the next poll due picks one at random.
func TestARequestThatEndsWhileTheStoreIsSlowGivesItsRoundUpNext(t *testing.T) {
	for name, tc := range map[string]struct {
		take     func(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error)
		hint     string
		answered int
	}{
		"an answer taken":       {nil, wantMayHaveRun, 1},
		"an answer nobody took": {notTaken, wantCallAgain, 0},
	} {
		t.Run(name, func(t *testing.T) {
			for range 10 {
				synctest.Test(t, func(t *testing.T) {
					ctx, end := context.WithCancel(context.Background())
					defer end()
					var late atomic.Int32
					slow := func() error {
						if ctx.Err() != nil {
							late.Add(1)
						}
						time.Sleep(relayTimeout) // no shorter than PickupWait: the take-back is due after it
						return errors.New("the store is silent")
					}
					relay := &steered{Relay: memory.New(), take: tc.take}
					relay.read = func(store.Relay, context.Context, store.RelayRound, string, time.Time) ([]byte, bool, error) {
						return nil, false, slow()
					}
					relay.back = func(store.Relay, context.Context, store.RelayRound, string, time.Time) (bool, error) {
						return false, slow()
					}
					l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
					g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
					defer closeSoon(g, at)
					out := answeredAt(at, ctx, park(t, g, "tid:oid"))
					time.Sleep(relayTimeout / 2)
					end()
					wantHint(t, "a request that ended", answerOf(t, out), tc.hint)
					if n := late.Load(); n != 0 {
						t.Errorf("%d reads and take-backs began after the request ended, want none before the give-up", n)
					}
					time.Sleep(time.Second)
					if got := l.Answered(); len(got) != tc.answered {
						t.Errorf("the upstream got the answers %v, want %d", got, tc.answered)
					}
					if tc.answered != 0 {
						wantCancelled(t, l)
					}
				})
			}
		})
	}
}

// A replica holding a call that doesn't respond for longer than PickupWait, and then goes on, ends the call whose
// answer was taken back meanwhile: its upstream gets one cancellation and no answer, and the call's places are free.
// The client was told to call again when the answer was taken back (#1414). One that answers the same requestState
// again before, as or after that, at either replica, is refused without waiting: its round is spent, and the call may have run.
func TestACallWhoseAnswerWasTakenBackIsCancelledOnceItsReplicaGoesOn(t *testing.T) {
	for name, shared := range sharedRelays {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var goesOn atomic.Bool
				relay := &steered{Relay: shared(), take: takenOnce(goesOn.Load)}
				l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
				g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
				defer closeSoon(g, at)
				state := park(t, g, "tid:oid")
				out := answeredAt(at, context.Background(), state)
				again := func(when string) {
					t.Helper()
					for where, replica := range map[string]*Gateway{"the replica holding the call": g, "the other": at} {
						began := time.Now()
						wantHint(t, "answered again "+when+", at "+where, answerOf(t, answeredAt(replica, context.Background(), state)), wantMayHaveRun)
						if took := time.Since(began); took != 0 {
							t.Errorf("answered again %s, at %s: refused after %v, want at once", when, where, took)
						}
					}
				}
				time.Sleep(PickupWait - time.Millisecond)
				again("before the take-back")
				time.Sleep(time.Millisecond)
				again("as it is due")
				wantHint(t, "an answer nobody took", answerOf(t, out), wantCallAgain)
				again("after it")
				if cancels, done := l.Cancelled(); len(cancels) != 0 || done {
					t.Fatalf("cancelled %v, ended %t while its replica did not respond; want the call open", cancels, done)
				}
				goesOn.Store(true)
				again("as its replica goes on")
				time.Sleep(time.Second) // one poll (realTime)
				wantCancelled(t, l)
				again("once the call is cancelled")
				noneInUse(t, g)
				if got := l.Answered(); len(got) != 0 {
					t.Errorf("the upstream got the answers %v, want none", got)
				}
			})
		})
	}
}

// An answer taken in time is left alone: a call that runs for longer than PickupWait after it still gives its client
// the result, though a take-back was tried meanwhile (#1414).
func TestACallWhoseAnswerWasTakenInTimeGivesItsResultHoweverLongItRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var backs atomic.Int32
		relay := &steered{Relay: memory.New()}
		relay.back = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) (bool, error) {
			backs.Add(1)
			return r.TakeBack(ctx, round, waiter, now)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { time.Sleep(PickupWait + 2*time.Second) }}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		out := answeredAt(at, context.Background(), park(t, g, "tid:oid"))
		if text := answerText(answerOf(t, out)); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("answered %s, want the call's result", text)
		}
		if n := backs.Load(); n != 1 {
			t.Errorf("%d take-backs tried, want 1", n)
		}
		if cancels, _ := l.Cancelled(); len(cancels) != 0 {
			t.Errorf("cancelled %v, want none", cancels)
		}
	})
}

// An answer taken back by a store that then failed to say so is found taken back at the next poll, whether the
// replica holding the call has taken the round since or not, or a poll later when the store fails once more: its client is told to call again then, not once the rows expire.
func TestAnAnswerTakenBackByAStoreThatFailedToSaySoIsFoundAtTheNextPoll(t *testing.T) {
	for name, c := range map[string]struct{ comesBack, failsAgain bool }{
		"its replica stays away":                                {false, false},
		"its replica takes the round first":                     {true, false},
		"its replica takes the round first, the store fails on": {true, true},
	} {
		t.Run(name, func(t *testing.T) { takenBackUnsaid(t, c.comesBack, c.failsAgain) })
	}
}

func takenBackUnsaid(t *testing.T, comesBack, failsAgain bool) {
	synctest.Test(t, func(t *testing.T) {
		var backs, failed atomic.Int32
		relay := &steered{Relay: memory.New(), take: takenOnce(func() bool { return comesBack && backs.Load() != 0 })}
		relay.back = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) (bool, error) {
			back, err := r.TakeBack(ctx, round, waiter, now)
			if backs.Add(1) == 1 {
				return false, errors.New("the connection broke after the commit")
			}
			return back, err
		}
		relay.givenUp = func(r store.Relay, ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
			if failsAgain && backs.Load() == 2 { // the request's own, after its 2nd take-back, not the other replica's
				failed.Add(1)
				return nil, errors.New("the store is down")
			}
			return r.GivenUp(ctx, owner, rounds, now)
		}
		g, at := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create"}, relay, realTime)
		defer closeSoon(g, at)
		out := answeredAt(at, context.Background(), park(t, g, "tid:oid"))
		wantHint(t, "an answer taken back", answerOf(t, out), wantCallAgain) // within answerOf's 10 s: PickupWait and two polls
		if n := failed.Load(); n == 0 == failsAgain {
			t.Errorf("the store failed %d times more, want that only when it fails again: %t", n, failsAgain)
		}
	})
}

// A take-back that failed without being done, of an answer the holding replica had taken, ends nothing:
// the call may run, so its client is never told to call again.
func TestATakeBackThatFailedOfATakenAnswerNeverSaysToCallAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var backs atomic.Int32
		relay := &steered{Relay: memory.New()}
		relay.back = func(r store.Relay, ctx context.Context, round store.RelayRound, waiter string, now time.Time) (bool, error) {
			if backs.Add(1) == 1 {
				return false, errors.New("the store is down")
			}
			return r.TakeBack(ctx, round, waiter, now)
		}
		var failed atomic.Int32
		relay.givenUp = func(r store.Relay, ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
			if backs.Load() == 2 { // the request asks whether the one that failed was done
				failed.Add(1)
				return nil, errors.New("the store is down")
			}
			return r.GivenUp(ctx, owner, rounds, now)
		}
		g, at := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}, relay, realTime)
		defer closeSoon(g, at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(PickupWait + 3*time.Second) // two polls after the take-back that failed
		if n := backs.Load(); n < 3 || failed.Load() == 0 {
			t.Fatalf("%d take-backs, %d failures to say whether the first was done; want another take-back after each failure", n, failed.Load())
		}
		end()
		wantHint(t, "an answer taken, whose take-back failed", answerOf(t, out), wantMayHaveRun)
	})
}

// With a store that wakes, an answer reaches the replica holding its call, and the result the request
// waiting for it, without a poll.
func TestARelayedCallNeedsNoPollWhenTheStoreWakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, at := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create"}, memory.New(), realTime, func(c *Config) { c.RelayPoll = time.Hour })
		defer closeSoon(g, at)
		out := answeredAt(at, context.Background(), park(t, g, "tid:oid"))
		if text := answerText(answerOf(t, out)); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("answered %s, want the call's result", text)
		}
	})
}

// A call that asks its client again just as its round is given up is ended, not parked: nobody has the
// new round's requestState.
func TestACallThatParksAgainAsItsRoundIsGivenUpIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := &steered{Relay: memory.New()}
		var waiter string // set before the call is resumed
		relay.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
			waiter = a.Waiter
			return r.PutAnswer(ctx, a, now)
		}
		relay.outcome = func(r store.Relay, ctx context.Context, round store.RelayRound, sealed []byte, now time.Time) error {
			if gaveUp, taken, err := r.GiveUp(ctx, round, waiter, now); !gaveUp || !taken || err != nil {
				t.Errorf("GiveUp = %v, %v, %v; want a taken round given up", gaveUp, taken, err)
			}
			return r.PutOutcome(ctx, round, sealed, now)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(time.Second)
		wantCancelled(t, l)
		noneInUse(t, g)
		end()
		answerOf(t, out)
	})
}

// While the store cannot say whether a round was given up, the client is told that the call may have run,
// and the call goes on until its rows expire.
func TestAClientWhoseRoundTheStoreCannotGiveUpIsToldTheCallMayHaveRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := &steered{Relay: memory.New()}
		relay.giveUp = func(store.Relay, context.Context, store.RelayRound, string, time.Time) (bool, bool, error) {
			return false, false, errors.New("the store is down")
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(time.Second)
		end()
		wantHint(t, "a round the store could not give up", answerOf(t, out), wantMayHaveRun)
		time.Sleep(ParkTime)
		if cancels, _ := l.Cancelled(); len(cancels) != 0 {
			t.Errorf("cancelled %v, want the call to run on until its rows expire", cancels)
		}
		time.Sleep(ParkTime)
		wantCancelled(t, l)
	})
}

// When the store puts an answer but its reply is lost, and the call has ended by the time the round is given
// up, its outcome is the answer.
func TestAnOutcomeOfAnAnswerTheStoreSaidItDidNotPutIsStillTheAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := &steered{Relay: memory.New()}
		relay.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
			_ = r.PutAnswer(ctx, a, now)
			time.Sleep(time.Second)
			return errors.New("the connection broke after the commit")
		}
		g, at := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "elicitation/create"}, relay, realTime)
		defer closeSoon(g, at)
		if text := answerText(answerOf(t, answeredAt(at, context.Background(), park(t, g, "tid:oid")))); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("answered %s, want the call's result", text)
		}
	})
}

// A replica asks the store which rounds were given up only while a call it resumed for one runs.
func TestAReplicaWithNoRelayedCallAsksForNoGiveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var asked atomic.Int32
		relay := &steered{Relay: memory.New()}
		relay.givenUp = func(r store.Relay, ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
			asked.Add(1)
			return r.GivenUp(ctx, owner, rounds, now)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { time.Sleep(3 * time.Second) }}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		time.Sleep(4 * time.Second) // several polls; fakelegacy waits 5 s for its answer
		if n := asked.Load(); n != 0 {
			t.Errorf("asked %d times with a call parked and none resumed, want never", n)
		}
		answerOf(t, answeredAt(at, context.Background(), state))
		ran := asked.Load()
		if ran == 0 {
			t.Error("never asked while the relayed call ran")
		}
		time.Sleep(time.Minute)
		if n := asked.Load(); n > ran+1 { // one may have begun as the call ended
			t.Errorf("asked %d times more once the call ended, want no more", n-ran)
		}
	})
}

// A replica running more relayed calls than one GivenUp may name asks about all of them.
func TestEveryRelayedCallIsAskedAboutHoweverMany(t *testing.T) {
	const n = 2*store.MaxGivenUp + 1
	relay := &steered{Relay: memory.New()}
	relay.givenUp = func(_ store.Relay, _ context.Context, _ string, rounds []store.RelayRound, _ time.Time) ([]store.RelayRound, error) {
		return rounds, store.CheckGivenUp(rounds)
	}
	relay.take = notTaken
	g, _ := replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{}, relay, func(c *Config) { c.RelayPoll = time.Hour })
	var cancelled atomic.Int32
	for i := range n {
		ended, ok := g.relayed.begin(store.RelayRound{Park: fmt.Sprint(i), Round: 1}, sync.OnceFunc(func() { cancelled.Add(1) }))
		if !ok {
			t.Fatal("no call begins")
		}
		defer ended()
	}
	var failing logging.Failing
	g.endGivenUp(context.Background(), &failing)
	if got := cancelled.Load(); got != n {
		t.Errorf("%d calls cancelled, want %d", got, n)
	}
}

// A requestState's hint says what its client can do: call again only when no answer to it can have
// reached an upstream (#1370).
func TestAStatesHintNeverSaysToCallAgainWhileItsCallMayRun(t *testing.T) {
	const unanswered, spent, expired, restarted = "ended unanswered", "spent", "expired", "restarted"
	for _, c := range []struct {
		name    string
		relayed bool // the replicas share a store relay
		state   string
		want    string
	}{
		{"one replica, spent", false, spent, wantIfAnswered}, // no store tells it from a call that ended
		{"one replica, expired", false, expired, wantIfAnswered},
		{"one replica, restarted", false, restarted, wantIfAnswered}, // it may have resumed the call before
		{"replicas, spent", true, spent, wantMayHaveRun},
		{"replicas, expired", true, expired, wantIfAnswered},
		{"replicas, its call ended unanswered", true, unanswered, wantIfAnswered}, // as after a crash emptied the table: the store cannot tell
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{Ask: "elicitation/create"}
				clock := fakeclock.New(time.Now())
				alone := withParks(t, clock)
				var g *Gateway
				if c.relayed {
					var at *Gateway
					g, at = replicas(t, clock, l, memory.New(), realTime)
					defer closeSoon(g, at)
				} else {
					g = legacyUpGateway(t, clock, l, alone, realTime)
					defer closeSoon(g)
				}
				state := park(t, g, "tid:oid")
				switch c.state {
				case spent:
					answerOf(t, answeredAt(g, context.Background(), state))
				case expired:
					clock.Advance(ParkTime + time.Second) // the box's clock
				case unanswered:
					g.closeParks()
				case restarted:
					g = legacyUpGateway(t, clock, l, alone, realTime)
					defer closeSoon(g)
				}
				wantHint(t, c.name, answerOf(t, answeredAt(g, context.Background(), state)), c.want)
			})
		})
	}
}

// A call whose client's answer went to its upstream, or may have, and then fails, is answered
// unavailable as one that may have run, at the replica holding it and at another; one whose answer is
// known to have reached no upstream, as one to try again (#1370). Failed is told either way.
func TestAFailedResumeSaysTheCallMayHaveRunUnlessItsAnswerReachedNoUpstream(t *testing.T) {
	const ran, again = "the call may have run: check before calling again.", "try again later."
	down := errors.New("the store is down")
	for _, c := range []struct {
		name  string
		other bool // answered at the other replica
		steer func(*steered)
		want  string
	}{
		{"where it is held, its upstream breaks its answer off", false, func(*steered) {}, ran},
		{"at another replica, its upstream breaks its answer off", true, func(*steered) {}, ran},
		{"its answer was not put, or its put came later", true, func(s *steered) {
			s.put = func(store.Relay, context.Context, store.RelayAnswer, time.Time) error { return down }
		}, ran},
		{"its answer was put, and taken before it was given up", true, func(s *steered) {
			s.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
				_ = r.PutAnswer(ctx, a, now)
				time.Sleep(time.Second)
				return down
			}
		}, ran},
		{"its answer was put, and given up before it was taken", true, func(s *steered) {
			s.take = notTaken
			s.put = func(r store.Relay, ctx context.Context, a store.RelayAnswer, now time.Time) error {
				_ = r.PutAnswer(ctx, a, now)
				return down
			}
		}, again},
		{"its answer was refused as invalid", true, func(s *steered) {
			s.put = func(store.Relay, context.Context, store.RelayAnswer, time.Time) error { return store.ErrInvalid }
		}, again},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relay := &steered{Relay: memory.New()}
				c.steer(relay)
				l := &fakelegacy.Upstream{Ask: "elicitation/create", Working: func() { time.Sleep(3 * time.Second); panic(http.ErrAbortHandler) }}
				other, reached, ev := replicasEvents(t, fakeclock.New(time.Now()), l, relay, realTime) // ev is reached's
				g := other
				if !c.other {
					g = reached
				}
				defer closeSoon(other, reached)
				state := park(t, g, "tid:oid")
				if text := answerText(answerOf(t, answeredAt(reached, context.Background(), state))); !strings.Contains(text, "The upstream l is temporarily unavailable; "+c.want) {
					t.Errorf("answered %q, want %q", text, c.want)
				}
				if failed := ev.recorded(&ev.failed); len(failed) != 1 {
					t.Errorf("Failed was told %q, want one failure", failed)
				}
				time.Sleep(5 * time.Second) // the upstream's handler ends
			})
		})
	}
}

// At shutdown, a call resumed through another replica is cancelled at its upstream in its session, which
// ends after it, also while the store takes no outcome: the sessions do not wait for that (#1370).
func TestARelayedCallIsCancelledBeforeItsSessionEndsAtShutdown(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprintf("slow store %t", slow), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stored := make(chan struct{})
				relay := &steered{Relay: memory.New()}
				if slow {
					relay.outcome = func(store.Relay, context.Context, store.RelayRound, []byte, time.Time) error { <-stored; return nil }
				} else {
					close(stored)
				}
				l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
				g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
				defer closeSoon(at)
				state := park(t, g, "tid:oid")
				ctx, end := context.WithCancel(context.Background())
				defer end()
				out := answeredAt(at, ctx, state)
				time.Sleep(3 * time.Second)
				closing, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				closed := make(chan error, 1)
				go func() { closed <- g.Close(closing) }()
				wantCancelled(t, l) // synctest.Wait: no time has passed
				if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
					t.Errorf("DELETEs %v, want the call's session, s1, ended", deletes)
				}
				if slow {
					close(stored)
				}
				if err := <-closed; err != nil {
					t.Errorf("Close: %v", err)
				}
				end()
				answerOf(t, out)
			})
		})
	}
}

// At shutdown the sessions do not wait for the store to take the refusal of an answer whose call is gone
// either.
func TestSessionsEndAtShutdownWhileAGoneCallsRefusalIsPut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stored := make(chan struct{})
		var g *Gateway
		relay := &steered{Relay: memory.New()}
		relay.take = func(r store.Relay, ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
			as, err := r.TakeAnswers(ctx, owner, now, limit)
			if len(as) > 0 {
				g.closeParks() // the call ends as its answer is taken
			}
			return as, err
		}
		relay.outcome = func(store.Relay, context.Context, store.RelayRound, []byte, time.Time) error { <-stored; return nil }
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		var at *Gateway
		g, at = replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(time.Second)
		closing, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		closed := make(chan error, 1)
		go func() { closed <- g.Close(closing) }()
		synctest.Wait() // no time has passed
		if _, deletes, _ := l.Record(); !slices.Equal(deletes, []string{"s1/tid:oid"}) {
			t.Errorf("DELETEs %v, want the session, s1, ended", deletes)
		}
		close(stored)
		if err := <-closed; err != nil {
			t.Errorf("Close: %v", err)
		}
		end()
		answerOf(t, out)
	})
}

// Once Close began, an answer taken from the relay resumes nothing, and its client is told so.
func TestAnAnswerTakenAsItsReplicaClosesResumesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		g, at, ev := replicasEvents(t, fakeclock.New(time.Now()), l, memory.New(), realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		g.relayed.close(context.Background()) // Close's step; its pick-up may still hold answers it took
		wantHint(t, "an answer taken as its replica closes", answerOf(t, answeredAt(at, context.Background(), state)), wantIfAnswered)
		if got := l.Answered(); len(got) != 0 {
			t.Errorf("the upstream got the answers %v, want none", got)
		}
		if told := ev.recorded(&ev.stateRefused); !slices.Equal(told, []string{"tool expired"}) {
			t.Errorf("StateRefused was told %q, want the call's state expired", told)
		}
	})
}
