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

// steered is a store relay whose steps a test orders: each func, when set, is called in place of the
// method, with the relay it wraps.
type steered struct {
	store.Relay
	take    func(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error)
	put     func(store.Relay, context.Context, store.RelayAnswer, time.Time) error
	giveUp  func(store.Relay, context.Context, store.RelayRound, time.Time) (bool, bool, error)
	givenUp func(store.Relay, context.Context, string, []store.RelayRound, time.Time) ([]store.RelayRound, error)
	outcome func(store.Relay, context.Context, store.RelayRound, []byte, time.Time) error
	read    func(store.Relay, context.Context, store.RelayRound, time.Time) ([]byte, bool, error)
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

func (s *steered) GiveUp(ctx context.Context, r store.RelayRound, now time.Time) (gaveUp, taken bool, err error) {
	if s.giveUp != nil {
		return s.giveUp(s.Relay, ctx, r, now)
	}
	return s.Relay.GiveUp(ctx, r, now)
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

func (s *steered) TakeOutcome(ctx context.Context, r store.RelayRound, now time.Time) ([]byte, bool, error) {
	if s.read != nil {
		return s.read(s.Relay, ctx, r, now)
	}
	return s.Relay.TakeOutcome(ctx, r, now)
}

// notTaken is take for a replica that takes no answer.
func notTaken(store.Relay, context.Context, string, time.Time, int) ([]store.RelayAnswer, error) {
	return nil, nil
}

// answeredAt sends the answer to state's round at g, under ctx, and is where its client's answer comes.
func answeredAt(g *Gateway, ctx context.Context, state string) <-chan map[string]any {
	out := make(chan map[string]any, 1)
	go func() {
		out <- served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`), func(r *http.Request) { *r = *r.WithContext(ctx) })
	}()
	return out
}

// wantHint checks that out is a requestState's expired error with the hint want.
func wantHint(t *testing.T, what string, out map[string]any, want string) {
	t.Helper()
	if reason, hint := refusedState(out), stateHint(out); reason != StateExpired || hint != want {
		t.Errorf("%s: reason %q, hint %q in %v; want %s and %q", what, reason, hint, out, StateExpired, want)
	}
}

// wantCancelled checks that l was told once that its one call is cancelled, and that the call ended.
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
	for name, relay := range map[string]func() store.Relay{
		"with wakeups":     func() store.Relay { return memory.New() },
		"by polling alone": func() store.Relay { return quiet{memory.New()} },
	} {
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
					wantHint(t, "the client of the request that ended", within(t, func() map[string]any { return <-out }), wantMayHaveRun)
					for name, again := range map[string]*Gateway{"the replica relaying it": at, "the replica holding it": g} {
						wantHint(t, "the same requestState again at "+name, <-answeredAt(again, context.Background(), state), wantMayHaveRun)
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
// answer is withdrawn: it reaches no upstream, the client is told to call again, and StateRefused is told.
// The call stays parked until its park time.
func TestAnAnswerGivenUpBeforeItIsTakenReachesNoUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var takes atomic.Bool
		relay := &steered{Relay: memory.New()}
		relay.take = func(r store.Relay, ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
			if !takes.Load() {
				return nil, nil
			}
			return r.TakeAnswers(ctx, owner, now, limit)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 1}
		g, at, ev := replicasEvents(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, state)
		time.Sleep(time.Second)
		end()
		wantHint(t, "an answer nobody took", within(t, func() map[string]any { return <-out }), wantCallAgain)
		if refused := ev.takeStateRefused(); !slices.Equal(refused, []string{"tool expired"}) {
			t.Errorf("StateRefused was told %q, want [tool expired]", refused)
		}
		takes.Store(true)
		time.Sleep(2 * time.Second)
		if got := l.Answered(); len(got) != 0 {
			t.Errorf("the upstream got the answers %v, want none", got)
		}
	})
}

// An outcome that is in the store when the request that waits for it ends is its answer: the client is
// never told that the call may have run while its result is there.
func TestAnOutcomePutBeforeItsRoundIsGivenUpIsStillTheAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gave atomic.Bool
		relay := &steered{Relay: memory.New()}
		relay.giveUp = func(r store.Relay, ctx context.Context, round store.RelayRound, now time.Time) (bool, bool, error) {
			gave.Store(true)
			return r.GiveUp(ctx, round, now)
		}
		relay.read = func(r store.Relay, ctx context.Context, round store.RelayRound, now time.Time) ([]byte, bool, error) {
			if !gave.Load() { // as when it comes between the last poll and the give-up
				return nil, false, nil
			}
			return r.TakeOutcome(ctx, round, now)
		}
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		ctx, end := context.WithCancel(context.Background())
		defer end()
		out := answeredAt(at, ctx, park(t, g, "tid:oid"))
		time.Sleep(time.Second)
		end()
		if text := answerText(within(t, func() map[string]any { return <-out })); !strings.Contains(text, `"content":{"n":1}`) {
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
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2, Working: func() { time.Sleep(3 * time.Second) }}
		g, at := replicas(t, fakeclock.New(time.Now()), l, relay, realTime)
		defer closeSoon(g, at)
		second := inputRequired(t, <-answeredAt(at, context.Background(), park(t, g, "tid:oid")))
		if text := answerText(<-answeredAt(at, context.Background(), second)); !strings.Contains(text, `"content":{"n":1}`) {
			t.Errorf("round 2 answered %s, want the call's result", text)
		}
		if late.Load() == 0 {
			t.Error("round 1's give-up was never found while round 2 ran")
		}
	})
}

// A call that asks its client again just as its round is given up is ended, not parked: nobody has the
// new round's requestState.
func TestACallThatParksAgainAsItsRoundIsGivenUpIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := &steered{Relay: memory.New()}
		relay.outcome = func(r store.Relay, ctx context.Context, round store.RelayRound, sealed []byte, now time.Time) error {
			if gaveUp, taken, err := r.GiveUp(ctx, round, now); !gaveUp || !taken || err != nil {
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
		<-out
	})
}

// While the store cannot say whether a round was given up, the client is told that the call may have run,
// and the call goes on until its rows expire.
func TestAClientWhoseRoundTheStoreCannotGiveUpIsToldTheCallMayHaveRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := &steered{Relay: memory.New()}
		relay.giveUp = func(store.Relay, context.Context, store.RelayRound, time.Time) (bool, bool, error) {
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
		wantHint(t, "a round the store could not give up", within(t, func() map[string]any { return <-out }), wantMayHaveRun)
		time.Sleep(2 * ParkTime)
		wantCancelled(t, l)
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
		<-answeredAt(at, context.Background(), state)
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
	const parked, spent, expired = "still parked past its park time", "spent", "expired"
	for _, c := range []struct {
		name    string
		relayed bool // the replicas share a store relay
		state   string
		want    string
	}{
		{"one replica, spent", false, spent, wantIfAnswered}, // no store tells it from a call that ended
		{"one replica, expired", false, expired, wantIfAnswered},
		{"replicas, spent", true, spent, wantMayHaveRun},
		{"replicas, expired", true, expired, wantIfAnswered},
		{"replicas, its call ended unanswered", true, parked, wantCallAgain},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{Ask: "elicitation/create"}
				clock := fakeclock.New(time.Now())
				var g *Gateway
				if c.relayed {
					var at *Gateway
					g, at = replicas(t, clock, l, memory.New(), realTime)
					defer closeSoon(g, at)
				} else {
					g = legacyUpGateway(t, clock, l, withParks(t, clock), realTime)
					defer closeSoon(g)
				}
				state := park(t, g, "tid:oid")
				switch c.state {
				case spent:
					<-answeredAt(g, context.Background(), state)
				case expired:
					clock.Advance(ParkTime + time.Second) // the box's clock
				case parked:
					g.closeParks()
				}
				wantHint(t, c.name, <-answeredAt(g, context.Background(), state), c.want)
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
				g, at, ev := replicasEvents(t, fakeclock.New(time.Now()), l, relay, realTime)
				defer closeSoon(g, at)
				state := park(t, g, "tid:oid")
				reached := g
				if c.other {
					reached = at
				}
				if text := answerText(<-answeredAt(reached, context.Background(), state)); !strings.Contains(text, "The upstream l is temporarily unavailable; "+c.want) {
					t.Errorf("answered %q, want %q", text, c.want)
				}
				if failed := ev.recorded(&ev.failed); c.other && len(failed) != 1 {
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
				<-out
			})
		})
	}
}

// Once Close began, an answer taken from the relay resumes nothing: its client is told to call again.
func TestAnAnswerTakenAsItsReplicaClosesResumesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Ask: "elicitation/create"}
		g, at := replicas(t, fakeclock.New(time.Now()), l, memory.New(), realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		g.relayed.close(context.Background()) // Close's step; its pick-up may still hold answers it took
		wantHint(t, "an answer taken as its replica closes", <-answeredAt(at, context.Background(), state), wantCallAgain)
		if got := l.Answered(); len(got) != 0 {
			t.Errorf("the upstream got the answers %v, want none", got)
		}
	})
}
