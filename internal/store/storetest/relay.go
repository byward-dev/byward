package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// RelayStore is a store with a Relay, which Collect also empties.
type RelayStore interface {
	store.Relay
	store.Collector
}

// relayCases are RunRelay's: every contract of store.Relay, each checked on a fresh store.
var relayCases = []struct {
	name string
	fn   func(*testing.T, RelayStore)
}{
	{"ARoundIsSpentOnceByItsOwnerOrByAnAnswer", aRoundIsSpentOnceByItsOwnerOrByAnAnswer},
	{"ASpentRoundSpendsNoOtherRoundOrPark", aSpentRoundSpendsNoOtherRoundOrPark},
	{"AnAnswerIsTakenOnceAndOnlyByItsOwnerOldestFirst", anAnswerIsTakenOnceAndOnlyByItsOwnerOldestFirst},
	{"AnAnswerIsTakenBackOnlyBeforeItsOwnerTookIt", anAnswerIsTakenBackOnlyBeforeItsOwnerTookIt},
	{"ATakeAndATakeBackOfOneAnswerHaveOneWinner", aTakeAndATakeBackOfOneAnswerHaveOneWinner},
	{"ARoundIsGivenUpUntilItHasItsOutcome", aRoundIsGivenUpUntilItHasItsOutcome},
	{"OnlyTheWaiterWhoseAnswerARoundHoldsEndsItOrTakesItsOutcome", onlyTheWaiterWhoseAnswerARoundHoldsEndsItOrTakesItsOutcome},
	{"AnOwnerFindsItsOwnLiveRoundsGivenUp", anOwnerFindsItsOwnLiveRoundsGivenUp},
	{"AGiveUpAndAnOutcomeOfOneRoundHaveOneWinner", aGiveUpAndAnOutcomeOfOneRoundHaveOneWinner},
	{"AGiveUpAndATakeOfOneAnswerAgreeOnWhetherItWasTaken", aGiveUpAndATakeOfOneAnswerAgreeOnWhetherItWasTaken},
	{"ConcurrentTakesGiveEachAnswerOnce", concurrentTakesGiveEachAnswerOnce},
	{"ConcurrentTakesOfAnOutcomeGiveItOnce", concurrentTakesOfAnOutcomeGiveItOnce},
	{"AnOwnersSpendAndAnAnswerRacingForOneRoundHaveOneWinner", anOwnersSpendAndAnAnswerRacingForOneRoundHaveOneWinner},
	{"AnOutcomeFollowsATakenAnswerAndIsTakenOnce", anOutcomeFollowsATakenAnswerAndIsTakenOnce},
	{"NothingExpiredIsGivenAndCollectDeletesOnlyExpiredRounds", nothingExpiredIsGivenAndCollectDeletesOnlyExpiredRounds},
	{"RowsUpToTheirBoundComeBackByteForByteAndLargerOnesAreInvalid", rowsUpToTheirBoundComeBackByteForByteAndLargerOnesAreInvalid},
	{"IncompleteRoundsAndAnswersAreInvalid", incompleteRoundsAndAnswersAreInvalid},
	{"AnAnswerOrOutcomeWakesItsReplicaOnlyAndABurstLeavesOneSignal", anAnswerOrOutcomeWakesItsReplicaOnlyAndABurstLeavesOneSignal},
	{"RelayCallsUnderAnEndedContextFailAndChangeNothing", relayCallsUnderAnEndedContextFailAndChangeNothing},
}

// RunRelay runs every contract of store.Relay against stores from newStore, one fresh store per test.
func RunRelay(t *testing.T, newStore func(t *testing.T) RelayStore) {
	for _, tc := range relayCases {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

// parkTime is how long the suite's rounds live, as a parked call's (gateway.ParkTime).
const parkTime = 10 * time.Minute

// round is round n of park p.
func round(p string, n int) store.RelayRound { return store.RelayRound{Park: p, Round: n} }

// answer is an answer to round n of park p, held for replica r1 and waited for by request r2,
// living parkTime from t0.
func answer(p string, n int, sealed string) store.RelayAnswer {
	return store.RelayAnswer{RelayRound: round(p, n), Owner: "r1", Waiter: "r2", Sealed: []byte(sealed), Expires: t0.Add(parkTime)}
}

// takeAnswers is TakeAnswers' answers at t0, failing the test on an error.
func takeAnswers(t *testing.T, s store.Relay, owner string, limit int) []store.RelayAnswer {
	t.Helper()
	got, err := s.TakeAnswers(ctx, owner, t0, limit)
	if err != nil {
		t.Fatalf("TakeAnswers(%s, %d): %v", owner, limit, err)
	}
	return got
}

// answersEqual compares answers, their expiries as instants.
func answersEqual(a, b []store.RelayAnswer) bool {
	return len(a) == len(b) && reflect.DeepEqual(normalAnswers(a), normalAnswers(b))
}

func normalAnswers(as []store.RelayAnswer) []store.RelayAnswer {
	out := make([]store.RelayAnswer, len(as))
	for i, a := range as {
		a.Expires = a.Expires.UTC()
		out[i] = a
	}
	return out
}

// A round is spent once, across replicas: by its owner's own resume or by an answer given elsewhere,
// whichever comes first; a second spend of either kind is ErrConsumed, also once the answer was
// taken, taken back or given its outcome, and once that outcome was taken.
func aRoundIsSpentOnceByItsOwnerOrByAnAnswer(t *testing.T, s RelayStore) {
	spend := func(r store.RelayRound) error { return s.SpendRound(ctx, r, t0, t0.Add(parkTime)) }
	put := func(r store.RelayRound) error {
		a := answer(r.Park, r.Round, "yes")
		a.RelayRound = r
		return s.PutAnswer(ctx, a, t0)
	}
	for _, tc := range []struct {
		name   string
		first  func(store.RelayRound) error
		before func(store.RelayRound) // what happened to the round between the spends
	}{
		{"spent by its owner", spend, func(store.RelayRound) {}},
		{"answered", put, func(store.RelayRound) {}},
		{"answered and taken", put, func(store.RelayRound) { takeAnswers(t, s, "r1", 10) }},
		{"answered and taken back", put, func(r store.RelayRound) {
			if ok, err := s.TakeBack(ctx, r, "r2", t0); err != nil || !ok {
				t.Fatalf("TakeBack = %v, %v; want true", ok, err)
			}
		}},
		{"answered, taken and given its outcome", put, func(r store.RelayRound) {
			takeAnswers(t, s, "r1", 10)
			must(t, s.PutOutcome(ctx, r, []byte("done"), t0))
		}},
		{"answered, taken, given its outcome and the outcome taken", put, func(r store.RelayRound) {
			takeAnswers(t, s, "r1", 10)
			must(t, s.PutOutcome(ctx, r, []byte("done"), t0))
			if _, ok, err := s.TakeOutcome(ctx, r, "r2", t0); err != nil || !ok {
				t.Fatalf("TakeOutcome = %v, %v; want the outcome", ok, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := round(tc.name, 1)
			must(t, tc.first(r))
			tc.before(r)
			wantErr(t, "SpendRound of a spent round", spend(r), store.ErrConsumed)
			wantErr(t, "PutAnswer to a spent round", put(r), store.ErrConsumed)
		})
	}
}

// Spending a round spends that round of that park alone.
func aSpentRoundSpendsNoOtherRoundOrPark(t *testing.T, s RelayStore) {
	must(t, s.SpendRound(ctx, round("p", 1), t0, t0.Add(parkTime)))
	must(t, s.SpendRound(ctx, round("p", 2), t0, t0.Add(parkTime)))
	must(t, s.PutAnswer(ctx, answer("q", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, answer("p", 3, "yes"), t0))
}

// An answer is held for its owner alone, given oldest first and at most limit at a time, and once:
// a second take, or another replica's, gets none of it. A take with no limit is invalid.
func anAnswerIsTakenOnceAndOnlyByItsOwnerOldestFirst(t *testing.T, s RelayStore) {
	a, b, c := answer("p", 1, "first"), answer("q", 1, "second"), answer("o", 1, "third") // put in that order, park names not
	other := answer("x", 1, "for r3")
	other.Owner = "r3"
	for _, x := range []store.RelayAnswer{a, b, c, other} {
		must(t, s.PutAnswer(ctx, x, t0.Add(tick)))
	}
	if got := takeAnswers(t, s, "r2", 10); len(got) != 0 {
		t.Errorf("the waiter's take = %+v, want none: answers are held for their owner", got)
	}
	if got := takeAnswers(t, s, "r1", 2); !answersEqual(got, []store.RelayAnswer{a, b}) {
		t.Errorf("first take of 2 = %+v, want the two oldest", got)
	}
	if got := takeAnswers(t, s, "r1", 10); !answersEqual(got, []store.RelayAnswer{c}) {
		t.Errorf("second take = %+v, want the third alone", got)
	}
	if got := takeAnswers(t, s, "r1", 10); len(got) != 0 {
		t.Errorf("third take = %+v, want none: each answer is given once", got)
	}
	if got := takeAnswers(t, s, "r3", 10); !answersEqual(got, []store.RelayAnswer{other}) {
		t.Errorf("r3's take = %+v, want its own answer", got)
	}
	for _, limit := range []int{0, -1} {
		if _, err := s.TakeAnswers(ctx, "r1", t0, limit); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("TakeAnswers with limit %d: %v, want ErrInvalid", limit, err)
		}
	}
}

// The waiter takes an answer back only while no owner has taken it: then the owner takes the round once, with
// no answer, and puts no outcome. Until it has, a second take-back says so again, as after one whose reply was
// lost. An answer taken, with or without its content, or never given is not taken back.
func anAnswerIsTakenBackOnlyBeforeItsOwnerTookIt(t *testing.T, s RelayStore) {
	takeBack := func(r store.RelayRound) bool {
		t.Helper()
		ok, err := s.TakeBack(ctx, r, "r2", t0)
		must(t, err)
		return ok
	}
	must(t, s.PutAnswer(ctx, answer("back", 1, "yes"), t0))
	if !takeBack(round("back", 1)) {
		t.Fatal("TakeBack of an answer no owner took = false, want true")
	}
	if !takeBack(round("back", 1)) {
		t.Error("a second TakeBack before the owner's take = false, want true")
	}
	wantErr(t, "PutAnswer after the TakeBack", s.PutAnswer(ctx, answer("back", 1, "again"), t0), store.ErrConsumed)
	got, err := s.TakeAnswers(ctx, "r1", t0, 10)
	must(t, err)
	if len(got) != 1 || got[0].RelayRound != round("back", 1) || len(got[0].Sealed) != 0 {
		t.Errorf("the owner's take after the TakeBack = %+v, want the round with no answer", got)
	}
	if got := takeAnswers(t, s, "r1", 10); len(got) != 0 {
		t.Errorf("the owner's second take after the TakeBack = %+v, want none", got)
	}
	if takeBack(round("back", 1)) {
		t.Error("TakeBack of a round its owner took with no answer = true, want false")
	}
	wantErr(t, "PutOutcome after the TakeBack", s.PutOutcome(ctx, round("back", 1), []byte("x"), t0), store.ErrNotFound)
	must(t, s.PutAnswer(ctx, answer("taken", 1, "yes"), t0))
	takeAnswers(t, s, "r1", 10)
	if takeBack(round("taken", 1)) {
		t.Error("TakeBack of a taken answer = true, want false")
	}
	if takeBack(round("never", 1)) {
		t.Error("TakeBack of an answer never given = true, want false")
	}
	must(t, s.SpendRound(ctx, round("own", 1), t0, t0.Add(parkTime)))
	if takeBack(round("own", 1)) {
		t.Error("TakeBack of a round its owner spent = true, want false")
	}
}

// A take by the owner and a take-back by the waiter racing for one answer: exactly one gets it. When the
// take-back does, the owner gets the round once, with no answer.
func aTakeAndATakeBackOfOneAnswerHaveOneWinner(t *testing.T, s RelayStore) {
	for i := range 50 {
		p := "race" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		must(t, s.PutAnswer(ctx, answer(p, 1, "yes"), t0))
		var taken []store.RelayAnswer
		var back bool
		var errTake, errBack error
		var wg sync.WaitGroup
		wg.Go(func() { taken, errTake = s.TakeAnswers(ctx, "r1", t0, 10) })
		wg.Go(func() { back, errBack = s.TakeBack(ctx, round(p, 1), "r2", t0) })
		wg.Wait()
		must(t, errTake)
		must(t, errBack)
		taken = append(taken, takeAnswers(t, s, "r1", 10)...)
		if len(taken) != 1 || (len(taken[0].Sealed) == 0) != back {
			t.Fatalf("run %d: the owner took %+v and the waiter took it back = %v; want the round once, with its answer unless taken back", i, taken, back)
		}
	}
}

// giveUp is GiveUp's answer at t0, failing the test on an error.
func giveUp(t *testing.T, s store.Relay, r store.RelayRound) (gaveUp, taken bool) {
	t.Helper()
	gaveUp, taken, err := s.GiveUp(ctx, r, "r2", t0)
	must(t, err)
	return gaveUp, taken
}

// givenUp is GivenUp's answer for r1 at t0, by park, failing the test on an error.
func givenUp(t *testing.T, s store.Relay, rounds ...store.RelayRound) []string {
	t.Helper()
	got, err := s.GivenUp(ctx, "r1", rounds, t0)
	must(t, err)
	parks := []string{}
	for _, r := range got {
		parks = append(parks, r.Park)
	}
	slices.Sort(parks)
	return parks
}

// A waiter gives a round up from the moment it is answered until it has its outcome; the give-up
// says whether the owner had taken the answer. One it had not taken it then takes empty, once. After the
// give-up the owner gets no answer and puts no outcome,
// and the round stays spent. An outcome put first stays for its waiter.
func aRoundIsGivenUpUntilItHasItsOutcome(t *testing.T, s RelayStore) {
	put := func(r store.RelayRound) { must(t, s.PutAnswer(ctx, answer(r.Park, r.Round, "yes"), t0)) }
	take := func(r store.RelayRound) { put(r); takeAnswers(t, s, "r1", 10) }
	outcome := func(r store.RelayRound) { take(r); must(t, s.PutOutcome(ctx, r, []byte("done"), t0)) }
	for _, tc := range []struct {
		name          string
		before        func(store.RelayRound)
		gaveUp, taken bool
	}{
		{"never given", func(store.RelayRound) {}, false, false},
		{"spent by its owner", func(r store.RelayRound) { must(t, s.SpendRound(ctx, r, t0, t0.Add(parkTime))) }, false, false},
		{"answered", put, true, false},
		{"taken", take, true, true},
		{"taken back", func(r store.RelayRound) {
			put(r)
			if ok, err := s.TakeBack(ctx, r, "r2", t0); err != nil || !ok {
				t.Fatalf("TakeBack = %v, %v; want true", ok, err)
			}
		}, true, false},
		{"given up", func(r store.RelayRound) { take(r); giveUp(t, s, r) }, false, false},
		{"given up before it was taken", func(r store.RelayRound) { put(r); giveUp(t, s, r) }, true, false},
		{"given up before it was taken, and taken", func(r store.RelayRound) { put(r); giveUp(t, s, r); takeAnswers(t, s, "r1", 10) }, false, false},
		{"with its outcome", outcome, false, false},
		{"with its outcome taken", func(r store.RelayRound) {
			outcome(r)
			if _, ok, err := s.TakeOutcome(ctx, r, "r2", t0); err != nil || !ok {
				t.Fatalf("TakeOutcome = %v, %v; want the outcome", ok, err)
			}
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := round(tc.name, 1)
			tc.before(r)
			if gaveUp, taken := giveUp(t, s, r); gaveUp != tc.gaveUp || taken != tc.taken {
				t.Fatalf("GiveUp = %v, taken %v; want %v, %v", gaveUp, taken, tc.gaveUp, tc.taken)
			}
			if tc.gaveUp {
				got, err := s.TakeAnswers(ctx, "r1", t0, 10)
				must(t, err)
				if tc.taken && len(got) != 0 {
					t.Errorf("the owner's take after the give-up of a taken answer = %+v, want none", got)
				}
				if !tc.taken && (len(got) != 1 || got[0].RelayRound != r || len(got[0].Sealed) != 0) {
					t.Errorf("the owner's take after the give-up of an answer not taken = %+v, want the round with no answer", got)
				}
				wantErr(t, "PutOutcome after the give-up", s.PutOutcome(ctx, r, []byte("x"), t0), store.ErrNotFound)
				wantErr(t, "PutAnswer after the give-up", s.PutAnswer(ctx, answer(r.Park, 1, "yes"), t0), store.ErrConsumed)
			}
		})
	}
	if got, ok, err := s.TakeOutcome(ctx, round("with its outcome", 1), "r2", t0); err != nil || !ok || string(got) != "done" {
		t.Errorf("TakeOutcome after a give-up that came too late = %q, %v, %v; want the outcome", got, ok, err)
	}
}

// A round is ended, and its outcome taken, only by the waiter whose answer it holds: another's request
// for the same round, as one sent again, changes nothing.
func onlyTheWaiterWhoseAnswerARoundHoldsEndsItOrTakesItsOutcome(t *testing.T, s RelayStore) {
	r := round("p", 1)
	must(t, s.PutAnswer(ctx, answer("p", 1, "yes"), t0))
	refused := func(when string) {
		t.Helper()
		if back, err := s.TakeBack(ctx, r, "r9", t0); err != nil || back {
			t.Errorf("another waiter's TakeBack of a round %s = %v, %v; want false", when, back, err)
		}
		if gaveUp, taken, err := s.GiveUp(ctx, r, "r9", t0); err != nil || gaveUp || taken {
			t.Errorf("another waiter's GiveUp of a round %s = %v, %v, %v; want false", when, gaveUp, taken, err)
		}
		if out, ok, err := s.TakeOutcome(ctx, r, "r9", t0); err != nil || ok {
			t.Errorf("another waiter's TakeOutcome of a round %s = %q, %v, %v; want none", when, out, ok, err)
		}
	}
	refused("answered")
	if got := takeAnswers(t, s, "r1", 10); len(got) != 1 || string(got[0].Sealed) != "yes" {
		t.Fatalf("the owner took %+v, want the answer", got)
	}
	refused("taken")
	must(t, s.PutOutcome(ctx, r, []byte("done"), t0))
	refused("with its outcome")
	if got, ok, err := s.TakeOutcome(ctx, r, "r2", t0); err != nil || !ok || string(got) != "done" {
		t.Errorf("its own waiter's TakeOutcome = %q, %v, %v; want the outcome", got, ok, err)
	}
}

// An owner finds the rounds it asks about that were given up or taken back: not another owner's, another
// round of the same park, one still taken, one withdrawn that it has yet to take, or one expired. It may ask about none, and at most MaxGivenUp.
func anOwnerFindsItsOwnLiveRoundsGivenUp(t *testing.T, s RelayStore) {
	theirs := answer("theirs", 1, "yes")
	theirs.Owner = "r3"
	for _, a := range []store.RelayAnswer{answer("up", 1, "yes"), answer("up", 2, "yes"), answer("up too", 1, "yes"), answer("unasked", 1, "yes"), answer("running", 1, "yes"), theirs} {
		must(t, s.PutAnswer(ctx, a, t0))
	}
	must(t, s.PutAnswer(ctx, answer("back", 1, "yes"), t0))
	if back, err := s.TakeBack(ctx, round("back", 1), "r2", t0); err != nil || !back {
		t.Fatalf("TakeBack = %v, %v; want true", back, err)
	}
	takeAnswers(t, s, "r1", 10)
	must(t, s.PutAnswer(ctx, answer("untaken", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, answer("back untaken", 1, "yes"), t0))
	if back, err := s.TakeBack(ctx, round("back untaken", 1), "r2", t0); err != nil || !back {
		t.Fatalf("TakeBack = %v, %v; want true", back, err)
	}
	for _, r := range []store.RelayRound{round("up", 1), round("up too", 1), round("unasked", 1), round("theirs", 1), round("untaken", 1)} {
		if gaveUp, _ := giveUp(t, s, r); !gaveUp {
			t.Fatalf("GiveUp(%+v) = false, want true", r)
		}
	}
	asked := []store.RelayRound{round("up", 1), round("up", 2), round("up too", 1), round("running", 1), round("theirs", 1), round("never", 1), round("back", 1), round("untaken", 1), round("back untaken", 1)}
	got, err := s.GivenUp(ctx, "r1", asked, t0)
	must(t, err)
	slices.SortFunc(got, func(a, b store.RelayRound) int { return strings.Compare(a.Park, b.Park) })
	if want := []store.RelayRound{round("back", 1), round("up", 1), round("up too", 1)}; !slices.Equal(got, want) {
		t.Errorf("GivenUp = %+v, want %+v", got, want)
	}
	if got, err := s.GivenUp(ctx, "r1", asked, t0.Add(parkTime)); err != nil || len(got) != 0 {
		t.Errorf("GivenUp at the expiry = %+v, %v; want none", got, err)
	}
	if got := givenUp(t, s); len(got) != 0 {
		t.Errorf("GivenUp of no rounds = %v, want none", got)
	}
	most := slices.Repeat([]store.RelayRound{round("never", 1)}, store.MaxGivenUp)
	if got := givenUp(t, s, most...); len(got) != 0 {
		t.Errorf("GivenUp of MaxGivenUp rounds = %v, want none", got)
	}
	if _, err := s.GivenUp(ctx, "r1", append(most, round("never", 1)), t0); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("GivenUp of more than MaxGivenUp rounds: %v, want ErrInvalid", err)
	}
}

// A give-up by the waiter racing the owner's outcome: exactly one of them wins. When the outcome
// does, the waiter can take it at once; when the give-up does, the owner finds it.
func aGiveUpAndAnOutcomeOfOneRoundHaveOneWinner(t *testing.T, s RelayStore) {
	for i := range 50 {
		r := round(fmt.Sprintf("race%d", i), 1)
		must(t, s.PutAnswer(ctx, answer(r.Park, 1, "yes"), t0))
		takeAnswers(t, s, "r1", 10)
		var gaveUp, taken, readable bool
		var errUp, errPut, errTake error
		var wg sync.WaitGroup
		wg.Go(func() { errPut = s.PutOutcome(ctx, r, []byte("done"), t0) })
		wg.Go(func() {
			if gaveUp, taken, errUp = s.GiveUp(ctx, r, "r2", t0); errUp == nil && !gaveUp {
				_, readable, errTake = s.TakeOutcome(ctx, r, "r2", t0)
			}
		})
		wg.Wait()
		must(t, errUp)
		must(t, errTake)
		switch {
		case gaveUp && (!taken || !errors.Is(errPut, store.ErrNotFound) || len(givenUp(t, s, r)) != 1):
			t.Fatalf("run %d: given up, taken %v, but PutOutcome: %v, GivenUp %v; want ErrNotFound and the round", i, taken, errPut, givenUp(t, s, r))
		case !gaveUp && (errPut != nil || !readable):
			t.Fatalf("run %d: not given up, but PutOutcome: %v, and the outcome readable = %v; want it put and readable", i, errPut, readable)
		}
	}
}

// A give-up by the waiter racing the owner's take of the answer always gives the round up, and says
// taken exactly when the owner got the answer; else the owner gets the round once, with no answer.
func aGiveUpAndATakeOfOneAnswerAgreeOnWhetherItWasTaken(t *testing.T, s RelayStore) {
	for i := range 50 {
		r := round(fmt.Sprintf("race%d", i), 1)
		must(t, s.PutAnswer(ctx, answer(r.Park, 1, "yes"), t0))
		var got []store.RelayAnswer
		var gaveUp, taken bool
		var errTake, errUp error
		var wg sync.WaitGroup
		wg.Go(func() { got, errTake = s.TakeAnswers(ctx, "r1", t0, 10) })
		wg.Go(func() { gaveUp, taken, errUp = s.GiveUp(ctx, r, "r2", t0) })
		wg.Wait()
		must(t, errTake)
		must(t, errUp)
		got = append(got, takeAnswers(t, s, "r1", 10)...) // the first take may pass over the row while the give-up holds it
		if !gaveUp || len(got) != 1 || taken != (len(got[0].Sealed) != 0) {
			t.Fatalf("run %d: the owner took %d answers, GiveUp = %v, taken %v; want it given up, and taken as the owner says", i, len(got), gaveUp, taken)
		}
	}
}

// Several takes by the owner at once give each answer to one of them.
func concurrentTakesGiveEachAnswerOnce(t *testing.T, s RelayStore) {
	const n = 40
	for i := range n {
		must(t, s.PutAnswer(ctx, answer("p", i+1, "yes"), t0))
	}
	var mu sync.Mutex
	seen := map[int]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				got, err := s.TakeAnswers(ctx, "r1", t0, 3)
				if err != nil {
					t.Error(err)
					return
				}
				if len(got) == 0 {
					return
				}
				mu.Lock()
				for _, a := range got {
					seen[a.Round]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	for i := 1; i <= n; i++ {
		if seen[i] != 1 {
			t.Errorf("answer %d was given %d times, want once", i, seen[i])
		}
	}
}

// A round its owner resumes and an answer from another replica race for it, as when a client sends
// the same answer to two replicas at once: exactly one of the two spends it, the other is
// ErrConsumed (50 runs). The gateway's resume at the replica holding the call spends the round
// first, so it and a relayed answer never both go through.
func anOwnersSpendAndAnAnswerRacingForOneRoundHaveOneWinner(t *testing.T, s RelayStore) {
	for i := range 50 {
		r := round("race", i+1)
		var spent, put error
		var wg sync.WaitGroup
		wg.Go(func() { spent = s.SpendRound(ctx, r, t0, t0.Add(parkTime)) })
		wg.Go(func() { put = s.PutAnswer(ctx, answer("race", i+1, "yes"), t0) })
		wg.Wait()
		for _, err := range []error{spent, put} {
			if err != nil && !errors.Is(err, store.ErrConsumed) {
				t.Fatal(err)
			}
		}
		if (spent == nil) == (put == nil) {
			t.Fatalf("run %d: the spend got %v and the answer %v; want exactly one to spend the round", i, spent, put)
		}
	}
}

// Several takes of one outcome at once, as a waiter's poll and its wakeup may race: one gets it.
func concurrentTakesOfAnOutcomeGiveItOnce(t *testing.T, s RelayStore) {
	for i := range 50 {
		r := round("p", i+1)
		must(t, s.PutAnswer(ctx, answer("p", i+1, "yes"), t0))
		takeAnswers(t, s, "r1", 10)
		must(t, s.PutOutcome(ctx, r, []byte("result"), t0))
		var mu sync.Mutex
		given := 0
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				out, ok, err := s.TakeOutcome(ctx, r, "r2", t0)
				if err != nil {
					t.Error(err)
					return
				}
				if ok {
					mu.Lock()
					given++
					mu.Unlock()
					if string(out) != "result" {
						t.Errorf("outcome %q, want result", out)
					}
				}
			})
		}
		wg.Wait()
		if given != 1 {
			t.Fatalf("run %d: the outcome was taken %d times, want once", i, given)
		}
	}
}

// A taken answer gets one outcome, which its waiter takes once. No outcome is held for an answer not
// taken, taken back, or never given, nor for a round its owner spent, and none twice.
func anOutcomeFollowsATakenAnswerAndIsTakenOnce(t *testing.T, s RelayStore) {
	takeOutcome := func(r store.RelayRound) ([]byte, bool) {
		t.Helper()
		got, ok, err := s.TakeOutcome(ctx, r, "r2", t0)
		must(t, err)
		return got, ok
	}
	r := round("p", 1)
	must(t, s.PutAnswer(ctx, answer("p", 1, "yes"), t0))
	wantErr(t, "PutOutcome before the take", s.PutOutcome(ctx, r, []byte("early"), t0), store.ErrNotFound)
	if _, ok := takeOutcome(r); ok {
		t.Fatal("an outcome before any was put")
	}
	takeAnswers(t, s, "r1", 10)
	if _, ok := takeOutcome(r); ok {
		t.Fatal("an outcome after the take, before any was put")
	}
	must(t, s.PutOutcome(ctx, r, []byte("the result"), t0))
	wantErr(t, "a second PutOutcome", s.PutOutcome(ctx, r, []byte("another"), t0), store.ErrNotFound)
	if got, ok := takeOutcome(r); !ok || string(got) != "the result" {
		t.Fatalf("TakeOutcome = %q, %v; want the result", got, ok)
	}
	if got, ok := takeOutcome(r); ok {
		t.Errorf("a second TakeOutcome = %q, want none", got)
	}
	wantErr(t, "PutOutcome after its outcome was taken", s.PutOutcome(ctx, r, []byte("again"), t0), store.ErrNotFound)

	must(t, s.PutAnswer(ctx, answer("back", 1, "yes"), t0))
	if ok, err := s.TakeBack(ctx, round("back", 1), "r2", t0); err != nil || !ok {
		t.Fatalf("TakeBack = %v, %v", ok, err)
	}
	must(t, s.SpendRound(ctx, round("own", 1), t0, t0.Add(parkTime)))
	for _, r := range []store.RelayRound{round("back", 1), round("own", 1), round("never", 1)} {
		wantErr(t, "PutOutcome for "+r.Park, s.PutOutcome(ctx, r, []byte("x"), t0), store.ErrNotFound)
	}
}

// Past its round's expiry, nothing of a round is given: its answer is not taken nor taken back, no
// outcome is put or taken, and the round can be spent again. Collect deletes those rounds and keeps
// every live one: asked with a time before their expiry, a deleted round gives nothing, where a
// kept one would still give its answer, accept its outcome or give that outcome.
func nothingExpiredIsGivenAndCollectDeletesOnlyExpiredRounds(t *testing.T, s RelayStore) {
	end := t0.Add(parkTime)
	must(t, s.PutAnswer(ctx, answer("taken", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, answer("outcome", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, answer("held", 1, "yes"), t0))
	if got := takeAnswers(t, s, "r1", 2); len(got) != 2 || got[1].Park != "outcome" {
		t.Fatalf("took %+v, want taken and outcome", got)
	}
	must(t, s.PutOutcome(ctx, round("outcome", 1), []byte("x"), t0))
	if got, err := s.TakeAnswers(ctx, "r1", end, 10); err != nil || len(got) != 0 {
		t.Errorf("TakeAnswers at the expiry = %+v, %v; want none", got, err)
	}
	if ok, err := s.TakeBack(ctx, round("held", 1), "r2", end); err != nil || ok {
		t.Errorf("TakeBack at the expiry = %v, %v; want false", ok, err)
	}
	if gaveUp, _, err := s.GiveUp(ctx, round("held", 1), "r2", end); err != nil || gaveUp {
		t.Errorf("GiveUp at the expiry = %v, %v; want false", gaveUp, err)
	}
	wantErr(t, "PutOutcome at the expiry", s.PutOutcome(ctx, round("taken", 1), []byte("x"), end), store.ErrNotFound)
	if got, ok, err := s.TakeOutcome(ctx, round("outcome", 1), "r2", end); err != nil || ok {
		t.Errorf("TakeOutcome at the expiry = %q, %v, %v; want none", got, ok, err)
	}
	must(t, s.SpendRound(ctx, round("held", 1), end, end.Add(parkTime))) // an expired round spends nothing

	// An answer still held at its expiry, and a live answer; then Collect at the first rounds' expiry.
	must(t, s.PutAnswer(ctx, answer("unclaimed", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, store.RelayAnswer{RelayRound: round("live", 1), Owner: "r1", Waiter: "r2", Sealed: []byte("yes"), Expires: end.Add(time.Hour)}, end))
	must(t, s.Collect(ctx, end))
	before := t0.Add(time.Minute) // when every collected round was live
	if got, err := s.TakeAnswers(ctx, "r1", before, 10); err != nil || len(got) != 1 || got[0].Park != "live" {
		t.Errorf("TakeAnswers after Collect = %+v, %v; want the live answer alone (the held one deleted)", got, err)
	}
	wantErr(t, "PutOutcome for a collected taken answer", s.PutOutcome(ctx, round("taken", 1), []byte("x"), before), store.ErrNotFound)
	if got, ok, err := s.TakeOutcome(ctx, round("outcome", 1), "r2", before); err != nil || ok {
		t.Errorf("TakeOutcome of a collected outcome = %q, %v, %v; want none", got, ok, err)
	}
	wantErr(t, "SpendRound of the round spent at the expiry after Collect", s.SpendRound(ctx, round("held", 1), end, end.Add(parkTime)), store.ErrConsumed)
}

// A row up to its bound comes back byte for byte, every byte value included (a sealed box is binary);
// a larger one is invalid and holds nothing.
func rowsUpToTheirBoundComeBackByteForByteAndLargerOnesAreInvalid(t *testing.T, s RelayStore) {
	sized := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}
	a := answer("p", 1, "")
	a.Sealed = sized(store.MaxRelayAnswer)
	must(t, s.PutAnswer(ctx, a, t0))
	big := answer("q", 1, "")
	big.Sealed = sized(store.MaxRelayAnswer + 1)
	wantErr(t, "an answer above its bound", s.PutAnswer(ctx, big, t0), store.ErrInvalid)
	got := takeAnswers(t, s, "r1", 10)
	if len(got) != 1 || !bytes.Equal(got[0].Sealed, a.Sealed) {
		t.Fatalf("took %d answers; want the one at its bound, byte for byte", len(got))
	}
	wantErr(t, "an outcome above its bound", s.PutOutcome(ctx, round("p", 1), sized(store.MaxRelayOutcome+1), t0), store.ErrInvalid)
	outcome := sized(store.MaxRelayOutcome)
	must(t, s.PutOutcome(ctx, round("p", 1), outcome, t0))
	if b, ok, err := s.TakeOutcome(ctx, round("p", 1), "r2", t0); err != nil || !ok || !bytes.Equal(b, outcome) {
		t.Fatalf("TakeOutcome = %d bytes, %v, %v; want the outcome at its bound, byte for byte", len(b), ok, err)
	}
	if got := takeAnswers(t, s, "r1", 10); len(got) != 0 {
		t.Errorf("the answer above its bound was held: %d", len(got))
	}
	// A caller's copy is its own: changing what it put or took changes nothing stored.
	c := answer("copy", 1, "abc")
	must(t, s.PutAnswer(ctx, c, t0))
	c.Sealed[0] = 'X'
	if got := takeAnswers(t, s, "r1", 10); len(got) != 1 || string(got[0].Sealed) != "abc" {
		t.Errorf("the answer after the caller changed its slice = %+v, want abc", got)
	}
}

// Each method refuses a round, an answer or an outcome missing what the relay needs, and holds
// nothing: a park, a round from 1, an owner and a waiter, an answer and an outcome, IDs within MaxRelayID
// without a NUL, and an expiry after now.
func incompleteRoundsAndAnswersAreInvalid(t *testing.T, s RelayStore) {
	long := string(bytes.Repeat([]byte("x"), store.MaxRelayID+1))
	for _, tc := range []struct {
		name string
		edit func(*store.RelayAnswer)
	}{
		{"no park", func(a *store.RelayAnswer) { a.Park = "" }},
		{"round 0", func(a *store.RelayAnswer) { a.Round = 0 }},
		{"a negative round", func(a *store.RelayAnswer) { a.Round = -1 }},
		{"a park with a NUL", func(a *store.RelayAnswer) { a.Park = "p\x00q" }},
		{"a park too long", func(a *store.RelayAnswer) { a.Park = long }},
		{"no owner", func(a *store.RelayAnswer) { a.Owner = "" }},
		{"no waiter", func(a *store.RelayAnswer) { a.Waiter = "" }},
		{"an owner with a NUL", func(a *store.RelayAnswer) { a.Owner = "r\x001" }},
		{"a waiter too long", func(a *store.RelayAnswer) { a.Waiter = long }},
		{"no answer", func(a *store.RelayAnswer) { a.Sealed = nil }},
		{"an expiry at now", func(a *store.RelayAnswer) { a.Expires = t0 }},
		{"no expiry", func(a *store.RelayAnswer) { a.Expires = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := answer("p", 1, "yes")
			tc.edit(&a)
			wantErr(t, "PutAnswer", s.PutAnswer(ctx, a, t0), store.ErrInvalid)
		})
	}
	for _, r := range []store.RelayRound{round("", 1), round("p", 0), round("p\x00", 1), round(long, 1)} {
		wantErr(t, "SpendRound", s.SpendRound(ctx, r, t0, t0.Add(parkTime)), store.ErrInvalid)
		if _, err := s.TakeBack(ctx, r, "r2", t0); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("TakeBack(%+v): %v, want ErrInvalid", r, err)
		}
		if _, _, err := s.GiveUp(ctx, r, "r2", t0); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("GiveUp(%+v): %v, want ErrInvalid", r, err)
		}
		if _, err := s.GivenUp(ctx, "r1", []store.RelayRound{r}, t0); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("GivenUp(%+v): %v, want ErrInvalid", r, err)
		}
		wantErr(t, "PutOutcome", s.PutOutcome(ctx, r, []byte("x"), t0), store.ErrInvalid)
		if _, _, err := s.TakeOutcome(ctx, r, "r2", t0); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("TakeOutcome(%+v): %v, want ErrInvalid", r, err)
		}
	}
	wantErr(t, "SpendRound expiring at now", s.SpendRound(ctx, round("p", 1), t0, t0), store.ErrInvalid)
	wantErr(t, "an empty outcome", s.PutOutcome(ctx, round("p", 1), nil, t0), store.ErrInvalid)
	// Nothing was held: the round is unspent.
	must(t, s.PutAnswer(ctx, answer("p", 1, "yes"), t0))
	if got := takeAnswers(t, s, "r1", 10); len(got) != 1 {
		t.Errorf("took %d answers, want only the valid one", len(got))
	}
}

// Signalled reports whether ch has a signal pending, or one arrives within wait.
func Signalled(ch <-chan struct{}, wait time.Duration) bool {
	select { // a pending signal first: a select picks at random among ready cases
	case _, ok := <-ch:
		return ok
	default:
	}
	select {
	case _, ok := <-ch:
		return ok
	case <-time.After(wait):
		return false
	}
}

// Drain empties ch of signals until none comes for 300 ms, and returns it: a store may signal
// every channel once as it starts listening.
func Drain(ch <-chan struct{}) <-chan struct{} {
	for Signalled(ch, 300*time.Millisecond) {
	}
	return ch
}

// probes numbers the parks Listening puts its probe answers to.
var probes atomic.Int64

// Listening waits until s delivers wakeups, which a store may start doing some time after the
// first Wakeups (the PostgreSQL store, once its connection LISTENs): it puts answers for a replica
// of its own until one wakes it, and fails t after 10 s.
func Listening(t *testing.T, s store.Relay) {
	t.Helper()
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	probe := s.Wakeups(wctx, "listening-probe")
	park := fmt.Sprintf("listening-probe-%d", probes.Add(1)) // stores sharing a database probe apart
	for i := 1; i <= 100; i++ {
		a := answer(park, i, "probe")
		a.Owner = "listening-probe"
		must(t, s.PutAnswer(ctx, a, t0))
		if Signalled(probe, 100*time.Millisecond) {
			return
		}
	}
	t.Fatal("the store delivers no wakeups")
}

// An answer, a take-back and a give-up wake the round's owner and an outcome its waiter, and no other. A burst of answers
// leaves one signal pending, not one each. The channel closes when its context ends.
func anAnswerOrOutcomeWakesItsReplicaOnlyAndABurstLeavesOneSignal(t *testing.T, s RelayStore) {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r1, r2, r3 := s.Wakeups(wctx, "r1"), s.Wakeups(wctx, "r2"), s.Wakeups(wctx, "r3")
	Listening(t, s)
	Drain(r1)
	Drain(r2)
	Drain(r3)
	must(t, s.PutAnswer(ctx, answer("p", 1, "yes"), t0))
	if !Signalled(r1, 5*time.Second) {
		t.Fatal("the owner was not woken by its answer")
	}
	if Signalled(r2, 300*time.Millisecond) || Signalled(r3, 0) {
		t.Error("a replica the answer is not for was woken")
	}
	takeAnswers(t, s, "r1", 10)
	must(t, s.PutOutcome(ctx, round("p", 1), []byte("done"), t0))
	if !Signalled(r2, 5*time.Second) {
		t.Fatal("the waiter was not woken by its outcome")
	}
	if Signalled(r1, 300*time.Millisecond) || Signalled(r3, 0) {
		t.Error("a replica the outcome is not for was woken")
	}
	must(t, s.PutAnswer(ctx, answer("p", 2, "yes"), t0))
	if !Signalled(r1, 5*time.Second) { // else its late signal could pass for the take-back's
		t.Fatal("the owner was not woken by its second answer")
	}
	Drain(r1)
	if back, err := s.TakeBack(ctx, round("p", 2), "r2", t0); err != nil || !back {
		t.Fatalf("TakeBack = %v, %v; want true", back, err)
	}
	if !Signalled(r1, 5*time.Second) {
		t.Fatal("the owner was not woken by the take-back")
	}
	Drain(r1)
	giveUp(t, s, round("p", 2))
	if !Signalled(r1, 5*time.Second) {
		t.Fatal("the owner was not woken by the give-up")
	}
	if Signalled(r2, 300*time.Millisecond) || Signalled(r3, 0) {
		t.Error("a replica the take-back and the give-up are not for was woken")
	}

	for i := range 1000 {
		must(t, s.PutAnswer(ctx, answer("burst", i+1, "yes"), t0))
	}
	time.Sleep(2 * time.Second) // a store that notifies asynchronously delivers the burst meanwhile; nothing reads
	if !Signalled(r1, 0) {
		t.Fatal("no signal pending after the burst")
	}
	if Signalled(r1, 300*time.Millisecond) {
		t.Error("a second signal pending after the burst, want them coalesced into one")
	}

	cancel()
	select {
	case _, ok := <-r1:
		if ok {
			if _, ok := <-r1; ok {
				t.Error("the channel is open after its context ended")
			}
		}
	case <-time.After(5 * time.Second):
		t.Error("the channel is not closed after its context ended")
	}
	ended := s.Wakeups(wctx, "r1")
	if _, ok := <-ended; ok {
		t.Error("Wakeups under an ended context gave an open channel")
	}
}

// Every Relay method under an ended context returns the context's error and changes nothing, as
// Store's (callsUnderAnEndedContextFailAndChangeNothing); Wakeups gives a closed channel. A
// store.Relay method with no call here fails the test.
func relayCallsUnderAnEndedContextFailAndChangeNothing(t *testing.T, s RelayStore) {
	must(t, s.PutAnswer(ctx, answer("held", 1, "yes"), t0))
	must(t, s.PutAnswer(ctx, answer("taken", 1, "yes"), t0))
	if got := takeAnswers(t, s, "r1", 1); len(got) != 1 || got[0].Park != "held" {
		t.Fatalf("took %+v, want held", got)
	}
	must(t, s.PutAnswer(ctx, answer("back", 1, "yes"), t0))
	ended, cancel := context.WithCancel(ctx)
	cancel()
	calls := map[string]func() error{
		"SpendRound":  func() error { return s.SpendRound(ended, round("new", 1), t0, t0.Add(parkTime)) },
		"PutAnswer":   func() error { return s.PutAnswer(ended, answer("new2", 1, "yes"), t0) },
		"TakeAnswers": func() error { _, err := s.TakeAnswers(ended, "r1", t0, 10); return err },
		"TakeBack":    func() error { _, err := s.TakeBack(ended, round("back", 1), "r2", t0); return err },
		"GiveUp":      func() error { _, _, err := s.GiveUp(ended, round("back", 1), "r2", t0); return err },
		"GivenUp": func() error {
			_, err := s.GivenUp(ended, "r1", []store.RelayRound{round("held", 1)}, t0)
			return err
		},
		"PutOutcome":  func() error { return s.PutOutcome(ended, round("held", 1), []byte("x"), t0) },
		"TakeOutcome": func() error { _, _, err := s.TakeOutcome(ended, round("held", 1), "r2", t0); return err },
		"Wakeups": func() error {
			if _, ok := <-s.Wakeups(ended, "r1"); ok {
				return errors.New("an open channel")
			}
			return context.Canceled
		},
	}
	typ := reflect.TypeFor[store.Relay]()
	for i := range typ.NumMethod() {
		m := typ.Method(i).Name
		call, ok := calls[m]
		if !ok {
			t.Errorf("store.Relay.%s has no call under an ended context here: add one", m)
			continue
		}
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s under an ended context: err = %v, want context.Canceled", m, err)
		}
	}
	if len(calls) != typ.NumMethod() {
		t.Errorf("%d calls for %d store.Relay methods", len(calls), typ.NumMethod())
	}

	// Nothing changed: the new rounds are unspent, the answers held and taken as they were.
	must(t, s.SpendRound(ctx, round("new", 1), t0, t0.Add(parkTime)))
	must(t, s.SpendRound(ctx, round("new2", 1), t0, t0.Add(parkTime)))
	if got := takeAnswers(t, s, "r1", 10); len(got) != 2 {
		t.Errorf("took %+v, want taken and back, still held", got)
	}
	must(t, s.PutOutcome(ctx, round("held", 1), []byte("x"), t0)) // no outcome was put under the ended context
}
