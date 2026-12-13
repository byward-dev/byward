package storetest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// answerAllow records an Allow, so CollectDropsExpiredSpent can spend an answer as it spends a login.
func answerAllow(s store.Store, ctx context.Context, h [sha256.Size]byte, now, expiresAt time.Time) error {
	_, _, err := s.AnswerFlow(ctx, h, true, now, expiresAt)
	return err
}

// answerIs checks one AnswerFlow call's results.
func answerIs(t *testing.T, what string, answer, first bool, err error, wantAnswer, wantFirst bool) {
	t.Helper()
	if err != nil || answer != wantAnswer || first != wantFirst {
		t.Fatalf("%s: AnswerFlow = %v, %v, %v; want %v, %v, nil", what, answer, first, err, wantAnswer, wantFirst)
	}
}

// priorIs checks one PriorAnswer call's results.
func priorIs(t *testing.T, what string, allow, ok bool, err error, wantAllow, wantOK bool) {
	t.Helper()
	if err != nil || allow != wantAllow || ok != wantOK {
		t.Fatalf("%s: PriorAnswer = %v, %v, %v; want %v, %v, nil", what, allow, ok, err, wantAllow, wantOK)
	}
}

// The first answer to a flow is recorded and holds until the flow expires: the same answer again
// is not first, a different one is overruled by it, and PriorAnswer reads it. Another flow is
// independent, and an Allow is told from a Deny. Once the record has expired it counts as absent,
// and a new answer is first again. An expiry not after now is ErrInvalid and records nothing, as
// for spentOnceUntilItsExpiry.
func theFirstAnswerToAFlowHoldsUntilItsExpiry(t *testing.T, s store.Store) {
	a, b, c := sha256.Sum256([]byte("flow-a")), sha256.Sum256([]byte("flow-b")), sha256.Sum256([]byte("flow-c"))
	expires := t0.Add(10 * time.Minute)

	allow, ok, err := s.PriorAnswer(ctx, a, t0)
	priorIs(t, "before any answer", allow, ok, err, false, false)
	answer, first, err := s.AnswerFlow(ctx, a, true, t0, expires)
	answerIs(t, "the first answer", answer, first, err, true, true)
	answer, first, err = s.AnswerFlow(ctx, a, true, t0.Add(time.Minute), expires)
	answerIs(t, "the same answer again", answer, first, err, true, false)
	answer, first, err = s.AnswerFlow(ctx, a, false, t0.Add(time.Minute), expires)
	answerIs(t, "a different answer", answer, first, err, true, false)
	allow, ok, err = s.PriorAnswer(ctx, a, expires.Add(-tick))
	priorIs(t, "just before expiry", allow, ok, err, true, true)
	answer, first, err = s.AnswerFlow(ctx, a, false, expires.Add(-tick), expires.Add(10*time.Minute))
	answerIs(t, "a different answer just before expiry", answer, first, err, true, false)

	answer, first, err = s.AnswerFlow(ctx, b, false, t0, expires)
	answerIs(t, "a Deny to another flow", answer, first, err, false, true)
	answer, first, err = s.AnswerFlow(ctx, b, true, t0.Add(time.Minute), expires)
	answerIs(t, "an Allow after the Deny", answer, first, err, false, false)
	answer, first, err = s.AnswerFlow(ctx, b, false, t0.Add(time.Minute), expires)
	answerIs(t, "the Deny again", answer, first, err, false, false)
	allow, ok, err = s.PriorAnswer(ctx, b, t0)
	priorIs(t, "the other flow", allow, ok, err, false, true)

	allow, ok, err = s.PriorAnswer(ctx, a, expires)
	priorIs(t, "at expiry", allow, ok, err, false, false)
	answer, first, err = s.AnswerFlow(ctx, a, false, expires, expires.Add(10*time.Minute))
	answerIs(t, "an answer after expiry", answer, first, err, false, true)
	allow, ok, err = s.PriorAnswer(ctx, a, expires)
	priorIs(t, "the answer that replaced the expired one", allow, ok, err, false, true)

	_, _, err = s.AnswerFlow(ctx, c, true, t0, t0)
	wantErr(t, "an expiry not after now", err, store.ErrInvalid)
	// The refused answer recorded nothing: an answer to c before t0, while a record expiring at t0
	// would still count, is the first.
	answer, first, err = s.AnswerFlow(ctx, c, false, t0.Add(-time.Minute), t0.Add(time.Minute))
	answerIs(t, "after the refused answer", answer, first, err, false, true)
}

// Whatever the interleaving, exactly one of many concurrent answers to a flow, Allows and Denies
// mixed, is first, and every call reports that one's answer.
func concurrentAnswersToAFlowHaveOneWinner(t *testing.T, s store.Store) {
	h := sha256.Sum256([]byte("flow-a"))
	const n = 32
	type result struct{ answer, first bool }
	results := make([]result, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			results[i].answer, results[i].first, errs[i] = s.AnswerFlow(ctx, h, i%2 == 0, t0, t0.Add(10*time.Minute))
		})
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range errs {
		if err != nil {
			t.Fatalf("answer %d: %v", i, err)
		}
		if results[i].first {
			if winner >= 0 {
				t.Fatalf("answers %d and %d were both first", winner, i)
			}
			winner = i
		}
	}
	if winner < 0 {
		t.Fatal("no answer was first")
	}
	want := winner%2 == 0
	for i, r := range results {
		if r.answer != want {
			t.Fatalf("answer %d reports %v, but the first answer was %v", i, r.answer, want)
		}
	}
}

// PriorAnswer is a fast path read beside AnswerFlow, which decides: a read that races the answers,
// as one replica's read races another's write, finds no answer or the one AnswerFlow records, never
// another.
func aPriorAnswerReadNeverDisagreesWithTheRecordedAnswer(t *testing.T, s store.Store) {
	const flows, n = 8, 8
	expires := t0.Add(10 * time.Minute)
	var wg sync.WaitGroup
	start := make(chan struct{})
	answers := make([][]bool, flows)
	read := make([][]struct{ allow, ok bool }, flows)
	errs := make(chan error, flows*n*2)
	for f := range flows {
		h := sha256.Sum256(fmt.Appendf(nil, "flow-%d", f))
		answers[f], read[f] = make([]bool, n), make([]struct{ allow, ok bool }, n)
		for i := range n {
			wg.Go(func() {
				<-start
				r, _, err := s.AnswerFlow(ctx, h, (f+i)%2 == 0, t0, expires)
				answers[f][i] = r
				errs <- err
			})
			wg.Go(func() {
				<-start
				allow, ok, err := s.PriorAnswer(ctx, h, t0)
				read[f][i].allow, read[f][i].ok = allow, ok
				errs <- err
			})
		}
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	for f := range flows {
		want := answers[f][0]
		for i := range n {
			if answers[f][i] != want {
				t.Fatalf("flow %d: answers report %v and %v", f, want, answers[f][i])
			}
			if r := read[f][i]; r.ok && r.allow != want {
				t.Fatalf("flow %d: a racing PriorAnswer read %v, but AnswerFlow recorded %v", f, r.allow, want)
			}
		}
		allow, ok, err := s.PriorAnswer(ctx, sha256.Sum256(fmt.Appendf(nil, "flow-%d", f)), t0)
		priorIs(t, fmt.Sprintf("flow %d after the race", f), allow, ok, err, want, true)
	}
}
