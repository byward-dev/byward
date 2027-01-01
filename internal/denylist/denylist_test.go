package denylist

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// source is a store.Revocations whose content and failure the test controls.
type source struct {
	mu   sync.Mutex
	revs []store.Revocation
	err  error
}

func (s *source) Revocations(context.Context) ([]store.Revocation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.Revocation(nil), s.revs...), s.err
}

// timedRevocations records how long each Revocations call of src took and how it ended, as
// timedEvents (internal/gateway/changes_test.go) does for store.Events.
type timedRevocations struct {
	src  store.Revocations
	mu   sync.Mutex
	took []time.Duration
	errs []error
}

func (r *timedRevocations) Revocations(ctx context.Context) ([]store.Revocation, error) {
	start := time.Now()
	revs, err := r.src.Revocations(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.took, r.errs = append(r.took, time.Since(start)), append(r.errs, err)
	return revs, err
}

func (s *source) set(revs []store.Revocation, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revs, s.err = revs, err
}

var ctx = context.Background()

func mustSync(t *testing.T, l *List) {
	t.Helper()
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
}

func denied(t *testing.T, l *List, grant, subject string, iat time.Time) bool {
	t.Helper()
	d, err := l.Denied(grant, subject, iat)
	if err != nil {
		t.Fatalf("Denied: %v", err)
	}
	return d
}

func TestRefusesEverythingBeforeTheFirstSync(t *testing.T) {
	l := New(&source{}, nil)
	if _, err := l.Denied("g", "u", time.Now()); !errors.Is(err, errStale) {
		t.Fatalf("Denied before any sync = %v, want errStale", err)
	}
}

func TestDeniesRevokedGrantsAndTokensIssuedUpToTheSubjectCutOff(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	cut := now.Add(-time.Minute)
	src := &source{revs: []store.Revocation{
		{GrantID: "revoked", Before: now, At: now},
		{Subject: "tid:cut", Before: cut, At: now},
		{Subject: "tid:cut", Before: cut.Add(-time.Hour), At: now}, // the latest cut-off wins, whatever the row order
	}}
	l := New(src, func() time.Time { return now })
	mustSync(t, l)
	cases := []struct {
		name, grant, subject string
		iat                  time.Time
		want                 bool
	}{
		{"revoked grant", "revoked", "tid:other", now, true},
		{"other grant", "fine", "tid:other", now, false},
		{"issued before the cut-off", "fine", "tid:cut", cut.Add(-time.Second), true},
		{"issued at the cut-off", "fine", "tid:cut", cut, true},
		{"issued after the cut-off", "fine", "tid:cut", cut.Add(time.Second), false},
		{"cut-off of another subject", "fine", "tid:other", cut.Add(-time.Hour), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := denied(t, l, tc.grant, tc.subject, tc.iat); got != tc.want {
				t.Errorf("denied = %v, want %v", got, tc.want)
			}
		})
	}
}

// revoke-all: an explicit All cut-off denies every subject's tokens issued up to it. A revocation
// that names nothing (a zero value, however it got there) denies nobody.
func TestTheRevokeAllCutOffDeniesEverySubjectAndAnEmptyRevocationNobody(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	cut := now.Add(-time.Minute)
	for _, tc := range []struct {
		name string
		revs []store.Revocation
		iat  time.Time
		want bool
	}{
		{"before the revoke-all cut-off", []store.Revocation{{All: true, Before: cut, At: now}}, cut.Add(-time.Second), true},
		{"at the revoke-all cut-off", []store.Revocation{{All: true, Before: cut, At: now}}, cut, true},
		{"after the revoke-all cut-off", []store.Revocation{{All: true, Before: cut, At: now}}, cut.Add(time.Second), false},
		{"the latest revoke-all wins", []store.Revocation{{All: true, Before: cut, At: now}, {All: true, Before: cut.Add(-time.Hour), At: now}}, cut.Add(-time.Second), true},
		{"a zero-value revocation", []store.Revocation{{}}, cut.Add(-time.Hour), false},
		{"a revocation with only times", []store.Revocation{{Before: now, At: now}}, cut.Add(-time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := New(&source{revs: tc.revs}, func() time.Time { return now })
			mustSync(t, l)
			for _, subject := range []string{"tid:alice", "tid:bob"} {
				if got := denied(t, l, "fine", subject, tc.iat); got != tc.want {
					t.Errorf("%s: denied = %v, want %v", subject, got, tc.want)
				}
			}
		})
	}
}

// A revocation's At can lie ahead of this replica's clock: the store takes the database's when that is later
// (#1317). It denies at once all the same, and no more than its cut-off covers.
func TestARevocationDatedInTheFutureDeniesAtOnce(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	cut, at := now.Add(-time.Minute), now.Add(2*time.Hour)
	for _, tc := range []struct {
		name            string
		rev             store.Revocation
		iat             time.Time
		want, othersToo bool // denied for the revoked grant and subject; for another grant of another subject
	}{
		{"revoke-user, issued before the cut-off", store.Revocation{Subject: "tid:alice", Before: cut, At: at}, cut.Add(-time.Second), true, false},
		{"revoke-user, issued after it", store.Revocation{Subject: "tid:alice", Before: cut, At: at}, cut.Add(time.Second), false, false},
		{"revoke-all, issued before the cut-off", store.Revocation{All: true, Before: cut, At: at}, cut.Add(-time.Second), true, true},
		{"revoke-all, issued after it", store.Revocation{All: true, Before: cut, At: at}, cut.Add(time.Second), false, false},
		{"a grant's", store.Revocation{GrantID: "g", Before: cut, At: at}, cut.Add(-time.Second), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := New(&source{revs: []store.Revocation{tc.rev}}, func() time.Time { return now })
			mustSync(t, l)
			if got := denied(t, l, "g", "tid:alice", tc.iat); got != tc.want {
				t.Errorf("denied = %v, want %v", got, tc.want)
			}
			if got := denied(t, l, "other", "tid:bob", tc.iat); got != tc.othersToo {
				t.Errorf("another subject's token: denied = %v, want %v", got, tc.othersToo)
			}
		})
	}
}

func TestListIsFreshThroughMaxStalenessAndStaleAfterUntilResynced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(&source{}, nil)
		mustSync(t, l)
		time.Sleep(MaxStaleness) // fake time inside the bubble
		if _, err := l.Denied("g", "u", time.Now()); err != nil {
			t.Fatalf("at exactly MaxStaleness: %v, want still fresh", err)
		}
		time.Sleep(time.Nanosecond)
		if _, err := l.Denied("g", "u", time.Now()); !errors.Is(err, errStale) {
			t.Fatalf("past MaxStaleness: %v, want errStale", err)
		}
		mustSync(t, l)
		if _, err := l.Denied("g", "u", time.Now()); err != nil {
			t.Fatalf("after a new sync: %v", err)
		}
	})
}

func TestFailedSyncKeepsContentButAges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{revs: []store.Revocation{{GrantID: "revoked", At: time.Now()}}}
		l := New(src, nil)
		mustSync(t, l)
		src.set(nil, errors.New("store down"))
		if err := l.Sync(ctx); err == nil {
			t.Fatal("Sync succeeded although the store failed")
		}
		if !denied(t, l, "revoked", "u", time.Now()) {
			t.Fatal("a failed sync dropped what the list knew")
		}
		time.Sleep(MaxStaleness + time.Second)
		if _, err := l.Denied("fine", "u", time.Now()); !errors.Is(err, errStale) {
			t.Fatalf("store down for longer than MaxStaleness: %v, want errStale", err)
		}
	})
}

func TestLocalRevocationIsImmediateAndOutlivesALaggingStoreUntilRetentionEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		mustSync(t, l)
		l.Add("mine")
		if !denied(t, l, "mine", "u", time.Now()) {
			t.Fatal("a local revocation is not effective at once")
		}
		mustSync(t, l) // the store does not have it (yet, or its write failed)
		if !denied(t, l, "mine", "u", time.Now()) {
			t.Fatal("a sync dropped a local revocation the store does not have")
		}
		time.Sleep(store.GrantRevocationRetention + time.Second)
		mustSync(t, l)
		if denied(t, l, "mine", "u", time.Now()) {
			t.Fatal("a local revocation was kept beyond GrantRevocationRetention")
		}
	})
}

func TestRunKeepsTheListFreshAndStopsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		mustSync(t, l)
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { l.Run(runCtx, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Second); close(done) }()

		src.set([]store.Revocation{{GrantID: "later", At: time.Now()}}, nil)
		time.Sleep(3 * MaxStaleness)
		synctest.Wait()
		if !denied(t, l, "later", "u", time.Now()) {
			t.Fatal("Run did not pick up a new revocation")
		}
		cancel()
		<-done
	})
}

// Run syncs every 5 s, the interval docs/reference/outbound-connections.md gives, as a literal, so
// moving syncInterval fails here (#1241). Fake time in the bubble.
func TestRunSyncsEveryFiveSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &timedRevocations{src: &source{}}
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { New(src, nil).Run(runCtx, slog.New(slog.DiscardHandler), time.Second); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		syncs := func() int {
			synctest.Wait()
			src.mu.Lock()
			defer src.mu.Unlock()
			return len(src.errs)
		}
		for want := range 3 {
			time.Sleep(5*time.Second - time.Nanosecond)
			if got := syncs(); got != want {
				t.Fatalf("%d syncs just under %v, want %d", got, time.Duration(want+1)*5*time.Second, want)
			}
			time.Sleep(time.Nanosecond)
			if got := syncs(); got != want+1 {
				t.Fatalf("%d syncs at %v, want %d", got, time.Duration(want+1)*5*time.Second, want+1)
			}
		}
	})
}

// A sync on a store that stops answering ends at Run's bound, and the next sync, on a store that
// answers again, makes the list fresh: one silent connection does not keep the list stale, and so
// every token refused, for good (#1180). Fake time in the bubble.
func TestRunEndsAHungSyncAtItsBoundAndSyncsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := memstore.New()
		src := &timedRevocations{src: ms}
		l := New(src, nil)
		mustSync(t, l)
		ms.Hang("Revocations")
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		var logs logsink.Buffer
		go func() { l.Run(runCtx, slog.New(slog.NewTextHandler(&logs, nil)), 2*time.Second); close(done) }()
		t.Cleanup(func() { cancel(); <-done })

		time.Sleep(MaxStaleness + 3*time.Second)
		synctest.Wait()
		if _, err := l.Denied("g", "u", time.Now()); !errors.Is(err, errStale) {
			t.Fatalf("Denied while every sync hangs = %v, want errStale", err)
		}
		ms.Resume("Revocations")
		time.Sleep(syncInterval + time.Second)
		synctest.Wait()
		if denied(t, l, "g", "u", time.Now()) {
			t.Fatal("an unrevoked grant was denied")
		}
		src.mu.Lock()
		defer src.mu.Unlock()
		hung := 0
		for i, err := range src.errs[1:] { // the first is mustSync's
			if err != nil {
				hung++
				if !errors.Is(err, context.DeadlineExceeded) || src.took[i+1] != 2*time.Second {
					t.Errorf("sync %d: %v after %v, want context.DeadlineExceeded after the bound, 2s", i+1, err, src.took[i+1])
				}
			}
		}
		if hung < 2 {
			t.Errorf("%d hung syncs, want Run to sync again after a hung sync ended", hung)
		}
		if out := logs.String(); !strings.Contains(out, "revocation list sync failed") || !strings.Contains(out, context.DeadlineExceeded.Error()) {
			t.Errorf("logs %q, want the failed sync with the deadline", out)
		}
	})
}

// operatorRevocations collects what the list reports through OnOperatorRevocation.
func operatorRevocations(l *List) *[]store.Revocation {
	var got []store.Revocation
	l.OnOperatorRevocation(func(r store.Revocation) { got = append(got, r) })
	return &got
}

// An operator revocation (a subject or every-subject cut-off) made while the list runs is reported
// once, at the first sync that finds it; grant revocations, which are audited where they are made,
// never are; nor is one made before the list was created (a restart), which the revoking command
// records.
func TestEachNewOperatorRevocationIsReportedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		before := time.Now().Add(-time.Minute)
		src.set([]store.Revocation{{Subject: "tid:old", Before: before, At: before}}, nil)
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		if len(*got) != 0 {
			t.Fatalf("a revocation from before the list was created was reported: %v", *got)
		}
		time.Sleep(time.Second)
		now := time.Now()
		user := store.Revocation{Subject: "tid:alice", Before: now, At: now}
		all := store.Revocation{All: true, Before: now, At: now}
		grant := store.Revocation{GrantID: "g1", Before: now, At: now}
		src.set([]store.Revocation{{Subject: "tid:old", Before: before, At: before}, user, all, grant}, nil)
		mustSync(t, l)
		mustSync(t, l)
		if len(*got) != 2 || (*got)[0] != user || (*got)[1] != all {
			t.Fatalf("reported %v, want the subject and the every-subject revocation once each", *got)
		}
	})
}

// A second revocation of the same subject is its own: reported too, even with the same cut-off.
func TestARepeatedRevocationOfTheSameSubjectIsReportedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		before := time.Now()
		first := store.Revocation{Subject: "tid:alice", Before: before, At: before}
		second := store.Revocation{Subject: "tid:alice", Before: before, At: before.Add(time.Second)}
		src.set([]store.Revocation{first, second}, nil)
		mustSync(t, l)
		if len(*got) != 2 {
			t.Fatalf("reported %v, want both revocations", *got)
		}
	})
}

// Setting an observer replaces the earlier one.
func TestOnOperatorRevocationReplacesTheEarlierObserver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		first := 0
		l.OnOperatorRevocation(func(store.Revocation) { first++ })
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		src.set([]store.Revocation{{Subject: "tid:alice", Before: now, At: now}}, nil)
		mustSync(t, l)
		if first != 0 || len(*got) != 1 {
			t.Fatalf("the earlier observer was called %d times after it was replaced; the new one %d", first, len(*got))
		}
	})
}

// The list reports a revocation only after it denies what the revocation covers.
func TestAnOperatorRevocationIsReportedOnlyOnceItIsEnforced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		enforced := false
		l.OnOperatorRevocation(func(store.Revocation) { enforced = denied(t, l, "g", "tid:alice", now.Add(-time.Second)) })
		src.set([]store.Revocation{{Subject: "tid:alice", Before: now, At: now}}, nil)
		mustSync(t, l)
		if !enforced {
			t.Fatal("the revocation was reported before the list denied the user's tokens")
		}
	})
}

// A failed sync reports nothing; the next good one reports what is new.
func TestAFailedSyncReportsNoOperatorRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		src.set([]store.Revocation{{Subject: "tid:alice", Before: now, At: now}}, errors.New("store down"))
		if err := l.Sync(ctx); err == nil {
			t.Fatal("the failing sync succeeded")
		}
		if len(*got) != 0 {
			t.Fatalf("a failed sync reported %v", *got)
		}
		src.set([]store.Revocation{{Subject: "tid:alice", Before: now, At: now}}, nil)
		mustSync(t, l)
		if len(*got) != 1 {
			t.Fatalf("reported %v after the store recovered, want the revocation once", *got)
		}
	})
}

// A cut-off first seen late, after a store outage longer than a grant's retention, is still reported.
func TestAnOperatorRevocationFirstSeenLateIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		src.set([]store.Revocation{{Subject: "tid:alice", Before: now, At: now}}, nil)
		time.Sleep(store.CutOffRetention - time.Second)
		mustSync(t, l)
		if len(*got) != 1 {
			t.Fatalf("reported %v, want the revocation once", *got)
		}
	})
}

// What the list remembers of reported revocations stays within the retention window: an older
// revocation is forgotten, never reported again although the store still returns it, and never
// remembered again. Forgetting has no other visible effect, so the bound is read from the field.
func TestTheReportedSetStaysWithinTheRetentionWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		rev := store.Revocation{Subject: "tid:alice", Before: now, At: now}
		src.set([]store.Revocation{rev}, nil)
		mustSync(t, l)
		if len(*got) != 1 {
			t.Fatalf("reported %v, want the revocation once", *got)
		}
		// Past a grant's retention, and to the end of a cut-off's, it is still remembered.
		for _, age := range []time.Duration{store.GrantRevocationRetention + time.Second, store.CutOffRetention} {
			time.Sleep(time.Until(now.Add(age)))
			mustSync(t, l)
			mustSync(t, l)
			if len(*got) != 1 {
				t.Fatalf("reported %v by %v after the revocation, want it once", *got, age)
			}
		}
		time.Sleep(time.Second)
		mustSync(t, l) // the store has not collected the row yet
		mustSync(t, l)
		if len(*got) != 1 {
			t.Fatalf("reported %v, want the expired revocation not reported again", *got)
		}
		if len(l.reported) != 0 {
			t.Fatalf("still remembering %d revocations past the retention window", len(l.reported))
		}
	})
}

// Each operator revocation is reported, even two at the same instant, or the same user revoked
// again.
func TestEachOperatorRevocationIsReportedEvenForTheSameSubjectOrInstant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &source{}
		l := New(src, nil)
		got := operatorRevocations(l)
		mustSync(t, l)
		time.Sleep(time.Second)
		now := time.Now()
		alice := store.Revocation{Subject: "tid:alice", Before: now, At: now}
		bob := store.Revocation{Subject: "tid:bob", Before: now, At: now}
		src.set([]store.Revocation{alice, bob}, nil)
		mustSync(t, l)
		time.Sleep(time.Second)
		later := time.Now()
		again := store.Revocation{Subject: "tid:alice", Before: later, At: later}
		src.set([]store.Revocation{alice, bob, again}, nil)
		mustSync(t, l)
		if len(*got) != 3 || (*got)[0] != alice || (*got)[1] != bob || (*got)[2] != again {
			t.Fatalf("reported %v, want alice, bob, then alice again", *got)
		}
	})
}
