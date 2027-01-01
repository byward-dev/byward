package storetest

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// Spent names a record of spent hashes by the SQL adapters' table for it.
type Spent string

// The records of spent hashes, and of consent answers, which are spent likewise: the first answer
// to a flow holds until the flow expires.
const (
	SpentLogins     Spent = "spent_logins"
	SpentAssertions Spent = "spent_assertions"
	ConsentAnswers  Spent = "consent_answers"
)

// spentRecords are the Spent records CollectDropsExpiredSpent checks, each with how to spend one.
var spentRecords = []struct {
	kind  Spent
	spend spendFunc
}{
	{SpentLogins, store.Store.SpendLogin},
	{SpentAssertions, store.Store.SpendAssertion},
	{ConsentAnswers, answerAllow},
}

// CollectDropsExpiredSpent checks that Collect drops spent logins, spent client assertions and
// consent answers once store.ClockMargin has passed since they expired, no sooner, so no record outgrows a lifetime's worth. An expired one already counts as
// absent, so Run cannot see it collected: open returns a new store with rows, the adapter's own
// count of a record's rows in that store, which shows it.
func CollectDropsExpiredSpent(t *testing.T, open func(t *testing.T) (store.Store, func(Spent) int)) {
	for _, tc := range spentRecords {
		t.Run(string(tc.kind), func(t *testing.T) {
			s, rows := open(t)
			must(t, tc.spend(s, ctx, sha256.Sum256([]byte("x")), t0, t0.Add(time.Minute)))
			must(t, s.Collect(ctx, t0.Add(time.Minute+store.ClockMargin-tick)))
			if n := rows(tc.kind); n != 1 {
				t.Fatalf("before the margin ends: %d rows, want 1", n)
			}
			must(t, s.Collect(ctx, t0.Add(time.Minute+store.ClockMargin)))
			if n := rows(tc.kind); n != 0 {
				t.Fatalf("at its end: %d rows, want 0", n)
			}
		})
	}
}
