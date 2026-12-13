package memory

import (
	"testing"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
)

func TestCollectDropsExpiredSpentRecords(t *testing.T) {
	storetest.CollectDropsExpiredSpent(t, func(t *testing.T) (store.Store, func(storetest.Spent) int) {
		s := New()
		return s, func(kind storetest.Spent) int {
			switch kind {
			case storetest.SpentLogins:
				return len(s.logins)
			case storetest.SpentAssertions:
				return len(s.asserts)
			case storetest.ConsentAnswerRecords:
				return len(s.answers)
			}
			t.Fatalf("no count for %s", kind)
			return 0
		}
	})
}
