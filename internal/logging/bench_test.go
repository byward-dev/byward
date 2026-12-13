package logging

import (
	"fmt"
	"testing"
	"time"
)

// benchSources and benchBurst are the audit stream's limit on unauthenticated events,
// unauthSources and unauthBurst in internal/audit/audit.go.
const (
	benchSources = 10000
	benchBurst   = 10
)

// BenchmarkAllow is what each unauthenticated audit event pays its per-source limit (#906, for the
// sizing page), on a table holding one source and on a full one (benchSources sources, none of
// whose minute has ended):
//   - source=known: a source the table holds;
//   - source=new: a new source, which shares the overflow entry between two sweeps;
//   - source=new-sweep: a new source when a sweep is due, scanning the whole table for ended minutes
//     (once a minute at most, whatever the event rate).
func BenchmarkAllow(b *testing.B) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		keys   int
		source string
		sweep  bool
	}{
		{"table=one/source=known", 1, "s-0", false},
		{"table=full/source=known", benchSources, "s-0", false},
		{"table=full/source=new", benchSources, "new", false},
		{"table=full/source=new-sweep", benchSources, "new", true},
	} {
		l := NewLimiter(benchBurst, time.Minute, benchSources, func() time.Time { return now })
		for i := range tc.keys {
			if ok, _ := l.Allow(fmt.Sprint("s-", i)); !ok {
				b.Fatalf("filling: source %d refused", i)
			}
		}
		b.Run(tc.name, func(b *testing.B) {
			l.Allow(tc.source) // the first new source sweeps; the loop then measures between sweeps
			for b.Loop() {
				if tc.sweep {
					l.lastSweep = time.Time{}
				}
				l.Allow(tc.source)
			}
		})
	}
}
