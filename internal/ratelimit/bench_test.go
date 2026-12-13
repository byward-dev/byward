package ratelimit

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// benchKeys is the production table size, maxRateLimitKeys in internal/server/wire_ratelimit.go.
const benchKeys = 100000

// BenchmarkAllow is what each OAuth request pays the per-address limit (#906, for the sizing page),
// on a table holding one address and on a full one (benchKeys addresses, every bucket draining, so
// none can be dropped):
//   - addr=known: an address with a bucket;
//   - addr=new: a new address, counted in the overflow bucket, between two sweeps;
//   - addr=new-sweep: a new address when a sweep is due, scanning the whole table (once a second at
//     most, whatever the request rate).
func BenchmarkAllow(b *testing.B) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	for _, tc := range []struct {
		name  string
		keys  int
		ip    string
		sweep bool
	}{
		{"table=one/addr=known", 1, "10.0.0.0", false},
		{"table=full/addr=known", benchKeys, "10.0.0.0", false},
		{"table=full/addr=new", benchKeys, "192.0.2.1", false},
		{"table=full/addr=new-sweep", benchKeys, "192.0.2.1", true},
	} {
		// A budget no benchmark loop spends, so every take is let through and the buckets stay
		// draining: one token taken from each.
		l := New(map[string]int{Token: 1 << 30}, benchKeys, clock, nil)
		for i := range tc.keys {
			if ok, _, _ := l.Allow(context.Background(), Token, fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)); !ok {
				b.Fatalf("filling: address %d refused", i)
			}
		}
		b.Run(tc.name, func(b *testing.B) {
			_, _, _ = l.Allow(context.Background(), Token, tc.ip) // the first new address sweeps; the loop then measures between sweeps
			for b.Loop() {
				if tc.sweep {
					l.tables[Token].lastSweep = time.Time{} // a sweep is due; the clock stands, so no bucket refills
				}
				if ok, _, _ := l.Allow(context.Background(), Token, tc.ip); !ok {
					b.Fatal("refused")
				}
			}
		})
	}
}
