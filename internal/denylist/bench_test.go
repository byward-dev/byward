package denylist

import (
	"fmt"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// BenchmarkDenied is the deny-list check every MCP request pays (ADR-0024 §10), on an empty list
// and on a large one (list=large): 10,000 revoked grants and 1,000 subject cut-offs, all retained (one hour).
// Each size checks a token not revoked, one whose grant is revoked, and one issued before its
// subject's cut-off.
func BenchmarkDenied(b *testing.B) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	issued := now.Add(-time.Minute)
	for _, size := range []struct {
		name             string
		grants, subjects int
	}{{"list=empty", 0, 0}, {"list=large", 10000, 1000}} {
		var revs []store.Revocation
		for i := range size.grants {
			revs = append(revs, store.Revocation{GrantID: fmt.Sprintf("g-%d", i), At: now})
		}
		for i := range size.subjects {
			revs = append(revs, store.Revocation{Subject: fmt.Sprintf("s-%d", i), Before: now, At: now})
		}
		l := New(&source{revs: revs}, func() time.Time { return now })
		if err := l.Sync(ctx); err != nil {
			b.Fatal(err)
		}
		for _, tc := range []struct {
			name, grant, subject string
			want                 bool
		}{
			{"token=live", "g-live", "s-live", false},
			{"token=grant-revoked", "g-0", "s-live", size.grants > 0},
			{"token=subject-cut-off", "g-live", "s-0", size.subjects > 0},
		} {
			b.Run(size.name+"/"+tc.name, func(b *testing.B) {
				for b.Loop() {
					if d, err := l.Denied(tc.grant, tc.subject, issued); err != nil || d != tc.want {
						b.Fatalf("Denied = %v, %v; want %v", d, err, tc.want)
					}
				}
			})
		}
	}
}
