package resource

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// A stream ends when its token starts to be refused for its age, not at its exp and not at the next
// check after it, and at the first check that finds the token revoked. Fake time in the bubble.
func TestAStreamEndsWhenItsTokenDoes(t *testing.T) {
	const every = 15 * time.Second
	for name, c := range map[string]struct {
		exp, refused, revoked time.Duration // from the stream's start; 0: never
		outlives, primed      bool
		want                  time.Duration
	}{
		"refused between two checks":                {exp: 10 * time.Second, refused: 40 * time.Second, want: 40 * time.Second},
		"only an expiry":                            {exp: 20 * time.Second, want: 20 * time.Second},
		"revoked: at the next check":                {exp: time.Hour, refused: time.Hour, revoked: 20 * time.Second, want: 30 * time.Second},
		"revoked, a token without an expiry":        {revoked: time.Second, want: 15 * time.Second},
		"outliving its expiry, revoked hours later": {exp: time.Minute, refused: 90 * time.Second, revoked: 5*time.Hour + time.Second, outlives: true, want: 5*time.Hour + every},
		"outliving its expiry, revoked before":      {exp: time.Minute, refused: 90 * time.Second, revoked: 20 * time.Second, outlives: true, want: 30 * time.Second},
		"primed, so not outliving its expiry":       {exp: time.Minute, refused: 90 * time.Second, outlives: true, primed: true, want: 90 * time.Second},
		"primed, revoked before its expiry":         {exp: time.Minute, refused: 90 * time.Second, revoked: 20 * time.Second, outlives: true, primed: true, want: 30 * time.Second},
		"refused before a revocation is found":      {exp: 14 * time.Second, refused: 14 * time.Second, revoked: 5 * time.Second, want: 14 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				at := func(d time.Duration) time.Time {
					if d == 0 {
						return time.Time{}
					}
					return start.Add(d)
				}
				end := &TokenEnd{Now: time.Now, Every: every, OutlivesExpiry: c.outlives, Revoked: func(id Identity) bool {
					return id.Subject == "alice" && c.revoked != 0 && time.Since(start) >= c.revoked
				}}
				s := end.Stream(WithIdentity(context.Background(), Identity{Subject: "alice", ExpiresAt: at(c.exp), RefusedFrom: at(c.refused)}), c.primed)
				defer s.Stop()
				for !s.Ended() {
					if time.Since(start) > 6*time.Hour {
						t.Fatal("still going after six hours")
					}
					<-s.Due()
				}
				if got := time.Since(start); got != c.want {
					t.Fatalf("ended after %v, want %v", got, c.want)
				}
			})
		})
	}
}

// Without a rule, or without a signed-in caller, there is no token to end.
func TestAStreamWithoutATokenNeverEnds(t *testing.T) {
	var none *TokenEnd
	revoked := &TokenEnd{Now: time.Now, Every: time.Nanosecond, Revoked: func(Identity) bool { return true }}
	for name, s := range map[string]*TokenStream{
		"no rule":     none.Stream(WithIdentity(context.Background(), Identity{Subject: "alice"}), false),
		"no identity": revoked.Stream(context.Background(), false),
	} {
		if s.Ended() || s.Due() != nil {
			t.Errorf("%s: ended %v, due %v; want neither ever", name, s.Ended(), s.Due())
		}
		s.Stop()
	}
}
