package stdio

import (
	"sync"
	"time"
)

const (
	// legacyVerdictTTL is how long "this user's process is not modern" is kept, so one not-modern
	// verdict does not hold for the life of the proxy.
	legacyVerdictTTL = 10 * time.Minute
	// modernVerdictTTL is how long "this user's process is modern" outlives the probe that found it,
	// for the user's later processes: one that is slow to start is not taken for a legacy one. A
	// process already found modern stays so for its life (userConn.modern).
	modernVerdictTTL = 24 * time.Hour
)

// eras is what the proxy has learned about the upstream's era, for each user from that user's own
// processes. A process serves one user, who may decide what it answers, so its answer never decides
// for another user (#1323). The gateway keeps a second record of its own per caller (gateway.eraState,
// eraOf): it also holds the probe that runs and when a verdict was last dropped, and keeps both eras
// for its EraFor.
type eras struct {
	clock  Clock
	mu     sync.Mutex
	byUser map[string]eraVerdict // by Identity.user; the expired ones go as one is set
}

type eraVerdict struct {
	modern bool
	until  time.Time
}

// of is the fresh verdict kept for user; known is false when there is none.
func (e *eras) of(user string) (modern, known bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.byUser[user]
	if !ok || !e.clock.Now().Before(v.until) {
		return false, false
	}
	return v.modern, true
}

// legacy reports a fresh "not modern" verdict for user.
func (e *eras) legacy(user string) bool {
	modern, known := e.of(user)
	return known && !modern
}

func (e *eras) set(user string, modern bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock.Now()
	for u, v := range e.byUser {
		if !now.Before(v.until) {
			delete(e.byUser, u)
		}
	}
	ttl := legacyVerdictTTL
	if modern {
		ttl = modernVerdictTTL
	}
	e.byUser[user] = eraVerdict{modern: modern, until: now.Add(ttl)}
}
