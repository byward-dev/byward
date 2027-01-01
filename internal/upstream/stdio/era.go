package stdio

import (
	"sync"
	"time"
)

const (
	// legacyVerdictTTL is how long "this user's process is not modern" is kept, so one not-modern
	// verdict does not hold for the life of the proxy. It is kept on while the user has a live
	// legacy-era MCP session: the probe's process would count against the user's cap, and could evict
	// one of those sessions (#1323). A refused initialize ends it early (eras.refuted).
	legacyVerdictTTL = 10 * time.Minute
	// legacyVerdictFloor is how long a "not modern" verdict is kept whatever initialize is answered
	// (eras.refuted): a server that refuses every initialize is probed again once per floor, not at
	// each one, where a probe it never answers costs its user the whole probe timeout. As long as the
	// gateway's eraDropFloor, which counts from its last drop instead.
	legacyVerdictFloor = 30 * time.Second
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
	clock Clock
	// inSession reports whether user has a live legacy-era MCP session. It is called with mu held.
	inSession func(user string) bool
	mu        sync.Mutex
	byUser    map[string]eraVerdict // by Identity.user; those that no longer hold go as one is set
}

type eraVerdict struct {
	modern bool
	until  time.Time
}

// holds reports whether v, kept for user, still counts at now. e.mu is held.
func (e *eras) holds(user string, v eraVerdict, now time.Time) bool {
	return now.Before(v.until) || !v.modern && e.inSession(user)
}

// of is the verdict that holds for user; known is false when there is none.
func (e *eras) of(user string) (modern, known bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.byUser[user]
	if !ok || !e.holds(user, v, e.clock.Now()) {
		return false, false
	}
	return v.modern, true
}

// legacy reports a "not modern" verdict that holds for user.
func (e *eras) legacy(user string) bool {
	modern, known := e.of(user)
	return known && !modern
}

// refuted drops a "not modern" verdict for user that is at least legacyVerdictFloor old: a process of
// theirs just answered initialize as a 2026-07-28 server does, so the server may have changed since,
// as when a new version of it started (#1409). The user's next modern-era request probes again. A
// modern verdict stays. The gateway has the same rule for its own record (gateway.dropLegacyVerdict), and
// sends the request again as 2026-07-28. That reaches the new process only if this has dropped the
// verdict: within the floor the bridge refuses it, and the gateway's caller too is served only after it.
func (e *eras) refuted(user string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.byUser[user]
	if ok && !v.modern && !e.clock.Now().Before(v.until.Add(legacyVerdictFloor-legacyVerdictTTL)) {
		delete(e.byUser, user)
	}
}

func (e *eras) set(user string, modern bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock.Now()
	for u, v := range e.byUser {
		if !e.holds(u, v, now) {
			delete(e.byUser, u)
		}
	}
	ttl := legacyVerdictTTL
	if modern {
		ttl = modernVerdictTTL
	}
	e.byUser[user] = eraVerdict{modern: modern, until: now.Add(ttl)}
}
