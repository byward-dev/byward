package logging

import (
	"sync"
	"time"
)

// Limiter rate-limits log events per source (ADR-0021 §5): at most burst events per source in each
// window; the rest are counted and reported as `suppressed=N` on the next event that passes.
type Limiter struct {
	burst   int
	window  time.Duration
	maxKeys int
	now     func() time.Time

	mu        sync.Mutex
	sources   map[string]*limit
	overflow  *limit // shared by new sources while the table is full; nil until then
	lastSweep time.Time
}

type limit struct {
	start      time.Time
	passed     int
	suppressed int
}

// NewLimiter allows burst events per source per window and tracks at most maxKeys sources. When a
// new source finds the table full, sources whose window has ended are dropped, at most once per
// window (the same throttle as internal/ratelimit/ratelimit.go's sweep and
// internal/apptoken/apptoken.go's prune; each drops by its own rule); if the table is still full,
// the new source shares one overflow entry with the same limit, as ratelimit's overflow bucket
// (#904). An attacker cycling addresses can neither flood the log nor grow the map, and a full
// table is summarised, not dropped silently: what the overflow entry suppressed, and a dropped
// source's unreported count, are reported with the overflow entry's next event or, once the table
// has room, the next new source's first.
func NewLimiter(burst int, window time.Duration, maxKeys int, now func() time.Time) *Limiter {
	return &Limiter{burst: burst, window: window, maxKeys: maxKeys, now: now, sources: map[string]*limit{}}
}

// Allow reports whether an event from source may be logged, and how many events were suppressed
// since the last one that was: from source, or, on the overflow entry's events and a new source's
// first, from the sources that shared the overflow entry or were dropped from a full table.
func (l *Limiter) Allow(source string) (ok bool, suppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s := l.sources[source]
	if s == nil {
		if len(l.sources) >= l.maxKeys && now.Sub(l.lastSweep) >= l.window {
			l.lastSweep = now
			l.dropEnded(now)
		}
		if len(l.sources) < l.maxKeys {
			s = &limit{start: now}
			l.sources[source] = s
			if l.overflow != nil { // the table has room again: the first new source reports what the overflow entry holds
				s.suppressed, l.overflow.suppressed = l.overflow.suppressed, 0
			}
		} else {
			s = l.overflowEntry(now)
		}
	}
	if now.Sub(s.start) >= l.window {
		s.start, s.passed = now, 0
	}
	if s.passed >= l.burst {
		s.suppressed++
		return false, 0
	}
	s.passed++
	suppressed, s.suppressed = s.suppressed, 0
	return true, suppressed
}

func (l *Limiter) overflowEntry(now time.Time) *limit {
	if l.overflow == nil {
		l.overflow = &limit{start: now}
	}
	return l.overflow
}

// dropEnded drops the sources whose window has ended; their unreported counts move to the overflow
// entry, so they are reported with its next event.
func (l *Limiter) dropEnded(now time.Time) {
	for k, s := range l.sources {
		if now.Sub(s.start) >= l.window {
			l.overflowEntry(now).suppressed += s.suppressed
			delete(l.sources, k)
		}
	}
}
