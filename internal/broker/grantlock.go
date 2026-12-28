package broker

import (
	"context"
	"sync"
)

// grantLocks serializes the refreshes of each grant on this replica, so two concurrent ones do not
// both spend the IdP's refresh token. A grant has a lock only while a refresh holds it or waits for
// it, so the locks are at most as many as the refreshes in flight. The zero value is ready to use.
type grantLocks struct {
	mu      sync.Mutex
	byGrant map[string]*grantLock
}

type grantLock struct {
	held  chan struct{} // one slot, as legacySession.opening in the gateway
	users int           // the refreshes holding it or waiting for it; guarded by grantLocks.mu
}

// lock waits until no other refresh of the grant is in flight and returns the call that lets the
// next one in, or ctx's error if ctx ends first.
func (l *grantLocks) lock(ctx context.Context, grantID string) (unlock func(), err error) {
	l.mu.Lock()
	g := l.byGrant[grantID]
	if g == nil {
		if l.byGrant == nil {
			l.byGrant = map[string]*grantLock{}
		}
		g = &grantLock{held: make(chan struct{}, 1)}
		l.byGrant[grantID] = g
	}
	g.users++
	l.mu.Unlock()
	select {
	case g.held <- struct{}{}:
		return func() { <-g.held; l.leave(grantID, g) }, nil
	case <-ctx.Done():
		l.leave(grantID, g)
		return nil, ctx.Err()
	}
}

// leave drops the grant's lock once no refresh uses it.
func (l *grantLocks) leave(grantID string, g *grantLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if g.users--; g.users == 0 {
		delete(l.byGrant, grantID)
	}
}
