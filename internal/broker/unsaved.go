package broker

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
)

// retryRevocationsEvery is how often the revocations the store failed to save are tried again: as
// often as the deny list syncs, so one saved by a retry reaches the other replicas about as soon as
// any revocation does.
const retryRevocationsEvery = 5 * time.Second

// maxUnsavedRevocations bounds the revocations this replica holds for a retry, one per grant. An entry
// needs a live grant whose revocation failed, and no grant can be stored while writes fail, so one user
// can fill at most MaxGrantsPerSubject + MaxPendingGrantsPerSubject of them. Past the bound a failed
// revocation is logged and audited as any other and ends the grant's access tokens on this replica,
// but is not retried: it waits for the next request that finds the grant to be revoked (#1319).
const maxUnsavedRevocations = 10000

// unsavedRevocation is a grant this replica decided to revoke while the store could not.
type unsavedRevocation struct {
	grantID, clientID, why string
	resource               string // the request's, which the retry's audit record has no request to read from
}

// unsavedRevocations are the revocations to try again, the next one first. They are held in memory
// only: the store is what failed, so a process that ends first loses them (security-posture, Known gaps).
type unsavedRevocations struct {
	mu      sync.Mutex
	pending []unsavedRevocation
}

// add holds u for a retry. held is false when the list is full; known is true when u's grant was
// already held.
func (l *unsavedRevocations) add(u unsavedRevocation) (held, known bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.index(u.grantID) >= 0 {
		return true, true
	}
	if len(l.pending) >= maxUnsavedRevocations {
		return false, false
	}
	l.pending = append(l.pending, u)
	return true, false
}

// remove drops the grant's entry, and reports whether there was one.
func (l *unsavedRevocations) remove(grantID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.index(grantID)
	if i < 0 {
		return false
	}
	l.pending = slices.Delete(l.pending, i, i+1)
	return true
}

// postpone moves the grant's entry, when it still has one, behind the others.
func (l *unsavedRevocations) postpone(grantID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.index(grantID); i >= 0 {
		u := l.pending[i]
		l.pending = append(slices.Delete(l.pending, i, i+1), u)
	}
}

func (l *unsavedRevocations) list() []unsavedRevocation {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.pending)
}

// index is the grant's place in the list, -1 without one. Callers hold l.mu.
func (l *unsavedRevocations) index(grantID string) int {
	return slices.IndexFunc(l.pending, func(u unsavedRevocation) bool { return u.grantID == grantID })
}

// notRevoked is the end of a revocation the store failed: the deny list still ends the grant's access
// tokens on this replica, the revocation is held for a retry, and the log and the audit stream say it
// failed, the audit once for a grant already held. The audit's success comes from the retry that saves it.
func (b *Broker) notRevoked(r *http.Request, clientID, grantID, why string, err error) {
	b.deny.Add(grantID)
	held, known := b.unsaved.add(unsavedRevocation{grantID: grantID, clientID: clientID, why: why, resource: logging.Resource(r.Context())})
	msg := "revoking a grant failed; trying again in the background"
	if !held {
		msg = "revoking a grant failed, and too many others wait for a retry; not trying this one again"
	}
	b.cfg.Log.ErrorContext(r.Context(), msg, "error", err, "grant_id", grantID)
	if !known {
		b.cfg.Audit.Record(r, audit.Event{Name: audit.GrantRevoked, Outcome: audit.Failure, Reason: why, ClientID: clientID, GrantID: grantID})
	}
}

// RetryRevocations tries the revocations the store failed to save again, every retryRevocationsEvery
// until ctx ends (#1319). A failure is logged once until a pass succeeds.
func (b *Broker) RetryRevocations(ctx context.Context) {
	t := time.NewTicker(retryRevocationsEvery)
	defer t.Stop()
	var failing logging.Failing
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		switch err := b.retryUnsaved(ctx); {
		case err == nil:
			failing.Recovered()
		case ctx.Err() == nil && failing.First():
			b.cfg.Log.ErrorContext(ctx, "retrying the revocations that failed before failed; trying on", "error", err)
		}
	}
}

// retryUnsaved is one pass over the revocations held for a retry. It renews each grant's deny-list
// entry, which the list forgets after store.GrantRevocationRetention. Each store call is bounded by
// StoreCallTimeout, and the pass stops at its first failure, with that grant put behind the others: a
// store that hangs costs one bound a pass, and one grant that keeps failing does not hold up the rest.
func (b *Broker) retryUnsaved(ctx context.Context) error {
	pending := b.unsaved.list()
	for _, u := range pending {
		b.deny.Add(u.grantID)
	}
	for _, u := range pending {
		if err := b.retryRevocation(ctx, u); err != nil {
			b.unsaved.postpone(u.grantID)
			return err
		}
	}
	return nil
}

// LastRevocations tries each revocation still not saved once more, for a process about to close its
// store, within ctx and StoreCallTimeout in all, and logs how many are lost with the process.
func (b *Broker) LastRevocations(ctx context.Context) {
	pending := b.unsaved.list()
	if len(pending) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, StoreCallTimeout)
	defer cancel()
	var last error
	for _, u := range pending {
		if err := b.retryRevocation(ctx, u); err != nil {
			last = err
		}
	}
	if n := len(b.unsaved.list()); n > 0 {
		b.cfg.Log.ErrorContext(ctx, "stopping with revocations the store never saved: "+strconv.Itoa(n)+"; their grants still work on other replicas and after a restart", "error", last)
	}
}

// retryRevocation revokes u's grant as of now, which covers what another replica issued since. A
// grant that is gone is done too, without an audit record: this replica cannot tell its own write that
// took effect although it failed from another replica's revocation, which that one audited, or the
// grant's expiry.
func (b *Broker) retryRevocation(ctx context.Context, u unsavedRevocation) error {
	ctx, cancel := context.WithTimeout(ctx, StoreCallTimeout)
	defer cancel()
	err := b.cfg.Store.RevokeGrant(ctx, u.grantID, b.cfg.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		if b.unsaved.remove(u.grantID) {
			b.cfg.Log.InfoContext(ctx, "a revocation that failed before needs no retry: the grant is gone", "grant_id", u.grantID)
		}
	case err != nil:
		return err
	default:
		b.unsaved.remove(u.grantID)
		b.cfg.Audit.Record(nil, audit.Event{Name: audit.GrantRevoked, Outcome: audit.Success, Reason: u.why, ClientID: u.clientID, GrantID: u.grantID, Resource: u.resource})
		b.cfg.Log.InfoContext(ctx, "a revocation that failed before is saved", "grant_id", u.grantID)
	}
	return nil
}
