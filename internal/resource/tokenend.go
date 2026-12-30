package resource

import (
	"context"
	"time"
)

// TokenEnd is when byward stops acting for a token it admitted: the one rule for a long-lived stream,
// which outlives the check Guard made as it was opened. A gateway's client streams, its own GETs and
// listens at its upstreams, the relay's streams and the stdio bridge's all end on it.
type TokenEnd struct {
	// Revoked reports whether id's token is revoked by now, as its validator's deny-list check would
	// judge it on its next use; a deny list too stale to read counts as revoked. Nil: never.
	Revoked func(id Identity) bool
	Now     func() time.Time
	// Every is how often a quiet stream's token is checked.
	Every time.Duration
	// OutlivesExpiry keeps a stream that was not primed open past its token's expiry, for a direct
	// resource: only a revocation then ends it, however long ago the token expired. Such a stream's
	// client may not get over its end: go-sdk v1.9.1 closes the whole session at the sixth without an
	// event ID (mcpstream.Primable), and no SDK opens an ended listen again. A gateway resource ends
	// every stream at expiry.
	OutlivesExpiry bool
}

// Ended reports whether byward no longer acts for id at now: its token is refused for its age, or
// revoked, when not nil, says it is revoked. Both are the moment its next request would be refused, so
// a client whose stream ends reconnects to a 401 and refreshes, and is not ended again and again.
func Ended(id Identity, now time.Time, revoked func(Identity) bool) bool {
	end := id.End()
	return !end.IsZero() && !now.Before(end) || revoked != nil && revoked(id)
}

// End is when byward stops acting for id because of its token's age; zero for never.
func (id Identity) End() time.Time {
	if id.RefusedFrom.IsZero() {
		return id.ExpiresAt
	}
	return id.RefusedFrom
}

// Stream watches the token of ctx's request for as long as a stream it opened. It is nil, whose
// methods say the token never ends, for a nil e and for a request without an identity (no
// authentication). primed says that the stream starts with an event ID of byward's, so its client gets
// over its end, and it ends at its token's expiry whatever OutlivesExpiry says: without OutlivesExpiry
// every stream does.
func (e *TokenEnd) Stream(ctx context.Context, primed bool) *TokenStream {
	id, ok := IdentityFrom(ctx)
	if e == nil || !ok {
		return nil
	}
	if e.OutlivesExpiry && !primed {
		id.ExpiresAt, id.RefusedFrom = time.Time{}, time.Time{} // never too old, still revocable: the deny list reads neither
	}
	s := &TokenStream{end: *e, id: id}
	s.t = time.NewTimer(s.next())
	return s
}

// TokenStream is one stream's token. Its owner calls Ended each time Due is ready, and before each
// message where byward writes the stream itself, and Stop once the stream is over. It is not safe for concurrent use.
type TokenStream struct {
	end TokenEnd
	id  Identity
	t   *time.Timer
}

// Due is ready when the token is to be checked: Every after the last check, or once it is refused for
// its age, unless the stream outlives that.
func (s *TokenStream) Due() <-chan time.Time {
	if s == nil {
		return nil
	}
	return s.t.C
}

// Ended reports whether the stream must end now, and sets when Due is ready next.
func (s *TokenStream) Ended() bool {
	if s == nil {
		return false
	}
	if Ended(s.id, s.end.Now(), s.end.Revoked) {
		return true
	}
	s.t.Reset(s.next())
	return false
}

// Revoked reports whether the token is revoked, and so not only too old: its client may get nothing more,
// where one that renews an old token may.
func (s *TokenStream) Revoked() bool {
	return s != nil && s.end.Revoked != nil && s.end.Revoked(s.id)
}

// next is how long until the next check.
func (s *TokenStream) next() time.Duration {
	end := s.id.End()
	if end.IsZero() {
		return s.end.Every
	}
	return min(s.end.Every, max(0, end.Sub(s.end.Now())))
}

// Stop releases the stream's timer.
func (s *TokenStream) Stop() {
	if s != nil {
		s.t.Stop()
	}
}
