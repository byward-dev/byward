package store

import (
	"context"
	"crypto/sha256"
	"time"
)

// Bounded is s with each call an OAuth request makes bounded by d from its start (#1109): a store
// that stops answering without closing its connections (a hung server, a partition, a stalled
// failover) then fails the call with context.DeadlineExceeded after d, which the broker answers as
// any store failure, instead of holding the request until its client gives up. A caller whose own
// context ends first still gets that context's error.
//
// Revocations, the Events methods and Collect are passed on as they are: no OAuth request waits on
// them, and the server's background loops that make them bound each call themselves (#1180): the
// deny list's sync, the gateway's reading of the other replicas' changes, the restore check and the
// shared rate limits' sweep by broker.StoreCallTimeout, the collection by its own longer bound. Bounded has only store.Store's methods,
// so a capability outside it (store.Relay, Ping) is reached through s itself, never through Bounded.
func Bounded(s Store, d time.Duration) Store { return bounded{Store: s, d: d} }

type bounded struct {
	Store
	d time.Duration
}

func (b bounded) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, b.d)
}

func (b bounded) CreateGrant(ctx context.Context, g Grant, max int) (Grant, []string, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.CreateGrant(ctx, g, max)
}

func (b bounded) Grant(ctx context.Context, id string) (Grant, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.Grant(ctx, id)
}

func (b bounded) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RevokeGrant(ctx, id, at)
}

func (b bounded) UpdateGrant(ctx context.Context, id string, expiresAt time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.UpdateGrant(ctx, id, expiresAt)
}

func (b bounded) SetIdPTokens(ctx context.Context, id string, sealed []byte) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.SetIdPTokens(ctx, id, sealed)
}

func (b bounded) RevokeSubject(ctx context.Context, subject string, before, at time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RevokeSubject(ctx, subject, before, at)
}

func (b bounded) RevokeAll(ctx context.Context, before, at time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RevokeAll(ctx, before, at)
}

func (b bounded) PutCode(ctx context.Context, c PendingCode) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.PutCode(ctx, c)
}

func (b bounded) ConsumeCode(ctx context.Context, grantID string, now time.Time) (PendingCode, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.ConsumeCode(ctx, grantID, now)
}

func (b bounded) SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.SpendLogin(ctx, hash, now, expiresAt)
}

func (b bounded) SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.SpendAssertion(ctx, hash, now, expiresAt)
}

func (b bounded) PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.PriorAnswer(ctx, hash, now)
}

func (b bounded) AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.AnswerFlow(ctx, hash, allow, now, expiresAt)
}

func (b bounded) PutRefreshToken(ctx context.Context, t RefreshToken) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.PutRefreshToken(ctx, t)
}

func (b bounded) RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (RefreshToken, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RefreshToken(ctx, hash, now)
}

func (b bounded) RotateRefreshToken(ctx context.Context, r RotateRequest) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RotateRefreshToken(ctx, r)
}

func (b bounded) CreateClient(ctx context.Context, c Client, max int) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.CreateClient(ctx, c, max)
}

func (b bounded) Client(ctx context.Context, id string) (Client, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.Client(ctx, id)
}

func (b bounded) UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.UseClient(ctx, id, now, expires, minExtension)
}

func (b bounded) RememberConsent(ctx context.Context, c Consent) error {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.RememberConsent(ctx, c)
}

func (b bounded) Consent(ctx context.Context, k ConsentKey) (Consent, error) {
	ctx, cancel := b.bound(ctx)
	defer cancel()
	return b.Store.Consent(ctx, k)
}
