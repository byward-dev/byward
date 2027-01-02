// Package memory is an in-memory store adapter: for tests and single-node development. State is
// lost on restart, so it has no restore detection and a constant epoch.
package memory

import (
	"cmp"
	"context"
	"crypto/sha256"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// epoch is constant: an in-memory store is never restored from a backup (ADR-0007 §9).
const epoch = 1

// Store implements store.Store with one mutex; every method is one critical section, which makes
// ConsumeCode's conditional update atomic.
type Store struct {
	mu       sync.Mutex
	grants   map[string]store.Grant
	codes    map[string]*code // by grant ID: a grant has at most one code
	tokens   map[[sha256.Size]byte]*token
	revs     []store.Revocation
	clients  map[string]store.Client
	consents map[store.ConsentKey]store.Consent
	logins   map[[sha256.Size]byte]time.Time       // spent logins, by hash, until their expiry
	asserts  map[[sha256.Size]byte]time.Time       // spent client assertions, by hash, until their expiry
	answers  map[[sha256.Size]byte]flowAnswer      // consent answers, by the flow's hash
	events   []store.Event                         // lowest number first
	numbered int64                                 // the highest number PublishEvent gave
	relay    map[store.RelayRound]*relayRow        // relay.go
	relayed  int64                                 // the rows put, for the order of answers
	wakers   map[string]map[chan struct{}]struct{} // Wakeups' channels, by addressee
}

// flowAnswer is a recorded consent answer and its expiry.
type flowAnswer struct {
	allow   bool
	expires time.Time
}

// token is a stored refresh token with its successor, set when it is rotated.
type token struct {
	t         store.RefreshToken
	successor [sha256.Size]byte
}

type code struct {
	c        store.PendingCode
	consumed bool
}

var _ store.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{
		grants:   map[string]store.Grant{},
		codes:    map[string]*code{},
		tokens:   map[[sha256.Size]byte]*token{},
		clients:  map[string]store.Client{},
		consents: map[store.ConsentKey]store.Consent{},
		logins:   map[[sha256.Size]byte]time.Time{},
		asserts:  map[[sha256.Size]byte]time.Time{},
		answers:  map[[sha256.Size]byte]flowAnswer{},
		relay:    map[store.RelayRound]*relayRow{},
		wakers:   map[string]map[chan struct{}]struct{}{},
	}
}

// SpendLogin implements store.Logins.
func (s *Store) SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if until, ok := s.logins[hash]; ok && now.Before(until) {
		return store.ErrConsumed
	}
	s.logins[hash] = expiresAt
	return nil
}

// SpendAssertion implements store.ClientAssertions.
func (s *Store) SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if until, ok := s.asserts[hash]; ok && now.Before(until) {
		return store.ErrConsumed
	}
	s.asserts[hash] = expiresAt
	return nil
}

// PriorAnswer implements store.ConsentAnswers.
func (s *Store) PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return false, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.answers[hash]
	if !ok || !now.Before(a.expires) {
		return false, false, nil
	}
	return a.allow, true, nil
}

// AnswerFlow implements store.ConsentAnswers.
func (s *Store) AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return false, false, err
	}
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return false, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.answers[hash]; ok && now.Before(a.expires) {
		return a.allow, false, nil
	}
	s.answers[hash] = flowAnswer{allow: allow, expires: expiresAt}
	return allow, true, nil
}

// PublishEvent implements store.Events.
func (s *Store) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return 0, err
	}
	if err := e.CheckNew(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.numbered++
	e.ID = s.numbered
	s.events = append(s.events, e)
	return e.ID, nil
}

// EventsSince implements store.Events.
func (s *Store) EventsSince(ctx context.Context, after int64, limit int) ([]store.Event, int64, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var newest int64
	if n := len(s.events); n > 0 {
		newest = s.events[n-1].ID
	}
	i := sort.Search(len(s.events), func(i int) bool { return s.events[i].ID > after })
	var out []store.Event
	for _, e := range s.events[i:] {
		if len(out) == limit {
			break
		}
		out = append(out, e)
	}
	return out, newest, nil
}

// CreateGrant implements store.Grants.
func (s *Store) CreateGrant(ctx context.Context, g store.Grant, limit int) (store.Grant, []string, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.Grant{}, nil, err
	}
	if err := g.CheckNew(); err != nil {
		return store.Grant{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[g.ID]; ok {
		return store.Grant{}, nil, store.ErrExists
	}
	for _, r := range s.revs {
		if (r.All || r.Subject == g.Subject) && r.Before.After(g.CreatedAt) {
			return store.Grant{}, nil, store.ErrRevoked
		}
	}
	var evicted []string
	if limit > 0 && len(g.IdPTokens) > 0 {
		evicted = s.capLocked(g.Subject, g.ID, false, g.CreatedAt, limit)
	}
	g = g.Clone()
	g.Epoch, g.Redeemed = epoch, false
	s.grants[g.ID] = g
	return g.Clone(), evicted, nil
}

// capLocked ends subject's oldest live grants holding IdP tokens with Redeemed equal to redeemed,
// other than id, as of at, while subject holds limit or more of them, and returns their IDs oldest
// first (store.Grants.CreateGrant, RedeemGrant). The user's consents stay: an eviction is not a
// security event.
func (s *Store) capLocked(subject, id string, redeemed bool, at time.Time, limit int) []string {
	var live []store.Grant
	for _, o := range s.grants {
		if o.Subject == subject && o.ID != id && o.Redeemed == redeemed && o.ExpiresAt.After(at) && len(o.IdPTokens) > 0 {
			live = append(live, o)
		}
	}
	slices.SortFunc(live, func(a, b store.Grant) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	var evicted []string
	for _, o := range live[:max(0, len(live)-limit+1)] {
		s.endGrantLocked(o.ID, at)
		evicted = append(evicted, o.ID)
	}
	return evicted
}

// Grant implements store.Grants.
func (s *Store) Grant(ctx context.Context, id string) (store.Grant, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.Grant{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return store.Grant{}, store.ErrNotFound
	}
	return g.Clone(), nil
}

// RevokeGrant implements store.Grants.
func (s *Store) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return store.ErrNotFound
	}
	s.revokeGrantLocked(g, at)
	return nil
}

// RedeemGrant implements store.Grants.
func (s *Store) RedeemGrant(ctx context.Context, id string, at, expiresAt time.Time, limit int) ([]string, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	if !expiresAt.After(g.CreatedAt) {
		return nil, store.ErrInvalid
	}
	var evicted []string
	if limit > 0 && len(g.IdPTokens) > 0 {
		evicted = s.capLocked(g.Subject, id, true, at, limit)
	}
	g.ExpiresAt, g.Redeemed = expiresAt, true
	s.grants[id] = g
	return evicted, nil
}

// SetIdPTokens implements store.Grants.
func (s *Store) SetIdPTokens(ctx context.Context, id string, held, sealed []byte) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	if len(held) == 0 || len(sealed) == 0 {
		return store.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok || !slices.Equal(g.IdPTokens, held) {
		return store.ErrNotFound
	}
	g.IdPTokens = slices.Clone(sealed)
	s.grants[id] = g
	return nil
}

// RevokeSubject implements store.Grants.
func (s *Store) RevokeSubject(ctx context.Context, subject string, before, at time.Time) (grants int, err error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return 0, err
	}
	if subject == "" {
		return 0, store.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, g := range s.grants {
		if g.Subject == subject && g.CreatedAt.Before(before) {
			s.deleteGrantLocked(id)
			grants++
		}
	}
	for k, c := range s.consents {
		if k.Subject == subject && c.ApprovedAt.Before(before) {
			delete(s.consents, k)
		}
	}
	s.revs = append(s.revs, store.Revocation{Subject: subject, Before: before, At: at})
	return grants, nil
}

// RevokeAll implements store.Grants.
func (s *Store) RevokeAll(ctx context.Context, before, at time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, g := range s.grants {
		if g.CreatedAt.Before(before) {
			s.deleteGrantLocked(id)
		}
	}
	for k, c := range s.consents {
		if c.ApprovedAt.Before(before) {
			delete(s.consents, k)
		}
	}
	s.revs = append(s.revs, store.Revocation{All: true, Before: before, At: at})
	return nil
}

// PutCode implements store.Codes.
func (s *Store) PutCode(ctx context.Context, c store.PendingCode) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[c.GrantID]; !ok {
		return store.ErrNotFound
	}
	if _, ok := s.codes[c.GrantID]; ok {
		return store.ErrExists
	}
	s.codes[c.GrantID] = &code{c: cloneCode(c)}
	return nil
}

// ConsumeCode implements store.Codes.
func (s *Store) ConsumeCode(ctx context.Context, grantID string, now time.Time) (store.PendingCode, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.PendingCode{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.codes[grantID]
	if !ok || !now.Before(c.c.ExpiresAt) {
		return store.PendingCode{}, store.ErrNotFound
	}
	if c.consumed {
		return store.PendingCode{}, store.ErrConsumed
	}
	c.consumed = true
	return cloneCode(c.c), nil
}

// PutRefreshToken implements store.RefreshTokens.
func (s *Store) PutRefreshToken(ctx context.Context, t store.RefreshToken) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[t.GrantID]; !ok {
		return store.ErrNotFound
	}
	if _, ok := s.tokens[t.Hash]; ok {
		return store.ErrExists
	}
	t.RotatedAt = time.Time{}
	s.tokens[t.Hash] = &token{t: t}
	return nil
}

// RefreshToken implements store.RefreshTokens.
func (s *Store) RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (store.RefreshToken, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.RefreshToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[hash]
	if !ok || !now.Before(t.t.IdleExpiresAt) {
		return store.RefreshToken{}, store.ErrNotFound
	}
	return t.t, nil
}

// RotateRefreshToken implements store.RefreshTokens.
func (s *Store) RotateRefreshToken(ctx context.Context, r store.RotateRequest) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.tokens[r.Old]
	if !ok || !r.Now.Before(old.t.IdleExpiresAt) {
		return store.ErrNotFound
	}
	g, ok := s.grants[old.t.GrantID]
	if !ok {
		return store.ErrNotFound
	}
	if r.Next.GrantID != old.t.GrantID {
		return store.ErrInvalid
	}
	if _, ok := s.tokens[r.Next.Hash]; ok {
		return store.ErrExists
	}
	rotating := old
	if !old.t.RotatedAt.IsZero() {
		cur, ok := s.tokens[old.successor]
		if !ok || !cur.t.RotatedAt.IsZero() || !store.WithinGrace(old.t.RotatedAt, r.Now, r.Grace) {
			s.revokeGrantLocked(g, r.Now)
			return store.ErrReused
		}
		rotating = cur
		old.successor = r.Next.Hash // a further retry within the same window still works
	}
	if r.MaxRotated > 0 && s.rotatedLocked(g.ID, r.Now) >= r.MaxRotated {
		s.revokeGrantLocked(g, r.Now)
		return store.ErrRotatedTooOften
	}
	rotating.t.RotatedAt, rotating.successor = r.Now, r.Next.Hash
	next := r.Next
	next.RotatedAt = time.Time{}
	s.tokens[next.Hash] = &token{t: next}
	if r.IdPTokens != nil {
		g.IdPTokens = slices.Clone(r.IdPTokens)
		s.grants[g.ID] = g
	}
	return nil
}

// rotatedLocked is how many rotated refresh tokens of the grant have not idled out at now. Callers
// hold s.mu.
func (s *Store) rotatedLocked(grantID string, now time.Time) int {
	n := 0
	for _, t := range s.tokens {
		if t.t.GrantID == grantID && !t.t.RotatedAt.IsZero() && now.Before(t.t.IdleExpiresAt) {
			n++
		}
	}
	return n
}

// Revocations implements store.Revocations.
func (s *Store) Revocations(ctx context.Context) ([]store.Revocation, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.revs)
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// Collect implements store.Collector.
func (s *Store) Collect(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, g := range s.grants {
		if !now.Before(g.ExpiresAt) {
			s.deleteGrantLocked(id)
		}
	}
	for id, c := range s.codes {
		if !now.Before(c.c.ExpiresAt) {
			delete(s.codes, id)
		}
	}
	for h, t := range s.tokens {
		if !now.Before(t.t.IdleExpiresAt) {
			delete(s.tokens, h)
		}
	}
	oldGrant, oldCutOff := now.Add(-store.GrantRevocationRetention), now.Add(-store.CutOffRetention)
	s.revs = slices.DeleteFunc(s.revs, func(r store.Revocation) bool {
		if r.GrantID != "" {
			return !r.At.After(oldGrant)
		}
		return !r.At.After(oldCutOff)
	})
	for k, c := range s.consents {
		if !now.Before(c.ExpiresAt) {
			delete(s.consents, k)
		}
	}
	for _, spent := range []map[[sha256.Size]byte]time.Time{s.logins, s.asserts} {
		for h, until := range spent {
			if !now.Before(until) {
				delete(spent, h)
			}
		}
	}
	for h, a := range s.answers {
		if !now.Before(a.expires) {
			delete(s.answers, h)
		}
	}
	old := now.Add(-store.EventRetention)
	s.events = slices.DeleteFunc(s.events, func(e store.Event) bool { return !e.At.After(old) })
	s.collectRelayLocked(now)
	unused := now.Add(-store.UnusedClientLifetime)
	for id, c := range s.clients {
		if !now.Before(c.ExpiresAt) || (c.UsedAt.IsZero() && !c.CreatedAt.After(unused)) {
			delete(s.clients, id)
		}
	}
	return nil
}

// CreateClient implements store.Clients.
func (s *Store) CreateClient(ctx context.Context, c store.Client, max int) ([]string, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return nil, err
	}
	if err := c.CheckNew(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[c.ID]; ok {
		return nil, store.ErrExists
	}
	var evicted []string
	if max > 0 {
		live, unused := 0, []store.Client(nil)
		for _, o := range s.clients {
			if !o.ExpiresAt.After(c.CreatedAt) {
				continue
			}
			live++
			if o.UsedAt.IsZero() {
				unused = append(unused, o)
			}
		}
		if over := live - max + 1; over > 0 {
			if len(unused) < over {
				return nil, store.ErrFull
			}
			slices.SortFunc(unused, func(a, b store.Client) int {
				return cmp.Or(a.ExpiresAt.Compare(b.ExpiresAt), strings.Compare(a.ID, b.ID))
			})
			for _, o := range unused[:over] {
				delete(s.clients, o.ID)
				evicted = append(evicted, o.ID)
			}
		}
	}
	c.Metadata = slices.Clone(c.Metadata)
	s.clients[c.ID] = c
	return evicted, nil
}

// Client implements store.Clients.
func (s *Store) Client(ctx context.Context, id string) (store.Client, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.Client{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return store.Client{}, store.ErrNotFound
	}
	c.Metadata = slices.Clone(c.Metadata)
	return c, nil
}

// UseClient implements store.Clients.
func (s *Store) UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok {
		return store.ErrNotFound
	}
	if c.UsedAt.IsZero() {
		c.UsedAt = now
	}
	if !expires.Before(c.ExpiresAt.Add(minExtension)) {
		c.ExpiresAt = expires
	}
	s.clients[id] = c
	return nil
}

// RememberConsent implements store.Consents.
func (s *Store) RememberConsent(ctx context.Context, c store.Consent) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	if err := c.CheckNew(); err != nil {
		return err
	}
	k := c.Key
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.revs { // as CreateGrant
		if (r.All || r.Subject == k.Subject) && r.Before.After(c.ApprovedAt) {
			return store.ErrRevoked
		}
	}
	c.Scopes = slices.Clone(c.Scopes)
	s.consents[k] = c
	return nil
}

// Consent implements store.Consents.
func (s *Store) Consent(ctx context.Context, k store.ConsentKey) (store.Consent, error) {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return store.Consent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.consents[k]
	if !ok {
		return store.Consent{}, store.ErrNotFound
	}
	c.Scopes = slices.Clone(c.Scopes)
	c.Lifetime = store.LifetimeRead(c.Lifetime)
	return c, nil
}

// forgetGrantLocked forgets the consents of a revoked grant's user and client. Callers hold s.mu.
func (s *Store) forgetGrantLocked(g store.Grant) {
	for k := range s.consents {
		if k.Issuer == g.Issuer && k.Subject == g.Subject && k.ClientID == g.ClientID {
			delete(s.consents, k)
		}
	}
}

// revokeGrantLocked revokes grant g as of at, for RevokeGrant and a reused refresh token alike: the
// grant goes with its code and refresh tokens, its user's consents to its client are forgotten, and
// every token issued up to at is refused. Callers hold s.mu.
func (s *Store) revokeGrantLocked(g store.Grant, at time.Time) {
	s.forgetGrantLocked(g)
	s.endGrantLocked(g.ID, at)
}

// endGrantLocked removes grant id with its code and refresh tokens and refuses every token issued up
// to at; revokeGrantLocked is endGrantLocked after forgetting the consents, and the grant cap
// (CreateGrant) is endGrantLocked alone, as the SQL stores' endGrant. Callers hold s.mu.
func (s *Store) endGrantLocked(id string, at time.Time) {
	s.deleteGrantLocked(id)
	s.revs = append(s.revs, store.Revocation{GrantID: id, Before: at, At: at})
}

// deleteGrantLocked removes a grant with its code and refresh tokens. Callers hold s.mu.
func (s *Store) deleteGrantLocked(id string) {
	delete(s.grants, id)
	delete(s.codes, id)
	for h, t := range s.tokens {
		if t.t.GrantID == id {
			delete(s.tokens, h)
		}
	}
}

func cloneCode(c store.PendingCode) store.PendingCode {
	c.Scopes = slices.Clone(c.Scopes)
	return c
}
