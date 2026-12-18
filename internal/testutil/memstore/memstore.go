// Package memstore is the in-memory store with failures a test switches on per method, so a test
// that needs a new failure calls Fail instead of adding a field to a shared fake. Calling the
// embedded Store directly bypasses every failure.
package memstore

import (
	"context"
	"crypto/sha256"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
)

// Store is memory.Store with per-method failures and a record of the grants it created.
type Store struct {
	*memory.Store
	mu            sync.Mutex
	fail          map[string]error                 // by method name
	after         map[string]func(context.Context) // by method name, run once the call returns
	onCall        func(method string, ctx context.Context)
	down          error // every method
	onCreateGrant func(*store.Grant)
	grantIDs      []string
}

// New returns an empty store with no failures.
func New() *Store {
	return &Store{Store: memory.New(), fail: map[string]error{}, after: map[string]func(context.Context){}}
}

// methods are store.Store's method names; Fail refuses any other, so a typo cannot silently
// inject nothing.
var methods = func() map[string]bool {
	t := reflect.TypeFor[store.Store]()
	m := make(map[string]bool, t.NumMethod())
	for i := range t.NumMethod() {
		m[t.Method(i).Name] = true
	}
	return m
}()

// Fail makes the named methods return err (store.ErrReused for RotateRefreshToken reports reuse
// without recording it, as when another replica won the race); a nil err clears them. A name that
// is not a store.Store method panics.
func (s *Store) Fail(err error, names ...string) {
	for _, m := range names {
		if !methods[m] {
			panic("memstore: Fail: " + m + " is not a store.Store method")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range names {
		if err == nil {
			delete(s.fail, m)
		} else {
			s.fail[m] = err
		}
	}
}

// AfterCall runs f with the call's context each time the named method returns from the store,
// before its caller sees the result (not when Fail or Down fails it first): a test ends a request
// there, between the call that detects a misuse and the revocation that follows, or checks the
// context a call was given. A name that is not a store.Store method panics.
func (s *Store) AfterCall(name string, f func(context.Context)) {
	if !methods[name] {
		panic("memstore: AfterCall: " + name + " is not a store.Store method")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.after[name] = f
}

// OnCall runs f with the method's name and the call's context each time any method returns from the
// store, under AfterCall's conditions and just before the method's own AfterCall hook, which still
// runs: a test walks every store call a request makes, in order, beside the hooks its setup set.
func (s *Store) OnCall(f func(method string, ctx context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onCall = f
}

// ran runs the OnCall hook, then the AfterCall hook of method, if any, with the call's context.
func (s *Store) ran(method string, ctx context.Context) {
	s.mu.Lock()
	all, f := s.onCall, s.after[method]
	s.mu.Unlock()
	if all != nil {
		all(method, ctx)
	}
	if f != nil {
		f(ctx)
	}
}

// Down makes every method return err, as in a store outage; nil ends the outage.
func (s *Store) Down(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = err
}

// OnCreateGrant runs f on every grant before it is stored, e.g. to rewrite its sealed IdP tokens
// as an older proxy wrote them.
func (s *Store) OnCreateGrant(f func(*store.Grant)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onCreateGrant = f
}

// GrantIDs are the IDs of the grants created so far, oldest first.
func (s *Store) GrantIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.grantIDs)
}

func (s *Store) err(method string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down != nil {
		return s.down
	}
	return s.fail[method]
}

func (s *Store) Collect(ctx context.Context, now time.Time) error {
	if err := s.err("Collect"); err != nil {
		return err
	}
	defer s.ran("Collect", ctx)
	return s.Store.Collect(ctx, now)
}

func (s *Store) CreateGrant(ctx context.Context, g store.Grant, limit int) (store.Grant, []string, error) {
	if err := s.err("CreateGrant"); err != nil {
		return store.Grant{}, nil, err
	}
	s.mu.Lock()
	hook := s.onCreateGrant
	s.mu.Unlock()
	if hook != nil {
		hook(&g)
	}
	defer s.ran("CreateGrant", ctx)
	got, evicted, err := s.Store.CreateGrant(ctx, g, limit)
	if err == nil {
		s.mu.Lock()
		s.grantIDs = append(s.grantIDs, g.ID)
		s.mu.Unlock()
	}
	return got, evicted, err
}

func (s *Store) Grant(ctx context.Context, id string) (store.Grant, error) {
	if err := s.err("Grant"); err != nil {
		return store.Grant{}, err
	}
	defer s.ran("Grant", ctx)
	return s.Store.Grant(ctx, id)
}

func (s *Store) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	if err := s.err("RevokeGrant"); err != nil {
		return err
	}
	defer s.ran("RevokeGrant", ctx)
	return s.Store.RevokeGrant(ctx, id, at)
}

func (s *Store) UpdateGrant(ctx context.Context, id string, expiresAt time.Time) error {
	if err := s.err("UpdateGrant"); err != nil {
		return err
	}
	defer s.ran("UpdateGrant", ctx)
	return s.Store.UpdateGrant(ctx, id, expiresAt)
}

func (s *Store) SetIdPTokens(ctx context.Context, id string, sealed []byte) error {
	if err := s.err("SetIdPTokens"); err != nil {
		return err
	}
	defer s.ran("SetIdPTokens", ctx)
	return s.Store.SetIdPTokens(ctx, id, sealed)
}

func (s *Store) RevokeSubject(ctx context.Context, subject string, before, at time.Time) error {
	if err := s.err("RevokeSubject"); err != nil {
		return err
	}
	defer s.ran("RevokeSubject", ctx)
	return s.Store.RevokeSubject(ctx, subject, before, at)
}

func (s *Store) RevokeAll(ctx context.Context, before, at time.Time) error {
	if err := s.err("RevokeAll"); err != nil {
		return err
	}
	defer s.ran("RevokeAll", ctx)
	return s.Store.RevokeAll(ctx, before, at)
}

func (s *Store) PutCode(ctx context.Context, c store.PendingCode) error {
	if err := s.err("PutCode"); err != nil {
		return err
	}
	defer s.ran("PutCode", ctx)
	return s.Store.PutCode(ctx, c)
}

func (s *Store) ConsumeCode(ctx context.Context, grantID string, now time.Time) (store.PendingCode, error) {
	if err := s.err("ConsumeCode"); err != nil {
		return store.PendingCode{}, err
	}
	defer s.ran("ConsumeCode", ctx)
	return s.Store.ConsumeCode(ctx, grantID, now)
}

func (s *Store) SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := s.err("SpendLogin"); err != nil {
		return err
	}
	defer s.ran("SpendLogin", ctx)
	return s.Store.SpendLogin(ctx, hash, now, expiresAt)
}

func (s *Store) SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := s.err("SpendAssertion"); err != nil {
		return err
	}
	defer s.ran("SpendAssertion", ctx)
	return s.Store.SpendAssertion(ctx, hash, now, expiresAt)
}

func (s *Store) PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error) {
	if err := s.err("PriorAnswer"); err != nil {
		return false, false, err
	}
	defer s.ran("PriorAnswer", ctx)
	return s.Store.PriorAnswer(ctx, hash, now)
}

func (s *Store) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	if err := s.err("PublishEvent"); err != nil {
		return 0, err
	}
	defer s.ran("PublishEvent", ctx)
	return s.Store.PublishEvent(ctx, e)
}

func (s *Store) EventsSince(ctx context.Context, after int64, limit int) ([]store.Event, int64, error) {
	if err := s.err("EventsSince"); err != nil {
		return nil, 0, err
	}
	defer s.ran("EventsSince", ctx)
	return s.Store.EventsSince(ctx, after, limit)
}

func (s *Store) AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error) {
	if err := s.err("AnswerFlow"); err != nil {
		return false, false, err
	}
	defer s.ran("AnswerFlow", ctx)
	return s.Store.AnswerFlow(ctx, hash, allow, now, expiresAt)
}

func (s *Store) PutRefreshToken(ctx context.Context, t store.RefreshToken) error {
	if err := s.err("PutRefreshToken"); err != nil {
		return err
	}
	defer s.ran("PutRefreshToken", ctx)
	return s.Store.PutRefreshToken(ctx, t)
}

func (s *Store) RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (store.RefreshToken, error) {
	if err := s.err("RefreshToken"); err != nil {
		return store.RefreshToken{}, err
	}
	defer s.ran("RefreshToken", ctx)
	return s.Store.RefreshToken(ctx, hash, now)
}

func (s *Store) RotateRefreshToken(ctx context.Context, r store.RotateRequest) error {
	if err := s.err("RotateRefreshToken"); err != nil {
		return err
	}
	defer s.ran("RotateRefreshToken", ctx)
	return s.Store.RotateRefreshToken(ctx, r)
}

func (s *Store) Revocations(ctx context.Context) ([]store.Revocation, error) {
	if err := s.err("Revocations"); err != nil {
		return nil, err
	}
	defer s.ran("Revocations", ctx)
	return s.Store.Revocations(ctx)
}

func (s *Store) CreateClient(ctx context.Context, c store.Client, maxClients int) error {
	if err := s.err("CreateClient"); err != nil {
		return err
	}
	defer s.ran("CreateClient", ctx)
	return s.Store.CreateClient(ctx, c, maxClients)
}

func (s *Store) Client(ctx context.Context, id string) (store.Client, error) {
	if err := s.err("Client"); err != nil {
		return store.Client{}, err
	}
	defer s.ran("Client", ctx)
	return s.Store.Client(ctx, id)
}

func (s *Store) UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error {
	if err := s.err("UseClient"); err != nil {
		return err
	}
	defer s.ran("UseClient", ctx)
	return s.Store.UseClient(ctx, id, now, expires, minExtension)
}

func (s *Store) RememberConsent(ctx context.Context, c store.Consent) error {
	if err := s.err("RememberConsent"); err != nil {
		return err
	}
	defer s.ran("RememberConsent", ctx)
	return s.Store.RememberConsent(ctx, c)
}

func (s *Store) Consent(ctx context.Context, k store.ConsentKey) (store.Consent, error) {
	if err := s.err("Consent"); err != nil {
		return store.Consent{}, err
	}
	defer s.ran("Consent", ctx)
	return s.Store.Consent(ctx, k)
}

var _ store.Store = (*Store)(nil)
