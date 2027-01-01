// Package downstream gets the tokens an upstream needs to call a downstream API on the user's
// behalf (ADR-0017, ADR-0033): one exchange per sign-in, audience and scopes, kept in a bounded in-memory cache until
// shortly before the token or the IdP token it came from expires. Tokens are never stored or
// logged.
package downstream

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Margin is how long before its expiry a cached token is no longer handed out (ADR-0017 §4).
const Margin = 60 * time.Second

// ExchangeTimeout bounds one exchange, which runs on after the caller that started it gives up.
const ExchangeTimeout = 30 * time.Second

// DefaultMaxEntries bounds the cache; the least recently used entry goes first.
const DefaultMaxEntries = 10_000

// Outcomes of a request for a downstream token, each a byward_downstream_tokens_total label. The four
// refusals (ConsentRequired, InteractionRequired, Unavailable, Failed) are also the
// downstream_token_refused audit reason and the data.downstream of a refused request, and every
// outcome but Cached and Issued is also a token socket error code (ADR-0029,
// docs/reference/observability.md), so the strings never change.
const (
	Cached              = "cached"               // handed out from the cache
	Issued              = "issued"               // a new exchange
	ConsentRequired     = "consent_required"     // the downstream API's permissions are not consented
	InteractionRequired = "interaction_required" // Conditional Access needs the user
	Unavailable         = "unavailable"          // the IdP is unavailable: try later
	Failed              = "failed"               // anything else
	NoUser              = "no_user"              // no signed-in user to act for, such as an app-only caller
	SignInExpired       = "sign_in_expired"      // the grant's sign-in has ended: the next request brings a new one
)

// Token is a downstream API access token; opaque to byward. Keep it plain data:
// tokensocket.DownstreamToken embeds it, so a method here (a String, LogValue or MarshalJSON) would
// be promoted there.
type Token struct {
	AccessToken string
	ExpiresAt   time.Time
}

// User is whom a token is for: the user key (BYWARD_OIDC_SUBJECT_CLAIM, or Entra's tid:oid), the grant
// of the sign-in the request came with, and that grant's IdP token the exchange presents (On-Behalf-Of's assertion, token exchange's subject_token)
// with its expiry.
type User struct {
	Key               string
	GrantID           string
	IdPToken          string
	IdPTokenExpiresAt time.Time // zero when the IdP gave none: then only the token's own expiry counts
}

// Request is the downstream API a token is for: the audience (token exchange's audience, "" for
// Entra, which addresses the API by its scopes) and the scopes.
type Request struct {
	Audience string
	Scopes   []string
}

// Exchange obtains a token for req on the user's behalf: Entra On-Behalf-Of (ADR-0017), or RFC 8693
// token exchange (ADR-0033).
type Exchange func(ctx context.Context, userKey, idpToken string, req Request) (Token, error)

// Cache hands out downstream tokens for one request. It is safe for concurrent use;
// concurrent requests of the same sign-in share one exchange, and errors are never cached.
type Cache struct {
	exchange Exchange
	req      Request // its scopes sorted
	max      int
	now      func() time.Time

	mu       sync.Mutex
	entries  map[string]*list.Element // of *entry
	order    *list.List               // most recently used first
	inFlight map[string]*call
}

type entry struct {
	key   string
	token Token
	until time.Time
}

type call struct {
	done  chan struct{}
	token Token
	until time.Time
	err   error
}

// New returns a cache for req. max ≤ 0 means DefaultMaxEntries; now is the clock.
func New(exchange Exchange, req Request, maxEntries int, now func() time.Time) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	req.Scopes = slices.Clone(req.Scopes)
	slices.Sort(req.Scopes)
	return &Cache{exchange: exchange, req: req, max: maxEntries, now: now,
		entries: map[string]*list.Element{}, order: list.New(), inFlight: map[string]*call{}}
}

// Token returns a token for u, from the cache while it is valid for at least Margin and its
// IdP token has not expired, otherwise from a new exchange. It reports whether it came from the
// cache.
func (c *Cache) Token(ctx context.Context, u User) (Token, bool, error) {
	// The audience and scopes are this cache's alone (one Request per Cache); they keep the key whole
	// all the same (ADR-0033 §5).
	//
	// The grant is in the key because the IdP decides by the sign-in: a token it gave after one with MFA, say,
	// isn't for the same user's sign-in without (ADR-0017 §4, #1310).
	key := u.Key + "\x00" + u.GrantID + "\x00" + c.req.Audience + "\x00" + strings.Join(c.req.Scopes, " ")
	c.mu.Lock()
	if el, ok := c.entries[key]; ok {
		e := el.Value.(*entry)
		if c.now().Before(e.until) {
			c.order.MoveToFront(el)
			c.mu.Unlock()
			return e.token, true, nil
		}
		c.remove(el)
	}
	cl, ok := c.inFlight[key]
	if !ok {
		cl = &call{done: make(chan struct{})}
		c.inFlight[key] = cl
		// The exchange is shared, so no one caller's cancellation ends it.
		go c.run(context.WithoutCancel(ctx), key, u, cl)
	}
	c.mu.Unlock()
	select {
	case <-cl.done:
		return cl.token, false, cl.err
	case <-ctx.Done():
		return Token{}, false, ctx.Err()
	}
}

// errUnfinished is the waiters' error when the exchange ends its goroutine without returning or
// panicking (runtime.Goexit), so they never get an empty token without an error.
var errUnfinished = errors.New("downstream: the exchange did not finish")

// run performs the exchange for key, caches its token, and wakes every caller waiting for it. No
// HTTP handler's recover protects this goroutine, so a panicking exchange becomes the waiters' error
// instead of ending the process, as the JWKS refetch and the CIMD fetch do.
func (c *Cache) run(ctx context.Context, key string, u User, cl *call) {
	ctx, cancel := context.WithTimeout(ctx, ExchangeTimeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			cl.token, cl.err = Token{}, fmt.Errorf("downstream: the exchange panicked: %v", p)
		}
		c.mu.Lock()
		delete(c.inFlight, key)
		if cl.err == nil && c.now().Before(cl.until) {
			c.add(key, cl.token, cl.until)
		}
		c.mu.Unlock()
		close(cl.done)
	}()
	cl.err = errUnfinished // a return or a panic replaces it; runtime.Goexit leaves it
	cl.token, cl.err = c.exchange(ctx, u.Key, u.IdPToken, c.req)
	cl.until = cl.token.ExpiresAt.Add(-Margin)
	if !u.IdPTokenExpiresAt.IsZero() && u.IdPTokenExpiresAt.Before(cl.until) { // zero: the IdP gave no expiry
		cl.until = u.IdPTokenExpiresAt
	}
}

// Len is the number of cached tokens.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// add keeps t for key until until, and drops every entry past its own: once a sign-in has ended, nothing
// looks its entry up again.
func (c *Cache) add(key string, t Token, until time.Time) {
	if el, ok := c.entries[key]; ok {
		c.remove(el)
	}
	now := c.now()
	for _, el := range c.entries {
		if !now.Before(el.Value.(*entry).until) {
			c.remove(el)
		}
	}
	for c.order.Len() >= c.max {
		c.remove(c.order.Back())
	}
	c.entries[key] = c.order.PushFront(&entry{key: key, token: t, until: until})
}

func (c *Cache) remove(el *list.Element) {
	delete(c.entries, el.Value.(*entry).key)
	c.order.Remove(el)
}
