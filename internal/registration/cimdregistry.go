package registration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/ssrfguard"
)

// ErrUnavailable means a client's metadata, or the keys at its jwks_uri, could not be fetched for
// now (network trouble, a 5xx, a rate limit) and no valid copy is cached: /token answers 503
// (draft -03 §6.1), /authorize an error page. It is never a reason to redirect to the client.
var ErrUnavailable = errors.New("registration: client metadata temporarily unavailable")

// ErrMetadataRefused wraps ErrUnknownClient when a client's metadata document was fetched (or its
// fetch definitely refused) and found unacceptable: not for a disabled CIMD, a host off the
// allowlist or a malformed client ID, which say nothing about the document. It is a definite
// refusal, unlike ErrUnavailable (draft -03 §6.1).
var ErrMetadataRefused = fmt.Errorf("%w: client metadata refused", ErrUnknownClient)

// ErrClientDenied wraps ErrUnknownClient when the operator's denylist names the client ID
// (ADR-0008 §9). It is a definite refusal (#338).
var ErrClientDenied = fmt.Errorf("%w: client on the operator's denylist", ErrUnknownClient)

// ClientDeniedError is ErrClientDenied for one client ID, with the denylist entry that matched it.
type ClientDeniedError struct {
	ID    string // the client ID as sent
	Entry string // the operator's entry that matched it (Denylist.ClientEntry)
}

func (e *ClientDeniedError) Error() string { return ErrClientDenied.Error() + ": " + e.ID }

func (e *ClientDeniedError) Unwrap() error { return ErrClientDenied }

// CIMD cache rules (ADR-0008 §4; draft -03 §6.1-6.2).
const (
	// MinCIMDTTL and MaxCIMDTTL clamp the cache lifetime a document's Cache-Control asks for. A
	// no-store or no-cache document is still reused for MinCIMDTTL: the per-URL rate limit that
	// §6.2 allows ("even if that results in fetching the URL less often than requested").
	MinCIMDTTL = time.Minute
	MaxCIMDTTL = 24 * time.Hour
	// MaxCIMDStale is how long after its fetch a valid copy may still be served while refetches
	// fail transiently (§6.1): network trouble, a timeout, a 5xx, 403, 408 or 429. Another 4xx or an
	// invalid document drops it at once.
	MaxCIMDStale = 24 * time.Hour
	// MinCIMDRetry is the shortest interval between fetch attempts for one URL.
	MinCIMDRetry = 10 * time.Second
	// MaxCIMDEntries bounds the cache; FetchLimits the fetches.
	MaxCIMDEntries = 1000
)

// Fetch outcomes, for metrics (fixed values).
const (
	FetchOK          = "ok"
	FetchInvalid     = "invalid"      // the document failed validation
	FetchRefused     = "refused"      // the guard refused the address, or another 4xx, a redirect or an oversize body
	FetchUnavailable = "unavailable"  // network trouble, a timeout, a 5xx, 403, 408 or 429
	FetchRateLimited = "rate_limited" // the URL within MinCIMDRetry, or the site past MaxFetchesPerSite
	FetchBusy        = "busy"         // MaxFetchesInFlight fetches already running, or MaxFetchesInFlightPerSite from the site
)

// MetadataFetcher fetches a client-supplied URL through the SSRF guard (ssrfguard.Fetcher).
type MetadataFetcher interface {
	Get(ctx context.Context, url string, maxBytes int64) (*ssrfguard.Response, error)
}

// CIMDConfig configures the CIMD registry.
type CIMDConfig struct {
	Fetch MetadataFetcher
	// KeysClient fetches jwks_uri; it must be the SSRF guard's client, held to FetchLimits.
	KeysClient *http.Client
	// TrustedHosts are CIMD hosts the operator vouches for (trust level verified); AllowedHosts,
	// when non-empty, are the only other hosts accepted. Exact, lower-case ASCII host names.
	TrustedHosts, AllowedHosts []string
	// Deny is the operator's denylist; nil denies nothing.
	Deny *Denylist
	JTI  JTICache
	Now  func() time.Time
	// Observe counts each fetch attempt by outcome (one of the Fetch* values); nil ignores them.
	Observe func(outcome string)
}

// CIMDRegistry resolves clients whose ID is a Client ID Metadata Document URL.
type CIMDRegistry struct {
	cfg              CIMDConfig
	trusted, allowed map[string]bool

	mu       sync.Mutex
	entries  map[string]*cimdEntry
	attempts map[string]attempt // last fetch attempt per URL, for URLs with no valid copy
	inflight map[string]*cimdCall
	limits   *FetchLimits
}

type cimdEntry struct {
	client           *cimdClient
	fetched, expires time.Time
	attempted, used  time.Time // the last fetch attempt and the last lookup
	signedIn         bool      // the client redeemed a code or refreshed (recordUse)
}

// attempt is a fetch of a URL with no valid copy. A definite failure's error is repeated, not
// refetched, until MinCIMDRetry has passed: the per-URL rate limit §6.2 allows, which must not turn
// a refused client into a temporarily unavailable one.
type attempt struct {
	at  time.Time
	err error
}

type cimdCall struct {
	done    chan struct{}
	waiters int // lookups waiting on this fetch, under r.mu (observable in tests)
	client  *cimdClient
	err     error
}

// NewCIMDRegistry returns a CIMD registry.
func NewCIMDRegistry(c CIMDConfig) *CIMDRegistry {
	if c.Observe == nil {
		c.Observe = func(string) {}
	}
	set := func(hosts []string) map[string]bool {
		m := map[string]bool{}
		for _, h := range hosts {
			m[strings.ToLower(h)] = true
		}
		return m
	}
	return &CIMDRegistry{cfg: c, trusted: set(c.TrustedHosts), allowed: set(c.AllowedHosts),
		entries: map[string]*cimdEntry{}, attempts: map[string]attempt{}, inflight: map[string]*cimdCall{}, limits: NewFetchLimits(c.Now)}
}

type withoutFetchKey struct{}

// WithoutFetch is ctx for a lookup that must not fetch a document: a CIMD client is then answered
// only from a copy the registry holds, fresh or stale, and is otherwise ErrUnavailable. A throttled
// /authorize resolves its client this way, so the rate limit also bounds the fetches (#1173).
func WithoutFetch(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutFetchKey{}, true)
}

func fetchAllowed(ctx context.Context) bool { return ctx.Value(withoutFetchKey{}) == nil }

// Client returns the client for a CIMD URL: from the cache while fresh, otherwise fetched once
// however many requests ask at the same time. An unacceptable URL, host or document wraps
// ErrUnknownClient; a transient failure with no usable copy, or ctx ending before the shared fetch
// does, wraps ErrUnavailable.
func (r *CIMDRegistry) Client(ctx context.Context, id string) (Client, error) {
	if !IsCIMDURL(id) {
		return nil, ErrUnknownClient
	}
	if err := ValidateCIMDURL(id); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnknownClient, err)
	}
	if entry, denied := r.cfg.Deny.ClientEntry(id); denied {
		return nil, &ClientDeniedError{ID: id, Entry: entry}
	}
	host := cimdHost(id)
	if len(r.allowed) > 0 && !r.allowed[host] && !r.trusted[host] {
		return nil, fmt.Errorf("%w: CIMD host %s is not allowed", ErrUnknownClient, host)
	}
	now := r.cfg.Now()
	r.mu.Lock()
	e := r.entries[id]
	if e != nil {
		e.used = now
	}
	if e != nil && now.Before(e.expires) {
		r.mu.Unlock()
		return e.client, nil
	}
	if !fetchAllowed(ctx) {
		r.mu.Unlock()
		if c := stale(e, now); c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("%w: no copy of %s's client metadata is held", ErrUnavailable, host)
	}
	if call := r.inflight[id]; call != nil {
		call.waiters++
		r.mu.Unlock()
		return wait(ctx, call)
	}
	a := r.attempts[id]
	last := a.at
	if e != nil {
		last = e.attempted
	}
	if now.Sub(last) < MinCIMDRetry {
		r.mu.Unlock()
		r.cfg.Observe(FetchRateLimited)
		if c := stale(e, now); c != nil {
			return c, nil
		}
		if a.err != nil {
			return nil, a.err
		}
		return nil, fmt.Errorf("%w: fetch attempts for %s are rate-limited", ErrUnavailable, host)
	}
	// A lookup past a limit records no attempt: the URL is fetched as soon as the limit allows, not
	// locked out for MinCIMDRetry by a lookup that never fetched (#1173). A document that is held has a
	// budget of its own, so that made-up URLs on a client's site do not keep the client's own
	// document from being refreshed (#1308).
	budget := newFetches
	if e != nil {
		budget = heldRefetches
	}
	done, err := r.limits.start(fetchSite(host), budget)
	if err != nil {
		r.mu.Unlock()
		if errors.Is(err, errFetchesLimited) {
			r.cfg.Observe(FetchRateLimited)
		} else {
			r.cfg.Observe(FetchBusy)
		}
		if c := stale(e, now); c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("%w: client metadata of %s: %v", ErrUnavailable, host, err)
	}
	call := &cimdCall{done: make(chan struct{})}
	r.inflight[id] = call
	if e != nil {
		e.attempted = now
	} else {
		r.attempts[id] = attempt{at: now}
		r.pruneAttempts(now)
	}
	r.mu.Unlock()

	// The fetch runs on its own, detached from cancellation, and the leader waits for it like any
	// other caller: a leader whose request ends leaves at once, and the shared fetch still finishes
	// for the others (as idp.KeySet and downstream do).
	go r.lead(context.WithoutCancel(ctx), call, id, host, now, done)
	return wait(ctx, call)
}

// lead runs the shared fetch for call and releases its waiters. No HTTP handler's recover protects
// this goroutine, so a panic while fetching or parsing becomes a fetch error instead of ending the
// process.
func (r *CIMDRegistry) lead(ctx context.Context, call *cimdCall, id, host string, now time.Time, done func()) {
	defer func() {
		if p := recover(); p != nil {
			// A transient failure like any other: a copy inside the stale window still serves.
			call.client, call.err = r.staleOr(id, now, fmt.Errorf("%w: fetching %s panicked: %v", ErrUnavailable, host, p))
		}
		r.mu.Lock()
		delete(r.inflight, id)
		done()
		r.mu.Unlock()
		close(call.done)
	}()
	call.client, call.err = r.fetch(ctx, id, host, now)
}

func wait(ctx context.Context, call *cimdCall) (Client, error) {
	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return call.client, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
	}
}

func stale(e *cimdEntry, now time.Time) *cimdClient {
	if e != nil && now.Before(e.fetched.Add(MaxCIMDStale)) {
		return e.client
	}
	return nil
}

// fetch runs one fetch and records its outcome: a valid document is cached; a definite failure
// (refused, another 4xx, too large, invalid) drops any cached copy; a transient one (ssrfguard.Transient,
// blocked) keeps it (§6.1-6.2).
func (r *CIMDRegistry) fetch(ctx context.Context, id, host string, now time.Time) (*cimdClient, error) {
	res, err := r.cfg.Fetch.Get(ctx, id, MaxCIMDDocBytes)
	if err != nil {
		if ssrfguard.Transient(err) || blocked(err) {
			r.cfg.Observe(FetchUnavailable)
			return r.staleOr(id, now, fmt.Errorf("%w: %v", ErrUnavailable, err))
		}
		r.cfg.Observe(FetchRefused)
		return nil, r.drop(id, fmt.Errorf("%w: %v", ErrMetadataRefused, err))
	}
	meta, err := parseCIMD(id, res.Body)
	if err != nil {
		r.cfg.Observe(FetchInvalid)
		return nil, r.drop(id, fmt.Errorf("%w: %s: %v", ErrMetadataRefused, host, err))
	}
	r.mu.Lock()
	var held *cimdClient
	if e := r.entries[id]; e != nil {
		held = e.client
	}
	r.mu.Unlock()
	c := r.build(id, host, meta, held)
	r.cfg.Observe(FetchOK)
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attempts, id)
	old := r.entries[id]
	if len(r.entries) >= MaxCIMDEntries && old == nil {
		r.evictOne()
	}
	r.entries[id] = &cimdEntry{client: c, fetched: now, expires: now.Add(cacheTTL(res.Header)), attempted: now, used: now, signedIn: old != nil && old.signedIn}
	return c, nil
}

// blocked reports a 403, which counts as transient for a document: it is what a site answers a sender
// it blocks, which byward becomes when others have it fetch there, and it must not end the grants of
// the site's own clients (#1308). Draft -03 §6.1 calls a failure terminal when the document was
// retrieved and then rejected, and leaves status codes open. A client withdraws with 404 or 410.
func blocked(err error) bool {
	var se *ssrfguard.StatusError
	return errors.As(err, &se) && se.Code == http.StatusForbidden
}

// recordUse marks the client's held document as one whose client a user signed in with, so a full
// cache drops it after those nobody signed in with (evictOne).
func (r *CIMDRegistry) recordUse(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.entries[id]; e != nil {
		e.signedIn = true
	}
}

func (r *CIMDRegistry) staleOr(id string, now time.Time, err error) (*cimdClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := stale(r.entries[id], now); c != nil {
		return c, nil
	}
	return nil, err
}

func (r *CIMDRegistry) drop(id string, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.attempts[id]
	if e := r.entries[id]; e != nil {
		a.at = e.attempted
		delete(r.entries, id)
	}
	a.err = err
	r.attempts[id] = a
	return err
}

// evictOne removes the entry used least recently among those of clients nobody signed in with, or
// among all when there is none, so that a client in use keeps its document and its stale copy
// while others are looked up, however often, without a sign-in (#1308). Callers hold r.mu.
func (r *CIMDRegistry) evictOne() {
	var idle string
	for id, e := range r.entries {
		if idle == "" || e.dropsBefore(r.entries[idle]) {
			idle = id
		}
	}
	delete(r.entries, idle)
}

func (e *cimdEntry) dropsBefore(o *cimdEntry) bool {
	if e.signedIn != o.signedIn {
		return !e.signedIn
	}
	return e.used.Before(o.used)
}

// pruneAttempts keeps the attempt log bounded. Callers hold r.mu.
func (r *CIMDRegistry) pruneAttempts(now time.Time) {
	if len(r.attempts) <= MaxCIMDEntries {
		return
	}
	for id, a := range r.attempts {
		if now.Sub(a.at) >= MinCIMDRetry {
			delete(r.attempts, id)
		}
	}
}

// build is the client m describes. Its key set renews held's, the client's until now (nil for none), when
// that is at the same jwks_uri: so that it keeps its keys while the limits hold the request for them
// back.
func (r *CIMDRegistry) build(id, host string, m *clientMetadata, held *cimdClient) *cimdClient {
	trust := Domain
	if r.trusted[host] {
		trust = Verified
	}
	c := &cimdClient{host: host, recordUse: func() { r.recordUse(id) }}
	keysAt := func(uri string) idp.KeySource {
		c.keysURI = uri
		if held != nil && held.keysURI == uri {
			c.fetchedKeys = held.fetchedKeys.Renewed()
		} else {
			c.fetchedKeys = idp.NewKeySet(&idp.Fetcher{Client: r.cfg.KeysClient}, uri, r.cfg.Now)
		}
		return c.fetchedKeys
	}
	c.metadataClient = newMetadataClient(id, m, trust, r.cfg.Deny, keysAt, r.cfg.JTI)
	return c
}

// clientKeys applies the registered-JWKS rules (public keys, RSA at least MinRSABits) to keys
// fetched from a jwks_uri.
type clientKeys struct{ idp.KeySource }

func (k clientKeys) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	key, err := k.KeySource.Key(ctx, kid)
	if err != nil {
		return nil, err
	}
	if err := checkClientKey(*key); err != nil {
		return nil, fmt.Errorf("%w: jwks_uri: %v", ErrKeysRefused, err)
	}
	return key, nil
}

// cacheTTL is the document's Cache-Control lifetime clamped to MinCIMDTTL..MaxCIMDTTL; no-store,
// no-cache and a missing header get the minimum.
func cacheTTL(h http.Header) time.Duration {
	ttl := time.Duration(0)
	for _, d := range strings.Split(strings.ToLower(h.Get("Cache-Control")), ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store", d == "no-cache":
			return MinCIMDTTL
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(d, "max-age=")); err == nil && n > 0 {
				ttl = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(ttl, MinCIMDTTL), MaxCIMDTTL)
}

// cimdClient is a client described by a Client ID Metadata Document.
type cimdClient struct {
	metadataClient
	host        string
	keysURI     string      // the document's jwks_uri, and the key set from there
	fetchedKeys *idp.KeySet // nil without a jwks_uri
	recordUse   func()
}

// RecordUse has the registry keep the client's document before those of clients nobody signed in
// with. The broker calls it when the client redeems a code or refreshes, as dcrClient's.
func (c *cimdClient) RecordUse(context.Context, time.Time) error {
	c.recordUse()
	return nil
}

// MetadataHost is the host that published the client's metadata document, for the consent page.
func (c *cimdClient) MetadataHost() string { return c.host }

// Chain looks a client up in each registry in turn; the first that knows it answers.
type Chain []Registry

// Client returns the first answer that is not ErrUnknownClient; otherwise the error of the registry
// that owns the ID, the first that gave a reason (it still wraps ErrUnknownClient, so a CIMD
// refusal stays ErrMetadataRefused or ErrClientDenied whatever follows it in the chain).
func (ch Chain) Client(ctx context.Context, id string) (Client, error) {
	err := ErrUnknownClient
	for _, r := range ch {
		c, e := r.Client(ctx, id)
		if !errors.Is(e, ErrUnknownClient) {
			return c, e
		}
		if err == ErrUnknownClient && e != ErrUnknownClient {
			err = e
		}
	}
	return nil, err
}
