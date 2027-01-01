package idp

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// MinJWKSRefresh is the shortest interval between two fetches of a JWKS, for an unknown `kid` or for
	// its age (ADR-0011 §7: rate-limited, unlike go-oidc's RemoteKeySet). An OIDC IdP's discovery document
	// goes by it and by JWKSReloadAge too.
	MinJWKSRefresh = time.Minute
	// JWKSReloadAge is the age at which a JWKS is loaded again though it has the key asked for, so a key
	// the IdP withdrew stops being accepted, and MaxJWKSAge is how long after its last successful load a
	// set is used when reloads fail. Both are Microsoft's advice for this cache (ADR-0011, amendment of
	// 2026-12-30).
	JWKSReloadAge = time.Hour
	MaxJWKSAge    = 24 * time.Hour
)

// ErrKeysUnavailable is wrapped by KeySet.Key when the JWKS could not be fetched, or the caller's
// context ended while waiting for the refetch. TokenCheckError classes such errors Unavailable
// (ADR-0011 §1); an unknown kid with a healthy JWKS is not wrapped.
var ErrKeysUnavailable = errors.New("idp: JWKS unavailable")

// ErrNotSent is wrapped by the error of a Fetcher's client that did not send the request, for a limit
// of its own (registration.FetchLimits). A KeySet does not count it as a fetch, so its next lookup
// tries again instead of waiting for MinJWKSRefresh, and uses no key past JWKSReloadAge for it.
var ErrNotSent = errors.New("idp: request not sent")

// ErrUnknownKey is wrapped by KeySet.Key when the JWKS, as last fetched, has no key for the kid, or
// has several and the token names none. A later fetch may bring the key, even when this call has just
// fetched: the IdP may sign with a new key before every server of its JWKS lists it, and the JWKS is
// not fetched again within MinJWKSRefresh.
var ErrUnknownKey = errors.New("idp: unknown key id")

type reloadKey struct{}

// Reloading reports whether ctx is that of a KeySet's request for keys it already holds, which a limit
// of the client may count apart from the first request for a JWKS.
func Reloading(ctx context.Context) bool { return ctx.Value(reloadKey{}) != nil }

// KeySet caches a JWKS. It is loaded again for an unknown kid, once it is JWKSReloadAge old and once it
// moved (MovedTo), at most once per MinJWKSRefresh for all together; the last good set stays in use when
// a reload fails, until it is MaxJWKSAge old. The refetch runs once at a time in the background, detached
// from any caller's context, so a caller that goes away neither cancels it nor uses up the interval;
// lookups of a cached key wait for it only as awaitReload says.
type KeySet struct {
	fetch  *Fetcher
	locate func(context.Context) string // where to load it from, asked at each load
	now    func() time.Time

	mu      sync.Mutex
	keys    jose.JSONWebKeySet
	loaded  time.Time     // when keys was fetched; zero before the first success
	due     time.Time     // when keys is to be loaded again: JWKSReloadAge after loaded, or once it moved
	movedTo string        // the URL MovedTo gave last, "" for none
	tried   time.Time     // when the last fetch ended, failed or not; zero before the first
	lastErr error         // the last refetch's error, nil after a success
	running chan struct{} // closed when the in-flight refetch ends; nil when none runs

	// prior is what the set this one renews had loaded, and when (Renewed).
	prior       jose.JSONWebKeySet
	priorLoaded time.Time

	log *slog.Logger // nil: failed reloads are not logged

	// Test seams: refetchTimeout overrides the Fetcher's budget; onWait runs when a caller starts
	// waiting for a refetch.
	refetchTimeout time.Duration
	onWait         func()
}

// NewKeySet caches the JWKS at url.
func NewKeySet(f *Fetcher, url string, now func() time.Time) *KeySet {
	return NewLocatedKeySet(f, func(context.Context) string { return url }, now)
}

// NewLocatedKeySet caches the JWKS at the URL locate gives, which each load asks for first: an OIDC
// IdP's discovery document names it and may move it (#1337). locate has to end by itself, as its time
// comes on top of the Fetcher's budget and its context has no deadline. One load at a time calls it.
func NewLocatedKeySet(f *Fetcher, locate func(context.Context) string, now func() time.Time) *KeySet {
	return &KeySet{fetch: f, locate: locate, now: now}
}

// Renewed is a KeySet for the same JWKS that loads it anew. While its first request is held back
// (ErrNotSent), it answers with k's keys until they are JWKSReloadAge old, so that a caller that renews
// a set does not lose working keys to a limit of its own. Once a request is sent, its outcome alone counts.
func (k *KeySet) Renewed() *KeySet {
	n := NewLocatedKeySet(k.fetch, k.locate, k.now)
	k.mu.Lock()
	defer k.mu.Unlock()
	n.prior, n.priorLoaded = k.keys, k.loaded
	if k.loaded.IsZero() {
		n.prior, n.priorLoaded = k.prior, k.priorLoaded
	}
	return n
}

// LastRequest is when the last request for the JWKS ended, now while one runs, and zero before the
// first. A request that was not sent (ErrNotSent) is none.
func (k *KeySet) LastRequest() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.running != nil {
		return k.now()
	}
	return k.tried
}

// LogFailedReloads has each failed reload of a set already loaded logged as a warning, so at most one
// per MinJWKSRefresh. It is for the IdP's keys: a client's would let the client fill the log.
func (k *KeySet) LogFailedReloads(log *slog.Logger) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.log = log
}

// MovedTo makes the set due for a reload, which locate then finds at url: keys loaded from another URL
// may hold one the IdP has withdrawn. A load from another URL that is still running leaves the set due.
// The limit of one load per MinJWKSRefresh holds, and so does MaxJWKSAge.
func (k *KeySet) MovedTo(url string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.movedTo = url
	if now := k.now(); now.Before(k.due) {
		k.due = now
	}
}

// Key returns the public key for kid ("" matches a set with a single key). A cached key is returned
// without waiting, unless its set is due for a reload (awaitReload): then the caller waits for that one,
// at most locate's time and the Fetcher's budget, and gets the cached key if ctx ends first, or if the
// reload fails and the set is not MaxJWKSAge old by then. A reload that was not sent (ErrNotSent) is no
// failure of the IdP's: it leaves no key in use past JWKSReloadAge. If the key is absent and the last
// fetch failed, or ctx ends while waiting for the refetch, the error wraps ErrKeysUnavailable (and
// ctx.Err() in the latter case); otherwise it wraps ErrUnknownKey.
func (k *KeySet) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	now := k.now()
	key := k.lookup(kid, now)
	if key != nil && now.Before(k.due) {
		k.mu.Unlock()
		return key, nil
	}
	running := k.running
	if running == nil {
		if !k.tried.IsZero() && now.Sub(k.tried) < MinJWKSRefresh {
			defer k.mu.Unlock()
			return k.found(key, kid)
		}
		running = make(chan struct{})
		k.running = running
		// Detached from cancellation so a departing caller cannot abort the shared refetch.
		detached := context.WithoutCancel(ctx)
		if !k.loaded.IsZero() || !k.priorLoaded.IsZero() {
			detached = context.WithValue(detached, reloadKey{}, true)
		}
		go k.refetch(detached, running)
	}
	if key != nil && !k.awaitReload(now) {
		k.mu.Unlock()
		return key, nil
	}
	onWait := k.onWait
	k.mu.Unlock()

	if onWait != nil {
		onWait()
	}
	select {
	case <-running:
	case <-ctx.Done():
		if key != nil {
			return key, nil
		}
		return nil, fmt.Errorf("idp: key id %q: %w: %w", kid, ErrKeysUnavailable, ctx.Err())
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.found(k.lookup(kid, k.now()), kid)
}

// awaitReload reports whether a caller whose key is cached waits for the reload its set is due for. It
// does when no reload has failed since the set became due, or none was tried for JWKSReloadAge, so that
// the first token after a quiet time is not checked against the old set. After a failure it does not, so
// an outage of the JWKS costs busy callers one wait, not one per try. After a reload that was not sent it
// does again: that is no outage, and found then refuses the key. Lookups between a failed reload and the
// end of the next one still get the key, as no one knows yet that a limit holds that one back. Caller
// holds k.mu.
func (k *KeySet) awaitReload(now time.Time) bool {
	return k.lastErr == nil || errors.Is(k.lastErr, ErrNotSent) || k.tried.Before(k.due) || now.Sub(k.tried) >= JWKSReloadAge
}

// found is Key's answer for key, the lookup of kid. Caller holds k.mu.
func (k *KeySet) found(key *jose.JSONWebKey, kid string) (*jose.JSONWebKey, error) {
	if errors.Is(k.lastErr, ErrNotSent) {
		now := k.now()
		switch {
		case key != nil && now.Sub(k.loaded) >= JWKSReloadAge:
			key = nil // or whoever uses the limit up would keep a withdrawn key in use (#1308)
		case key == nil && now.Sub(k.priorLoaded) < JWKSReloadAge:
			key = lookup(k.prior, kid)
		}
	}
	if key != nil {
		return key, nil
	}
	if k.lastErr != nil {
		return nil, fmt.Errorf("idp: key id %q not found: %w: %w", kid, ErrKeysUnavailable, k.lastErr)
	}
	return nil, fmt.Errorf("%w %q", ErrUnknownKey, kid)
}

// refetch loads the JWKS and stores the result; it closes done when finished.
func (k *KeySet) refetch(parent context.Context, done chan struct{}) {
	set, url, err := k.safeLoad(parent)
	k.mu.Lock()
	if k.lastErr = err; !errors.Is(err, ErrNotSent) {
		k.tried = k.now()
		k.prior, k.priorLoaded = jose.JSONWebKeySet{}, time.Time{}
	}
	log, reason := k.log, ""
	if err == nil {
		k.keys, k.loaded, k.due = set, k.tried, k.tried.Add(JWKSReloadAge)
		if k.movedTo != "" && k.movedTo != url {
			k.due = k.tried // the keys moved while this load ran
		}
	} else {
		reason = k.failedReload()
	}
	k.running = nil
	close(done)
	k.mu.Unlock()
	// Logged without the lock, so a log output that blocks holds up no lookup.
	if log != nil && reason != "" {
		log.WarnContext(parent, "reloading the IdP's signing keys failed", "reason", reason, "error", err.Error())
	}
}

// failedReload says for the log that the reload that just failed leaves an old set in use, and until
// when, or that the set is now too old; "" when no set was ever loaded. Caller holds k.mu.
func (k *KeySet) failedReload() string {
	if k.loaded.IsZero() {
		return ""
	}
	age, end := k.tried.Sub(k.loaded).Round(time.Second), k.loaded.Add(MaxJWKSAge)
	use := "are used until " + end.UTC().Format(time.RFC3339)
	if !k.tried.Before(end) {
		use = "have not been used since " + end.UTC().Format(time.RFC3339) + ", so tokens the IdP signed are refused"
	}
	return fmt.Sprintf("the keys loaded %s ago %s, unless a later try succeeds", age, use)
}

// safeLoad is load for the background refetch: no HTTP handler's recover protects that
// goroutine, so a panic while fetching or parsing becomes a fetch error instead of ending the
// process.
func (k *KeySet) safeLoad(ctx context.Context) (set jose.JSONWebKeySet, url string, err error) {
	defer func() {
		if r := recover(); r != nil {
			set, err = jose.JSONWebKeySet{}, fmt.Errorf("idp: JWKS load panicked: %v", r)
		}
	}()
	return k.load(ctx)
}

// load fetches the JWKS (see ParseJWKS) from where locate says, and returns that URL too.
func (k *KeySet) load(ctx context.Context) (set jose.JSONWebKeySet, url string, err error) {
	url = k.locate(ctx)
	timeout := k.refetchTimeout
	if timeout <= 0 {
		timeout = k.fetch.budget()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	set, err = FetchJWKS(ctx, k.fetch, url)
	return set, url, err
}

// ErrNotAKeySet marks FetchJWKS's error for a response that is JSON but not a JWK Set.
var ErrNotAKeySet = errors.New("idp: not a JWK Set")

// FetchJWKS fetches the JWK Set at url and parses it (ParseJWKS): sign-in's key set, and doctor's
// checks of the Entra tenant's and the ID-JAG issuer's. An error for a response that is not a JWK
// Set is ErrNotAKeySet, with ParseJWKS's message; ParseJWKS's ErrX5CNeedsSHA1 is returned as is; any
// other is the fetch's.
func FetchJWKS(ctx context.Context, f *Fetcher, url string) (jose.JSONWebKeySet, error) {
	var raw json.RawMessage
	if err := f.GetJSON(ctx, url, &raw); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	set, err := ParseJWKS(raw)
	switch {
	case errors.Is(err, ErrX5CNeedsSHA1):
		return jose.JSONWebKeySet{}, err
	case err != nil:
		return jose.JSONWebKeySet{}, notAKeySet{err}
	}
	return set, nil
}

// notAKeySet is ParseJWKS's error, as ErrNotAKeySet, its message unchanged.
type notAKeySet struct{ error }

func (e notAKeySet) Is(target error) bool { return target == ErrNotAKeySet }
func (e notAKeySet) Unwrap() error        { return e.error }

// ErrX5CNeedsSHA1 is ParseJWKS's error for a key with an x5c chain under GODEBUG fips140=only:
// go-jose takes the chain's SHA-1 thumbprint, and crypto/sha1 panics in that mode (#1123).
var ErrX5CNeedsSHA1 = errors.New("idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses")

// ParseJWKS parses a JWK Set, keeping each key that parses; keys of unknown or unsupported types
// are ignored rather than failing the whole set (RFC 7517 §5). The keys member is required (§5); an
// empty array is a set without keys. A key with an x5c chain under
// GODEBUG fips140=only fails the whole set with ErrX5CNeedsSHA1: skipping it would hide why no
// key verifies.
func ParseJWKS(data []byte) (jose.JSONWebKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("idp: JWKS: %w", JSONError(err))
	}
	if raw.Keys == nil { // {} or null: no answer about the keys, not a set without any
		return jose.JSONWebKeySet{}, errors.New("idp: JWKS: no keys member")
	}
	var set jose.JSONWebKeySet
	for _, r := range raw.Keys {
		key, ok, err := parseJWK(r)
		if err != nil {
			return jose.JSONWebKeySet{}, err
		}
		if ok {
			set.Keys = append(set.Keys, key)
		}
	}
	return set, nil
}

// parseJWK parses one key; ok is false for a key go-jose refuses. Under fips140=only go-jose's
// SHA-1 thumbprint of an x5c chain panics; that panic is ErrX5CNeedsSHA1, and any other re-panics.
func parseJWK(r json.RawMessage) (key jose.JSONWebKey, ok bool, err error) {
	if fips140.Enforced() {
		defer func() {
			if p := recover(); p != nil {
				var chain struct {
					X5C json.RawMessage `json:"x5c"`
				}
				if json.Unmarshal(r, &chain) != nil || len(chain.X5C) == 0 {
					panic(p)
				}
				key, ok, err = jose.JSONWebKey{}, false, ErrX5CNeedsSHA1
			}
		}()
	}
	ok = key.UnmarshalJSON(r) == nil
	return key, ok, nil
}

// KeySource finds the public key for a JWT's kid. Implementations that fetch keys wrap
// ErrKeysUnavailable when they could not, so verification errors class Unavailable, not Fatal, and
// ErrUnknownKey for a key a later fetch may bring (UncheckedTokens).
type KeySource interface {
	Key(ctx context.Context, kid string) (*jose.JSONWebKey, error)
}

// StaticKeys is a fixed key set, e.g. a static client's registered JWKS. It applies the same
// signing-key filter as KeySet.
type StaticKeys jose.JSONWebKeySet

// Key returns the signing key for kid ("" matches a set with a single signing key).
func (s StaticKeys) Key(_ context.Context, kid string) (*jose.JSONWebKey, error) {
	if key := lookup(jose.JSONWebKeySet(s), kid); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("idp: unknown key id %q", kid)
}

// SigningKeys counts the keys in set that can verify signatures.
func SigningKeys(set jose.JSONWebKeySet) int {
	n := 0
	for i := range set.Keys {
		if signingKey(&set.Keys[i]) {
			n++
		}
	}
	return n
}

// lookup finds kid in the cached set, unless the set is MaxJWKSAge old. Caller holds k.mu.
func (k *KeySet) lookup(kid string, now time.Time) *jose.JSONWebKey {
	if now.Sub(k.loaded) >= MaxJWKSAge {
		return nil
	}
	return lookup(k.keys, kid)
}

func lookup(set jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	var found *jose.JSONWebKey
	for i := range set.Keys {
		key := &set.Keys[i]
		if !signingKey(key) || (kid != "" && key.KeyID != kid) {
			continue
		}
		if kid != "" {
			return key
		}
		if found != nil {
			return nil // no kid and more than one candidate
		}
		found = key
	}
	return found
}

func signingKey(key *jose.JSONWebKey) bool {
	return (key.Use == "" || key.Use == "sig") && key.Valid() && key.IsPublic()
}
