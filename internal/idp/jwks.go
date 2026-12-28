package idp

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// MinJWKSRefresh is the shortest interval between JWKS refetches for an unknown `kid`
// (ADR-0011 §7: rate-limited, unlike go-oidc's RemoteKeySet).
const MinJWKSRefresh = time.Minute

// ErrKeysUnavailable is wrapped by KeySet.Key when the JWKS could not be fetched, or the caller's
// context ended while waiting for the refetch. TokenCheckError classes such errors Unavailable
// (ADR-0011 §1); an unknown kid with a healthy JWKS is not wrapped.
var ErrKeysUnavailable = errors.New("idp: JWKS unavailable")

// ErrUnknownKey is wrapped by KeySet.Key when the JWKS, as last fetched, has no key for the kid, or
// has several and the token names none. A later fetch may bring the key, even when this call has just
// fetched: the IdP may sign with a new key before every server of its JWKS lists it, and the JWKS is
// not fetched again within MinJWKSRefresh.
var ErrUnknownKey = errors.New("idp: unknown key id")

// KeySet caches an IdP's JWKS. An unknown kid triggers a refetch at most once per MinJWKSRefresh;
// the last good set stays in use when a refetch fails. The refetch runs once at a time in the
// background, detached from any caller's context, so a caller that goes away neither cancels it
// nor uses up the interval; cached lookups never wait for it.
type KeySet struct {
	fetch *Fetcher
	url   string
	now   func() time.Time

	mu      sync.Mutex
	keys    jose.JSONWebKeySet
	fetched time.Time
	have    bool
	lastErr error         // the last refetch's error, nil after a success
	running chan struct{} // closed when the in-flight refetch ends; nil when none runs

	// Test seams: refetchTimeout overrides the Fetcher's budget; onWait runs when a caller starts
	// waiting for a refetch.
	refetchTimeout time.Duration
	onWait         func()
}

// NewKeySet caches the JWKS at url.
func NewKeySet(f *Fetcher, url string, now func() time.Time) *KeySet {
	return &KeySet{fetch: f, url: url, now: now}
}

// Key returns the public key for kid ("" matches a set with a single key). A cached key is returned
// without waiting. If the key is absent and the last fetch failed, or ctx ends while waiting for the
// refetch, the error wraps ErrKeysUnavailable (and ctx.Err() in the latter case); otherwise it wraps
// ErrUnknownKey.
func (k *KeySet) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	if key := k.lookup(kid); key != nil {
		k.mu.Unlock()
		return key, nil
	}
	running := k.running
	if running == nil {
		if (k.have || k.lastErr != nil) && k.now().Sub(k.fetched) < MinJWKSRefresh {
			err := k.missing(kid)
			k.mu.Unlock()
			return nil, err
		}
		running = make(chan struct{})
		k.running = running
		// Detached from cancellation so a departing caller cannot abort the shared refetch.
		go k.refetch(context.WithoutCancel(ctx), running)
	}
	onWait := k.onWait
	k.mu.Unlock()

	if onWait != nil {
		onWait()
	}
	select {
	case <-running:
	case <-ctx.Done():
		return nil, fmt.Errorf("idp: key id %q: %w: %w", kid, ErrKeysUnavailable, ctx.Err())
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if key := k.lookup(kid); key != nil {
		return key, nil
	}
	return nil, k.missing(kid)
}

// missing is the error for an absent kid; it wraps ErrKeysUnavailable when the last refetch
// failed. Caller holds k.mu.
func (k *KeySet) missing(kid string) error {
	if k.lastErr != nil {
		return fmt.Errorf("idp: key id %q not found: %w: %w", kid, ErrKeysUnavailable, k.lastErr)
	}
	return fmt.Errorf("%w %q", ErrUnknownKey, kid)
}

// refetch loads the JWKS and stores the result; it closes done when finished.
func (k *KeySet) refetch(parent context.Context, done chan struct{}) {
	timeout := k.refetchTimeout
	if timeout <= 0 {
		timeout = k.fetch.budget()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	set, err := k.safeLoad(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fetched, k.lastErr = k.now(), err
	if err == nil {
		k.keys, k.have = set, true
	}
	k.running = nil
	close(done)
}

// safeLoad is load for the background refetch: no HTTP handler's recover protects that
// goroutine, so a panic while fetching or parsing becomes a fetch error instead of ending the
// process.
func (k *KeySet) safeLoad(ctx context.Context) (set jose.JSONWebKeySet, err error) {
	defer func() {
		if r := recover(); r != nil {
			set, err = jose.JSONWebKeySet{}, fmt.Errorf("idp: JWKS load panicked: %v", r)
		}
	}()
	return k.load(ctx)
}

// load fetches the JWKS (see ParseJWKS).
func (k *KeySet) load(ctx context.Context) (jose.JSONWebKeySet, error) {
	return FetchJWKS(ctx, k.fetch, k.url)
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
// are ignored rather than failing the whole set (RFC 7517 §5). A key with an x5c chain under
// GODEBUG fips140=only fails the whole set with ErrX5CNeedsSHA1: skipping it would hide why no
// key verifies.
func ParseJWKS(data []byte) (jose.JSONWebKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("idp: JWKS: %w", JSONError(err))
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

func (k *KeySet) lookup(kid string) *jose.JSONWebKey { return lookup(k.keys, kid) }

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
