package registration

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/idp"
)

const (
	// DCRKeysTTL is the age at which a registered client's keys are loaded again: idp.MinJWKSRefresh, the
	// interval at which an unknown key ID refetches. A key the client removes, or replaces under the same
	// key ID (or as its one key without an ID), is seen only at a reload; at this length every change the
	// client makes is seen within a minute, as a new key ID is, unless FetchLimits holds the request back:
	// then within an hour. A longer one would not lower what a client can make byward fetch, since an
	// unknown key ID refetches at this rate anyway.
	DCRKeysTTL = idp.MinJWKSRefresh
	// MaxKeySets bounds the key sets kept, as MaxCIMDEntries bounds the CIMD cache.
	MaxKeySets = 1000
	// maxDroppedKeySets bounds the key sets remembered after a full cache dropped them: as many as
	// there can be registrations (MaxDCRClients).
	maxDroppedKeySets = MaxDCRClients
)

// KeySets keeps one key set per jwks_uri for every client that names it, registered or CIMD, so that
// authenticating at /token and /revoke does not fetch the jwks_uri every time (#1176), and any number of
// clients that name one URL cost its host one request a minute (#1406): the key set's refetch limit
// and single flight apply to all of them together. Each lookup brings its client's own rule for how old
// the keys may be (idp.Freshness).
type KeySets struct {
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	sets map[string]*keySet // by keySetKey
	// dropped is when the jwks_uri of each set that a full cache dropped was last requested: it is not
	// requested again within idp.MinJWKSRefresh of that, or cycling through more URLs than the cache holds
	// would fetch for every request (#1308).
	dropped map[string]time.Time
}

type keySet struct {
	keys  *idp.KeySet
	used  time.Time
	inUse bool // a client that names it is one a user signed in with
}

// NewKeySets returns an empty cache that fetches each jwks_uri with client, which must be the SSRF
// guard's, held to FetchLimits.
func NewKeySets(client *http.Client, now func() time.Time) *KeySets {
	return &KeySets{client: client, now: now, sets: map[string]*keySet{}, dropped: map[string]time.Time{}}
}

// dropsBefore is cimdEntry.dropsBefore for key sets: an assertion nobody can verify names a client too,
// so one whose clients nobody signed in with goes first, however recently it was named (#1308). Having
// verified an assertion would not do: anyone can register clients and sign for them, while a code takes a
// user's sign-in.
func (s *keySet) dropsBefore(o *keySet) bool {
	if s.inUse != o.inUse {
		return !s.inUse
	}
	return s.used.Before(o.used)
}

// keySetKey is uri with its host as a browser spells it, so that every spelling of a host shares one set.
func keySetKey(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	u.Host = host.BrowserName(u.Hostname()) // a jwks_uri is on port 443 (validateMetadata)
	return u.String()
}

// clientKeySet is the key set at one client's jwks_uri, looked up when a key is needed, so that a client
// lookup that never authenticates (at /authorize, say) adds nothing to the cache.
type clientKeySet struct {
	sets  *KeySets
	uri   string
	rule  idp.Freshness
	inUse func() bool // whether a user signed in with the client
}

func (s clientKeySet) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	keys, err := s.sets.get(s.uri, s.inUse())
	if err != nil {
		return nil, err
	}
	return keys.KeyAt(ctx, kid, s.rule)
}

// get returns the key set at uri, building it on a miss. inUse marks it as one of a client in use, which
// a later lookup for another client does not undo. A full cache drops the set used least recently among
// those of clients not in use, or among all when there is none (CIMDRegistry.evictOne is the CIMD
// cache's rule). A set dropped that way is not built again within idp.MinJWKSRefresh of its last request:
// until then its clients' keys are unavailable.
func (c *KeySets) get(uri string, inUse bool) (*idp.KeySet, error) {
	key := keySetKey(uri)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sets[key]; ok {
		s.used, s.inUse = now, s.inUse || inUse
		return s.keys, nil
	}
	if requested, ok := c.dropped[key]; ok {
		if now.Sub(requested) < idp.MinJWKSRefresh {
			return nil, fmt.Errorf("%w: %w: the key set was dropped from a full cache less than %v after its last request", idp.ErrKeysUnavailable, idp.ErrNotSent, idp.MinJWKSRefresh)
		}
		delete(c.dropped, key)
	}
	if len(c.sets) >= MaxKeySets {
		c.evictOne(now)
	}
	s := &keySet{keys: idp.NewKeySet(&idp.Fetcher{Client: c.client}, uri, c.now), used: now, inUse: inUse}
	c.sets[key] = s
	return s.keys, nil
}

// recordUse marks the key set at uri, if one is held, as that of a client a user signed in with. So a
// client in its first sign-in keeps the set its assertion just loaded.
func (c *KeySets) recordUse(uri string) {
	if uri == "" {
		return // the client's keys, if any, are in its metadata
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sets[keySetKey(uri)]; ok {
		s.inUse = true
	}
}

// evictOne drops a key set to make room. Callers hold c.mu.
func (c *KeySets) evictOne(now time.Time) {
	idle := ""
	for k, s := range c.sets {
		if idle == "" || s.dropsBefore(c.sets[idle]) {
			idle = k
		}
	}
	if at := c.sets[idle].keys.LastRequest(); now.Sub(at) < idp.MinJWKSRefresh {
		c.remember(idle, at, now)
	}
	delete(c.sets, idle)
}

// remember keeps when a dropped set's jwks_uri was last requested. A full record first forgets those
// idp.MinJWKSRefresh old, then the oldest. Callers hold c.mu.
func (c *KeySets) remember(key string, requested, now time.Time) {
	if len(c.dropped) >= maxDroppedKeySets {
		oldest := ""
		for k, at := range c.dropped {
			if now.Sub(at) >= idp.MinJWKSRefresh {
				delete(c.dropped, k)
			} else if oldest == "" || at.Before(c.dropped[oldest]) {
				oldest = k
			}
		}
		if len(c.dropped) >= maxDroppedKeySets {
			delete(c.dropped, oldest)
		}
	}
	c.dropped[key] = requested
}
