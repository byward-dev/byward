package registration

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/idp"
)

const (
	// DCRKeysTTL is how long a registered client's key set, fetched from its jwks_uri, is kept:
	// idp.MinJWKSRefresh, the interval at which an unknown key ID refetches. A known key ID refetches
	// only after an hour (idp.JWKSReloadAge), so a key the client removes, or replaces under the same key
	// ID (or as its one key without an ID), is seen only when the set expires; at this length every
	// change the client makes is seen within a minute, as a new key ID is. A longer one would not lower
	// what a client can make byward fetch, since an unknown key ID refetches at this rate anyway.
	DCRKeysTTL = idp.MinJWKSRefresh
	// MaxDCRKeySets bounds the key sets kept, as MaxCIMDEntries bounds the CIMD cache.
	MaxDCRKeySets = 1000
)

// dcrKeySets keeps one key set per registered client and jwks_uri, so that authenticating at
// /token and /revoke does not fetch the jwks_uri every time (#1176): the key set's refetch limit
// and single flight then apply across requests. A miss builds the key set with the registry's
// KeysClient, the SSRF guard's, as newMetadataClient's other caller (CIMDRegistry.build) does.
type dcrKeySets struct {
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	sets map[string]*dcrKeySet // by client ID and jwks_uri
}

type dcrKeySet struct {
	keys        *idp.KeySet
	added, used time.Time
}

// source is the client's key set for uri, looked up when a key is needed, so that a client lookup
// that never authenticates (at /authorize, say) adds nothing to the cache.
func (c *dcrKeySets) source(id, uri string) idp.KeySource { return dcrKeySource{c, id, uri} }

type dcrKeySource struct {
	sets    *dcrKeySets
	id, uri string
}

func (s dcrKeySource) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	return s.sets.get(s.id, s.uri).Key(ctx, kid)
}

// get returns the client's key set for uri, building it on a miss or once it is DCRKeysTTL old. A
// full cache first drops the expired sets, then the one used least recently, so that a client in
// steady use outlasts ones that authenticated once (CIMDRegistry.evictOne also drops the one used least recently).
func (c *dcrKeySets) get(id, uri string) *idp.KeySet {
	key := id + "\x00" + uri
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sets[key]; ok && now.Sub(s.added) < DCRKeysTTL {
		s.used = now
		return s.keys
	}
	if c.sets == nil {
		c.sets = map[string]*dcrKeySet{}
	}
	delete(c.sets, key)
	if len(c.sets) >= MaxDCRKeySets {
		for k, s := range c.sets {
			if now.Sub(s.added) >= DCRKeysTTL {
				delete(c.sets, k)
			}
		}
	}
	if len(c.sets) >= MaxDCRKeySets {
		idle := ""
		for k, s := range c.sets {
			if idle == "" || s.used.Before(c.sets[idle].used) {
				idle = k
			}
		}
		delete(c.sets, idle)
	}
	s := &dcrKeySet{keys: idp.NewKeySet(&idp.Fetcher{Client: c.client}, uri, c.now), added: now, used: now}
	c.sets[key] = s
	return s.keys
}
