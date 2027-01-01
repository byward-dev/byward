package registration

import (
	"context"
	"fmt"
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
	// maxDroppedKeySets bounds the key sets remembered after a full cache dropped them: as many as
	// there can be registrations (MaxDCRClients).
	maxDroppedKeySets = MaxDCRClients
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
	// dropped is when each set that a full cache dropped was added, just before its fetch: it is not fetched
	// again within DCRKeysTTL of that, or cycling through more clients than the cache holds would
	// fetch for every request (#1308).
	dropped map[string]time.Time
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
	keys, err := s.sets.get(s.id, s.uri)
	if err != nil {
		return nil, err
	}
	return keys.Key(ctx, kid)
}

// get returns the client's key set for uri, building it on a miss or once it is DCRKeysTTL old. A
// full cache first drops the expired sets, then the one used least recently, so that a client in
// steady use outlasts ones that authenticated once (CIMDRegistry.evictOne is the CIMD cache's rule).
// A set dropped that way is not built again within DCRKeysTTL of when it was added: until then the client's
// keys are unavailable.
func (c *dcrKeySets) get(id, uri string) (*idp.KeySet, error) {
	key := id + "\x00" + uri
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sets[key]; ok && now.Sub(s.added) < DCRKeysTTL {
		s.used = now
		return s.keys, nil
	}
	if added, ok := c.dropped[key]; ok {
		if now.Sub(added) < DCRKeysTTL {
			return nil, fmt.Errorf("%w: %w: the key set was dropped from a full cache less than %v after it was added", idp.ErrKeysUnavailable, idp.ErrNotSent, DCRKeysTTL)
		}
		delete(c.dropped, key)
	}
	if c.sets == nil {
		c.sets, c.dropped = map[string]*dcrKeySet{}, map[string]time.Time{}
	}
	keys := idp.NewKeySet(&idp.Fetcher{Client: c.client}, uri, c.now)
	if s, ok := c.sets[key]; ok {
		keys = s.keys.Renewed()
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
		c.remember(idle, c.sets[idle].added, now)
		delete(c.sets, idle)
	}
	c.sets[key] = &dcrKeySet{keys: keys, added: now, used: now}
	return keys, nil
}

// remember keeps when a dropped set was added. A full record first forgets those DCRKeysTTL old, then
// the oldest. Callers hold c.mu.
func (c *dcrKeySets) remember(key string, added, now time.Time) {
	if len(c.dropped) >= maxDroppedKeySets {
		oldest := ""
		for k, at := range c.dropped {
			if now.Sub(at) >= DCRKeysTTL {
				delete(c.dropped, k)
			} else if oldest == "" || at.Before(c.dropped[oldest]) {
				oldest = k
			}
		}
		if len(c.dropped) >= maxDroppedKeySets {
			delete(c.dropped, oldest)
		}
	}
	c.dropped[key] = added
}
