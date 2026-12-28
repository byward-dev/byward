package registration

import (
	"net/http"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/idp"
)

const (
	// DCRKeysTTL is how long a registered client's key set, fetched from its jwks_uri, is kept. While
	// it is, an unknown key ID refetches at most once per idp.MinJWKSRefresh and a known one never
	// does, so a key the client takes off its jwks_uri still verifies until the set expires.
	DCRKeysTTL = time.Hour
	// MaxDCRKeySets bounds the key sets kept, as MaxCIMDEntries bounds the CIMD cache.
	MaxDCRKeySets = 1000
)

// dcrKeySets keeps one key set per registered client and jwks_uri, so that authenticating at
// /token and /revoke does not fetch the jwks_uri every time (#1176): the key set's refetch limit
// and single flight then apply across requests. A miss builds the key set with the registry's
// KeysClient, the SSRF guard's, as before.
type dcrKeySets struct {
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	sets map[string]dcrKeySet // by client ID and jwks_uri
}

type dcrKeySet struct {
	keys  *idp.KeySet
	added time.Time
}

// get returns the client's key set for uri, building it on a miss or once it is DCRKeysTTL old. A
// full cache first drops the expired sets, then the oldest.
func (c *dcrKeySets) get(id, uri string) *idp.KeySet {
	key := id + "\x00" + uri
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sets[key]; ok && now.Sub(s.added) < DCRKeysTTL {
		return s.keys
	}
	if c.sets == nil {
		c.sets = map[string]dcrKeySet{}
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
		oldest := ""
		for k, s := range c.sets {
			if oldest == "" || s.added.Before(c.sets[oldest].added) {
				oldest = k
			}
		}
		delete(c.sets, oldest)
	}
	s := dcrKeySet{keys: idp.NewKeySet(&idp.Fetcher{Client: c.client}, uri, c.now), added: now}
	c.sets[key] = s
	return s.keys
}
