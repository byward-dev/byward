package server

import (
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/ssrfguard"
)

// newCIMDRegistry is registration.NewCIMDRegistry; tests replace it to see the wired host lists.
var newCIMDRegistry = registration.NewCIMDRegistry

// newClientKeys is the cache of the key sets at clients' jwks_uris, fetched through guard.
func newClientKeys(guard *ssrfguard.Fetcher) *registration.KeySets {
	return registration.NewKeySets(registration.NewFetchLimits(time.Now).Client(guard.HTTPClient()), time.Now)
}

// wireCIMD is Client ID Metadata Documents (ADR-0008 §4): clients identified by a metadata URL,
// fetched through the SSRF guard.
func wireCIMD(w *wiring) (registration.Registry, broker.Registrar, error) {
	if !w.cfg.CIMD {
		return nil, nil, nil
	}
	return newCIMDRegistry(registration.CIMDConfig{Fetch: w.guard, Keys: w.clientKeys,
		TrustedHosts: w.cfg.CIMDTrustedHosts, AllowedHosts: w.cfg.CIMDAllowedHosts, Deny: w.parts.clientDeny, JTI: w.parts.jti, Now: time.Now, Observe: w.o.Metrics.CIMDFetch}), nil, nil
}

// wireDCR is Dynamic Client Registration (ADR-0008 §2-3): clients that register at /register.
func wireDCR(w *wiring) (registration.Registry, broker.Registrar, error) {
	if !w.cfg.DCR {
		return nil, nil, nil
	}
	dcr := registration.NewDCRRegistry(registration.DCRConfig{Store: w.store, Keys: w.clientKeys, JTI: w.parts.jti, Now: time.Now,
		Scopes: broker.SupportedScopes(w.resources...), Deny: w.parts.clientDeny})
	return dcr, dcr, nil
}
