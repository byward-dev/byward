package broker

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/token"
)

// Resource is one protected resource the broker issues tokens for (ADR-0035): its tokens are sealed
// for its URL alone, and its grants, codes and remembered consents name it.
type Resource struct {
	// Name is the resource's name in the resources file (ADR-0035 §3), which its grant events'
	// audit records carry; "" for the flat settings' unnamed resource.
	Name   string
	URL    *url.URL // the public MCP URL
	Scope  string
	Sealer *token.Sealer // proxy tokens: access and code
	// Assert selects the optional identity claims access tokens carry for the upstreams'
	// assertions (ADR-0016 §1): the union of what each upstream opted into. Each upstream's minter
	// then keeps only its own (#956).
	Assert resource.Asserted
	// CallerClaims keeps of a user's roles and groups those that a caller set of the resource's tool
	// permissions names, which access tokens carry beside Assert's (ADR-0036 §11: the intersection);
	// nil without tool permissions.
	CallerClaims func(resource.Claims) resource.Claims
	// Consent page wording (ADR-0010 §4): the upstream's name (default: the public host, and its
	// path for a resource that is not the default) and what the scope lets an app do in plain words.
	// Both optional.
	UpstreamName string
	ScopeText    string
	// CapAccessToIdPToken caps every access token at the grant's IdP access token expiry minus
	// IdPTokenMargin, so the token On-Behalf-Of presents is valid while the access token is
	// (ADR-0017 amendment 2026-11-07). The server sets it when On-Behalf-Of is on.
	CapAccessToIdPToken bool
	// Gate is the access gate a user must pass for this resource, at sign-in and at every refresh:
	// the proxy's gate, narrowed by the resource's own rules (ADR-0035 §6). Nil takes Config.Gate.
	Gate Gate
	// Default is the resource a request that names none is for: the one the flat settings
	// describe. With a resources file no resource is the default, and a request that names none
	// is for the one its scope names (ADR-0035 §4).
	Default bool
}

// validResources reports whether rs can be served: at least one, each complete, each URL once,
// and at most one default.
func validResources(rs []Resource) bool {
	defaults := 0
	for i, r := range rs {
		if r.URL == nil || r.Scope == "" || r.Sealer == nil || slices.ContainsFunc(rs[:i], func(o Resource) bool { return o.URL.String() == r.URL.String() }) {
			return false
		}
		if r.Default {
			defaults++
		}
	}
	return len(rs) > 0 && defaults <= 1
}

// forResource is r carrying res's name, so every audit record made with it names the resource
// (ADR-0035 §9): grant events from the point the broker knows the resource. internal/server's named
// does the same for the MCP endpoint.
func forResource(r *http.Request, res *Resource) *http.Request {
	return r.WithContext(logging.WithResource(r.Context(), res.Name))
}

// resourceByURL is the resource whose URL is u.
func (b *Broker) resourceByURL(u string) (*Resource, bool) {
	for i := range b.cfg.Resources {
		if b.cfg.Resources[i].URL.String() == u {
			return &b.cfg.Resources[i], true
		}
	}
	return nil, false
}

// defaultResource is the resource a request that names none is for, if there is one.
func (b *Broker) defaultResource() (*Resource, bool) {
	for i := range b.cfg.Resources {
		if b.cfg.Resources[i].Default {
			return &b.cfg.Resources[i], true
		}
	}
	return nil, false
}

// resourceParam is the RFC 8707 resource parameter of v, an authorization or token request: its one
// value, "" when it has none. The same value sent twice names one resource and is taken. Several
// distinct values are refused (ok false, with the invalid_target description): a token is sealed for
// one resource alone (invariant 6), and under RFC 8707 §2 a server refuses a request when it cannot
// issue one token valid for every requested resource. Reading only the first value let the order
// decide (#1107). It is the only reader of the parameter (TestOnlyResourceParamReadsTheParameter).
// idJAGResource applies the same one-distinct-value rule to an ID-JAG's resource claim.
func resourceParam(v url.Values) (param, desc string, ok bool) {
	vals := v["resource"]
	if len(vals) == 0 {
		return "", "", true
	}
	for _, other := range vals[1:] {
		if other != vals[0] {
			return "", "this server issues a token for one resource at a time: send one resource parameter", false
		}
	}
	return vals[0], "", true
}

// requestedResource is the resource an authorization request is for: the one its resource
// parameter names, else the default, else the one resource whose scope it asks for (ADR-0035 §4).
// desc is the invalid_target description when there is none.
func (b *Broker) requestedResource(param, scope string) (_ *Resource, desc string, ok bool) {
	if param != "" {
		if r, ok := b.resourceByURL(param); ok {
			return r, "", true
		}
		return nil, b.servedOnly(), false
	}
	if r, ok := b.defaultResource(); ok {
		return r, "", true
	}
	var match *Resource
	for i := range b.cfg.Resources {
		if slices.Contains(strings.Fields(scope), b.cfg.Resources[i].Scope) {
			if match != nil {
				return nil, "the scope names several resources: send the resource parameter", false
			}
			match = &b.cfg.Resources[i]
		}
	}
	if match == nil {
		return nil, "send the resource parameter, or a scope of one resource", false
	}
	return match, "", true
}

// loginResource is the resource a login is for; false when this server does not serve it (a
// login begun on a replica, or before a restart, that serves other resources).
func (b *Broker) loginResource(l login) (*Resource, bool) {
	if l.Resource == "" {
		return b.defaultResource()
	}
	return b.resourceByURL(l.Resource)
}

// foreignResource reports whether res, an RFC 8707 resource parameter at the token endpoint, names
// a resource this server does not serve, with the invalid_target description to send. A missing
// resource means the grant's (ADR-0005 §4); one this server serves is checked against the grant's
// by the caller.
func (b *Broker) foreignResource(res string) (desc string, foreign bool) {
	if _, ok := b.resourceByURL(res); res == "" || ok {
		return "", false
	}
	return b.servedOnly(), true
}

// otherResource reports whether res, a resource parameter this server serves, names another
// resource than the grant's r, with the invalid_target description to send.
func otherResource(res string, r *Resource) (desc string, other bool) {
	if res == "" || res == r.URL.String() {
		return "", false
	}
	return "the grant is for " + r.URL.String(), true
}

// servedOnly is the invalid_target description for a resource this server does not serve.
func (b *Broker) servedOnly() string {
	urls := make([]string, len(b.cfg.Resources))
	for i, r := range b.cfg.Resources {
		urls[i] = r.URL.String()
	}
	return "this server only issues tokens for " + strings.Join(urls, ", ")
}

// open opens a proxy token (an access token or a code) with each resource's sealer, and returns
// the resource it was sealed for: a token is sealed for its resource alone (invariant 6).
func (b *Broker) open(kind token.Type, tok string) (token.Claims, *Resource, error) {
	var err error
	for i := range b.cfg.Resources {
		var c token.Claims
		if c, err = b.cfg.Resources[i].Sealer.Open(kind, tok); err == nil {
			return c, &b.cfg.Resources[i], nil
		}
	}
	return token.Claims{}, nil, err
}

// SupportedScopes are the scopes the broker serves for rs: every resource's scope, once, and
// offline_access. For every resource they are the metadata's scopes_supported and what a DCR client
// may register; for one, what /authorize accepts for it.
func SupportedScopes(rs ...Resource) []string {
	var out []string
	for _, r := range rs {
		if !slices.Contains(out, r.Scope) {
			out = append(out, r.Scope)
		}
	}
	return append(out, offlineAccess)
}

// gate is the access gate for res: its own, or the broker's (Resource.Gate).
func (b *Broker) gate(res *Resource) Gate {
	if res.Gate != nil {
		return res.Gate
	}
	return b.cfg.Gate
}

// admit runs res's access gate on id at a grant's creation, refresh or redemption, and audits a
// denial (ADR-0015 §5): the rule and pseudonymous keys only, no email or name. A non-nil error is a
// failure to decide, never a denial (the Gate contract); each caller answers both its own way.
// grantID is "" before the grant exists.
func (b *Broker) admit(r *http.Request, res *Resource, id idp.Identity, clientID, grantID string) (denied bool, err error) {
	err = b.gate(res).Allow(r.Context(), id)
	var d Denial
	if err == nil || !errors.As(err, &d) {
		return false, err
	}
	b.cfg.Audit.Record(r, audit.Event{Name: audit.AccessDenied, Outcome: audit.Failure, Reason: d.DeniedRule(),
		ClientID: clientID, UserKey: id.Subject, IdP: b.cfg.IdPName, GrantID: grantID})
	return true, nil
}
