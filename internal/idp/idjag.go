package idp

import "time"

// IDJAG is what the broker judges of a verified ID-JAG (ADR-0034 §3, §4, §7). Its IdP adapter has
// already checked typ, signature, iss, aud, exp and iat, jti, sub, and refused cnf, tenant (§2) and
// authorization_details; the user it names is the Identity returned beside it.
type IDJAG struct {
	Issuer   string // iss, the ID-JAG issuer: with ID, the replay key
	ID       string // jti
	ClientID string // client_id: the client the IdP issued it to
	// Resources is the resource claim: absent, one URL, or several (the broker picks one, §3).
	Resources []string
	Scope     string
	Expiry    time.Time
}

// IDJAGMaxAhead is the furthest ahead an ID-JAG's exp may be: the longest proxy-token lifetime
// (ADR-0034 §3, ADR-0006 §5), which bounds its replay record.
const IDJAGMaxAhead = time.Hour

// MaxJTILen is the longest jti accepted, in a client assertion or an ID-JAG: it is stored hashed,
// but a bound keeps a hostile one from costing work.
const MaxJTILen = 256
