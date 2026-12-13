package registration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/ssrfguard"
)

// metadataDocument is client metadata as JSON: a Client ID Metadata Document or an RFC 7591
// registration request. RawMessage fields are only checked for presence, except jwks.
type metadataDocument struct {
	ClientID                 string          `json:"client_id,omitempty"`
	ClientName               string          `json:"client_name"`
	RedirectURIs             []string        `json:"redirect_uris"`
	GrantTypes               []string        `json:"grant_types,omitempty"`
	ResponseTypes            []string        `json:"response_types,omitempty"`
	TokenEndpointAuthMethod  string          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthMethods []string        `json:"token_endpoint_auth_methods_supported,omitempty"`
	JWKS                     json.RawMessage `json:"jwks,omitempty"`
	JWKSURI                  string          `json:"jwks_uri,omitempty"`
	Scope                    string          `json:"scope,omitempty"`
	ClientSecret             json.RawMessage `json:"client_secret,omitempty"`
	ClientSecretExpiresAt    json.RawMessage `json:"client_secret_expires_at,omitempty"`
}

// clientMetadata is validated metadata: what the broker uses. CIMD and DCR clients share these
// rules on purpose, so the two cannot drift apart (ADR-0008 §2, §4).
type clientMetadata struct {
	name      string
	redirects []string
	grants    []string // the supported subset, authorization_code always among them; a CIMD client's may add GrantJWTBearer
	methods   []AuthMethod
	jwks      idp.StaticKeys // a registered JWK Set, when given inline
	jwksRaw   json.RawMessage
	jwksURI   string
}

// redirectRule is how validateMetadata treats redirect URIs that fail ADR-0009.
type redirectRule int

const (
	// allRedirects refuses the metadata if any redirect URI fails (CIMD: the document is the
	// client's own statement).
	allRedirects redirectRule = iota
	// passingRedirects keeps the URIs that pass and reports the rest (DCR, RFC 7591 §3.2.2 lets the
	// server substitute values); the metadata is refused only if none passes.
	passingRedirects
)

// ErrInvalidRedirectURI marks a refusal caused by the redirect URIs, which RFC 7591 §3.2.2 reports
// as invalid_redirect_uri rather than invalid_client_metadata.
var ErrInvalidRedirectURI = errors.New("invalid redirect URIs")

// metadataMethods are the methods a CIMD or DCR client may register: never a secret (ADR-0008 §2,
// §5).
var metadataMethods = []AuthMethod{None, PrivateKeyJWT}

// MetadataAuthMethods are the token endpoint methods a client registered by its metadata may use.
// The broker's metadata advertises them, and the secret methods after them only when a static client
// authenticates with a secret (ADR-0008 §1, amended for #804).
func MetadataAuthMethods() []string {
	out := make([]string, len(metadataMethods))
	for i, m := range metadataMethods {
		out[i] = string(m)
	}
	return out
}

// grantTypes are the grant types every client may register, and what /token serves without the
// ID-JAG redemption; a DCR client's other grant types are dropped.
var grantTypes = []string{"authorization_code", "refresh_token"}

// GrantJWTBearer is the RFC 7523 grant type an ID-JAG is redeemed with (ADR-0034 §1). A static client
// (grant_types) or a CIMD client may register it; a DCR client never does, since an IdP cannot name
// its random client ID in advance (ADR-0034 §4).
const GrantJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer" //nolint:gosec // G101: a grant-type URN, not a credential

// withJWTBearer are the grant types a CIMD or static client may register (ADR-0034 §4); a CIMD
// client's other grant types are dropped, a static entry's are refused.
var withJWTBearer = append(slices.Clone(grantTypes), GrantJWTBearer)

// GrantTypes are the grant types every client may register: what /token serves and its metadata
// advertises, to which the broker adds GrantJWTBearer when it redeems ID-JAGs.
func GrantTypes() []string { return slices.Clone(grantTypes) }

// symmetric are the methods based on a shared secret, which a CIMD or DCR client must not use.
var symmetric = []string{"client_secret_basic", "client_secret_post", "client_secret_jwt"}

// decodeMetadata reads one JSON object with nothing after it.
func decodeMetadata(body []byte) (metadataDocument, error) {
	var d metadataDocument
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&d); err != nil {
		// The reason reaches the client (error_description): name the field, never a Go type.
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return metadataDocument{}, fmt.Errorf("%s: wrong JSON type (%s)", te.Field, te.Value)
		}
		if errors.As(err, &te) {
			return metadataDocument{}, fmt.Errorf("not a JSON object (%s)", te.Value)
		}
		return metadataDocument{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return metadataDocument{}, errors.New("trailing data after the JSON object")
	}
	return d, nil
}

// forLog is validateMetadata's or ValidateRedirects' error with every redirect URI as logs may show
// it (logging.URL), for an error that is logged or reaches the operator (a static client's, at
// startup and check): a refused redirect URI's own message quotes it whole, user information and
// query included, for the client that sent it (ADR-0009 §8). uris are the document's or the static
// entry's redirect URIs. Every other error quotes no value the client chose (at most a fixed name, a limit, an
// index or a byte offset), and is returned as it is.
func forLog(err error, uris []string) error {
	if re := (*RedirectError)(nil); errors.As(err, &re) {
		return fmt.Errorf("redirect_uris[%d]: %s", slices.Index(uris, re.Sent), re.logText())
	}
	return err
}

// validateMetadata applies the shared client metadata rules (draft -03 §4-6, ADR-0008 §2,
// ADR-0009), keeping the listed grant types the source lets a client register. With
// passingRedirects it also returns the redirect URIs it dropped.
func validateMetadata(d metadataDocument, rule redirectRule, registerable []string) (*clientMetadata, []string, error) {
	name := strings.TrimSpace(d.ClientName)
	if name == "" || len(name) > MaxClientNameLen || strings.ContainsFunc(name, unicode.IsControl) {
		return nil, nil, fmt.Errorf("client_name: required, at most %d characters, no control characters", MaxClientNameLen)
	}
	redirects, dropped := d.RedirectURIs, []string(nil)
	if rule == passingRedirects {
		redirects, dropped = passing(d.RedirectURIs)
	}
	if err := ValidateRedirects(redirects); err != nil {
		switch {
		case rule == passingRedirects && len(redirects) == 0 && len(dropped) > 0:
			return nil, dropped, fmt.Errorf("%w: no redirect URI passes the redirect policy (ADR-0009): https, or http on a loopback host; no custom schemes", ErrInvalidRedirectURI)
		case rule == passingRedirects:
			return nil, dropped, fmt.Errorf("%w: %v", ErrInvalidRedirectURI, err)
		}
		return nil, nil, err
	}
	if len(d.ClientSecret) > 0 || len(d.ClientSecretExpiresAt) > 0 {
		return nil, nil, errors.New("client_secret: not allowed in client metadata")
	}
	m := &clientMetadata{name: name, redirects: redirects}

	grants := d.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code"}
	}
	for _, g := range registerable {
		if slices.Contains(grants, g) {
			m.grants = append(m.grants, g)
		}
	}
	if !slices.Contains(m.grants, "authorization_code") {
		return nil, nil, errors.New("grant_types: must include authorization_code")
	}
	if len(d.ResponseTypes) > 0 && !slices.Contains(d.ResponseTypes, "code") {
		return nil, nil, errors.New("response_types: must include code")
	}

	listed := d.TokenEndpointAuthMethods
	if d.TokenEndpointAuthMethod != "" {
		listed = append([]string{d.TokenEndpointAuthMethod}, listed...)
	}
	if len(listed) == 0 {
		// Draft -03 §5; for DCR this substitutes RFC 7591's client_secret_basic default, as the
		// broker never issues a secret (ADR-0008 §2), and the response says so.
		listed = []string{string(None)}
	}
	for _, l := range listed {
		switch {
		case slices.Contains(symmetric, l):
			return nil, nil, fmt.Errorf("token_endpoint_auth_method: %s uses a shared secret, which this proxy never issues", l)
		case slices.Contains(metadataMethods, AuthMethod(l)) && !slices.Contains(m.methods, AuthMethod(l)):
			m.methods = append(m.methods, AuthMethod(l))
		}
	}
	if len(m.methods) == 0 {
		return nil, nil, fmt.Errorf("token_endpoint_auth_method: none of the listed methods is supported (%s)", strings.Join(MetadataAuthMethods(), ", "))
	}

	switch {
	case len(d.JWKS) > 0 && d.JWKSURI != "":
		return nil, nil, errors.New("jwks, jwks_uri: give one, not both")
	case d.JWKSURI != "":
		// The SSRF guard's URL rule, so a URL it would never fetch is refused here, not at /token (the
		// guard checks the address when it fetches).
		if u, err := url.Parse(d.JWKSURI); err != nil || !ssrfguard.Fetchable(u) || u.Fragment != "" {
			return nil, nil, errors.New("jwks_uri: must be an https URL with a host, on port 443, without user information or a fragment")
		}
		m.jwksURI = d.JWKSURI
	case len(d.JWKS) > 0:
		keys, err := parseClientJWKS(d.JWKS)
		if err != nil {
			return nil, nil, err
		}
		m.jwks, m.jwksRaw = keys, d.JWKS
	case slices.Contains(m.methods, PrivateKeyJWT):
		return nil, nil, errors.New("jwks: required for private_key_jwt (or jwks_uri)")
	}
	return m, dropped, nil
}

// passing splits redirect URIs into those that pass ADR-0009 (unique, in order) and the rest.
func passing(uris []string) (kept, dropped []string) {
	for _, u := range uris {
		if ValidateRedirect(u) == nil && !slices.Contains(kept, u) {
			kept = append(kept, u)
		} else {
			dropped = append(dropped, u)
		}
	}
	return kept, dropped
}

// metadataClient is a client registered by its own metadata (CIMD or DCR): the validated metadata
// and how it authenticates.
type metadataClient struct {
	clientAuth
	name      string
	redirects []string
	grants    []string // the client's grant types the broker supports, and GrantJWTBearer for a CIMD client that lists it
	trust     TrustLevel
	deny      *Denylist
}

// newMetadataClient builds the client for validated metadata; keys at a jwks_uri are fetched with
// keysClient (the SSRF guard's) and held to the registered-key rules.
func newMetadataClient(id string, m *clientMetadata, trust TrustLevel, deny *Denylist, keysClient *http.Client, jti JTICache, now func() time.Time) metadataClient {
	c := metadataClient{name: m.name, redirects: m.redirects, grants: m.grants, trust: trust, deny: deny,
		clientAuth: clientAuth{id: id, methods: m.methods, jti: jti}}
	switch {
	case m.jwksURI != "":
		c.keys = clientKeys{idp.NewKeySet(&idp.Fetcher{Client: keysClient}, m.jwksURI, now)}
	case len(m.jwks.Keys) > 0:
		c.keys = m.jwks
	}
	return c
}

func (c *metadataClient) Name() string      { return c.name }
func (c *metadataClient) Trust() TrustLevel { return c.trust }

// AllowsGrantType is true only if the client registered the grant (draft -03 §6).
func (c *metadataClient) AllowsGrantType(grant string) bool { return slices.Contains(c.grants, grant) }

// Denied reports whether the operator's denylist now refuses a host that any of the client's
// registered redirect URIs returns to (ADR-0008 §9, #338). A denied client ID never gets here: the
// lookup refuses it (ErrClientDenied).
func (c *metadataClient) Denied() bool {
	return slices.ContainsFunc(c.redirects, c.deny.DeniesRedirect)
}

// RedirectAllowed applies ADR-0009, then the operator's denylist of redirect hosts (ADR-0008 §9).
func (c *metadataClient) RedirectAllowed(redirectURI string) error {
	if err := MatchRedirect(c.redirects, redirectURI); err != nil {
		return err
	}
	// Any registered redirect host, not only the sent URI's: the denylist names every app that
	// returns to a host (ADR-0008 §9), as refresh (Denied) and DCR registration already apply it.
	if c.Denied() {
		return &RedirectError{Reason: ReasonDenied, Registered: c.redirects, Sent: redirectURI}
	}
	return nil
}
