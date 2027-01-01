package registration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/plainjson"
	"github.com/byward-dev/byward/internal/store"
)

// Dynamic client registration rules (ADR-0008 §2-3).
const (
	// DCRLifetime is how long a registration lives after its last use (sliding).
	DCRLifetime = 90 * 24 * time.Hour
	// DCRRenewal is the smallest extension worth a store write: a client in daily use renews about
	// once a day, not on every refresh.
	DCRRenewal = 24 * time.Hour
	// MaxDCRClients is the default cap on live registrations (ADR-0008 §3).
	MaxDCRClients = 10000
	// MaxJWKSURILen, MaxJWKSLen and MaxJWKSKeys bound the keys a registration gives (#1302), as
	// MaxClientNameLen, MaxRedirectURIs and MaxRedirectURILen bound its other fields.
	MaxJWKSURILen = 512
	MaxJWKSLen    = 16 << 10 // bytes, as sent
	MaxJWKSKeys   = 10
	// MaxRegistrationLen is the most bytes one registration stores. Its other limits keep it below that,
	// except a jwks of characters that JSON escapes.
	MaxRegistrationLen = 28 << 10
	// DCRIDPrefix starts every dynamically issued client ID, so the registry chain can tell it from a
	// static or CIMD client ID without a store lookup.
	DCRIDPrefix = "dcr-"
)

// Registration refusals (RFC 7591 §3.2.2). The error text is for operator logs.
var (
	// ErrInvalidClientMetadata: the metadata breaks a rule; the client gets invalid_client_metadata.
	// A refusal caused by the redirect URIs wraps ErrInvalidRedirectURI instead.
	ErrInvalidClientMetadata = errors.New("invalid client metadata")
	// ErrRegistrationsFull: the cap on live registrations is reached, and all of them are marked used (503).
	ErrRegistrationsFull = errors.New("registration: too many client registrations")
)

// DCRConfig configures dynamic client registration.
type DCRConfig struct {
	Store store.Clients
	// Keys holds the key sets at clients' jwks_uris, shared with the CIMD registry.
	Keys *KeySets
	JTI  JTICache
	Now  func() time.Time
	// Scopes are the scopes a client may register; others are dropped from the registration.
	Scopes []string
	// Max caps live registrations; zero means MaxDCRClients.
	Max int
	// Deny is the operator's denylist of redirect hosts; nil denies nothing.
	Deny *Denylist
}

// DCRRegistry registers clients (RFC 7591) and resolves them by their issued client ID.
type DCRRegistry struct {
	cfg DCRConfig
}

// NewDCRRegistry returns a DCR registry.
func NewDCRRegistry(c DCRConfig) *DCRRegistry {
	if c.Max == 0 {
		c.Max = MaxDCRClients
	}
	return &DCRRegistry{cfg: c}
}

// Registered is a new registration: the response body (RFC 7591 §3.2.1), the redirect URIs that
// were dropped because they fail the redirect policy, as logs may show them (logging.URL,
// ADR-0009 §8), and the client IDs of the unused registrations deleted at the cap to make room for it.
type Registered struct {
	ClientID string
	Response []byte
	Dropped  []string
	Evicted  []string
}

// registeredDocument is what a registration stores and returns: every registered field
// (RFC 7591 §3.2.1), with the values the broker substituted.
type registeredDocument struct {
	ClientID                string          `json:"client_id"`
	ClientIDIssuedAt        int64           `json:"client_id_issued_at"`
	ClientName              string          `json:"client_name"`
	RedirectURIs            []string        `json:"redirect_uris"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	JWKS                    json.RawMessage `json:"jwks,omitempty"`
	JWKSURI                 string          `json:"jwks_uri,omitempty"`
	Scope                   string          `json:"scope,omitempty"`
}

// Register validates a registration request with the shared metadata rules, keeping the redirect
// URIs that pass ADR-0009, and stores it. A refusal wraps ErrInvalidRedirectURI or
// ErrInvalidClientMetadata; a full store is ErrRegistrationsFull; a store failure wraps
// ErrStoreUnavailable and keeps the store's error, so errors.Is reaches an ended request's
// context.Canceled (#693).
func (r *DCRRegistry) Register(ctx context.Context, body []byte) (*Registered, error) {
	d, err := decodeMetadata(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
	}
	// A client_id in the request is ignored: the broker issues one (registeredDocument).
	d.TokenEndpointAuthMethods = nil // an OIDC/CIMD field: RFC 7591 registers one method
	if err := checkKeySize(d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
	}
	m, dropped, err := validateMetadata(d, passingRedirects, grantTypes)
	switch {
	case errors.Is(err, ErrInvalidRedirectURI):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
	}
	for _, u := range m.redirects {
		if r.cfg.Deny.DeniesRedirect(u) {
			return nil, fmt.Errorf("%w: %s returns to a host on the operator's denylist", ErrInvalidRedirectURI, logging.URL(u))
		}
	}
	now := r.cfg.Now()
	id := newClientID()
	doc := registeredDocument{ClientID: id, ClientIDIssuedAt: now.Unix(), ClientName: m.name, RedirectURIs: m.redirects,
		GrantTypes: m.grants, ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: string(m.methods[0]),
		JWKS: m.jwksRaw, JWKSURI: m.jwksURI, Scope: r.supported(d.Scope)}
	stored, err := plainjson.Encode(doc) // HTML escaping would store each & of a URL as six bytes
	if err != nil {
		return nil, err
	}
	if len(stored) > MaxRegistrationLen {
		return nil, fmt.Errorf("%w: jwks: the registration takes more than %d bytes with it", ErrInvalidClientMetadata, MaxRegistrationLen)
	}
	evicted, err := r.cfg.Store.CreateClient(ctx, store.Client{ID: id, Metadata: stored, CreatedAt: now, ExpiresAt: now.Add(DCRLifetime)}, r.cfg.Max)
	switch {
	case errors.Is(err, store.ErrFull):
		return nil, ErrRegistrationsFull
	case err != nil:
		return nil, fmt.Errorf("%w: storing a client registration: %w", ErrStoreUnavailable, err)
	}
	for i, u := range dropped {
		dropped[i] = logging.URL(u)
	}
	return &Registered{ClientID: id, Response: stored, Dropped: dropped, Evicted: evicted}, nil
}

// checkKeySize bounds the jwks_uri or jwks of a new registration, which anyone can store. It is not one
// of the shared metadata rules: those apply again at every lookup, where a limit on size would end
// the registration of a client in use, and a CIMD document is 5 KB at most.
func checkKeySize(d metadataDocument) error {
	if len(d.JWKSURI) > MaxJWKSURILen {
		return fmt.Errorf("jwks_uri: longer than %d characters", MaxJWKSURILen)
	}
	if len(d.JWKS) > MaxJWKSLen {
		return fmt.Errorf("jwks: larger than %d bytes", MaxJWKSLen)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	// A key parseClientJWKS would skip counts too, as it is stored. Of a keys member given twice, only the
	// last list counts, the one a lookup reads; MaxJWKSLen bounds what is stored. A jwks that does not
	// read is parseClientJWKS's to refuse.
	if json.Unmarshal(d.JWKS, &set) == nil && len(set.Keys) > MaxJWKSKeys {
		return fmt.Errorf("jwks: more than %d keys", MaxJWKSKeys)
	}
	return nil
}

// supported keeps the requested scopes the broker offers, in order and once each.
func (r *DCRRegistry) supported(scope string) string {
	var kept []string
	for _, s := range strings.Fields(scope) {
		if slices.Contains(r.cfg.Scopes, s) && !slices.Contains(kept, s) {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, " ")
}

// Client returns a registered client. An unknown, expired or unreadable registration is
// ErrUnknownClient (never ErrMetadataRefused: nothing was refused); a store failure wraps
// ErrStoreUnavailable and keeps the store's error, so errors.Is reaches an ended request's
// context.Canceled (#693).
func (r *DCRRegistry) Client(ctx context.Context, id string) (Client, error) {
	if !issuedClientID(id) {
		return nil, ErrUnknownClient
	}
	rec, err := r.cfg.Store.Client(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, ErrUnknownClient
	case err != nil:
		return nil, fmt.Errorf("%w: loading a client registration: %w", ErrStoreUnavailable, err)
	case !r.cfg.Now().Before(rec.ExpiresAt):
		return nil, fmt.Errorf("%w: client registration expired", ErrUnknownClient)
	}
	// The stored registration goes through the same decoder and rules as a new one, so a rule added
	// later also applies to registrations made before it.
	d, err := decodeMetadata(rec.Metadata)
	if err != nil {
		return nil, fmt.Errorf("%w: stored registration: %v", ErrUnknownClient, err)
	}
	m, _, err := validateMetadata(d, allRedirects, grantTypes)
	if err != nil { // may be logged by callers; never shown to the client
		return nil, fmt.Errorf("%w: stored registration: %v", ErrUnknownClient, forLog(err, d.RedirectURIs))
	}
	// Once a reload is due and fails, the keys are not used until one succeeds (Freshness.Failed is zero): the
	// client may have withdrawn them.
	keysAt := func(uri string) idp.KeySource {
		return clientKeySet{sets: r.cfg.Keys, uri: uri, rule: idp.Freshness{Reload: DCRKeysTTL}, inUse: func() bool { return !rec.UsedAt.IsZero() }}
	}
	return &dcrClient{metadataClient: newMetadataClient(id, m, NotVerified, r.cfg.Deny, keysAt, r.cfg.JTI), clients: r.cfg.Store, keys: r.cfg.Keys, jwksURI: m.jwksURI}, nil
}

// dcrClient is a dynamically registered client: never vouched for (ADR-0008 §8).
type dcrClient struct {
	metadataClient
	clients store.Clients
	keys    *KeySets
	jwksURI string // "" when its keys, if any, are in the registration
}

// RecordUse renews the registration's sliding expiry and marks it used, so it is not collected as
// never used (ADR-0008 §3), and has the key set at its jwks_uri kept as one in use. The broker calls it
// when the client redeems a code or an ID-JAG, or refreshes.
func (c *dcrClient) RecordUse(ctx context.Context, now time.Time) error {
	c.keys.recordUse(c.jwksURI)
	return c.clients.UseClient(ctx, c.id, now, now.Add(DCRLifetime), DCRRenewal)
}

// issuedClientID reports whether id has the form newClientID gives, and gave in every release;
// token.HashRefreshToken checks a refresh token the same way. Any other was never registered, and one that is not
// UTF-8 or holds a NUL makes PostgreSQL refuse the query, which reads as a store failure (#1321).
func issuedClientID(id string) bool {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(id, DCRIDPrefix))
	return len(b) == 16 && id == clientID(b) // encoded again, since decoding skips line breaks
}

// clientID is the client ID made of random.
func clientID(random []byte) string {
	return DCRIDPrefix + base64.RawURLEncoding.EncodeToString(random)
}

// newClientID is DCRIDPrefix and 128 random bits.
func newClientID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return clientID(b)
}
