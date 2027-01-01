// Package registration is client registration (CONTEXT.md "Client registration"): looking up MCP
// clients, the redirect URI policy (ADR-0009) and client authentication at /token (ADR-0008 §5-6).
// Static clients come first (slice 1.2); CIMD and DCR add registries later (slices 2.1, 2.2).
package registration

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// ErrUnknownClient means the client ID is not registered (or expired); the broker answers exactly
// `invalid_client` (ADR-0008 §3).
var ErrUnknownClient = errors.New("registration: unknown client")

// ErrStoreUnavailable means the store could not read or write a client registration (a DCR
// client's). It is no verdict on the client: the broker answers it as any store failure (ADR-0007
// §7), not as metadata that could not be fetched. It wraps the store's own error, so errors.Is
// also reaches a request context's context.Canceled, which the broker answers by how the request
// ended (#693).
var ErrStoreUnavailable = errors.New("registration: the store is unavailable")

// ErrReplayCheckUnavailable means the replay cache could not answer whether a client assertion was
// already used (the store failed). It is no verdict on the client: /token answers 503, as for any
// store failure (ADR-0007 §7).
var ErrReplayCheckUnavailable = errors.New("registration: client assertion replay check unavailable")

// AuthMethod is a token endpoint authentication method.
type AuthMethod string

// Methods (ADR-0008 §5): secrets only for static clients.
const (
	None              AuthMethod = "none"
	PrivateKeyJWT     AuthMethod = "private_key_jwt"
	ClientSecretBasic AuthMethod = "client_secret_basic"
	ClientSecretPost  AuthMethod = "client_secret_post"
)

// TrustLevel is how far the broker vouches for a client on the consent page (ADR-0008 §8).
type TrustLevel string

// Trust levels.
const (
	Verified    TrustLevel = "verified" // static clients, trusted CIMD hosts
	Domain      TrustLevel = "domain"
	NotVerified TrustLevel = "not-verified"
)

// Client is a registered MCP client. Credentials are not exported: use Authenticate.
type Client interface {
	ID() string
	Name() string
	Trust() TrustLevel
	// AuthMethods lists the methods the client may use at /token.
	AuthMethods() []AuthMethod
	// AllowsGrantType reports whether the client registered the grant type (a static client: its
	// grant_types, by default authorization_code and refresh_token). For refresh_token, on the
	// client's side it alone decides whether the broker issues refresh tokens, with or without
	// offline_access (ADR-0006, amendment 2026-11-14; draft-ietf-oauth-client-id-metadata-document-03 §6).
	AllowsGrantType(grant string) bool
	// RedirectAllowed applies ADR-0009 to a redirect URI sent at /authorize or /token. The error
	// is a *RedirectError, "registered X, sent Y"; the error page shows it through its Text.
	RedirectAllowed(redirectURI string) error
	// Authenticate checks the client's credentials in a /token or /revoke request (constant-time
	// for secrets; private_key_jwt: an aud the Audience accepts, short exp, jti replay check). For an
	// accepted client assertion it returns the form of its aud; "" for any other method.
	Authenticate(ctx context.Context, form url.Values, header http.Header, aud Audience, now time.Time) (AudForm, error)
}

// Audience is what a private_key_jwt client assertion may name as its aud: the token endpoint,
// anywhere in aud (RFC 7523 §3), or the issuer as the sole value (RFC 10070 §4).
type Audience struct {
	Issuer        string
	TokenEndpoint string
}

// Registry finds clients by ID.
type Registry interface {
	// Client returns ErrUnknownClient for an unknown ID.
	Client(ctx context.Context, id string) (Client, error)
}

// JTICache remembers private_key_jwt assertion IDs until they expire (ADR-0008 §6). StoreJTICache
// keeps them in the store, so every replica sees them.
type JTICache interface {
	// Seen records key until expiresAt and reports whether it was already recorded and unexpired at
	// now. The caller passes the now it validated the assertion against, so one instant decides both.
	Seen(ctx context.Context, key string, now, expiresAt time.Time) (bool, error)
}
