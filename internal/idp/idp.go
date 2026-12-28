// Package idp is the broker's view of the IdP: build the login URL, turn the callback into an
// Identity plus IdP tokens, and refresh (ADR-0011). Adapters live in sub-packages; the broker
// depends only on the interfaces here.
package idp

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

// Login is what the broker generated for one sign-in; the adapter puts it in the login URL and
// checks it at the callback.
type Login struct {
	State        string
	Nonce        string
	CodeVerifier string
	// Hints passed through to the IdP when the adapter supports them (ADR-0012 §11).
	LoginHint  string
	DomainHint string
	// SelectAccount sends prompt=select_account.
	SelectAccount bool
	// Silent sends prompt=none: the IdP must not show any page, and answers login_required,
	// interaction_required, consent_required or account_selection_required when it would need to
	// (OIDC Core 1.0 §3.1.2.1, §3.1.2.6). It wins over SelectAccount.
	Silent bool
}

// Identity is the signed-in user as the access gate and the identity assertion see them.
type Identity struct {
	// Subject is the stable user key: `sub` by default, `tid:oid` for Entra.
	Subject string
	Issuer  string
	// Display claims; never used for authorization.
	Name  string
	Email string
	// EmailVerified is true only when the IdP vouches for Email (never for Entra, ADR-0012 §3).
	EmailVerified     bool
	PreferredUsername string
	Roles             []string
	Groups            []string
	// GroupsUnavailable means the IdP left groups out (Entra overage), so a rule that needs groups
	// must deny (ADR-0012 §8).
	GroupsUnavailable bool
	// Claims are the raw ID token claims, for access-gate rules.
	Claims map[string]any
}

// Tokens are IdP tokens. They never appear in logs: every formatting path is redacted.
type Tokens struct {
	IDToken      string
	AccessToken  string
	RefreshToken string
	Expiry       time.Time
}

// String redacts the tokens.
func (t Tokens) String() string {
	return fmt.Sprintf("idp.Tokens{IDToken:%s AccessToken:%s RefreshToken:%s Expiry:%s}",
		redacted(t.IDToken), redacted(t.AccessToken), redacted(t.RefreshToken), t.Expiry.Format(time.RFC3339))
}

// GoString redacts the tokens for %#v.
func (t Tokens) GoString() string { return t.String() }

// LogValue redacts the tokens for slog.
func (t Tokens) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id_token", redacted(t.IDToken)),
		slog.String("access_token", redacted(t.AccessToken)),
		slog.String("refresh_token", redacted(t.RefreshToken)),
		slog.Time("expiry", t.Expiry),
	)
}

func redacted(s string) string {
	if s == "" {
		return `""`
	}
	return "<redacted>"
}

// Authenticator signs users in at the IdP.
type Authenticator interface {
	// AuthCodeURL is the IdP login URL for l.
	AuthCodeURL(ctx context.Context, l Login) (string, error)
	// Callback handles the IdP's redirect to /callback/{idp}: an error response becomes an *Error
	// that never sets Alert (the query is the browser's and forgeable; #204), a code is exchanged
	// and the ID token validated against l.
	Callback(ctx context.Context, query url.Values, l Login) (Identity, Tokens, error)
}

// Readiness is for the readiness probe: nil once the IdP's discovery has succeeded (ADR-0011 §7).
// Until then the adapter's other calls fail as well.
type Readiness interface {
	Ready(ctx context.Context) error
}

// Refresher renews IdP tokens.
//   - Tokens.RefreshToken is empty when the IdP kept the old one; the caller keeps it.
//   - Tokens.Expiry is zero when the IdP sent no expires_in.
//   - Identity is nil when the IdP returned no new ID token (OIDC Core §12.2 allows it). The broker
//     then ends the grant: the access gate needs fresh claims at every refresh (ADR-0015 §1). When
//     it is not nil, the caller must check that Subject and Issuer equal the grant's before
//     re-running the gate.
//   - With an error, Tokens holds at most a RefreshToken (UncheckedTokens): the IdP answered, and may
//     have spent the old one, but its new tokens could not be verified for now. The caller keeps it in
//     place of the old one, and nothing else changes.
type Refresher interface {
	Refresh(ctx context.Context, refreshToken string) (*Identity, Tokens, error)
}

// IsGUID reports whether s is a GUID in its 36-character form (8-4-4-4-12 hex digits), as Entra
// writes tenant, object and client IDs and as gate matches them.
func IsGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if r != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdefABCDEF", r):
			return false
		}
	}
	return true
}
