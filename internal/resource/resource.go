// Package resource is the proxy's protected-resource role toward MCP clients: it serves
// protected resource metadata (RFC 9728) and guards the MCP endpoint with proxy tokens taken
// from the `Authorization` header only (ADR-0013, ADR-0014).
package resource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/audit"
)

// WellKnownPath is the RFC 9728 well-known path prefix.
const WellKnownPath = "/.well-known/oauth-protected-resource"

// Identity is who a valid proxy token belongs to, and the claims asserted about them to the
// upstream (ADR-0016 §1). Only Subject is set without authentication.
type Identity struct {
	Subject  string
	ClientID string
	// PrincipalType is PrincipalUser, or PrincipalClient for an app-only caller (ADR-0022 §5).
	PrincipalType string
	// GrantID is the grant the token was issued for; it leads to the user's stored IdP tokens
	// (On-Behalf-Of, ADR-0017). Never sent to the upstream.
	GrantID string
	// Claims are the opted-in identity claims, as sealed at the token's issue; an app-only caller's
	// roles.
	Claims
	// ExpiresAt is the exp of the token the identity was validated from (the proxy token, or the
	// app-only token, whose age bound counts when it comes first): in gateway mode, a list's ttlMs
	// will be capped at it (ADR-0036 §12, #907). Zero in the identity rebuilt for a stdio upstream
	// process's ask on its token socket, which carries no expiry; no list is answered from that one.
	// Never sent to the upstream.
	ExpiresAt time.Time
	// RefusedFrom is when new requests with that token start to be refused for its age, as its
	// validator decides it: exp and the leeway it allows. From then byward stops acting for the token too
	// (Ended). Zero: ExpiresAt. Never sent to the upstream.
	RefusedFrom time.Time
	// IssuedAt is the iat of that token, which the deny list judges it by: a gateway's background
	// retry asks again whether byward still acts for the identity (#965). Zero in the identity
	// rebuilt for a stdio upstream process's ask. Never sent to the upstream.
	IssuedAt time.Time
	// Audit, when set, is a record Guard writes on admitting the request: an app-only token's
	// first use (ADR-0022 §7). It holds no credential.
	Audit *audit.Event
}

// Claims are the identity claims asserted about a principal to the upstream (CONTEXT.md "Identity
// assertion", ADR-0016 §1): whichever of them the operator opted in to. This is their one owner. The
// formats that store them (the sealed access token, the grant's sealed IdP tokens) keep their own
// tagged struct with these fields in this order and convert, so a claim added here and not there
// fails to build. Keep it plain data: it is embedded in Identity and token.Claims, so a method here
// (a MarshalJSON, a String) would be promoted into both.
type Claims struct {
	Roles, Groups []string
	Email         string
	// EmailVerified: the IdP vouches for Email; false for an email asserted only because the
	// operator opted in to unverified ones.
	EmailVerified bool
	Name          string
}

// Asserted selects the optional identity claims asserted to an upstream: those its
// assertion-claims opt in to (ADR-0016 §1). The broker seals into a resource's access tokens the
// union of what its upstreams opted into, and each upstream's minter keeps only its own (#956).
type Asserted struct {
	Roles, Groups, Email, Name bool
	// UnverifiedEmail also asserts an email the IdP does not vouch for (every Entra email); without
	// it only a verified email is asserted.
	UnverifiedEmail bool
}

// Pick is c with only the claims a selects. It is the one place that decides whether an email is
// asserted: only one the IdP verified, unless the operator opted in to unverified ones.
func (a Asserted) Pick(c Claims) Claims {
	var p Claims
	if a.Roles {
		p.Roles = c.Roles
	}
	if a.Groups {
		p.Groups = c.Groups
	}
	if a.Email && (c.EmailVerified || a.UnverifiedEmail) {
		p.Email, p.EmailVerified = c.Email, c.EmailVerified && c.Email != ""
	}
	if a.Name {
		p.Name = c.Name
	}
	return p
}

// Principal types (ADR-0016 §1, ADR-0022 §5).
const (
	PrincipalUser   = "user"
	PrincipalClient = "client"
)

// Validation errors. Only expired and invalid are distinguished to clients; every other failure,
// cryptographic or not, looks like ErrInvalid. ErrForbidden is a valid app-only token whose caller
// the app gate refuses (403, ADR-0014 §3 amendment).
var (
	ErrExpired   = errors.New("expired")
	ErrInvalid   = errors.New("invalid")
	ErrForbidden = errors.New("forbidden")
)

// Rejection is a refusal that names its own audit record; Err is ErrExpired, ErrInvalid or
// ErrForbidden. Without one, Guard records access_token_rejected.
type Rejection struct {
	Err   error
	Event audit.Event
}

func (r *Rejection) Error() string { return r.Err.Error() + ": " + r.Event.Reason }

func (r *Rejection) Unwrap() error { return r.Err }

// Dispatch chooses the validator by the token's format, never by fallback (ADR-0022 §2): a token
// with the proxy-token prefix goes to sealed alone; a three-part JWT goes to app alone, and only
// when app is non-nil (app-only tokens on); anything else is invalid without either seeing it.
func Dispatch(prefix string, sealed, app Validator) Validator {
	return dispatch{prefix: prefix, sealed: sealed, app: app}
}

type dispatch struct {
	prefix      string
	sealed, app Validator
}

func (d dispatch) Validate(ctx context.Context, tok string) (Identity, error) {
	switch {
	case strings.HasPrefix(tok, d.prefix):
		return d.sealed.Validate(ctx, tok)
	case d.app != nil && isJWT(tok):
		return d.app.Validate(ctx, tok)
	}
	return Identity{}, ErrInvalid
}

// isJWT is the compact JWS shape: three non-empty base64url segments. A fourth ends the split: anyone can
// send a token of many (#1344).
func isJWT(tok string) bool {
	parts := strings.SplitN(tok, ".", 4)
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.ContainsFunc(p, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
		}) {
			return false
		}
	}
	return true
}

// Validator checks a bearer token: a proxy token, or an app-only token (ADR-0022). An error wraps
// ErrExpired, ErrInvalid or ErrForbidden, optionally as a *Rejection naming its audit record. A
// returned Identity always sets PrincipalType (PrincipalUser or PrincipalClient): the assertion
// minter refuses one without it, and MCP sessions and stdio processes are keyed by it.
type Validator interface {
	Validate(ctx context.Context, token string) (Identity, error)
}

// NoTokens rejects every token; it is the validator until the broker issues proxy tokens.
type NoTokens struct{}

// Validate implements Validator.
func (NoTokens) Validate(context.Context, string) (Identity, error) { return Identity{}, ErrInvalid }

// Metadata describes this protected resource.
type Metadata struct {
	Resource      *url.URL // the public MCP URL, exactly as users enter it
	Issuer        string   // the broker's issuer
	Scope         string
	Name          string
	Documentation string
}

// PathInsertedURL is the metadata URL clients try first: the well-known prefix inserted before
// the resource path.
func (m Metadata) PathInsertedURL() string {
	return m.Resource.Scheme + "://" + m.Resource.Host + WellKnownPath + m.Resource.Path
}

// Paths are the request paths that serve the metadata document.
func (m Metadata) Paths() []string { return []string{WellKnownPath + m.Resource.Path, WellKnownPath} }

type document struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name,omitempty"`
	ResourceDocumentation  string   `json:"resource_documentation,omitempty"`
}

// MetadataHandler serves the same document at both well-known paths, with CORS for browser-based
// clients and `Cache-Control: max-age=3600` (RFC 9728 §7.10).
func MetadataHandler(m Metadata) http.Handler {
	body, err := json.Marshal(document{
		Resource:               m.Resource.String(),
		AuthorizationServers:   []string{m.Issuer},
		ScopesSupported:        []string{m.Scope},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           m.Name,
		ResourceDocumentation:  m.Documentation,
	})
	if err != nil {
		panic(err) // static strings only; cannot fail
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		DiscoveryCORS(w, r, "GET, HEAD, OPTIONS")
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet, http.MethodHead:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=3600")
			_, _ = w.Write(body)
		default:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// DiscoveryCORS is the CORS policy of the discovery and OAuth endpoints (ADR-0013 §6): echo the
// Origin, no credentials, methods as given. Never for the MCP endpoint, whose CORS allows only the
// configured origins (package origin).
func DiscoveryCORS(w http.ResponseWriter, r *http.Request, methods string) {
	o := r.Header.Get("Origin")
	if o == "" {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", o)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", methods)
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
	h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
	h.Set("Access-Control-Max-Age", "3600")
}

type identityKey struct{}

// WithIdentity is ctx with id attached, as Guard attaches it, for a request the proxy sends on a
// caller's behalf after the caller's own request: a gateway's DELETE of a legacy upstream session
// it held for that caller (ADR-0036 §3). id must be one Guard admitted.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// IdentityFrom returns the identity Guard attached to the request context.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

const (
	descExpired   = "The access token expired"
	descInvalid   = "The access token is invalid"
	descForbidden = "The caller lacks an app role or other access this resource requires"
)

// Guard admits requests carrying a valid token in `Authorization: Bearer`: a proxy token, or an
// app-only token while they are on (v chooses, ADR-0022); an app the app gate refuses gets 403
// insufficient_scope, every other refusal 401. Tokens in the query string are ignored (the relay removes `access_token`, under every name NamesAccessToken knows, before the upstream sees it); a token sent
// both ways gets 400.
func Guard(m Metadata, v Validator, rec *audit.Log, next http.Handler) http.Handler {
	challenge := `Bearer resource_metadata="` + m.PathInsertedURL() + `", scope="` + m.Scope + `"`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inQuery := false
		for k := range r.URL.Query() {
			inQuery = inQuery || NamesAccessToken(k)
		}
		auth := r.Header.Values("Authorization")
		if len(auth) > 1 || (inQuery && len(auth) > 0) {
			writeError(w, http.StatusBadRequest, "", "invalid_request", "The token must be sent once, in the Authorization header")
			return
		}
		token, ok := bearer(auth)
		if !ok {
			w.Header().Set("WWW-Authenticate", challenge)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id, err := v.Validate(r.Context(), token)
		if err != nil {
			desc, reason := descInvalid, "invalid"
			switch {
			case errors.Is(err, ErrExpired):
				desc, reason = descExpired, "expired"
			case errors.Is(err, ErrForbidden):
				reason = "forbidden"
			}
			ev := audit.Event{Name: audit.AccessTokenRejected, Outcome: audit.Failure, Reason: reason}
			if rej := (*Rejection)(nil); errors.As(err, &rej) {
				ev = rej.Event
			}
			rec.RecordUnauthenticated(r, ev)
			if errors.Is(err, ErrForbidden) {
				// No scope or resource_metadata: there is nothing an interactive step-up could
				// add; only the operator's role assignment can (RFC 6750 §3.1).
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", error_description="`+descForbidden+`"`)
				writeError(w, http.StatusForbidden, "", "insufficient_scope", descForbidden)
				return
			}
			writeError(w, http.StatusUnauthorized, challenge, "invalid_token", desc)
			return
		}
		if id.Audit != nil {
			rec.Record(r, *id.Audit)
			id.Audit = nil
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

// phpName writes a query parameter's name as PHP reads it, which turns a ".", a space and a "[" that nothing
// closes into "_".
var phpName = strings.NewReplacer(".", "_", " ", "_", "[", "_")

// NamesAccessToken reports whether an upstream may read key, a query parameter's decoded name, as
// access_token (#1321). PHP reads it as phpName does, skips leading spaces and ends a name at a NUL; PHP, Node's qs
// and Rack read access_token[…] as an array of that name; qs reads [access_token] as it, and Rack 2.2 any name
// whose first characters that are no bracket are it; and ASP.NET ignores letter case, for which ſ counts as an s.
func NamesAccessToken(key string) bool {
	const name = "access_token"
	key, _, _ = strings.Cut(strings.TrimLeft(key, " "), "\x00")
	key = strings.ReplaceAll(strings.TrimLeft(key, "[]"), "ſ", "s")
	if len(key) < len(name) {
		return false
	}
	key, rest := key[:len(name)], key[len(name):]
	if rest != "" && rest[0] != '[' && (rest[0] != ']' || strings.Contains(key, "[")) { // access[token] is an array named access
		return false
	}
	return strings.EqualFold(phpName.Replace(key), name)
}

func bearer(auth []string) (string, bool) {
	if len(auth) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(auth[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

func writeError(w http.ResponseWriter, status int, challenge, code, desc string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge+`, error="`+code+`", error_description="`+desc+`"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}
