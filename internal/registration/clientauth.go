package registration

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/ssrfguard"
)

// ErrInvalidClient means client authentication failed; the broker answers `invalid_client`. The
// wrapped reason is for operator logs and never contains a credential.
var ErrInvalidClient = errors.New("registration: client authentication failed")

// ErrKeysRefused wraps ErrInvalidClient when the keys at a client's jwks_uri are definitely unusable
// (refused address, another status, an invalid or oversize body, keys breaking the registered-key
// rules), as opposed to a wrong assertion, so the operator log can say why.
var ErrKeysRefused = fmt.Errorf("%w: client keys refused", ErrInvalidClient)

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Client assertion rules (ADR-0008 §6).
const (
	MaxAssertionLifetime = 5 * time.Minute
	AssertionLeeway      = idp.Leeway
	MaxJTILen            = idp.MaxJTILen
)

var assertionAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256}

// AssertionAlgs are the algorithms a private_key_jwt client assertion may be signed with (ADR-0008
// §6): what the broker's metadata advertises as token_endpoint_auth_signing_alg_values_supported.
func AssertionAlgs() []string {
	out := make([]string, len(assertionAlgs))
	for i, a := range assertionAlgs {
		out[i] = string(a)
	}
	return out
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidClient, reason) }

// clientAuth is how a registered client authenticates at /token: the methods it registered (one for
// static clients; a CIMD document may list several, draft-ietf-oauth-client-id-metadata-document-03
// §5) and its credential. Static, CIMD and DCR clients embed it; secret stays empty for the latter
// two (ADR-0008 §5).
type clientAuth struct {
	id      string
	methods []AuthMethod
	secret  string
	keys    idp.KeySource
	jti     JTICache
}

// ID is the client_id; AuthMethods the registered methods, as a copy.
func (c clientAuth) ID() string                { return c.id }
func (c clientAuth) AuthMethods() []AuthMethod { return slices.Clone(c.methods) }

// String never shows the secret: through the promoted Format it is how every client formats.
func (c clientAuth) String() string {
	return fmt.Sprintf("registration.clientAuth{id:%s methods:%v}", c.id, c.methods)
}

// GoString never shows the secret.
func (c clientAuth) GoString() string { return c.String() }

// Format makes every fmt verb use String, so no verb can reach the secret by reflection.
func (c clientAuth) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// Authenticate checks the credentials of a /token or /revoke request: one of the registered
// methods, a matching client_id, secrets compared in constant time, and private_key_jwt per RFC 7523
// with an aud the Audience accepts, exp at most 5 min ahead and a jti replay check. For an accepted
// client assertion it returns the form of its aud; "" for any other method.
func (c *clientAuth) Authenticate(ctx context.Context, form url.Values, header http.Header, aud Audience, now time.Time) (AudForm, error) {
	basic, hasBasic, err := basicAuth(header)
	if err != nil {
		return "", invalid("Basic client ID is not form-encoded")
	}
	if hasBasic && basic.id != c.id {
		return "", invalid("Basic client ID does not match")
	}
	if id := form.Get("client_id"); id != "" && id != c.id {
		return "", invalid("client_id does not match")
	}
	used := presented(hasBasic, form)
	if len(used) > 1 {
		return "", invalid("more than one authentication method")
	}
	got := None
	if len(used) == 1 {
		got = used[0]
	}
	if !slices.Contains(c.methods, got) {
		names := make([]string, len(c.methods))
		for i, m := range c.methods {
			names[i] = string(m)
		}
		return "", invalid(fmt.Sprintf("registered %s, sent %s", strings.Join(names, " or "), got))
	}
	switch got {
	case ClientSecretBasic:
		return "", c.checkBasicSecret(basic)
	case ClientSecretPost:
		return "", c.checkSecret(form.Get("client_secret"))
	case PrivateKeyJWT:
		if form.Get("client_assertion_type") != clientAssertionType {
			return "", invalid("client_assertion_type")
		}
		return c.checkAssertion(ctx, form.Get("client_assertion"), aud, now)
	}
	return "", nil
}

func presented(hasBasic bool, form url.Values) []AuthMethod {
	var m []AuthMethod
	if hasBasic {
		m = append(m, ClientSecretBasic)
	}
	if form.Has("client_secret") {
		m = append(m, ClientSecretPost)
	}
	if form.Has("client_assertion") || form.Has("client_assertion_type") {
		m = append(m, PrivateKeyJWT)
	}
	return m
}

// PresentedMethod is the authentication method a /token request presents, by presented's rule: None
// when it presents no credential. After Authenticate passed, one method or none was presented, so it
// is the one Authenticate checked: a client registered for none and another method may send none,
// which the ID-JAG redemption refuses (ADR-0034 §4).
func PresentedMethod(form url.Values, h http.Header) AuthMethod {
	_, hasBasic, _ := basicAuth(h)
	if used := presented(hasBasic, form); len(used) > 0 {
		return used[0]
	}
	return None
}

// basicCredentials are RFC 6749 §2.3.1 Basic credentials, which are form-encoded inside: the client
// ID decoded, and the secret both decoded and as sent. Some clients send the secret unencoded (the
// MCP TypeScript SDK, #1001), so a secret with + or % is also compared as sent.
type basicCredentials struct {
	id, secret, sentSecret string
	secretDecoded          bool // false when the secret as sent is not a valid form-encoding
}

// basicAuth parses Basic credentials; err is set only when the client ID is not form-encoded.
func basicAuth(h http.Header) (basicCredentials, bool, error) {
	r := http.Request{Header: h}
	id, secret, ok := r.BasicAuth()
	if !ok {
		return basicCredentials{}, false, nil
	}
	id, err := url.QueryUnescape(id)
	if err != nil {
		return basicCredentials{}, true, err
	}
	b := basicCredentials{id: id, sentSecret: secret}
	b.secret, err = url.QueryUnescape(secret)
	b.secretDecoded = err == nil
	return b, true, nil
}

// checkBasicSecret accepts a Basic secret that matches decoded or, failing that, as sent (#1001).
// Each comparison is checkSecret's, in constant time; two candidates per request do not
// measurably help guessing a secret of at least MinSecretBytes.
func (c *clientAuth) checkBasicSecret(b basicCredentials) error {
	if b.secretDecoded && c.checkSecret(b.secret) == nil {
		return nil
	}
	return c.checkSecret(b.sentSecret)
}

func (c *clientAuth) checkSecret(got string) error {
	want, sent := sha256.Sum256([]byte(c.secret)), sha256.Sum256([]byte(got))
	if subtle.ConstantTimeCompare(want[:], sent[:]) != 1 {
		return invalid("client secret does not match")
	}
	return nil
}

func (c *clientAuth) checkAssertion(ctx context.Context, raw string, aud Audience, now time.Time) (AudForm, error) {
	claims, err := idp.VerifySignature(ctx, raw, c.keys, assertionAlgs)
	if errors.Is(err, idp.ErrKeysUnavailable) {
		if keysTransient(err) { // a jwks_uri that cannot be fetched for now is not a failed authentication (§6.1)
			return "", fmt.Errorf("%w: client assertion keys: %v", ErrUnavailable, err)
		}
		return "", fmt.Errorf("%w: %v", ErrKeysRefused, err)
	}
	if errors.Is(err, ErrKeysRefused) { // jwks_uri keys breaking the registered-key rules (clientKeys)
		return "", err
	}
	if err != nil {
		return "", invalid("client assertion: " + err.Error())
	}
	if idp.StringClaim(claims, "iss") != c.id || idp.StringClaim(claims, "sub") != c.id {
		return "", invalid("client assertion iss and sub must be the client ID")
	}
	form := aud.form(claims["aud"])
	if form == "" {
		return "", invalid("client assertion aud is neither our token endpoint nor our issuer alone")
	}
	exp, err := idp.CheckTimes(claims, now, idp.TimeRules{MaxAhead: MaxAssertionLifetime})
	switch {
	case errors.Is(err, idp.ErrExpTooFarAhead):
		return "", invalid("client assertion exp is more than 5 minutes ahead")
	case err != nil:
		return "", invalid("client assertion " + err.Error())
	}
	jti := idp.StringClaim(claims, "jti")
	if jti == "" || len(jti) > MaxJTILen {
		return "", invalid("client assertion jti missing or too long")
	}
	// The replay key is the client ID, 0x00 and the jti, so one client's jti never blocks another's.
	seen, err := c.jti.Seen(ctx, c.id+"\x00"+jti, now, exp.Add(AssertionLeeway))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrReplayCheckUnavailable, err)
	}
	if seen {
		return "", invalid("client assertion replayed")
	}
	return form, nil
}

// AudForm is the form of an accepted client assertion's aud (#1061): the issuer alone, as RFC 10070
// §4 requires, or one of the two forms byward still accepts and warns about until #1062.
type AudForm string

const (
	AudIssuer                 AudForm = "issuer"                    // the issuer as the sole value
	AudTokenEndpoint          AudForm = "token_endpoint"            // the token endpoint, alone or in an array
	AudIssuerAndTokenEndpoint AudForm = "issuer_and_token_endpoint" // both, in an array
)

// form is the form of a client assertion's aud, or "" when it does not name this server. It
// accepts the token endpoint anywhere in aud (RFC 7523 §3), else the issuer as its sole value, a
// string or a one-element array (RFC 10070 §4). Both compare as exact strings (RFC 10070 §4: Simple
// String Comparison), so a trailing slash or another case is another audience. RFC 10070 also
// refuses the token endpoint, and any value beside the issuer; refusing those is step 2 of #997
// (#1062), a breaking change decided at a release cut.
func (a Audience) form(aud any) AudForm {
	switch {
	case a.Issuer != "" && idp.OnlyAudience(aud, a.Issuer):
		return AudIssuer
	case !audienceContains(aud, a.TokenEndpoint):
		return ""
	case a.Issuer != "" && audienceContains(aud, a.Issuer):
		return AudIssuerAndTokenEndpoint
	}
	return AudTokenEndpoint
}

func audienceContains(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// parseClientJWKS parses a client's registered JWK Set: public keys only, RSA at least MinRSABits,
// at least one usable signing key.
func parseClientJWKS(raw []byte) (idp.StaticKeys, error) {
	set, err := idp.ParseJWKS(raw)
	if err != nil {
		return idp.StaticKeys{}, fmt.Errorf("jwks: %w", err)
	}
	for _, k := range set.Keys {
		if err := checkClientKey(k); err != nil {
			return idp.StaticKeys{}, err
		}
	}
	if idp.SigningKeys(set) == 0 {
		return idp.StaticKeys{}, errors.New("jwks: no usable public signing key")
	}
	return idp.StaticKeys(set), nil
}

// checkClientKey applies the rules for a client's registered keys, inline or from a jwks_uri:
// public keys only, RSA at least MinRSABits.
func checkClientKey(k jose.JSONWebKey) error {
	if !k.IsPublic() {
		return errors.New("jwks: contains a private key; register public keys only")
	}
	if rk, ok := k.Key.(*rsa.PublicKey); ok && rk.N.BitLen() < MinRSABits {
		return fmt.Errorf("jwks: RSA keys must be at least %d bits", MinRSABits)
	}
	return nil
}

// keysTransient reports whether a failed jwks_uri fetch is worth retrying later, the same split as for
// metadata documents (ssrfguard.Transient, blocked) but for a 403, which is definite here: it ends no
// grant. A 5xx, 408 or 429, network trouble and a timeout are. So is a request byward did not send for
// its own limits (idp.ErrNotSent). A refused address, another status, an oversize or invalid body, or
// unusable keys are definite.
func keysTransient(err error) bool {
	var se *idp.StatusError
	switch {
	case errors.Is(err, idp.ErrNotSent):
		return true
	case errors.As(err, &se):
		return se.Transient()
	case ssrfguard.RefusedAddress(err):
		return false
	}
	var ue *url.Error
	var ne net.Error // a connection reset while the body was read is not wrapped in *url.Error
	return errors.As(err, &ue) || errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}
