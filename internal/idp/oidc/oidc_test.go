package oidc

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

const (
	redirect = "http://127.0.0.1:8080/callback/oidc"
	secret   = "test-secret-value"
)

type env struct {
	fake   *fakeidp.IdP
	client fakeidp.Client
	// exchange is the exchange client, when the token exchange is not made by client (Auth0's shape).
	exchange fakeidp.Client
	p        *Provider
}

func newEnv(t *testing.T, cfg Config, opts ...fakeidp.Option) *env {
	t.Helper()
	c := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{secret}, RedirectURIs: []string{redirect}}
	fake := fakeidp.New(t, fakeidp.Generic, append([]fakeidp.Option{fakeidp.WithClient(c), fakeidp.WithClock(now)}, opts...)...)
	if cfg.Issuer == "" {
		cfg.Issuer = fake.Issuer()
		cfg.AllowLoopbackHTTP = true // the fake serves http on loopback, as in development mode
	}
	cfg.ClientID, cfg.RedirectURL = c.ID, redirect
	if cfg.Now == nil {
		cfg.Now = now
	}
	if cfg.ClientAuth == nil {
		cfg.ClientAuth = idp.ClientSecret(secret)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{fake: fake, client: c, p: p}
}

// ready fetches discovery, so that a later transport only sees the token request.
func (e *env) ready(t *testing.T) {
	t.Helper()
	if err := e.p.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// newKeyEnv is newEnv with a private_key_jwt client: ca signs its assertions and the fake knows only
// cert, no secret.
func newKeyEnv(t *testing.T, ca idp.ClientAuth, cert *fakeidp.Certificate, opts ...fakeidp.Option) *env {
	t.Helper()
	e := newEnv(t, Config{ClientAuth: ca, KeyAlgSetting: "BYWARD_OIDC_CLIENT_KEY_ALG"}, opts...)
	c := e.client
	c.Secrets, c.Certificates = nil, []*fakeidp.Certificate{cert}
	e.fake.Set(fakeidp.WithClient(c))
	return e
}

// now is the shared fixed clock of the fake and the adapter.
func now() time.Time { return time.Unix(1_800_000_000, 0) }

var login = idp.Login{State: "state-1", Nonce: "nonce-1", CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}

// signIn follows the login URL to the fake (auto-login) and returns the callback query.
func signIn(t *testing.T, e *env, l idp.Login) url.Values {
	t.Helper()
	u, err := e.p.AuthCodeURL(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	return e.fake.Authorize(t, u)
}

func TestGenericLoginReturnsIdentityAndTokens(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithUser(fakeidp.User{Email: "test.user@contoso.example", EmailVerified: true, Groups: []string{"g1"}}))
	q := signIn(t, e, login)
	id, tok, err := e.p.Callback(context.Background(), q, login)
	if err != nil {
		t.Fatal(err)
	}
	u := e.fake.User()
	if id.Subject != u.Subject || id.Issuer != e.fake.Issuer() || id.Email != u.Email || !id.EmailVerified ||
		len(id.Groups) != 1 || id.Claims["nonce"] != "nonce-1" || id.Claims["aud"] != e.client.ID {
		t.Fatalf("identity = %+v", id)
	}
	if tok.IDToken == "" || tok.AccessToken == "" || tok.RefreshToken == "" || tok.Expiry.IsZero() {
		t.Fatalf("tokens = %v", tok)
	}
}

func TestAuthCodeURLCarriesPKCEStateNonceAndPresetParams(t *testing.T) {
	e := newEnv(t, Config{Scopes: []string{"groups", "email"}})
	l := login
	l.LoginHint, l.SelectAccount = "someone", true
	raw, err := e.p.AuthCodeURL(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "client_id": e.client.ID, "redirect_uri": redirect, "state": "state-1", "nonce": "nonce-1",
		"code_challenge": idp.CodeChallenge(login.CodeVerifier), "code_challenge_method": "S256",
		"scope": "openid profile email offline_access groups", "login_hint": "someone", "prompt": "select_account",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if strings.HasPrefix(raw, e.fake.AuthorizeURL("")) == false {
		t.Errorf("login URL %s is not the discovered authorization endpoint", raw)
	}
	if _, err := e.p.AuthCodeURL(context.Background(), idp.Login{State: "s"}); err == nil {
		t.Error("login without nonce and verifier accepted")
	}
	if q.Has("audience") {
		t.Errorf("audience = %q, want none without BYWARD_OIDC_AUDIENCE", q.Get("audience"))
	}
}

// BYWARD_OIDC_AUDIENCE is sent as audience at /authorize (ADR-0033 §4): Auth0 gives an opaque access
// token without it. That the token is then for the API, the Auth0 rows of the token exchange show.
func TestAuthCodeURLAsksForTheSignInAudience(t *testing.T) {
	e := newEnv(t, Config{Audience: "https://byward.example.com/api"})
	raw, err := e.p.AuthCodeURL(context.Background(), login)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if got := u.Query()["audience"]; !slices.Equal(got, []string{"https://byward.example.com/api"}) {
		t.Fatalf("audience = %q, want exactly the configured API", got)
	}
}

func TestCallbackRequiresIssWhenAdvertised(t *testing.T) {
	e := newEnv(t, Config{})
	q := signIn(t, e, login)
	q.Set("iss", "https://evil.example")
	if _, _, err := e.p.Callback(context.Background(), q, login); idp.ClassOf(err) != idp.Fatal || !strings.Contains(fmt.Sprint(err), "iss mismatch") {
		t.Fatalf("wrong iss: %v", err)
	}
	q.Del("iss")
	if _, _, err := e.p.Callback(context.Background(), q, login); idp.ClassOf(err) != idp.Fatal || !strings.Contains(fmt.Sprint(err), "iss mismatch") {
		t.Fatalf("missing iss: %v", err)
	}
}

func TestCallbackAcceptsMissingIssWhenNotAdvertised(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithIssParameter(false))
	if _, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login); err != nil {
		t.Fatal(err)
	}
}

// RFC 9207 §2.4: an `iss` the IdP sends is compared with its issuer even when its discovery does not
// advertise the parameter, here because the flag is the string "true", which reads as absent (#1024).
func TestCallbackChecksAnIssItWasNotPromised(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithDiscoveryMember("authorization_response_iss_parameter_supported", "true"))
	q := signIn(t, e, login)
	if q.Get("iss") != e.fake.Issuer() {
		t.Fatalf("the fake sent iss %q, want its issuer", q.Get("iss"))
	}
	if _, _, err := e.p.Callback(context.Background(), q, login); err != nil {
		t.Fatalf("its own iss: %v", err)
	}
	q = signIn(t, e, login)
	q.Set("iss", "https://evil.example")
	if _, _, err := e.p.Callback(context.Background(), q, login); idp.ClassOf(err) != idp.Fatal || !strings.Contains(fmt.Sprint(err), "iss mismatch") {
		t.Fatalf("another iss: %v", err)
	}
	q = signIn(t, e, login)
	q.Del("iss")
	if _, _, err := e.p.Callback(context.Background(), q, login); err != nil { // not promised, so not required
		t.Fatalf("no iss: %v", err)
	}
}

// The members sign-in needs are typed strictly; every other member has a type that reads a wrongly
// typed value as not listed, so a member added later cannot bring back #931's failure.
func TestEveryOptionalDiscoveryMemberIsReadLeniently(t *testing.T) {
	required := map[string]bool{"Issuer": true, "AuthorizationEndpoint": true, "TokenEndpoint": true, "JWKSURI": true}
	lenient := map[reflect.Type]bool{reflect.TypeFor[optionalBool](): true, reflect.TypeFor[optionalList](): true}
	for f := range reflect.TypeFor[metadata]().Fields() {
		if !required[f.Name] && !lenient[f.Type] {
			t.Errorf("metadata.%s is a %s: an optional member must be an optionalBool or optionalList", f.Name, f.Type)
		}
	}
}

// Every optional discovery member reads a wrongly typed value as not listed, and never fails
// discovery and with it every sign-in (#931, #1024). Each member's first row is its well-typed
// value, which is listed, so the row's reader is seen telling the two apart.
func TestDiscoveryReadsAWronglyTypedOptionalMemberAsNotListed(t *testing.T) {
	null := json.RawMessage("null")
	for _, m := range []struct {
		name   string
		listed any
		odd    []any
		opts   []fakeidp.Option
		cfg    Config
		read   func(t *testing.T, e *env) bool // whether the member is listed
	}{
		{
			name:   "grant_types_supported",
			listed: []string{"authorization_code", GrantTokenExchange},
			odd:    []any{GrantTokenExchange, []any{GrantTokenExchange, 1}, map[string]any{"0": GrantTokenExchange}, 1, true, null},
			read: func(t *testing.T, e *env) bool {
				ok, err := e.p.AdvertisesTokenExchange(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				return ok
			},
		},
		{
			name:   "authorization_response_iss_parameter_supported",
			listed: true,
			odd:    []any{"true", 1, []any{true}, map[string]any{}, null, false},
			opts:   []fakeidp.Option{fakeidp.WithIssParameter(false)}, // the callback carries no iss
			read: func(t *testing.T, e *env) bool { // advertised, the callback without iss is refused
				_, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
				if err != nil && !strings.Contains(err.Error(), "iss mismatch") {
					t.Fatal(err)
				}
				return err != nil
			},
		},
		{
			name:   "token_endpoint_auth_methods_supported",
			listed: []string{"client_secret_basic"},
			odd:    []any{"client_secret_basic", []any{"client_secret_basic", 1}, map[string]any{}, 1, true, null},
			cfg:    Config{ClientAuth: idp.ClientSecret("wrong-secret")},
			read: func(t *testing.T, e *env) bool { // listed without client_secret_post, doctor notes it
				r := e.p.DiagnoseClient(context.Background(), secretDiagnosis)
				if r.Status != doctor.Fail {
					t.Fatalf("result %+v, want a refused secret", r)
				}
				return strings.Contains(r.Message, "the IdP's discovery does not list client_secret_post")
			},
		},
	} {
		for i, v := range append([]any{m.listed}, m.odd...) {
			t.Run(fmt.Sprintf("%s=%s", m.name, mustJSON(t, v)), func(t *testing.T) {
				e := newEnv(t, m.cfg, append(slices.Clone(m.opts), fakeidp.WithDiscoveryMember(m.name, v))...)
				if err := e.p.Ready(context.Background()); err != nil {
					t.Fatalf("discovery failed: %v", err)
				}
				if got := m.read(t, e); got != (i == 0) {
					t.Fatalf("listed = %v, want %v", got, i == 0)
				}
			})
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCallbackRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		edit   func(q url.Values, l *idp.Login)
		reason string
	}{
		"other state":    {edit: func(q url.Values, _ *idp.Login) { q.Set("state", "other") }, reason: "state mismatch"},
		"other nonce":    {edit: func(_ url.Values, l *idp.Login) { l.Nonce = "other" }, reason: "nonce mismatch"},
		"wrong verifier": {edit: func(_ url.Values, l *idp.Login) { l.CodeVerifier = strings.Repeat("a", 43) }, reason: "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Config{})
			q := signIn(t, e, login)
			l := login
			tc.edit(q, &l)
			if _, _, err := e.p.Callback(context.Background(), q, l); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want %q", err, tc.reason)
			}
		})
	}
}

func TestCallbackErrorResponseIsClassified(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.FailAuthorize(&fakeidp.UserNotAssigned))
	_, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
	var ie *idp.Error
	if !asError(err, &ie) || ie.OAuth != "access_denied" || ie.Class != idp.Fatal || ie.UserMessage == "" {
		t.Fatalf("err = %#v", err)
	}
}

// No preset's IdP documents a refusal it tells from a user's decline on the redirect (#1034, the
// findings on Presets), so every preset passes the IdP's error on with no fix for the operator and no
// alert: the broker reads access_denied as the user declining, and any other error as an IdP failure.
func TestNoPresetTellsAnIdPsRefusalFromAUsersDecline(t *testing.T) {
	for name := range Presets {
		for _, f := range []fakeidp.Failure{fakeidp.OktaAccessDenied, fakeidp.GoogleAdminPolicyEnforced} {
			label := name
			if label == "" {
				label = "plain"
			}
			t.Run(label+"/"+f.Error, func(t *testing.T) {
				e := newEnv(t, Config{}, fakeidp.FailAuthorize(&f))
				e.p.preset = Presets[name] // after New: a preset's issuer check refuses the fake's issuer
				_, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
				var ie *idp.Error
				if !asError(err, &ie) || ie.OAuth != f.Error || ie.OperatorHint != "" || ie.Alert != "" {
					t.Fatalf("err = %#v, want %s with no operator hint and no alert", err, f.Error)
				}
			})
		}
	}
}

func TestDiscoveryIssuerMustMatchExactly(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithIssuer("https://other.example"))
	p, err := New(Config{Issuer: e.fake.URL(), ClientID: e.client.ID, RedirectURL: redirect, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	err = p.Ready(context.Background())
	if idp.ClassOf(err) != idp.Fatal || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
	// Errors are not cached: once the IdP is fixed, discovery succeeds.
	e.fake.Set(fakeidp.WithIssuer(""))
	if err := p.Ready(context.Background()); err != nil {
		t.Fatalf("after fix: %v", err)
	}
}

type refused struct{}

func (refused) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func TestDiscoveryUnreachableIsUnavailable(t *testing.T) {
	p, err := New(Config{Issuer: "https://idp.example", ClientID: "c", RedirectURL: redirect, HTTPClient: &http.Client{Transport: refused{}}})
	if err != nil {
		t.Fatal(err)
	}
	p.fetch.Backoff = 0
	if idp.ClassOf(p.Ready(context.Background())) != idp.Unavailable {
		t.Fatal("unreachable discovery is not Unavailable")
	}
}

func TestRefreshReturnsIdentityAndFreshTokens(t *testing.T) {
	e := newEnv(t, Config{})
	_, tok, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
	if err != nil {
		t.Fatal(err)
	}
	id, fresh, err := e.p.Refresh(context.Background(), tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if id == nil || id.Subject != e.fake.User().Subject || fresh.AccessToken == "" {
		t.Fatalf("identity %+v, tokens %v", id, fresh)
	}
}

func TestTokenErrorsAreClassified(t *testing.T) {
	for name, tc := range map[string]struct {
		f     *fakeidp.Failure
		class idp.Class
		alert idp.Alert
	}{
		"invalid_grant":  {&fakeidp.RefreshTokenExpired, idp.SignInAgain, ""},
		"invalid_client": {&fakeidp.InvalidClientSecret, idp.Unavailable, idp.AlertCredentialRejected},
		// Auth0 answers a wrong secret access_denied 401 (#315); an access_denied with any other status is no refusal of the credential.
		"access_denied 401, Auth0's wrong secret": {&fakeidp.Failure{Status: 401, Error: "access_denied", Description: "Unauthorized"}, idp.Fatal, idp.AlertCredentialRejected},
		"access_denied 403":                       {&fakeidp.Failure{Status: 403, Error: "access_denied"}, idp.Fatal, ""},
		"access_denied 400":                       {&fakeidp.Failure{Status: 400, Error: "access_denied"}, idp.Fatal, ""},
		"503":                                     {&fakeidp.TemporarilyUnavailable, idp.Unavailable, ""},
		"invalid_request":                         {&fakeidp.InvalidRequest, idp.Fatal, ""},
		// The same failure as Entra's 700016 row: the app is unknown, so both adapters alert.
		"unknown app": {&fakeidp.UnknownClient, idp.Fatal, idp.AlertCredentialRejected},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Config{})
			_, tok, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
			if err != nil {
				t.Fatal(err)
			}
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantRefreshToken, tc.f))
			_, _, err = e.p.Refresh(context.Background(), tok.RefreshToken)
			var ie *idp.Error
			if !asError(err, &ie) || ie.Class != tc.class || ie.Alert != tc.alert {
				t.Fatalf("err = %#v, want class %v alert %q", err, tc.class, tc.alert)
			}
		})
	}
}

func TestPrivateKeyJWTWithKid(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	ca, err := idp.PrivateKeyJWT(cert.Key, nil, cert.ThumbprintSHA256())
	if err != nil {
		t.Fatal(err)
	}
	e := newKeyEnv(t, ca, cert)
	if _, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login); err != nil {
		t.Fatal(err)
	}
}

// An IdP that refuses PS256 for client assertions, as Okta does (#306): a PS256 assertion is refused
// with a fix that names its algorithm and its key ID when it has one, and the okta preset's advice;
// RS256 signs in. The fix's full wording is TestTheRefusalFixLeadsWithAnAlgorithmThePresetRefuses's.
func TestAnIdPThatRefusesPS256AcceptsAnRS256ClientAssertion(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	for _, tc := range []struct {
		name, preset string
		alg          string // "" signs with PS256, the RSA default
		kid          string // "" finds the key by its x5t#S256 instead
		refusedFix   string // a part of the fix; "" means the sign-in succeeds
	}{
		{name: "PS256 with a key ID", kid: cert.ThumbprintSHA256(), refusedFix: "signed with PS256 by the client key (key ID " + cert.ThumbprintSHA256() + ")"},
		{name: "PS256 without a key ID", refusedFix: "signed with PS256 by the client key:"},
		{name: "PS256 at okta", preset: "okta", kid: cert.ThumbprintSHA256(), refusedFix: "Okta refuses PS256 for client assertions: set BYWARD_OIDC_CLIENT_KEY_ALG=RS256 (or use an EC P-256 key); otherwise check the client ID"},
		{name: "RS256", alg: "RS256", kid: cert.ThumbprintSHA256()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var x5t *x509.Certificate
			if tc.kid == "" {
				x5t = cert.X509 // without a kid the fake finds the key by its x5t#S256
			}
			ca, err := idp.PrivateKeyJWTWithAlg(cert.Key, x5t, tc.kid, tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			e := newKeyEnv(t, ca, cert, fakeidp.WithClientAssertionAlgs("RS256"))
			if tc.preset != "" {
				e.p.preset = Presets[tc.preset] // after New: the okta preset's issuer check refuses the fake's issuer
			}
			_, _, err = e.p.Callback(context.Background(), signIn(t, e, login), login)
			if tc.refusedFix == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var ie *idp.Error
			if !errors.As(err, &ie) || ie.Alert != idp.AlertCredentialRejected ||
				ie.Description != "The client_assertion JWT signature algorithm is invalid." || !strings.Contains(ie.Fix(), tc.refusedFix) ||
				(tc.kid == "" && strings.Contains(ie.Fix(), "(key ID")) {
				t.Fatalf("err = %v, fix %q; want credential_rejected with a fix containing %q", err, fixOf(ie), tc.refusedFix)
			}
		})
	}
}

// Only a refused client assertion gets the fix about the assertion: a rejected client secret, a
// refused grant and an unauthorized client keep the generic fix for their alert.
func TestOnlyARefusedAssertionGetsTheAssertionFix(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	keyEnv := func(t *testing.T) *env {
		ca, err := idp.PrivateKeyJWT(cert.Key, nil, cert.ThumbprintSHA256())
		if err != nil {
			t.Fatal(err)
		}
		return newKeyEnv(t, ca, cert)
	}
	secretEnv := func(t *testing.T) *env { return newEnv(t, Config{ClientAuth: idp.ClientSecret("wrong-secret")}) }
	unauthorizedEnv := func(t *testing.T) *env {
		e := keyEnv(t)
		e.fake.Set(fakeidp.FailToken(fakeidp.GrantAuthorizationCode, &fakeidp.UnknownClient))
		return e
	}
	wrongVerifier := login
	wrongVerifier.CodeVerifier = strings.Repeat("a", 43)
	for _, tc := range []struct {
		name      string
		env       func(t *testing.T) *env
		login     idp.Login
		wantOAuth string
		wantAlert idp.Alert // "" means no alert
	}{
		{name: "a rejected client secret", env: secretEnv, login: login, wantOAuth: "invalid_client", wantAlert: idp.AlertCredentialRejected},
		{name: "a refused grant", env: keyEnv, login: wrongVerifier, wantOAuth: "invalid_grant"},
		{name: "an unauthorized client", env: unauthorizedEnv, login: login, wantOAuth: "unauthorized_client", wantAlert: idp.AlertCredentialRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.env(t)
			_, _, err := e.p.Callback(context.Background(), signIn(t, e, login), tc.login)
			var ie *idp.Error
			if !errors.As(err, &ie) || ie.OAuth != tc.wantOAuth || ie.Alert != tc.wantAlert || ie.OperatorHint != "" {
				t.Fatalf("err = %v, fix %q; want %s, alert %q and no assertion fix", err, fixOf(ie), tc.wantOAuth, tc.wantAlert)
			}
		})
	}
}

// stubAssertion is an AssertionInfo with a fixed algorithm and key ID.
type stubAssertion struct{ alg, kid string }

func (s stubAssertion) SigningAlgorithm() string { return s.alg }
func (s stubAssertion) KeyID() string            { return s.kid }

// The refusal fix names the algorithm, the key ID and the settings of the client that signed, the
// sign-in client or the exchange client (#775); when the preset's IdP refuses the algorithm, it leads
// with that refusal and what to set instead, the likely cause (#306).
func TestTheRefusalFixLeadsWithAnAlgorithmThePresetRefuses(t *testing.T) {
	const base = "the IdP refused the proxy's client ID or its private_key_jwt client assertion, signed with %s by %s: " +
		"check the client ID, that the key's public half is registered on the app, and that the IdP accepts %s for client assertions"
	const okta = "Okta refuses PS256 for client assertions: set BYWARD_OIDC_CLIENT_KEY_ALG=RS256 (or use an EC P-256 key); otherwise check the client ID and that the public half of %s is registered on the app"
	signIn := signInAssertion("BYWARD_OIDC_CLIENT_KEY_ALG")
	for _, tc := range []struct {
		name, preset, alg, kid, want string
		client                       assertionClient
	}{
		{name: "the exchange client, auth0, RS256 with a key ID", preset: "auth0", alg: "RS256", kid: "x1", client: exchangeAssertion,
			want: "the IdP refused the exchange client (BYWARD_OBO_CLIENT_ID) or its private_key_jwt client assertion, signed with RS256 by the key in BYWARD_OBO_CLIENT_KEY_FILE (key ID x1): " +
				"check BYWARD_OBO_CLIENT_ID, that the key's public half is registered on the exchange client, and that the IdP accepts RS256 for client assertions"},
		{name: "the exchange client, okta, PS256", preset: "okta", alg: "PS256", client: exchangeAssertion,
			want: "Okta refuses PS256 for client assertions: set BYWARD_OBO_CLIENT_KEY_ALG=RS256 (or use an EC P-256 key); otherwise check BYWARD_OBO_CLIENT_ID and that the public half of the key in BYWARD_OBO_CLIENT_KEY_FILE is registered on the exchange client"},
		{"okta, PS256 with a key ID", "okta", "PS256", "k1", fmt.Sprintf(okta, "the client key (key ID k1)"), signIn},
		{"okta, PS256 without a key ID", "okta", "PS256", "", fmt.Sprintf(okta, "the client key"), signIn},
		{"okta, RS256", "okta", "RS256", "k1", fmt.Sprintf(base, "RS256", "the client key (key ID k1)", "RS256"), signIn},
		{"okta, ES256", "okta", "ES256", "", fmt.Sprintf(base, "ES256", "the client key", "ES256"), signIn},
		{"keycloak, PS256", "keycloak", "PS256", "k1", fmt.Sprintf(base, "PS256", "the client key (key ID k1)", "PS256"), signIn},
		{"plain oidc, PS256", "", "PS256", "", fmt.Sprintf(base, "PS256", "the client key", "PS256"), signIn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rejectedAssertionHint(stubAssertion{tc.alg, tc.kid}, Presets[tc.preset], tc.client); got != tc.want {
				t.Fatalf("fix\n %q\nwant\n %q", got, tc.want)
			}
		})
	}
}

// The advice for a refused algorithm, and the lead of a refused key's fix, name what the key can
// still sign with, or the other key type, from the preset's refused list, never offering
// the refused algorithm as what to use.
func TestTheAdviceForARefusedAlgorithmNamesWhatIsLeft(t *testing.T) {
	refuses := func(algs ...string) Preset { return Preset{Label: "X", RefusedAssertionAlgs: algs} }
	for _, tc := range []struct {
		name, alg    string
		preset       Preset
		advice, lead string // lead: after "X refuses <alg> for client assertions: "
	}{
		{"PS256 refused", "PS256", refuses("PS256"), "sign with RS256, or use an EC P-256 key", "set S=RS256 (or use an EC P-256 key)"},
		{"RS256 refused", "RS256", refuses("RS256"), "sign with PS256, or use an EC P-256 key", "set S=PS256 (or use an EC P-256 key)"},
		{"both RSA algorithms refused", "PS256", refuses("PS256", "RS256"), "use an EC P-256 key", "use an EC P-256 key"},
		{"ES256 refused", "ES256", refuses("ES256"), "use an RSA key", "use an RSA key"},
		{"an algorithm no key type signs with", "EdDSA", refuses("EdDSA"), "use another key", "use another key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RefusedAssertionAdvice(tc.alg, tc.preset); got != tc.advice {
				t.Fatalf("advice %q, want %q", got, tc.advice)
			}
			if got, want := refusedAlgLead(tc.alg, tc.preset, "S"), "X refuses "+tc.alg+" for client assertions: "+tc.lead; got != want {
				t.Fatalf("lead %q, want %q", got, want)
			}
		})
	}
}

// fixOf is e's fix, "" for no error.
func fixOf(e *idp.Error) string {
	if e == nil {
		return ""
	}
	return e.Fix()
}

func TestPublicClientSignsInWithoutCredential(t *testing.T) {
	c := fakeidp.Client{ID: fakeidp.NewGUID(), RedirectURIs: []string{redirect}}
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(c), fakeidp.WithClock(now))
	p, err := New(Config{Issuer: fake.Issuer(), ClientID: c.ID, RedirectURL: redirect, Now: now, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{fake: fake, client: c, p: p}
	if _, _, err := p.Callback(context.Background(), signIn(t, e, login), login); err != nil {
		t.Fatal(err)
	}
}

func TestNonSubSubjectClaimWarnsAndKeysOnThatClaim(t *testing.T) {
	e := newEnv(t, Config{SubjectClaim: "email"}, fakeidp.WithUser(fakeidp.User{Email: "test.user@contoso.example"}))
	if len(e.p.Warnings()) != 1 {
		t.Fatalf("warnings = %v", e.p.Warnings())
	}
	id, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
	if err != nil || id.Subject != "test.user@contoso.example" {
		t.Fatalf("subject %q, err %v", id.Subject, err)
	}
	if len(newEnv(t, Config{}).p.Warnings()) != 0 {
		t.Error("warning for sub")
	}
}

func TestGooglePresetQuirks(t *testing.T) {
	e := newEnv(t, Config{Preset: "google", HostedDomainHint: "contoso.example"},
		fakeidp.WithEmailVerifiedAsString(true),
		fakeidp.WithUser(fakeidp.User{Email: "test.user@contoso.example", EmailVerified: true, HostedDomain: "contoso.example"}))
	raw, _ := e.p.AuthCodeURL(context.Background(), login)
	if u, _ := url.Parse(raw); u.Query().Get("access_type") != "offline" || strings.Contains(u.Query().Get("scope"), "offline_access") ||
		u.Query().Get("hd") != "contoso.example" {
		t.Errorf("google login URL = %s", raw)
	}
	id, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
	if err != nil || !id.EmailVerified {
		t.Fatalf("identity %+v, err %v", id, err)
	}

	// The hd hint is not a check: the adapter passes another domain's hd on, and the access gate
	// refuses it (#1022; internal/server's TestGoogleRefusesAUserOutsideTheHostedDomainsAtTheGate).
	e.fake.Set(fakeidp.WithUser(fakeidp.User{HostedDomain: "other.example"}))
	if id, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login); err != nil || id.Claims["hd"] != "other.example" {
		t.Fatalf("another hosted domain: identity %+v, err %v; want its hd passed on to the gate", id, err)
	}
}

// An email is verified only when the ID token says email_verified true: the boolean, or the string
// "true" from an IdP whose preset sends strings (Google). Absent, false, the string "false" or a
// string from an IdP without that preset is unverified (ADR-0016, 2026-11-07 amendment).
func TestAnEmailIsVerifiedOnlyWhenTheIDTokenSaysTrue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		preset   string
		verified bool   // the user's email_verified
		sends    string // how the IdP sends it: "bool", "string" or "absent"
		want     bool
	}{
		{"the boolean true", "", true, "bool", true},
		{"the boolean false", "", false, "bool", false},
		{"no email_verified claim", "", true, "absent", false},
		{"the string true without a preset that sends strings", "", true, "string", false},
		{"Google's string true", "google", true, "string", true},
		{"Google's string false", "google", false, "string", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{Preset: tc.preset}, fakeidp.WithEmailVerifiedAsString(tc.sends == "string"), fakeidp.WithoutEmailVerified(tc.sends == "absent"),
				fakeidp.WithUser(fakeidp.User{Email: "test.user@contoso.example", EmailVerified: tc.verified}))
			id, _, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
			if err != nil || id.Email == "" || id.EmailVerified != tc.want {
				t.Fatalf("identity %+v, err %v; want EmailVerified %v", id, err, tc.want)
			}
		})
	}
}

func TestAMisconfiguredIssuerOrClientIsRefusedAndAGoodOneAccepted(t *testing.T) {
	ok := Config{Issuer: "https://idp.example", ClientID: "c", RedirectURL: redirect}
	for name, edit := range map[string]func(*Config){
		"unknown preset":                    func(c *Config) { c.Preset = "github" },
		"no issuer":                         func(c *Config) { c.Issuer = "" },
		"no client":                         func(c *Config) { c.ClientID = "" },
		"http issuer":                       func(c *Config) { c.Issuer = "http://idp.example" },
		"okta org server":                   func(c *Config) { c.Preset, c.Issuer = "okta", "https://x.okta.com" },
		"auth0 without slash":               func(c *Config) { c.Preset, c.Issuer = "auth0", "https://x.auth0.com" },
		"keycloak without realms":           func(c *Config) { c.Preset, c.Issuer = "keycloak", "https://kc.example" },
		"loopback http outside development": func(c *Config) { c.Issuer = "http://127.0.0.1:9000" },
	} {
		c := ok
		edit(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, edit := range map[string]func(*Config){
		"plain":                        func(*Config) {},
		"okta custom":                  func(c *Config) { c.Preset, c.Issuer = "okta", "https://x.okta.com/oauth2/default" },
		"auth0":                        func(c *Config) { c.Preset, c.Issuer = "auth0", "https://x.auth0.com/" },
		"keycloak":                     func(c *Config) { c.Preset, c.Issuer = "keycloak", "https://kc.example/realms/r" },
		"loopback http in development": func(c *Config) { c.Issuer, c.AllowLoopbackHTTP = "http://127.0.0.1:9000", true },
		"https on a private address":   func(c *Config) { c.Issuer = "https://10.0.0.5/realms/r" },
	} {
		c := ok
		edit(&c)
		if _, err := New(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDiscoveredEndpointsMustBeHTTPSUnlessALoopbackIssuerRunsInDevelopment(t *testing.T) {
	for _, tc := range []struct {
		name, raw, issuer string
		development, ok   bool
	}{
		{"https", "https://idp.example/token", "https://idp.example", false, true},
		{"http for an https issuer", "http://evil.example/token", "https://idp.example", false, false},
		{"http for an https issuer in development", "http://evil.example/token", "https://idp.example", true, false},
		{"loopback http for an https issuer in development", "http://127.0.0.1/token", "https://idp.example", true, false},
		{"a relative endpoint", "/relative", "https://idp.example", false, false},
		{"https without a host", "https:///token", "https://idp.example", false, false},
		{"loopback http outside development", "http://127.0.0.1:9000/token", "http://127.0.0.1:9000", false, false},
		{"loopback http of a loopback issuer in development", "http://127.0.0.1:9000/token", "http://127.0.0.1:9000", true, true},
		{"localhost http of a localhost issuer in development", "http://localhost:9000/token", "http://localhost:9000", true, true},
		{"LOCALHOST http of a LOCALHOST issuer in development (#482)", "http://LOCALHOST:9000/token", "http://LOCALHOST:9000", true, true},
		// Loopback only as written: not 127.1, nor a full-width localhost.
		{"127.1 http for a loopback issuer in development", "http://127.1/token", "http://127.0.0.1:9000", true, false},
		{"loopback http for an http issuer elsewhere in development", "http://127.0.0.1:9000/token", "http://idp.example", true, false},
		{"loopback http for a 127.1 issuer in development", "http://127.0.0.1:9000/token", "http://127.1:9000", true, false}, // the issuer too, as written
		{"full-width localhost http of a full-width localhost issuer in development", "http://ｌｏｃａｌｈｏｓｔ:9000/token", "http://ｌｏｃａｌｈｏｓｔ:9000", true, false},
		// The issuer decides the relaxation config logs (#355): an https issuer gets no http endpoint.
		{"loopback http for a loopback https issuer in development", "http://127.0.0.1/token", "https://localhost:8443", true, false},
		// Only endpoints on loopback get http, as the logged relaxation says.
		{"http on a private address for a loopback issuer in development", "http://10.0.0.5/token", "http://127.0.0.1:9000", true, false},
		{"http on another host for a loopback issuer in development", "http://idp.example/token", "http://127.0.0.1:9000", true, false},
		{"http on a host ending in localhost for a loopback issuer in development", "http://evil-localhost/token", "http://localhost:9000", true, false},
		{"http on a subdomain named localhost for a loopback issuer in development", "http://localhost.idp.example/token", "http://localhost:9000", true, false},
		{"another scheme on loopback for a loopback issuer in development", "ftp://127.0.0.1/token", "http://127.0.0.1:9000", true, false},
		// The one URL rule every URL setting takes (#651), and a query kept, a fragment refused.
		{"an IPv6 zone", "https://[fe80::1%25eth0]/token", "https://idp.example", false, false},
		{"port 0", "https://idp.example:0/token", "https://idp.example", false, false},
		{"a port over 65535", "https://idp.example:65536/token", "https://idp.example", false, false},
		{"a port with a leading zero", "https://idp.example:0443/token", "https://idp.example", false, false},
		{"a user name", "https://u@idp.example/token", "https://idp.example", false, false},
		{"a zero-width space", "https://idp\u200b.example/token", "https://idp.example", false, false},
		{"a query, as RFC 6749 lets an endpoint carry", "https://idp.example/authorize?p=b2c_1_signin", "https://idp.example", false, true},
		{"a fragment", "https://idp.example/token#f", "https://idp.example", false, false},
		{"an empty fragment", "https://idp.example/token#", "https://idp.example", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkURL(tc.raw, tc.issuer, tc.development); (err == nil) != tc.ok {
				t.Fatalf("checkURL(%q, %q, development %v) = %v, want ok %v", tc.raw, tc.issuer, tc.development, err, tc.ok)
			}
		})
	}
}

// A refused discovery endpoint is named as logs may show it, with why: the IdP's document wrote it.
func TestARefusedEndpointIsNamedAsLogsMay(t *testing.T) {
	for raw, want := range map[string]string{
		"http://u:SECRET@idp.example/token?code=SECRET": "http://idp.example/token holds a user name or password",
		"http://idp.example/token?code=SECRET":          "http://idp.example/token must use https",
		"token?code=SECRET":                             "<invalid URL> has no scheme such as https://",
		"https://idp.example/token?code=SECRET#f":       "https://idp.example/token has a fragment, which an IdP's URL never has",
		"https://[fe80::1%25eth0]/x#f":                  "https://[fe80::1%25eth0]/x has an IPv6 zone, which a URL cannot carry; give the address without its %zone", // the rule's reason first
		"https://:443/token":                            "https://:443/token has no host before its port",                                                            // #625
		"https://:/token":                               "https://:/token has no host before its port",
		"https://u:SECRET@:443/token?code=SECRET":       "https://:443/token has no host before its port",
	} {
		if err := checkURL(raw, "https://idp.example", false); err == nil || err.Error() != want {
			t.Errorf("checkURL(%q) = %v, want %q", raw, err, want)
		}
	}
}

func asError(err error, target **idp.Error) bool { return errors.As(err, target) }

func TestRefreshWithoutTokenSignsInAgain(t *testing.T) {
	e := newEnv(t, Config{})
	if _, _, err := e.p.Refresh(context.Background(), ""); idp.ClassOf(err) != idp.SignInAgain {
		t.Fatalf("err = %v", err)
	}
}

func validClaims(iss, aud string) map[string]any {
	return map[string]any{"iss": iss, "aud": aud, "sub": "u1", "nonce": "nonce-1", "iat": now().Unix(), "exp": now().Add(time.Hour).Unix()}
}

func TestIDTokenIssuerMustBeTheConfiguredOne(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.p.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	for iss, ok := range map[string]bool{e.p.cfg.Issuer: true, e.p.cfg.Issuer + "/": false, "https://evil.example": false} {
		_, err := e.p.identity(context.Background(), e.fake.Mint(validClaims(iss, e.client.ID)), "nonce-1")
		if ok != (err == nil) || (!ok && (idp.ClassOf(err) != idp.Fatal || !strings.Contains(err.Error(), "issuer"))) {
			t.Errorf("iss %q: err = %v", iss, err)
		}
	}
}

func TestGooglePresetAcceptsBothIssuerForms(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic)
	p, err := New(Config{Preset: "google", Issuer: "https://accounts.google.com", ClientID: "cid", RedirectURL: redirect, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	// Point the key set at the fake; discovery of the real Google is not needed for this rule.
	p.doc.keys = idp.NewKeySet(idp.NewFetcher(nil), fake.JWKSURL(""), now)
	for iss, ok := range map[string]bool{"https://accounts.google.com": true, "accounts.google.com": true, "https://accounts.google.com/": false} {
		_, err := p.identity(context.Background(), fake.Mint(validClaims(iss, "cid")), "nonce-1")
		if ok != (err == nil) {
			t.Errorf("iss %q: err = %v", iss, err)
		}
	}
}

func TestTokenTransportFailureIsUnavailable(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.p.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.p.fetch.Client = &http.Client{Transport: refused{}}
	_, _, err := e.p.Refresh(context.Background(), "rt")
	var ie *idp.Error
	if !asError(err, &ie) || ie.Class != idp.Unavailable || ie.Alert != "" {
		t.Fatalf("err = %#v", err)
	}
}

// A token answer that succeeds without tokens breaks the protocol: Fatal, never Unavailable.
func TestATokenSuccessWithoutTokensIsFatal(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.p.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.p.fetch.Client = &http.Client{Transport: emptySuccess{}}
	_, _, err := e.p.Refresh(context.Background(), "rt")
	var ie *idp.Error
	if !asError(err, &ie) || ie.Class != idp.Fatal || ie.Alert != idp.AlertProtocol {
		t.Fatalf("err = %#v, want Fatal with an operator alert", err)
	}
}

// emptySuccess answers every request 200 with an empty JSON object.
type emptySuccess struct{}

func (emptySuccess) RoundTrip(r *http.Request) (*http.Response, error) {
	return jsonResponse(r, "{}"), nil
}

// jsonResponse is a 200 answer to r with the JSON body.
func jsonResponse(r *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func TestConcurrentFirstLoginsShareDiscovery(t *testing.T) {
	e := newEnv(t, Config{})
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			_, err := e.p.AuthCodeURL(context.Background(), login)
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// The IdP answered the refresh, but its ID token doesn't pass byward's checks. When only the key to
// check it with is missing for now, the new refresh token comes with the error, and nothing else of the
// answer does (#1247). An ID token that is wrong returns nothing.
func TestARefreshReturnsTheNewRefreshTokenAloneOnlyWhenTheKeysAreMissing(t *testing.T) {
	claims := func(c map[string]any) func(*env, *fakeclock.Clock) {
		return func(e *env, _ *fakeclock.Clock) {
			u := e.fake.User()
			u.Claims = c
			e.fake.Set(fakeidp.WithUser(u))
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(*env, *fakeclock.Clock)
		class idp.Class
		kept  bool
	}{
		{"JWKS down", func(e *env, c *fakeclock.Clock) {
			e.fake.RotateKeys(t)
			e.fake.Set(fakeidp.WithJWKSUnavailable(true))
			c.Advance(idp.MinJWKSRefresh)
		}, idp.Unavailable, true},
		{"new key", func(e *env, _ *fakeclock.Clock) { e.fake.RotateKeys(t) }, idp.Fatal, true},
		{"bad signature", func(e *env, _ *fakeclock.Clock) { e.fake.Set(fakeidp.WithSignatureMismatch(true)) }, idp.Fatal, false},
		{"another issuer", claims(map[string]any{"iss": "https://other.example"}), idp.Fatal, false},
		{"another audience", claims(map[string]any{"aud": "other"}), idp.Fatal, false},
		{"expired", claims(map[string]any{"exp": now().Add(-time.Hour).Unix()}), idp.Fatal, false},
		{"malformed", func(e *env, _ *fakeclock.Clock) {
			e.p.fetch.Client = &http.Client{Transport: answering{status: http.StatusOK,
				body: `{"access_token":"a","token_type":"Bearer","expires_in":3600,"id_token":"not-a-jwt","refresh_token":"new"}`}}
		}, idp.Fatal, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := fakeclock.New(now())
			e := newEnv(t, Config{Now: clock.Now}, fakeidp.WithClock(clock.Now))
			e.p.fetch.Backoff = 0
			_, tok, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
			if err != nil {
				t.Fatal(err)
			}
			tc.setup(e, clock)
			got, fresh, err := e.p.Refresh(context.Background(), tok.RefreshToken)
			if err == nil || idp.ClassOf(err) != tc.class || got != nil {
				t.Fatalf("identity %v, err %v; want none and class %v", got, err, tc.class)
			}
			if (fresh.RefreshToken != "") != tc.kept || fresh.RefreshToken == tok.RefreshToken {
				t.Errorf("returned a refresh token: %v, want %v, and never the old one", fresh.RefreshToken != "", tc.kept)
			}
			if fresh != (idp.Tokens{RefreshToken: fresh.RefreshToken}) {
				t.Error("an unchecked answer returned more than its refresh token")
			}
			if !tc.kept {
				return
			}
			e.fake.Set(fakeidp.WithJWKSUnavailable(false))
			clock.Advance(idp.MinJWKSRefresh)
			if _, _, err := e.p.Refresh(context.Background(), fresh.RefreshToken); err != nil {
				t.Errorf("the refresh token returned with the error does not refresh: %v", err)
			}
		})
	}
}

// Silent sends prompt=none, and wins over SelectAccount: a silent sign-in must never show a page.
func TestASilentLoginAsksTheIdPWithPromptNoneEvenWhenAccountSelectionIsAsked(t *testing.T) {
	e := newEnv(t, Config{})
	l := login
	l.Silent, l.SelectAccount = true, true
	raw, err := e.p.AuthCodeURL(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if got := u.Query()["prompt"]; len(got) != 1 || got[0] != "none" {
		t.Fatalf("prompt = %q, want only none", got)
	}
}

// The IdP is the operator's, not client-supplied, so its discovery is not behind the SSRF guard:
// a self-hosted IdP on a private or loopback address works over https (ADR-0011 §7).
func TestAnHTTPSIssuerOnANonPublicAddressIsDiscovered(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
			srv.URL+"/realms/r", srv.URL+"/realms/r/auth", srv.URL+"/realms/r/token", srv.URL+"/realms/r/certs")
	}))
	t.Cleanup(srv.Close)
	p, err := New(Config{Preset: "keycloak", Issuer: srv.URL + "/realms/r", ClientID: "c", RedirectURL: redirect, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Ready(context.Background()); err != nil {
		t.Fatalf("discovery of an https issuer on %s: %v", srv.URL, err)
	}
}

// Each endpoint a discovery document names is held to the one URL rule (#651): one with an IPv6 zone
// is refused at discovery, as a fatal error naming the endpoint as logs may show it.
func TestADiscoveredEndpointWithAZoneIsRefused(t *testing.T) {
	const zoned = "https://[fe80::1%25eth0]/x"
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		t.Run(field, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				doc := map[string]string{"issuer": srv.URL + "/realms/r", "authorization_endpoint": srv.URL + "/realms/r/auth",
					"token_endpoint": srv.URL + "/realms/r/token", "jwks_uri": srv.URL + "/realms/r/certs"}
				doc[field] = zoned
				_ = json.NewEncoder(w).Encode(doc)
			}))
			t.Cleanup(srv.Close)
			p, err := New(Config{Preset: "keycloak", Issuer: srv.URL + "/realms/r", ClientID: "c", RedirectURL: redirect, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = p.Ready(context.Background())
			if want := "oidc discovery: " + field + ": " + logging.URL(zoned) + " has an IPv6 zone"; idp.ClassOf(err) != idp.Fatal || err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Ready = %v (class %v), want a fatal refusal containing %q", err, idp.ClassOf(err), want)
			}
		})
	}
}

// An endpoint the IdP's discovery document lists is held to checkURL's rule: one over plain http, or
// with a port and no host (#625), makes the provider not ready, fatally, naming the endpoint.
func TestADiscoveredEndpointThatBreaksTheRuleMakesTheProviderNotReady(t *testing.T) {
	for _, bad := range []string{"http://idp.example/token", "https://:443/token"} {
		t.Run(bad, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
					srv.URL+"/realms/r", srv.URL+"/realms/r/auth", bad, srv.URL+"/realms/r/certs")
			}))
			t.Cleanup(srv.Close)
			p, err := New(Config{Preset: "keycloak", Issuer: srv.URL + "/realms/r", ClientID: "c", RedirectURL: redirect, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = p.Ready(context.Background())
			if idp.ClassOf(err) != idp.Fatal || err == nil || !strings.Contains(err.Error(), "oidc discovery: token_endpoint: "+bad) {
				t.Fatalf("Ready = %v (class %v), want a fatal refusal naming %s", err, idp.ClassOf(err), bad)
			}
		})
	}
}

// Google returns a refresh token only on the first code exchange, so every sign-in asks for
// consent again; asking to pick an account keeps that (prompt is a list). A silent sign-in sends
// none alone, which may not be combined with other values (OIDC Core §3.1.2.1): it accepts that
// Google may return no new refresh token.
func TestGoogleIsAskedForConsentEverySignInExceptASilentOne(t *testing.T) {
	e := newEnv(t, Config{Preset: "google"})
	for name, tc := range map[string]struct {
		selectAccount, silent bool
		want                  string
	}{
		"plain":                             {want: "consent"},
		"selecting an account":              {selectAccount: true, want: "consent select_account"},
		"silent":                            {silent: true, want: "none"},
		"silent, also selecting an account": {selectAccount: true, silent: true, want: "none"},
	} {
		l := login
		l.SelectAccount, l.Silent = tc.selectAccount, tc.silent
		raw, err := e.p.AuthCodeURL(context.Background(), l)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(raw)
		if got := u.Query()["prompt"]; len(got) != 1 || got[0] != tc.want || u.Query().Get("access_type") != "offline" {
			t.Errorf("%s: prompt %q access_type %q, want only %q and offline", name, got, u.Query().Get("access_type"), tc.want)
		}
	}
}

// A credential the proxy cannot make (an assertion file that is missing) fails before any request,
// as an ErrCredential that alerts the operator, the same as with Entra.
func TestAnUnusableClientCredentialAlertsTheOperator(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, Config{ClientAuth: idp.AssertionFile(dir + "/missing-token")})
	_, _, err := e.p.Refresh(context.Background(), "rt")
	var ie *idp.Error
	// The file by its role, never its path (security invariant 2, #575).
	if !errors.Is(err, idp.ErrCredential) || !errors.As(err, &ie) || ie.Class != idp.Unavailable || ie.Alert != idp.AlertCredentialUnusable ||
		strings.Contains(err.Error(), dir) {
		t.Fatalf("err = %v, want an alerting, unavailable ErrCredential", err)
	}
}

// #204, #315: the callback query is the browser's, so an error in it (invalid_client,
// unauthorized_client, or access_denied, which is a user's refusal there) is forgeable: unconfirmed (#1311), and never an
// operator alert; only the token endpoint's answer can say the proxy's credential was refused.
func TestACallbackErrorNeverAlertsTheOperator(t *testing.T) {
	for _, oauth := range []string{"invalid_client", "unauthorized_client", "access_denied"} { // each alerts at the token endpoint (access_denied with 401)
		t.Run(oauth, func(t *testing.T) {
			e := newEnv(t, Config{})
			q := signIn(t, e, login)
			q.Del("code")
			q.Set("error", oauth)
			_, _, err := e.p.Callback(context.Background(), q, login)
			var ie *idp.Error
			if !errors.As(err, &ie) || ie.OAuth != oauth || ie.Alert != "" || !ie.Unconfirmed {
				t.Fatalf("err = %#v, want the IdP's %s, unconfirmed and without an alert", err, oauth)
			}
		})
	}
}

// Roles and groups come from the claims the Config names, roles and groups by default, and only
// from them, at sign-in and at refresh alike (#286).
func TestRolesAndGroupsAreReadFromTheNamedClaimsOnly(t *testing.T) {
	const nsRoles, nsGroups = "https://byward.dev/roles", "https://byward.dev/groups"
	named := Config{RolesClaim: nsRoles, GroupsClaim: nsGroups}
	both := map[string]any{"roles": []string{"top-r"}, "groups": []string{"top-g"}, nsRoles: []string{"ns-r"}, nsGroups: []string{"ns-g"}}
	for name, tc := range map[string]struct {
		cfg                   Config
		claims                map[string]any
		wantRoles, wantGroups []string
	}{
		"the defaults read roles and groups":  {Config{}, both, []string{"top-r"}, []string{"top-g"}},
		"named claims read only those claims": {named, both, []string{"ns-r"}, []string{"ns-g"}},
		"named claims absent from the token":  {named, map[string]any{"roles": []string{"top-r"}, "groups": []string{"top-g"}}, nil, nil},
		"the defaults absent from the token":  {Config{}, map[string]any{nsRoles: []string{"ns-r"}, nsGroups: []string{"ns-g"}}, nil, nil},
		"a roles claim that is not an array":  {named, map[string]any{nsRoles: "ns-r", nsGroups: []string{"ns-g"}}, nil, []string{"ns-g"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.cfg, fakeidp.WithUser(fakeidp.User{Claims: tc.claims}))
			id, tok, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
			if err != nil {
				t.Fatal(err)
			}
			refreshed, _, err := e.p.Refresh(context.Background(), tok.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			if refreshed == nil {
				t.Fatal("the refresh returned no identity; want one from the refreshed ID token")
			}
			for when, got := range map[string]idp.Identity{"sign-in": id, "refresh": *refreshed} {
				if !slices.Equal(got.Roles, tc.wantRoles) || !slices.Equal(got.Groups, tc.wantGroups) {
					t.Errorf("%s: roles %q, groups %q; want %q, %q", when, got.Roles, got.Groups, tc.wantRoles, tc.wantGroups)
				}
			}
		})
	}
}
