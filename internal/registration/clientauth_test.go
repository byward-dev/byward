package registration

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"code.dny.dev/ssrf"
	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

const (
	issuer        = "https://proxy.example"
	tokenEndpoint = issuer + "/token"
)

var audience = Audience{Issuer: issuer, TokenEndpoint: tokenEndpoint}

var now = time.Unix(1_800_000_000, 0)

type authEnv struct {
	reg  Registry
	cert *fakeidp.Certificate
	jti  *StoreJTICache
}

func newAuthEnv(t *testing.T) *authEnv {
	t.Helper()
	cert := fakeidp.NewCertificate(t)
	jti := NewStoreJTICache(memory.New())
	reg, err := LoadStatic("/c.json", files{
		"/c.json": `{"clients":[
			{"client_id":"cli","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/cb"]},
			{"client_id":"basic","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://a.example/cb"],"client_secret_file":"s"},
			{"client_id":"post","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"s"},
			{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + publicJWKS(t, cert) + `},
			{"client_id":"jwt2","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + publicJWKS(t, cert) + `},
			{"client_id":"plus","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://a.example/cb"],"client_secret_file":"plus"},
			{"client_id":"escape","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"escape"}
		]}`,
		"/s": goodSecret + "\r\n", "/plus": plusSecret, "/escape": escapeSecret,
	}.read, jti)
	if err != nil {
		t.Fatal(err)
	}
	return &authEnv{reg: reg, cert: cert, jti: jti}
}

func (e *authEnv) auth(t *testing.T, id string, form url.Values, h http.Header) (AudForm, error) {
	t.Helper()
	c, err := e.reg.Client(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if h == nil {
		h = http.Header{}
	}
	return c.Authenticate(context.Background(), form, h, audience, now)
}

func (e *authEnv) assertion(t *testing.T, signer *fakeidp.Certificate, alg string, override map[string]any) url.Values {
	t.Helper()
	claims := map[string]any{"iss": "jwt", "sub": "jwt", "aud": tokenEndpoint, "jti": fakeidp.NewGUID(),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix()}
	for k, v := range override {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	s, err := signer.SignJWT(alg, map[string]any{"kid": "k0"}, claims)
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"client_id": {"jwt"}, "client_assertion_type": {clientAssertionType}, "client_assertion": {s}}
}

// authAs looks id up in r and authenticates it at the given time with a PS256 assertion signed by
// signer.
func (e *authEnv) authAs(t *testing.T, r Registry, id string, signer *fakeidp.Certificate, at time.Time) error {
	t.Helper()
	cl, err := r.Client(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	form := e.assertion(t, signer, "PS256", map[string]any{"iss": id, "sub": id, "iat": at.Unix(), "exp": at.Add(2 * time.Minute).Unix()})
	form.Set("client_id", id)
	_, err = cl.Authenticate(context.Background(), form, http.Header{}, audience, at)
	return err
}

// plusSecret and escapeSecret are secrets form-encoding changes, unlike goodSecret, whose %/ is no
// escape: a + with no %, and a valid escape, %2B.
const plusSecret, escapeSecret = "0123456789abcdef0123456789abcdef+/=plus", "0123456789abcdef0123456789abcdef%2Bescape"

// formBody is a request body as the form parser reads it.
func formBody(t *testing.T, raw string) url.Values {
	t.Helper()
	f, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAuthenticate(t *testing.T) {
	e := newAuthEnv(t)
	stranger := fakeidp.NewCertificate(t)
	for name, tc := range map[string]struct {
		id     string
		form   func() url.Values
		header http.Header
		reason string // "" = accepted
		// aud is the form an accepted client assertion's aud is classified as (#1061); unset, a jwt
		// row's assertion has e.assertion's aud, the token endpoint alone. Other methods have none.
		aud AudForm
	}{
		"none":                                 {id: "cli", form: func() url.Values { return url.Values{"client_id": {"cli"}} }},
		"none with secret":                     {id: "cli", form: func() url.Values { return url.Values{"client_id": {"cli"}, "client_secret": {"x"}} }, reason: "registered none, sent client_secret_post"},
		"basic":                                {id: "basic", form: url.Values{}.Clone, header: fakeidp.BasicHeader("basic", goodSecret)},
		"basic wrong secret":                   {id: "basic", form: url.Values{}.Clone, header: fakeidp.BasicHeader("basic", goodSecret+"x"), reason: "secret does not match"},
		"basic other id":                       {id: "basic", form: url.Values{}.Clone, header: fakeidp.BasicHeader("post", goodSecret), reason: "Basic client ID"},
		"basic-registered, secret in the body": {id: "basic", form: func() url.Values { return url.Values{"client_id": {"basic"}, "client_secret": {goodSecret}} }},
		"basic-registered, wrong secret in the body": {id: "basic", form: func() url.Values { return url.Values{"client_id": {"basic"}, "client_secret": {goodSecret + "x"}} }, reason: "secret does not match"},
		"post-registered, secret by Basic":           {id: "post", form: url.Values{}.Clone, header: fakeidp.BasicHeader("post", goodSecret)},
		"post-registered, wrong secret by Basic":     {id: "post", form: url.Values{}.Clone, header: fakeidp.BasicHeader("post", goodSecret+"x"), reason: "secret does not match"},
		"post-registered, Basic and body":            {id: "post", form: func() url.Values { return url.Values{"client_secret": {goodSecret}} }, header: fakeidp.BasicHeader("post", goodSecret), reason: "more than one"},
		"none with Basic":                            {id: "cli", form: url.Values{}.Clone, header: fakeidp.BasicHeader("cli", goodSecret), reason: "registered none, sent client_secret_basic"},
		"jwt with Basic":                             {id: "jwt", form: url.Values{}.Clone, header: fakeidp.BasicHeader("jwt", goodSecret), reason: "registered private_key_jwt, sent client_secret_basic"},
		"basic and post":                             {id: "basic", form: func() url.Values { return url.Values{"client_secret": {goodSecret}} }, header: fakeidp.BasicHeader("basic", goodSecret), reason: "more than one"},
		"post":                                       {id: "post", form: func() url.Values { return url.Values{"client_id": {"post"}, "client_secret": {goodSecret}} }},
		"post empty":                                 {id: "post", form: func() url.Values { return url.Values{"client_id": {"post"}, "client_secret": {""}} }, reason: "secret does not match"},
		"post no credential":                         {id: "post", form: func() url.Values { return url.Values{"client_id": {"post"}} }, reason: "registered client_secret_basic or client_secret_post, sent none"},
		"form client_id mismatch":                    {id: "post", form: func() url.Values { return url.Values{"client_id": {"basic"}, "client_secret": {goodSecret}} }, reason: "client_id does not match"},
		"jwt PS256":                                  {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", nil) }},
		"jwt RS256":                                  {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "RS256", nil) }},
		"jwt aud array": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{"x", tokenEndpoint}})
		}, aud: AudTokenEndpoint},
		"jwt aud token endpoint, one-element array": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{tokenEndpoint}})
		}, aud: AudTokenEndpoint},
		"jwt other key": {id: "jwt", form: func() url.Values { return e.assertion(t, stranger, "PS256", nil) }, reason: "signature"},
		"jwt wrong aud": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": "https://other.example/token"})
		}, reason: "aud"},
		// RFC 10070 §4: the issuer as the sole aud, as the MCP TypeScript SDK sends by default.
		"jwt aud issuer":                    {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": issuer}) }, aud: AudIssuer},
		"jwt aud issuer, one-element array": {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{issuer}}) }, aud: AudIssuer},
		"jwt aud issuer and token endpoint": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{issuer, tokenEndpoint}})
		}, aud: AudIssuerAndTokenEndpoint},
		"jwt aud token endpoint and issuer": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{tokenEndpoint, issuer, "x"}})
		}, aud: AudIssuerAndTokenEndpoint},
		"jwt aud issuer beside another value": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{issuer, "https://other.example"}})
		}, reason: "aud"},
		"jwt aud issuer twice": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{issuer, issuer}})
		}, reason: "aud"},
		"jwt aud issuer with a trailing slash": {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": issuer + "/"}) }, reason: "aud"},
		"jwt aud issuer in another case": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": "https://PROXY.example"})
		}, reason: "aud"},
		"jwt aud another URL": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": "https://other.example"})
		}, reason: "aud"},
		"jwt aud another URL, one-element array": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{"https://other.example"}})
		}, reason: "aud"},
		"jwt aud empty":                      {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": ""}) }, reason: "aud"},
		"jwt aud empty array":                {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{}}) }, reason: "aud"},
		"jwt aud not a string":               {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": 42}) }, reason: "aud"},
		"jwt aud array holding a non-string": {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": []any{42}}) }, reason: "aud"},
		"jwt no aud":                         {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"aud": nil}) }, reason: "aud"},
		"jwt wrong iss":                      {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"iss": "post"}) }, reason: "iss and sub"},
		"jwt wrong sub":                      {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"sub": "post"}) }, reason: "iss and sub"},
		"jwt no exp":                         {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"exp": nil}) }, reason: "no exp"},
		"jwt expired": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(-AssertionLeeway).Unix()})
		}, reason: "expired"},
		"jwt expired within leeway": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(-AssertionLeeway + time.Second).Unix()})
		}},
		"jwt exp too far": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(6 * time.Minute).Unix()})
		}, reason: "more than 5 minutes"},
		"jwt exp at 5 min": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(5 * time.Minute).Unix()})
		}},
		"jwt exp at 5 min + leeway": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(MaxAssertionLifetime + AssertionLeeway).Unix()})
		}},
		"jwt exp past 5 min + leeway": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(MaxAssertionLifetime + AssertionLeeway + time.Second).Unix()})
		}, reason: "more than 5 minutes"},
		"jwt iat within leeway": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"iat": now.Add(AssertionLeeway).Unix()})
		}},
		"jwt nbf within leeway": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"nbf": now.Add(AssertionLeeway).Unix()})
		}},
		"basic sent unencoded": {id: "basic", form: url.Values{}.Clone, header: rawBasic("basic", goodSecret)}, // #1001; its %/ is no escape
		"basic id not encoded": {id: "basic", form: url.Values{}.Clone, header: rawBasic("bas%ic", goodSecret), reason: "client ID is not form-encoded"},
		// A Basic secret is compared form-decoded and, failing that, as sent: the MCP TypeScript SDK
		// sends it unencoded (#1001). A client_secret in the body is decoded by the form parser alone.
		"basic +/= form-encoded":                                  {id: "plus", form: url.Values{}.Clone, header: fakeidp.BasicHeader("plus", plusSecret)},
		"basic +/= as sent":                                       {id: "plus", form: url.Values{}.Clone, header: rawBasic("plus", plusSecret)},
		"basic +/= wrong, form-encoded":                           {id: "plus", form: url.Values{}.Clone, header: fakeidp.BasicHeader("plus", plusSecret+"x"), reason: "secret does not match"},
		"basic +/= wrong, as sent":                                {id: "plus", form: url.Values{}.Clone, header: rawBasic("plus", plusSecret+"x"), reason: "secret does not match"},
		"basic space sent where + is":                             {id: "plus", form: url.Values{}.Clone, header: rawBasic("plus", strings.ReplaceAll(plusSecret, "+", " ")), reason: "secret does not match"},
		"post-registered, %2B form-encoded by Basic":              {id: "escape", form: url.Values{}.Clone, header: fakeidp.BasicHeader("escape", escapeSecret)},
		"post-registered, %2B as sent by Basic":                   {id: "escape", form: url.Values{}.Clone, header: rawBasic("escape", escapeSecret)},
		"post-registered, + sent for %2B by Basic":                {id: "escape", form: url.Values{}.Clone, header: rawBasic("escape", strings.ReplaceAll(escapeSecret, "%2B", "+")), reason: "secret does not match"},
		"post-registered, wrong and not a valid escape, by Basic": {id: "escape", form: url.Values{}.Clone, header: rawBasic("escape", escapeSecret+"%"), reason: "secret does not match"},
		"post-registered, %2B form-encoded in the body":           {id: "escape", form: func() url.Values { return url.Values{"client_id": {"escape"}, "client_secret": {escapeSecret}} }},
		"post-registered, %2B unencoded in the body":              {id: "escape", form: func() url.Values { return formBody(t, "client_id=escape&client_secret="+escapeSecret) }, reason: "secret does not match"},
		"basic-registered, +/= unencoded in the body":             {id: "plus", form: func() url.Values { return formBody(t, "client_id=plus&client_secret="+plusSecret) }, reason: "secret does not match"},
		"basic wrong secret with a raw +":                         {id: "basic", form: url.Values{}.Clone, header: rawBasic("basic", strings.ReplaceAll(goodSecret, "%/:", "")), reason: "secret does not match"},
		"jwt iat in the future": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"iat": now.Add(time.Minute).Unix()})
		}, reason: "iat is in the future"},
		"jwt nbf in the future": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"nbf": now.Add(time.Minute).Unix()})
		}, reason: "nbf is in the future"},
		"jwt no iat": {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"iat": nil}) }},
		"jwt no jti": {id: "jwt", form: func() url.Values { return e.assertion(t, e.cert, "PS256", map[string]any{"jti": nil}) }, reason: "jti"},
		"jwt long jti": {id: "jwt", form: func() url.Values {
			return e.assertion(t, e.cert, "PS256", map[string]any{"jti": strings.Repeat("j", MaxJTILen+1)})
		}, reason: "jti"},
		"jwt wrong type": {id: "jwt", form: func() url.Values {
			f := e.assertion(t, e.cert, "PS256", nil)
			f.Set("client_assertion_type", "urn:example")
			return f
		}, reason: "client_assertion_type"},
		"jwt as secret": {id: "jwt", form: func() url.Values { return url.Values{"client_id": {"jwt"}, "client_secret": {goodSecret}} }, reason: "registered private_key_jwt, sent client_secret_post"},
	} {
		t.Run(name, func(t *testing.T) {
			form, err := e.auth(t, tc.id, tc.form(), tc.header)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				want := tc.aud
				if want == "" && tc.id == "jwt" {
					want = AudTokenEndpoint
				}
				if form != want {
					t.Fatalf("aud form %q, want %q", form, want)
				}
				return
			}
			if form != "" {
				t.Errorf("aud form %q for a refused client", form)
			}
			if !errors.Is(err, ErrInvalidClient) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want invalid_client with %q", err, tc.reason)
			}
			if strings.Contains(err.Error(), goodSecret) || strings.Contains(err.Error(), plusSecret) || strings.Contains(err.Error(), escapeSecret) {
				t.Fatal("error contains the secret")
			}
		})
	}
}

func TestAssertionReplayIsRejected(t *testing.T) {
	e := newAuthEnv(t)
	form := e.assertion(t, e.cert, "PS256", nil)
	if _, err := e.auth(t, "jwt", form, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth(t, "jwt", form, nil); !errors.Is(err, ErrInvalidClient) || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay: %v", err)
	}
}

// A replay check that cannot answer is no verdict on the client: it is ErrReplayCheckUnavailable,
// never ErrInvalidClient.
func TestAReplayCheckThatCannotAnswerIsUnavailableNotInvalidClient(t *testing.T) {
	e := newAuthEnv(t)
	broken := errors.New("store down")
	e.jti.Bind(&recordingAssertions{err: broken})
	_, err := e.auth(t, "jwt", e.assertion(t, e.cert, "PS256", nil), nil)
	if err == nil || errors.Is(err, ErrInvalidClient) || !errors.Is(err, ErrReplayCheckUnavailable) || !errors.Is(err, broken) {
		t.Fatalf("err = %v", err)
	}
}

func TestRedirectAllowedUsesRegisteredURIs(t *testing.T) {
	e := newAuthEnv(t)
	c, _ := e.reg.Client(context.Background(), "cli")
	if err := c.RedirectAllowed("http://127.0.0.1:4321/cb"); err != nil {
		t.Fatal(err)
	}
	if err := c.RedirectAllowed("https://a.example/cb"); err == nil {
		t.Fatal("other client's redirect accepted")
	}
}

func TestAuthenticateWithNilHeader(t *testing.T) {
	e := newAuthEnv(t)
	c, _ := e.reg.Client(context.Background(), "basic")
	if _, err := c.Authenticate(context.Background(), url.Values{}, nil, audience, now); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("err = %v", err)
	}
	cli, _ := e.reg.Client(context.Background(), "cli")
	if _, err := cli.Authenticate(context.Background(), url.Values{}, nil, audience, now); err != nil {
		t.Fatalf("public client with nil header: %v", err)
	}
}

func TestAssertionWithoutKidUsesTheSingleKey(t *testing.T) {
	e := newAuthEnv(t)
	s, err := e.cert.SignJWT("PS256", nil, map[string]any{"iss": "jwt", "sub": "jwt", "aud": tokenEndpoint,
		"exp": now.Add(time.Minute).Unix(), "jti": "no-kid"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth(t, "jwt", url.Values{"client_assertion_type": {clientAssertionType}, "client_assertion": {s}}, nil); err != nil {
		t.Fatal(err)
	}
}

func rawBasic(id, secret string) http.Header {
	r, _ := http.NewRequest(http.MethodPost, "/", nil)
	r.SetBasicAuth(id, secret)
	return r.Header
}

func TestReplayIsRejectedInsideTheLeewayWindow(t *testing.T) {
	e := newAuthEnv(t)
	form := e.assertion(t, e.cert, "PS256", map[string]any{"exp": now.Add(-AssertionLeeway + time.Second).Unix()})
	if _, err := e.auth(t, "jwt", form, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth(t, "jwt", form, nil); !errors.Is(err, ErrInvalidClient) || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay within leeway: %v", err)
	}
}

func TestJTIIsScopedPerClient(t *testing.T) {
	e := newAuthEnv(t)
	for _, id := range []string{"jwt", "jwt2"} {
		form := e.assertion(t, e.cert, "PS256", map[string]any{"iss": id, "sub": id, "jti": "shared"})
		form.Set("client_id", id)
		if _, err := e.auth(t, id, form, nil); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
}

// keysTransient splits jwks_uri failures like metadata documents: only retryable causes are
// temporary.
func TestOnlyRetryableKeyFetchFailuresAreTemporary(t *testing.T) {
	keys := func(err error) error { return fmt.Errorf("%w: %w", idp.ErrKeysUnavailable, err) }
	for name, tc := range map[string]struct {
		err       error
		transient bool
	}{
		"500":                   {keys(&idp.StatusError{Code: 500}), true},
		"503":                   {keys(&idp.StatusError{Code: 503}), true},
		"408":                   {keys(&idp.StatusError{Code: 408}), true},
		"429":                   {keys(&idp.StatusError{Code: 429}), true},
		"404":                   {keys(&idp.StatusError{Code: 404}), false},
		"403":                   {keys(&idp.StatusError{Code: 403}), false},
		"refused address":       {keys(&url.Error{Op: "Get", URL: "https://k.example", Err: ssrf.ErrProhibitedIP}), false},
		"connection refused":    {keys(&url.Error{Op: "Get", URL: "https://k.example", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}), true},
		"reset while reading":   {keys(&net.OpError{Op: "read", Err: errors.New("connection reset by peer")}), true},
		"truncated body":        {keys(io.ErrUnexpectedEOF), true},
		"caller's deadline":     {keys(context.DeadlineExceeded), true},
		"caller went away":      {keys(context.Canceled), true},
		"not sent, for a limit": {keys(&url.Error{Op: "Get", URL: "https://k.example", Err: idp.ErrNotSent}), true},
		"not JSON":              {keys(idp.JSONError(&json.SyntaxError{Offset: 1})), false},
		"larger than the limit": {keys(errors.New("response body larger than 65536 bytes")), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := keysTransient(tc.err); got != tc.transient {
				t.Fatalf("keysTransient(%v) = %v, want %v", tc.err, got, tc.transient)
			}
		})
	}
}

// AuthMethods returns a copy: a caller that changes it cannot change which methods the client may
// authenticate with (both client types get it from clientAuth).
func TestAuthMethodsReturnsACopy(t *testing.T) {
	c := clientAuth{id: "c", methods: []AuthMethod{ClientSecretBasic, PrivateKeyJWT}}
	m := c.AuthMethods()
	m[0] = None
	if got := c.AuthMethods(); !slices.Equal(got, []AuthMethod{ClientSecretBasic, PrivateKeyJWT}) {
		t.Fatalf("AuthMethods after changing a returned copy = %v; the client's methods changed", got)
	}
}

// A client assertion is accepted for the algorithms the broker advertises (AssertionAlgs, its
// token_endpoint_auth_signing_alg_values_supported) and refused as invalid_client for any other,
// symmetric (HS256) or asymmetric, so the metadata never advertises what /token refuses, or hides
// what it accepts.
func TestAClientAssertionIsAcceptedForTheAdvertisedAlgorithmsOnly(t *testing.T) {
	if got := AssertionAlgs(); !slices.Equal(got, []string{"RS256", "PS256", "ES256"}) {
		t.Fatalf("AssertionAlgs() = %v, want [RS256 PS256 ES256] (ADR-0008 §6)", got)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: rsaKey.Public(), KeyID: "rsa"}, {Key: p256.Public(), KeyID: "p256"}, {Key: p384.Public(), KeyID: "p384"}, {Key: edKey.Public(), KeyID: "ed"}}})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := LoadStatic("/c.json", files{"/c.json": `{"clients":[{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt",
		"redirect_uris":["https://a.example/cb"],"jwks":` + string(jwks) + `}]}`}.read, NewStoreJTICache(memory.New()))
	if err != nil {
		t.Fatal(err)
	}
	client, err := reg.Client(context.Background(), "jwt")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		alg string
		kid string
		key any
	}{
		{"RS256", "rsa", rsaKey}, {"PS256", "rsa", rsaKey}, {"ES256", "p256", p256},
		{"RS384", "rsa", rsaKey}, {"PS512", "rsa", rsaKey}, {"ES384", "p384", p384}, {"EdDSA", "ed", edKey},
		{"HS256", "rsa", []byte("a shared secret of at least thirty-two bytes")},
	} {
		t.Run(c.alg, func(t *testing.T) {
			sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(c.alg), Key: c.key}, (&jose.SignerOptions{}).WithHeader("kid", c.kid))
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(map[string]any{"iss": "jwt", "sub": "jwt", "aud": tokenEndpoint, "jti": fakeidp.NewGUID(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
			jws, err := sig.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jws.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"client_id": {"jwt"}, "client_assertion_type": {clientAssertionType}, "client_assertion": {raw}}
			_, err = client.Authenticate(context.Background(), form, http.Header{}, audience, now)
			switch advertised := slices.Contains(AssertionAlgs(), c.alg); {
			case advertised && err != nil:
				t.Fatalf("an advertised algorithm is refused: %v", err)
			case !advertised && !errors.Is(err, ErrInvalidClient):
				t.Fatalf("err = %v, want ErrInvalidClient", err)
			}
		})
	}
}

// The method a /token request presents is the one its credential uses, and none without one
// (ADR-0034 §4): the ID-JAG redemption refuses none.
func TestATokenRequestPresentsTheMethodItsCredentialUses(t *testing.T) {
	basic := fakeidp.BasicHeader("agent", "s3cret")
	for name, tc := range map[string]struct {
		form url.Values
		h    http.Header
		want AuthMethod
	}{
		"Basic credentials":    {h: basic, want: ClientSecretBasic},
		"a secret in the form": {form: url.Values{"client_secret": {"s3cret"}}, want: ClientSecretPost},
		"a client assertion":   {form: url.Values{"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"x"}}, want: PrivateKeyJWT},
		"a client_id alone":    {form: url.Values{"client_id": {"agent"}}, want: None},
		"nothing":              {want: None},
	} {
		t.Run(name, func(t *testing.T) {
			if got := PresentedMethod(tc.form, tc.h); got != tc.want {
				t.Fatalf("PresentedMethod = %q, want %q", got, tc.want)
			}
		})
	}
}

// An Audience without an issuer accepts no empty aud through the issuer rule: an unset issuer is not
// a sole audience to match. Production always sets one (broker.New refuses an empty issuer).
func TestAnAudienceWithoutAnIssuerDoesNotMatchAnEmptyAud(t *testing.T) {
	a := Audience{TokenEndpoint: tokenEndpoint}
	for _, aud := range []any{"", []any{""}} {
		if a.form(aud) != "" {
			t.Errorf("aud %#v accepted with no issuer set", aud)
		}
	}
}
