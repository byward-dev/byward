package oidc

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

var secretDiagnosis = Diagnosis{ClientIDSetting: "BYWARD_OIDC_CLIENT_ID", CredentialSetting: "BYWARD_OIDC_CLIENT_SECRET_FILE"}

const secretFix = "set BYWARD_OIDC_CLIENT_SECRET_FILE to the IdP app's current secret, and BYWARD_OIDC_CLIENT_ID to its client ID, " +
	"and check that the IdP app allows client_secret_post: byward sends the secret in the request body"

// Doctor tells a refused client credential from an accepted one by redeeming a made-up code: each
// answer the presets were measured to give (#288), and what the IdP answers otherwise.
func TestDoctorTellsARefusedClientCredentialFromAnAcceptedOne(t *testing.T) {
	for _, tc := range []struct {
		name     string
		auth     idp.ClientAuth // nil: the right secret
		clientID string         // "": the IdP app's
		answer   *fakeidp.Failure
		status   doctor.Status
		message  string
		fix      string
	}{
		{"the right secret", nil, "", nil, doctor.Pass, "accepted the client ID and credential", ""},
		{"a wrong secret", idp.ClientSecret("wrong-secret"), "", nil, doctor.Fail, "refused the client ID or its credential (invalid_client, HTTP 401)", secretFix},
		{"a client ID the IdP does not know", nil, fakeidp.NewGUID(), nil, doctor.Fail, "refused the client ID or its credential", secretFix},
		{"Keycloak's answer to a wrong secret", nil, "", &fakeidp.Failure{Status: 401, Error: "unauthorized_client"}, doctor.Fail, "(unauthorized_client, HTTP 401)", secretFix},
		{"Auth0's answer to a wrong secret", nil, "", &fakeidp.Failure{Status: 401, Error: "access_denied", Description: "Unauthorized"}, doctor.Fail, "(access_denied, HTTP 401)", secretFix},
		{"Auth0's answer to a made-up code", nil, "", &fakeidp.Failure{Status: 403, Error: "invalid_grant"}, doctor.Pass, "accepted the client ID and credential", ""},
		{"a user's refusal, not a 401", nil, "", &fakeidp.Failure{Status: 403, Error: "access_denied"}, doctor.Warn, "(access_denied, HTTP 403) does not tell", "sign in once"},
		{"invalid_grant from a failing IdP", nil, "", &fakeidp.Failure{Status: 500, Error: "invalid_grant"}, doctor.Warn, "(invalid_grant, HTTP 500) does not tell", "sign in once"},
		{"invalid_grant with a success status", nil, "", &fakeidp.Failure{Status: 200, Error: "invalid_grant"}, doctor.Warn, "(invalid_grant, HTTP 200) does not tell", "sign in once"},
		{"invalid_grant with a redirect status", nil, "", &fakeidp.Failure{Status: 302, Error: "invalid_grant"}, doctor.Warn, "(invalid_grant, HTTP 302) does not tell", "sign in once"},
		{"an answer about the request", nil, "", &fakeidp.InvalidRequest, doctor.Warn, "(invalid_request, HTTP 400)", "sign in once"},
		{"an IdP that is down", nil, "", &fakeidp.TemporarilyUnavailable, doctor.Warn, "(temporarily_unavailable, HTTP 503)", "sign in once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []fakeidp.Option
			if tc.answer != nil {
				opts = append(opts, fakeidp.FailToken(fakeidp.GrantAuthorizationCode, tc.answer))
			}
			e := newEnv(t, Config{ClientAuth: tc.auth}, opts...)
			if tc.clientID != "" {
				e.p.cfg.ClientID = tc.clientID
			}
			wantResult(t, e.p.DiagnoseClient(context.Background(), secretDiagnosis), tc.status, tc.message, tc.fix)
		})
	}
}

// byward sends a secret only in the request body, so a refused secret's fix says the IdP app must
// allow client_secret_post, and its message notes a discovery document that lists methods without
// it. A passing probe says nothing of it: the IdP took the secret (#929). A key credential's rows are
// in TestDoctorChecksAPrivateKeyJWTCredential; wrongly typed lists in
// TestDiscoveryReadsAWronglyTypedOptionalMemberAsNotListed.
func TestDoctorTellsARefusedSecretTheIdPMustAllowClientSecretPost(t *testing.T) {
	const notListed = "the IdP's discovery does not list client_secret_post"
	withoutPost, withPost := []string{"client_secret_basic", "private_key_jwt"}, []string{"client_secret_basic", "client_secret_post"}
	for _, tc := range []struct {
		name      string
		methods   any // discovery's token_endpoint_auth_methods_supported; nil leaves it out
		secret    string
		status    doctor.Status
		notListed bool
		fix       string
	}{
		{name: "refused secret, post not listed", methods: withoutPost, secret: "wrong-secret", status: doctor.Fail, notListed: true, fix: secretFix},
		{name: "refused secret, post listed", methods: withPost, secret: "wrong-secret", status: doctor.Fail, fix: secretFix},
		{name: "refused secret, discovery lists no methods", secret: "wrong-secret", status: doctor.Fail, fix: secretFix},
		{name: "refused secret, an empty list", methods: []string{}, secret: "wrong-secret", status: doctor.Fail, notListed: true, fix: secretFix}, // listed, without post
		{name: "accepted secret, post not listed", methods: withoutPost, secret: secret, status: doctor.Pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{ClientAuth: idp.ClientSecret(tc.secret)}, fakeidp.WithDiscoveryMember("token_endpoint_auth_methods_supported", tc.methods))
			r := e.p.DiagnoseClient(context.Background(), secretDiagnosis)
			refused := strings.HasPrefix(r.Message, "the IdP refused the client ID or its credential (")
			if r.Status != tc.status || refused != (tc.status == doctor.Fail) || strings.Contains(r.Message, notListed) != tc.notListed || r.Fix != tc.fix {
				t.Fatalf("result %+v; want %v, the discovery note %v, fix %q", r, tc.status, tc.notListed, tc.fix)
			}
		})
	}
}

// An IdP's error_description can echo the request, the client secret included, and its error code
// can carry control characters: doctor shows neither, only the code's plain characters (#288).
func TestDoctorNeverShowsWhatTheIdPEchoes(t *testing.T) {
	e := newEnv(t, Config{})
	e.ready(t)
	e.p.fetch.Client = &http.Client{Transport: answering{status: 401,
		body: `{"error":"invalid_client\nPASS  idp  client credential: fine\u001b[2J","error_description":"bad secret ` + secret + ` for code x"}`}}
	r := e.p.DiagnoseClient(context.Background(), secretDiagnosis)
	if r.Status != doctor.Warn || strings.Contains(r.Message+r.Fix, secret) || strings.ContainsAny(r.Message, "\n\u001b") ||
		!strings.Contains(r.Message, "(invalid_clientpassidpclientcredentialfine2j, HTTP 401)") {
		t.Fatalf("result %+v; want a warning that shows only the code's plain characters, never the description", r)
	}
}

// An IdP's error code is shown at most 64 characters long.
func TestDoctorShowsAtMost64CharactersOfTheIdPsErrorCode(t *testing.T) {
	e := newEnv(t, Config{})
	e.ready(t)
	e.p.fetch.Client = &http.Client{Transport: answering{status: 400, body: `{"error":"` + strings.Repeat("a", 65) + `"}`}}
	if r := e.p.DiagnoseClient(context.Background(), secretDiagnosis); !strings.Contains(r.Message, "("+strings.Repeat("a", 64)+", HTTP 400)") {
		t.Fatalf("message %q; want the code cut to 64 characters", r.Message)
	}
}

// With private_key_jwt, a key the IdP has not registered is refused, and the fix names the key, the
// client ID and the algorithm the key signs with; at a preset that refuses that algorithm, it leads
// with that refusal and what to set instead (#306).
func TestDoctorChecksAPrivateKeyJWTCredential(t *testing.T) {
	registered, other := fakeidp.NewCertificate(t), fakeidp.NewCertificate(t)
	d := Diagnosis{ClientIDSetting: "BYWARD_OIDC_CLIENT_ID", CredentialSetting: "BYWARD_OIDC_CLIENT_KEY_FILE", KeyCredential: true}
	const algFix = "; the key signs with PS256: the IdP must accept PS256 for client assertions"
	for _, tc := range []struct {
		name    string
		key     *fakeidp.Certificate
		alg     string // "" signs with PS256, the RSA default
		preset  string
		opts    []fakeidp.Option
		status  doctor.Status
		fixHead string // before "register the public key …"
		fixTail string // after "…with the IdP app <client ID> (private_key_jwt), and check BYWARD_OIDC_CLIENT_ID"
	}{
		{name: "the registered key", key: registered, status: doctor.Pass},
		{name: "another key", key: other, status: doctor.Fail, fixTail: algFix},
		{name: "another key, discovery without client_secret_post", key: other, status: doctor.Fail, fixTail: algFix, // no secret hint (#929)
			opts: []fakeidp.Option{fakeidp.WithDiscoveryMember("token_endpoint_auth_methods_supported", []string{"client_secret_basic", "private_key_jwt"})}},
		{name: "a refused algorithm at okta", key: registered, preset: "okta", opts: []fakeidp.Option{fakeidp.WithClientAssertionAlgs("RS256")},
			status: doctor.Fail, fixHead: "Okta refuses PS256 for client assertions: set BYWARD_OIDC_CLIENT_KEY_ALG=RS256 (or use an EC P-256 key); otherwise "},
		{name: "a refused grant at okta", key: registered, preset: "okta", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantAuthorizationCode, &fakeidp.UnknownClient)},
			status: doctor.Fail, fixTail: algFix}, // unauthorized_client: not blamed on the algorithm, as at sign-in
		{name: "another key with RS256 at okta", key: other, alg: "RS256", preset: "okta",
			status: doctor.Fail, fixTail: "; the key signs with RS256: the IdP must accept RS256 for client assertions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := idp.PrivateKeyJWTWithAlg(tc.key.Key, nil, tc.key.ThumbprintSHA256(), tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			e := newKeyEnv(t, auth, registered, tc.opts...)
			if tc.preset != "" {
				e.p.preset = Presets[tc.preset] // after New: the okta preset's issuer check refuses the fake's issuer
			}
			r := e.p.DiagnoseClient(context.Background(), d)
			wantFix := ""
			if tc.status == doctor.Fail {
				wantFix = tc.fixHead + "register the public key of BYWARD_OIDC_CLIENT_KEY_FILE with the IdP app " + e.p.cfg.ClientID + " (private_key_jwt), and check BYWARD_OIDC_CLIENT_ID" + tc.fixTail
			}
			wantResult(t, r, tc.status, "", wantFix)
			if r.Fix != wantFix || strings.Contains(r.Message, "client_secret_post") {
				t.Fatalf("message %q, fix %q; want the fix %q and no client_secret_post note", r.Message, r.Fix, wantFix)
			}
		})
	}
}

// Every preset was measured to check the client before the code, so only a pass at plain OIDC says
// that order is assumed.
func TestOnlyPlainOIDCSaysTheClientBeforeCodeOrderIsAssumed(t *testing.T) {
	for name, preset := range Presets {
		if preset.ClientCheckedFirst != (name != "") {
			t.Errorf("preset %q: ClientCheckedFirst = %v; want every named preset measured, plain OIDC not", name, preset.ClientCheckedFirst)
		}
	}
	for _, tc := range []struct {
		name, preset string
		assumed      bool
	}{{"plain OIDC", "", true}, {"a measured preset", "google", false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newEnv(t, Config{Preset: tc.preset}).p.DiagnoseClient(context.Background(), secretDiagnosis)
			if r.Status != doctor.Pass || strings.Contains(r.Message, "assumes") != tc.assumed {
				t.Fatalf("result %+v; want a pass that says the order is assumed: %v", r, tc.assumed)
			}
		})
	}
}

// When the probe cannot run or gets no OAuth answer, doctor says so, never a pass, and names the
// token endpoint as logs may show it.
func TestDoctorReportsAClientCheckItCouldNotMake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setup   func(e *env)
		status  doctor.Status
		message string
		fix     string
		fixEnd  string // what the fix ends with: the token endpoint, never the issuer
	}{
		{"a public client", func(e *env) { e.p.cfg.ClientAuth = nil }, doctor.Skip, "public client", "", ""},
		{"discovery fails", func(e *env) { e.p.fetch.Client = &http.Client{Transport: refused{}} }, doctor.Skip, "discovery failed", "", ""},
		{"a credential the proxy cannot make", func(e *env) { e.p.cfg.ClientAuth = idp.AssertionFile(t.TempDir() + "/missing") }, doctor.Fail,
			"cannot make its credential", "check BYWARD_OIDC_CLIENT_SECRET_FILE", ""},
		{"the token endpoint is unreachable", func(e *env) { e.ready(t); e.p.fetch.Client = &http.Client{Transport: refused{}} }, doctor.Fail,
			"did not answer in full", "check that the proxy's host reaches http://", "/token and gets its whole answer"},
		{"a token endpoint with user information and a query, shown without them", func(e *env) {
			e.ready(t)
			e.p.meta.TokenEndpoint = strings.Replace(e.p.meta.TokenEndpoint, "http://", "http://u:LEAKED@", 1) + "?p=LEAKED"
			e.p.fetch.Client = &http.Client{Transport: refused{}}
		}, doctor.Fail, "did not answer in full", "check that the proxy's host reaches http://", "/token and gets its whole answer"},
		{"an answer that is not JSON, from a token endpoint with user information and a query", func(e *env) {
			e.ready(t)
			e.p.meta.TokenEndpoint = strings.Replace(e.p.meta.TokenEndpoint, "http://", "http://u:LEAKED@", 1) + "?p=LEAKED"
			e.p.fetch.Client = &http.Client{Transport: answering{status: 404, body: "<html>not here</html>"}}
		}, doctor.Fail, "gave no OAuth answer", "it must be the IdP's token endpoint", "/token: it must be the IdP's token endpoint"},
		{"an answer cut off mid-body", func(e *env) { e.ready(t); e.p.fetch.Client = &http.Client{Transport: cutOff{io.ErrUnexpectedEOF}} }, doctor.Fail,
			"did not answer in full", "check that the proxy's host reaches http://", "/token and gets its whole answer"},
		{"an answer that times out mid-body", func(e *env) {
			e.ready(t)
			e.p.fetch.Client = &http.Client{Transport: cutOff{&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}}}
		}, doctor.Fail, "did not answer in full", "check that the proxy's host reaches http://", "/token and gets its whole answer"},
		{"an answer that is not JSON", func(e *env) {
			e.ready(t)
			e.p.fetch.Client = &http.Client{Transport: answering{status: 404, body: "<html>not here</html>"}}
		}, doctor.Fail,
			"gave no OAuth answer", "it must be the IdP's token endpoint", "/token: it must be the IdP's token endpoint"},
		{"a failure without an error code", func(e *env) {
			e.ready(t)
			e.p.fetch.Client = &http.Client{Transport: answering{status: 503, body: "{}"}}
		}, doctor.Fail,
			"gave no OAuth answer", "it must be the IdP's token endpoint", "/token: it must be the IdP's token endpoint"},
		{"a success without tokens", func(e *env) { e.ready(t); e.p.fetch.Client = &http.Client{Transport: emptySuccess{}} }, doctor.Fail,
			"gave no OAuth answer: idp: fatal: token endpoint returned a success without tokens", "it must be the IdP's token endpoint",
			"/token: it must be the IdP's token endpoint"},
		{"tokens for a made-up code", func(e *env) {
			e.ready(t)
			e.p.fetch.Client = &http.Client{Transport: answering{status: 200, body: `{"access_token":"at","token_type":"Bearer","expires_in":3600}`}}
		}, doctor.Warn, "issued tokens for a made-up", "must refuse unknown codes", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			tc.setup(e)
			r := e.p.DiagnoseClient(context.Background(), secretDiagnosis)
			wantResult(t, r, tc.status, tc.message, tc.fix)
			if !strings.HasSuffix(r.Fix, tc.fixEnd) || strings.Contains(r.Message+r.Fix, "LEAKED") {
				t.Fatalf("message %q, fix %q; want the fix to end with %q, the endpoint shown as logs may", r.Message, r.Fix, tc.fixEnd)
			}
		})
	}
}

// The probe is an authorization-code request with byward's callback and a code and verifier made up
// for each check, so it never redeems a real user's code.
func TestTheProbeIsAnAuthorizationCodeRequestMadeUpEachTime(t *testing.T) {
	var forms []url.Values
	e := newEnv(t, Config{})
	e.ready(t)
	e.p.fetch.Client = &http.Client{Transport: recordForm{forms: &forms}}
	for range 2 {
		e.p.DiagnoseClient(context.Background(), secretDiagnosis)
	}
	if len(forms) != 2 {
		t.Fatalf("%d token requests; want 2", len(forms))
	}
	for _, f := range forms {
		if f.Get("grant_type") != "authorization_code" || f.Get("redirect_uri") != redirect || !strings.HasPrefix(f.Get("code"), "byward-doctor-probe-") || len(f.Get("code_verifier")) < 43 {
			t.Fatalf("form %v; want an authorization-code request with byward's callback, a made-up code and a verifier", f)
		}
	}
	if forms[0].Get("code") == forms[1].Get("code") || forms[0].Get("code_verifier") == forms[1].Get("code_verifier") {
		t.Fatalf("forms %v; want a new code and verifier for each check", forms)
	}
}

func wantResult(t *testing.T, r doctor.Result, status doctor.Status, message, fix string) {
	t.Helper()
	if r.Class != doctor.ClassIdP || r.Name != "client credential" || r.Status != status || !strings.Contains(r.Message, message) || !strings.Contains(r.Fix, fix) {
		t.Fatalf("result %+v; want %v with message %q and fix %q", r, status, message, fix)
	}
}

// answering answers every request with status and the JSON body.
type answering struct {
	status int
	body   string
}

func (a answering) RoundTrip(r *http.Request) (*http.Response, error) {
	res := jsonResponse(r, a.body)
	res.StatusCode = a.status
	return res, nil
}

// cutOff answers with headers, then a body whose read fails with err.
type cutOff struct{ err error }

func (c cutOff) RoundTrip(r *http.Request) (*http.Response, error) {
	res := jsonResponse(r, "")
	res.StatusCode, res.Body = http.StatusBadRequest, io.NopCloser(io.MultiReader(strings.NewReader(`{"error":"inv`), errReader(c)))
	return res, nil
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// recordForm records the form of each token request and answers invalid_grant.
type recordForm struct{ forms *[]url.Values }

func (c recordForm) RoundTrip(r *http.Request) (*http.Response, error) {
	_ = r.ParseForm()
	*c.forms = append(*c.forms, r.PostForm)
	return answering{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}.RoundTrip(r)
}

// Doctor reads the IdP's key set at the jwks_uri its discovery document names, as sign-in does
// (#1149): each way the set cannot serve sign-in fails, naming the cause, and a key the proxy cannot
// use is skipped (RFC 7517 §5).
func TestDoctorChecksTheIdPsKeySet(t *testing.T) {
	const reach, rewrite = "check that the proxy's host reaches %s, the jwks_uri of the IdP's discovery document",
		"check that %s serves the IdP's JWK Set, and that no proxy between rewrites responses"
	for _, tc := range []struct {
		name    string
		opts    []fakeidp.Option
		path    string // the jwks_uri's path, when not the fake's /keys
		client  bool   // the IdP serves https that only the configured client trusts
		status  doctor.Status
		message string // the whole message, with %s for the jwks_uri
		fix     string // the whole fix, with %s for the jwks_uri
	}{
		{name: "a key set with a signing key", status: doctor.Pass, message: "the IdP's key set has 1 signing key(s)"},
		{name: "a key the proxy cannot use beside it", opts: []fakeidp.Option{fakeidp.WithUnusableJWKs(true)},
			status: doctor.Pass, message: "the IdP's key set has 1 signing key(s)"},
		{name: "a key set out of reach", opts: []fakeidp.Option{fakeidp.WithJWKSUnavailable(true)},
			status: doctor.Fail, message: "cannot fetch the IdP's signing keys: GET %s: status 503", fix: reach},
		{name: "a key set without a signing key", opts: []fakeidp.Option{fakeidp.WithEmptyJWKS(true)},
			status: doctor.Fail, message: "the IdP's key set has no signing key", fix: rewrite},
		{name: "an answer that is not a JWK Set", opts: []fakeidp.Option{fakeidp.WithJWKSNotAKeySet(true)},
			status: doctor.Fail, message: "the IdP's key set is not a JWK Set: idp: JWKS: wrong JSON type at byte 24", fix: rewrite},
		// The jwks_uri is discovery's, never derived from the issuer: one the fake does not serve fails.
		{name: "the jwks_uri the discovery document names", path: "/elsewhere",
			status: doctor.Fail, message: "cannot fetch the IdP's signing keys: GET %s: status 404", fix: reach},
		// The key set is fetched with the client sign-in uses, as a private CA or an outbound proxy needs.
		{name: "an IdP only the configured client reaches", opts: []fakeidp.Option{fakeidp.WithTLS()}, client: true,
			status: doctor.Pass, message: "the IdP's key set has 1 signing key(s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{}, tc.opts...)
			e.p.fetch.Backoff = 0
			if tc.client {
				e.p.fetch.Client = e.fake.HTTPClient()
			}
			jwks := e.fake.JWKSURL("")
			if tc.path != "" {
				jwks = e.fake.Issuer() + tc.path
				e.fake.Set(fakeidp.WithDiscoveryMember("jwks_uri", jwks))
			}
			r := e.p.DiagnoseKeys(context.Background())
			want := doctor.CheckSigningKeys.Result(tc.status, strings.ReplaceAll(tc.message, "%s", jwks), strings.ReplaceAll(tc.fix, "%s", jwks))
			if r != want {
				t.Fatalf("result %+v; want %+v", r, want)
			}
		})
	}
}

// Without discovery there is no jwks_uri to read: the check is skipped, as the client check is.
func TestDoctorSkipsTheKeySetWhenDiscoveryFails(t *testing.T) {
	e := newEnv(t, Config{})
	e.p.cfg.Issuer += "/other"
	r := e.p.DiagnoseKeys(context.Background())
	if want := doctor.CheckSigningKeys.Result(doctor.Skip, "not probed: discovery failed", ""); r != want {
		t.Fatalf("result %+v; want %+v", r, want)
	}
}
