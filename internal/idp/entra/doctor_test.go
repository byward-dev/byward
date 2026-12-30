package entra

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

var diagnosis = Diagnosis{TenantSetting: "TENANT_SETTING", ClientIDSetting: "CLIENT_ID_SETTING", CredentialKind: CredentialSecret, CredentialSetting: "SECRET_SETTING"}

// diagnose runs Diagnose and indexes the results by check name.
func diagnose(t *testing.T, p *Provider, d Diagnosis) map[string]doctor.Result {
	t.Helper()
	out := map[string]doctor.Result{}
	for _, r := range p.Diagnose(context.Background(), d) {
		if r.Class != doctor.ClassIdP {
			t.Errorf("%s: class %q, want idp", r.Name, r.Class)
		}
		if _, dup := out[r.Name]; dup {
			t.Errorf("check %q reported twice", r.Name)
		}
		out[r.Name] = r
	}
	return out
}

// rebuild replaces the adapter with one whose configuration change alters.
func rebuild(t *testing.T, e *env, change func(*Config)) {
	t.Helper()
	cfg := Config{Tenant: e.fake.TenantID(), ClientID: e.client.ID, ClientAuth: idp.ClientSecret(secret), RedirectURL: redirect,
		HTTPClient: e.fake.HTTPClient(), Now: now}
	change(&cfg)
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.fetch.Backoff = 0
	e.p = p
}

func withClient(change func(*fakeidp.Client)) func(*testing.T, *env) {
	return func(_ *testing.T, e *env) { e.fake.ChangeClient(e.client.ID, change) }
}

type refusingTransport struct{}

func (refusingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: connection refused")
}

func TestDiagnoseOfAHealthyAppPassesAndSkipsWhatNeedsGraph(t *testing.T) {
	e := newEnv(t, Config{})
	got := diagnose(t, e.p, diagnosis)
	for _, name := range []string{"entra tenant", "entra signing keys", "entra app and credential", "entra access token", "entra idtyp claim"} {
		if got[name].Status != doctor.Pass {
			t.Errorf("%s: %+v, want pass", name, got[name])
		}
	}
	for _, name := range []string{"entra redirect URI", "entra app roles"} {
		if got[name].Status != doctor.Skip || !strings.Contains(got[name].Fix, "az ad app show --id "+e.client.ID) {
			t.Errorf("%s: %+v, want a skip with the az command that checks it", name, got[name])
		}
	}
	if !strings.Contains(got["entra redirect URI"].Fix, redirect) {
		t.Errorf("redirect URI fix %q does not name %s", got["entra redirect URI"].Fix, redirect)
	}
	if len(got) != 7 {
		t.Errorf("%d checks, want 7: %v", len(got), got)
	}
}

// One fake-IdP misconfiguration per check (ADR-0024); each failing result names the fix.
func TestDiagnoseReportsEachMisconfigurationWithItsFix(t *testing.T) {
	const fixedTenant = "0b5e3c1d-2f4a-4c6b-9d8e-7a1f2b3c4d5e" // a tenant ID the cause can name
	// The whole fix for a v2 token the proxy's checks refuse: whatever the cause, the clock and the
	// tenant and client ID settings, and nothing about the token version (#504).
	const tokenChecksFix = "check that this host's clock is right, and that TENANT_SETTING holds the tenant ID and CLIENT_ID_SETTING the app registration's Application (client) ID; the error says which check failed"
	cases := []struct {
		name      string
		opts      []fakeidp.Option
		setup     func(*testing.T, *env)
		check     string
		status    doctor.Status
		inMessage string
		// cause, when set, is the end of the underlying error, which the message must end with.
		cause    string
		inFix    string
		fix      string   // when set, the whole fix: nothing may be added to it
		appRoles []string // app-only tokens on with these roles
	}{
		{name: "tenant that does not exist", opts: []fakeidp.Option{fakeidp.WithUnknownTenantsRefused(true)},
			setup: func(t *testing.T, e *env) { rebuild(t, e, func(c *Config) { c.Tenant = fakeidp.NewGUID() }) },
			check: "entra tenant", status: doctor.Fail, inMessage: "no discovery document for tenant ",
			cause: "/v2.0/.well-known/openid-configuration: status 400", inFix: "set TENANT_SETTING to your tenant ID"},
		{name: "tenant that does not exist, at the token endpoint", opts: []fakeidp.Option{fakeidp.WithUnknownTenantsRefused(true)},
			setup: func(t *testing.T, e *env) { rebuild(t, e, func(c *Config) { c.Tenant = fakeidp.NewGUID() }) },
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS90002", inFix: "set TENANT_SETTING"},
		{name: "discovery names another issuer", opts: []fakeidp.Option{fakeidp.WithAuthority("https://login.example.net")},
			check: "entra tenant", status: doctor.Fail, inMessage: "names issuer", inFix: "TENANT_SETTING"},
		{name: "signing keys unavailable", opts: []fakeidp.Option{fakeidp.WithJWKSUnavailable(true)},
			check: "entra signing keys", status: doctor.Fail, inMessage: "cannot fetch the tenant's signing keys: ",
			cause: "/discovery/v2.0/keys: status 503", inFix: "can reach " + Authority},
		{name: "key set without a signing key", opts: []fakeidp.Option{fakeidp.WithEmptyJWKS(true)},
			check: "entra signing keys", status: doctor.Fail, inMessage: "no signing key", inFix: "rewrites responses"},
		{name: "key set that is not a JWK Set", opts: []fakeidp.Option{fakeidp.WithJWKSNotAKeySet(true)},
			check: "entra signing keys", status: doctor.Fail, inMessage: "is not a JWK Set: idp: JWKS: wrong JSON type", inFix: "rewrites responses"},
		// RFC 7517 §5: a key the proxy cannot use is skipped, as at sign-in (idp.ParseJWKS), not a failure.
		{name: "key set with a key the proxy cannot use", opts: []fakeidp.Option{fakeidp.WithUnusableJWKs(true)},
			check: "entra signing keys", status: doctor.Pass, inMessage: "has 1 signing key"},
		{name: "client ID of no app", setup: func(t *testing.T, e *env) { rebuild(t, e, func(c *Config) { c.ClientID = fakeidp.NewGUID() }) },
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS700016", inFix: "set CLIENT_ID_SETTING"},
		{name: "wrong client secret", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.ClientAuth = idp.ClientSecret("not-the-secret") })
		}, check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS7000215", inFix: "SECRET_SETTING must hold the secret's value"},
		{name: "expired client secret", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.ExpiredClientSecret)},
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS7000222", inFix: "--append"},
		{name: "a client secret that cannot be used", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.ClientAuth = idp.ClientSecret("") })
		}, check: "entra app and credential", status: doctor.Fail, inMessage: "not sent: idp: the client credential could not be made",
			inFix: "SECRET_SETTING must hold the client secret's value"},
		{name: "no Application ID URI", setup: withClient(func(c *fakeidp.Client) { c.NoIdentifierURI = true }),
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS500011", inFix: "set the Application ID URI to api://"},
		{name: "assignment required: the token is not checked", setup: withClient(func(c *fakeidp.Client) { c.AssignmentRequired = true }),
			check: "entra access token", status: doctor.Skip, inMessage: "AADSTS501051", inFix: "requestedAccessTokenVersion"},
		{name: "v1 access tokens", setup: withClient(func(c *fakeidp.Client) { c.AccessTokenVersion = 1 }),
			check: "entra access token", status: doctor.Fail, inMessage: `version "1.0"`, inFix: "requestedAccessTokenVersion to 2"},
		{name: "token signed by a key the tenant does not publish", opts: []fakeidp.Option{fakeidp.WithSignatureMismatch(true)},
			check: "entra access token", status: doctor.Fail, inMessage: "the probe's token does not verify with the tenant's keys: ",
			cause: "idp: JWT signature: go-jose/go-jose: error in cryptographic primitive", inFix: "can reach " + Authority},
		{name: "v2 token from another authority's issuer",
			opts:  []fakeidp.Option{fakeidp.WithTenantID(fixedTenant), fakeidp.WithAuthority("https://login.example.net")},
			check: "entra access token", status: doctor.Fail, inMessage: "the probe's token fails the proxy's checks: ",
			cause: `entra: issuer "https://login.example.net/` + fixedTenant + `/v2.0" is not the v2 issuer of tenant ` + fixedTenant,
			fix:   tokenChecksFix},
		// A v2 token the proxy's clock reads as expired, or as issued in the future (#504).
		{name: "v2 token checked by a clock that runs ahead", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.Now = func() time.Time { return now().Add(3 * time.Hour) } })
		}, check: "entra access token", status: doctor.Fail, inMessage: "the probe's token fails the proxy's checks: ",
			cause: "idp: ID token expired", fix: tokenChecksFix},
		{name: "v2 token checked by a clock that runs behind", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.Now = func() time.Time { return now().Add(-3 * time.Hour) } })
		}, check: "entra access token", status: doctor.Fail, inMessage: "the probe's token fails the proxy's checks: ",
			cause: "idp: ID token iat missing or in the future", fix: tokenChecksFix},
		{name: "no idtyp claim", opts: []fakeidp.Option{fakeidp.WithIDTypClaim(false)},
			check: "entra idtyp claim", status: doctor.Warn, inMessage: "no idtyp=app", inFix: "idtyp optional claim"},
		{name: "no idtyp claim with app-only tokens on", opts: []fakeidp.Option{fakeidp.WithIDTypClaim(false)}, appRoles: []string{"MCP.Invoke"},
			check: "entra idtyp claim", status: doctor.Fail, inMessage: "every app-only caller is refused", inFix: "idtyp optional claim"},
		{name: "app roles to check by hand", appRoles: []string{"MCP.Invoke"},
			check: "entra app roles", status: doctor.Skip, inFix: "with Application among their members: MCP.Invoke"},
		{name: "another error code", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.BlockedByConditionalAccess)},
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS53003", inFix: "Conditional Access"},
		{name: "an error code without an operator hint", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.InvalidScope)},
			check: "entra app and credential", status: doctor.Fail, inMessage: "AADSTS70011", inFix: "reference-error-codes"},
		{name: "token endpoint unavailable", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.TemporarilyUnavailable)},
			check: "entra app and credential", status: doctor.Fail, inMessage: "probe failed: HTTP 503 temporarily_unavailable", inFix: "can reach " + Authority},
		{name: "an error value that is no OAuth code", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.Failure{Error: "canary-key"})},
			check: "entra app and credential", status: doctor.Fail, inMessage: "probe failed: HTTP 400 (not shown: no OAuth error code)", inFix: "can reach " + Authority},
		{name: "Entra unreachable", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.HTTPClient = &http.Client{Transport: refusingTransport{}} })
		}, check: "entra app and credential", status: doctor.Fail, inMessage: "connection refused", inFix: "can reach " + Authority},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{}, tc.opts...)
			if tc.setup != nil {
				tc.setup(t, e)
			}
			d := diagnosis
			d.AppRoles = tc.appRoles
			r := diagnose(t, e.p, d)[tc.check]
			if r.Status != tc.status || !strings.Contains(r.Message, tc.inMessage) || !strings.HasSuffix(r.Message, tc.cause) || !strings.Contains(r.Fix, tc.inFix) ||
				tc.fix != "" && r.Fix != tc.fix {
				t.Fatalf("%s = %+v\nwant status %s, message with %q ending %q, fix with %q, the whole fix %q", tc.check, r, tc.status, tc.inMessage, tc.cause, tc.inFix, tc.fix)
			}
		})
	}
}

func TestDiagnoseEveryFailureNamesAFix(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithJWKSUnavailable(true))
	rebuild(t, e, func(c *Config) { c.ClientAuth = idp.ClientSecret("not-the-secret") })
	fails := 0
	for _, r := range e.p.Diagnose(context.Background(), diagnosis) {
		if r.Status == doctor.Fail {
			fails++
		}
		if (r.Status == doctor.Fail || r.Status == doctor.Warn || r.Status == doctor.Skip) && r.Fix == "" {
			t.Errorf("%s is %s without a fix: %s", r.Name, r.Status, r.Message)
		}
	}
	if fails < 2 {
		t.Fatalf("%d failures, want the signing keys and the credential at least", fails)
	}
}

func TestDiagnoseOfAppRolesNamesTheRolesTheGateNeeds(t *testing.T) {
	e := newEnv(t, Config{})
	d := diagnosis
	d.GateRoles = []string{"byward.user", "MCP.Admin"}
	if fix := diagnose(t, e.p, d)["entra app roles"].Fix; !strings.Contains(fix, "must include byward.user, MCP.Admin") {
		t.Fatalf("app roles fix %q does not name the gate roles", fix)
	}
}

// With assignment required, Entra may answer AADSTS501051 for the app's own resource before it checks a
// secret or a certificate (#1105), so a Microsoft Graph token, which needs no assignment, settles the
// credential (#1116). Only a token or a code about the credential does: after any other answer for
// Graph, the app's own resource decides.
func TestDiagnoseTriesASecretOrCertificateForGraphFirst(t *testing.T) {
	const graph = "https://graph.microsoft.com/.default"
	good, stranger := fakeidp.NewCertificate(t), fakeidp.NewCertificate(t)
	notAssigned, blocked, unavailable := &fakeidp.AppNotAssigned, &fakeidp.BlockedByConditionalAccess, &fakeidp.TemporarilyUnavailable
	noAnswer := &fakeidp.Failure{}
	for _, tc := range []struct {
		name       string
		kind       string
		credential idp.ClientAuth
		graph, own *fakeidp.Failure // Entra's refusal for each resource; nil: what the fake answers; noAnswer: none comes
		status     doctor.Status
		inMessage  string
		inFix      string
		token      doctor.Status // of the access token's own result; "": there is none
		probes     int
	}{
		{"a good secret", CredentialSecret, idp.ClientSecret(secret), nil, notAssigned, doctor.Pass, "accepted", "", doctor.Skip, 2},
		{"a wrong secret", CredentialSecret, idp.ClientSecret("not-the-secret"), nil, notAssigned, doctor.Fail, "rejected the client secret (AADSTS7000215)", "SETTING must hold the secret's value", "", 1},
		{"an expired secret", CredentialSecret, idp.ClientSecret(secret), &fakeidp.ExpiredClientSecret, notAssigned, doctor.Fail, "expired (AADSTS7000222)", "--append", "", 1},
		{"a good certificate", CredentialCertificate, certificateAuth(t, good), nil, notAssigned, doctor.Pass, "accepted", "", doctor.Skip, 2},
		{"a certificate the app does not have", CredentialCertificate, certificateAuth(t, stranger), nil, notAssigned, doctor.Fail, "does not accept the certificate (AADSTS700027)", "upload the certificate", "", 1},
		{"a certificate whose thumbprint is not authorized", CredentialCertificate, certificateAuth(t, good), &fakeidp.CertificateNotAuthorized, notAssigned, doctor.Fail, "does not accept the certificate (AADSTS50012)", "upload the certificate", "", 1},
		{"a certificate whose subject name is not authorized", CredentialCertificate, certificateAuth(t, good), &fakeidp.SubjectNameNotAuthorized, notAssigned, doctor.Fail, "does not accept the certificate (AADSTS700030)", "upload the certificate", "", 1},
		{"a certificate sent without its thumbprint", CredentialCertificate, certificateAuth(t, good), &fakeidp.MissingThumbprint, notAssigned, doctor.Fail, "(AADSTS5002723)", "a byward bug", "", 1},
		{"a secret, Graph blocked by policy", CredentialSecret, idp.ClientSecret(secret), blocked, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "lists an unexpired credential", doctor.Skip, 2},
		{"a certificate, Graph blocked by policy", CredentialCertificate, certificateAuth(t, good), blocked, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "--cert lists this certificate, unexpired", doctor.Skip, 2},
		{"a secret, Graph blocked by policy, no assignment required", CredentialSecret, idp.ClientSecret(secret), blocked, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a secret, Graph answering a certificate's code", CredentialSecret, idp.ClientSecret(secret), &fakeidp.CertificateNotAuthorized, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a certificate, Graph answering a secret's code", CredentialCertificate, certificateAuth(t, good), &fakeidp.InvalidClientSecret, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a secret, both blocked by policy", CredentialSecret, idp.ClientSecret(secret), blocked, blocked, doctor.Fail, "(AADSTS53003)", "Conditional Access", "", 2},
		{"a good secret, the app's own resource unknown", CredentialSecret, idp.ClientSecret(secret), nil, &fakeidp.ResourceNotFound, doctor.Fail, "(AADSTS500011)", "set the Application ID URI", "", 2},
		{"a secret, Graph unavailable", CredentialSecret, idp.ClientSecret(secret), unavailable, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "lists an unexpired credential", doctor.Skip, 2},
		{"a secret, Graph unavailable, no assignment required", CredentialSecret, idp.ClientSecret(secret), unavailable, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a secret, no answer for Graph", CredentialSecret, idp.ClientSecret(secret), noAnswer, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "lists an unexpired credential", doctor.Skip, 2},
		{"a secret, no answer for Graph, no assignment required", CredentialSecret, idp.ClientSecret(secret), noAnswer, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a certificate, no answer for Graph", CredentialCertificate, certificateAuth(t, good), noAnswer, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "--cert lists this certificate, unexpired", doctor.Skip, 2},
		{"a secret, assignment required for Graph too", CredentialSecret, idp.ClientSecret(secret), notAssigned, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "lists an unexpired credential", doctor.Skip, 2},
		{"a secret, Graph unknown in the tenant", CredentialSecret, idp.ClientSecret(secret), &fakeidp.ResourceNotFound, notAssigned, doctor.Skip, "the credential was not tested (AADSTS501051)", "lists an unexpired credential", doctor.Skip, 2},
		{"a secret, assignment required for Graph only", CredentialSecret, idp.ClientSecret(secret), notAssigned, nil, doctor.Pass, "accepted", "", doctor.Pass, 2},
		{"a good secret, the app's own resource blocked by policy", CredentialSecret, idp.ClientSecret(secret), nil, blocked, doctor.Fail, "(AADSTS53003)", "Conditional Access", "", 2},
		{"a secret the app's own resource refuses", CredentialSecret, idp.ClientSecret(secret), nil, &fakeidp.InvalidClientSecret, doctor.Fail, "rejected the client secret (AADSTS7000215)", "SETTING must hold the secret's value", "", 2},
		{"a good secret, the app's own resource unavailable", CredentialSecret, idp.ClientSecret(secret), nil, unavailable, doctor.Fail, "HTTP 503", "can reach " + Authority, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.Certificates = []*fakeidp.Certificate{good} })
			var form []string
			rebuild(t, e, func(c *Config) {
				c.ClientAuth = tc.credential
				c.HTTPClient = &http.Client{Transport: recordForm{form: &form, base: e.fake.Transport(),
					fake: e.fake, refuse: map[string]*fakeidp.Failure{graph: tc.graph, "api://" + e.client.ID + "/.default": tc.own}}}
			})
			d := diagnosis
			d.CredentialKind, d.CredentialSetting = tc.kind, "SETTING"
			got := diagnose(t, e.p, d)
			if token := got["entra access token"]; token.Status != tc.token {
				t.Errorf("access token %+v, want status %q", token, tc.token)
			}
			r := got["entra app and credential"]
			if r.Status != tc.status || !strings.Contains(r.Message, tc.inMessage) || !strings.Contains(r.Fix, tc.inFix) {
				t.Errorf("%+v\nwant status %s, message with %q, fix with %q", r, tc.status, tc.inMessage, tc.inFix)
			}
			want := []string{"grant_type=client_credentials scope=" + graph, "grant_type=client_credentials scope=api://" + e.client.ID + "/.default"}[:tc.probes]
			if !slices.Equal(form, want) {
				t.Errorf("token requests %q, want %q", form, want)
			}
		})
	}
}

// Whether Entra checks a federated token for Microsoft Graph before anything else was never tried,
// so it is tried for the app's own resource only.
func TestDiagnoseTriesAFederatedTokenForTheAppsOwnResourceOnly(t *testing.T) {
	var form []string
	e := newEnv(t, Config{})
	rebuild(t, e, func(c *Config) {
		c.HTTPClient = &http.Client{Transport: recordForm{base: e.fake.Transport(), form: &form}}
	})
	d := diagnosis
	d.CredentialKind = CredentialFederated
	diagnose(t, e.p, d)
	if want := []string{"grant_type=client_credentials scope=api://" + e.client.ID + "/.default"}; !slices.Equal(form, want) {
		t.Fatalf("token requests %q, want %q", form, want)
	}
}

// recordForm notes the grant type and scope of every form POST, and has fake refuse one for a scope
// in refuse with that failure; an empty failure is a request that gets no answer.
type recordForm struct {
	base   http.RoundTripper
	form   *[]string
	fake   *fakeidp.IdP
	refuse map[string]*fakeidp.Failure
}

func (r recordForm) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		q, err := url.ParseQuery(string(b))
		if err != nil {
			return nil, err
		}
		*r.form = append(*r.form, "grant_type="+q.Get("grant_type")+" scope="+q.Get("scope"))
		if f := r.refuse[q.Get("scope")]; f != nil {
			if *f == (fakeidp.Failure{}) {
				return nil, errors.New("no answer")
			}
			r.fake.Set(fakeidp.FailToken(fakeidp.GrantClientCredentials, f))
			defer r.fake.Set(fakeidp.FailToken(fakeidp.GrantClientCredentials, nil))
		}
	}
	return r.base.RoundTrip(req)
}

// Client credentials are documented only for a tenant GUID or domain, so organizations mode does
// not probe and says how to check by hand.
func TestDiagnoseInOrganizationsModeSkipsTheCredentialProbe(t *testing.T) {
	e := newEnv(t, Config{})
	var form []string
	rebuild(t, e, func(c *Config) {
		c.Tenant, c.AllowedTenants = Organizations, []string{fakeidp.NewGUID()}
		c.HTTPClient = &http.Client{Transport: recordForm{base: e.fake.Transport(), form: &form}}
	})
	got := diagnose(t, e.p, diagnosis)
	if len(form) != 0 {
		t.Errorf("token requests %q, want none", form)
	}
	if c := got["entra app and credential"]; c.Status != doctor.Skip || !strings.Contains(c.Fix, "az ad app credential list --id "+e.client.ID) {
		t.Fatalf("%+v", c)
	}
	if _, ok := got["entra access token"]; ok {
		t.Fatal("no token was requested, so none can be checked")
	}
	if got["entra tenant"].Status != doctor.Pass {
		t.Fatalf("organizations discovery: %+v", got["entra tenant"])
	}
}

// With a federated token in place of a secret, no fix talks about a secret: a failure Entra names
// gets its own fix (an operator hint), and every other one says what the federated identity
// credential must match (Microsoft's error reference lists no code for a credential that does not).
func TestDiagnoseWithAFederatedTokenNeverBlamesASecret(t *testing.T) {
	federated := Diagnosis{TenantSetting: "TENANT_SETTING", ClientIDSetting: "CLIENT_ID_SETTING", CredentialKind: CredentialFederated, CredentialSetting: "TOKEN_SETTING"}
	const mustMatch = "TOKEN_SETTING must match one of the app's federated identity credentials exactly: issuer, subject and audience"
	for _, tc := range []struct {
		name      string
		opts      []fakeidp.Option
		setup     func(*testing.T, *env)
		status    doctor.Status
		inMessage string
		inFix     string
	}{
		{name: "invalid client secret", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.InvalidClientSecret)},
			status: doctor.Fail, inMessage: "AADSTS7000215", inFix: mustMatch},
		{name: "expired client secret", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.ExpiredClientSecret)},
			status: doctor.Fail, inMessage: "AADSTS7000222", inFix: mustMatch},
		{name: "no matching federated credential", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.NoMatchingFederatedCredential)},
			status: doctor.Fail, inMessage: "the client-credentials probe failed", inFix: mustMatch},
		{name: "a failure with an operator hint", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.BlockedByConditionalAccess)},
			status: doctor.Fail, inMessage: "AADSTS53003", inFix: "Conditional Access"},
		{name: "an empty token file", setup: func(t *testing.T, e *env) {
			path := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			rebuild(t, e, func(c *Config) { c.ClientAuth = idp.AssertionFile(path) })
		}, status: doctor.Fail, inMessage: "not sent: idp: the client credential could not be made", inFix: "TOKEN_SETTING must exist, be readable by the proxy and hold the current token"},
		{name: "organizations mode", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.Tenant, c.AllowedTenants = Organizations, []string{fakeidp.NewGUID()} })
		}, status: doctor.Skip, inMessage: "not probed", inFix: "az ad app federated-credential list --id"},
		// Entra usually checks a federated token before assignment (a token that does not match gets
		// AADSTS70025), but not always: at the v0.9 freeze a token from an issuer the app does not
		// trust got AADSTS501051 once in seven. So AADSTS501051 proves nothing about the token.
		{name: "assignment required", setup: withClient(func(c *fakeidp.Client) { c.AssignmentRequired = true }),
			status: doctor.Skip, inMessage: "the credential was not tested (AADSTS501051)", inFix: "az ad app federated-credential list --id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{}, tc.opts...)
			if tc.setup != nil {
				tc.setup(t, e)
			}
			r := diagnose(t, e.p, federated)["entra app and credential"]
			if r.Status != tc.status || !strings.Contains(r.Message, tc.inMessage) || !strings.Contains(r.Fix, tc.inFix) || strings.Contains(r.Fix, "secret") {
				t.Fatalf("%+v\nwant status %s, message with %q, fix with %q and no secret", r, tc.status, tc.inMessage, tc.inFix)
			}
		})
	}
}

// With a certificate in place of a secret, no fix talks about a secret, and every failure that
// means "Entra has no certificate for this key" says how to upload it (ADR-0012 §5).
func TestDiagnoseWithACertificateSaysHowToUploadIt(t *testing.T) {
	cert := Diagnosis{TenantSetting: "TENANT_SETTING", ClientIDSetting: "CLIENT_ID_SETTING", CredentialKind: CredentialCertificate, CredentialSetting: "CERT_SETTING"}
	const upload = "upload the certificate in the file named by CERT_SETTING to the app: openssl x509 -in <that file> -out byward-cert.crt, then az ad app credential reset --id "
	for _, tc := range []struct {
		name      string
		opts      []fakeidp.Option
		setup     func(*testing.T, *env)
		status    doctor.Status
		inMessage string
		inFix     string
	}{
		{name: "a key the app has no certificate for", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.ClientAuth = certificateAuth(t, fakeidp.NewCertificate(t)) })
		}, status: doctor.Fail, inMessage: "Entra does not accept the certificate (AADSTS700027)", inFix: upload},
		{name: "thumbprint not authorized", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.CertificateNotAuthorized)},
			status: doctor.Fail, inMessage: "Entra does not accept the certificate (AADSTS50012)", inFix: upload},
		{name: "subject name not authorized", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.SubjectNameNotAuthorized)},
			status: doctor.Fail, inMessage: "Entra does not accept the certificate (AADSTS700030)", inFix: upload},
		{name: "no thumbprint", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.MissingThumbprint)},
			status: doctor.Fail, inMessage: "without a certificate thumbprint (AADSTS5002723)", inFix: "a byward bug"},
		{name: "an invalid client secret", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.InvalidClientSecret)},
			status: doctor.Fail, inMessage: "AADSTS7000215", inFix: upload},
		{name: "an expired client secret", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.ExpiredClientSecret)},
			status: doctor.Fail, inMessage: "AADSTS7000222", inFix: upload},
		{name: "a failure with an operator hint", opts: []fakeidp.Option{fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.BlockedByConditionalAccess)},
			status: doctor.Fail, inMessage: "AADSTS53003", inFix: "Conditional Access"},
		{name: "organizations mode", setup: func(t *testing.T, e *env) {
			rebuild(t, e, func(c *Config) { c.Tenant, c.AllowedTenants = Organizations, []string{fakeidp.NewGUID()} })
		}, status: doctor.Skip, inMessage: "not probed", inFix: "--cert lists this certificate, unexpired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{}, tc.opts...)
			if tc.setup != nil {
				tc.setup(t, e)
			}
			r := diagnose(t, e.p, cert)["entra app and credential"]
			if r.Status != tc.status || !strings.Contains(r.Message, tc.inMessage) || !strings.Contains(r.Fix, tc.inFix) || strings.Contains(r.Fix, "secret") {
				t.Fatalf("%+v\nwant status %s, message with %q, fix with %q and no secret", r, tc.status, tc.inMessage, tc.inFix)
			}
		})
	}
}
