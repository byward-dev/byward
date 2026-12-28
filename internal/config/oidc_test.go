package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// oidcBase is a complete configuration for a Keycloak IdP.
var oidcBase = []string{
	"BYWARD_PUBLIC_URL=https://mcp.example.com/mcp",
	"BYWARD_UPSTREAM_URL=http://upstream:9000/mcp",
	"BYWARD_IDP=keycloak",
	"BYWARD_OIDC_ISSUER=https://sso.example.com/realms/acme",
	"BYWARD_OIDC_CLIENT_ID=byward",
	"BYWARD_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc",
}

func oidcFiles(p string) ([]byte, error) {
	switch p {
	case "/run/secrets/oidc":
		return []byte("s3cret-oidc\n"), nil
	case "/run/secrets/key.pem":
		return []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"), nil
	}
	return os.ReadFile(p) //nolint:gosec // G304: only the test's own paths
}

func loadOIDC(t *testing.T, change func([]string) []string) (*Config, error) {
	t.Helper()
	env := slices.Clone(oidcBase)
	if change != nil {
		env = change(env)
	}
	c, _, err := Load(nil, env, oidcFiles)
	return c, err
}

// without drops the settings named by prefix from env.
func without(prefixes ...string) func([]string) []string {
	return func(env []string) []string {
		return slices.DeleteFunc(env, func(kv string) bool {
			for _, p := range prefixes {
				if strings.HasPrefix(kv, p+"=") {
					return true
				}
			}
			return false
		})
	}
}

// withAKey swaps the client secret for a key file, adding kv.
func withAKey(kv ...string) func([]string) []string {
	return func(env []string) []string {
		return with(append([]string{"BYWARD_OIDC_CLIENT_KEY_FILE=/run/secrets/key.pem"}, kv...)...)(without("BYWARD_OIDC_CLIENT_SECRET_FILE")(env))
	}
}

func with(kv ...string) func([]string) []string {
	return func(env []string) []string { return append(env, kv...) }
}

func TestAnOIDCIdPIsReadFromItsSettings(t *testing.T) {
	c, err := loadOIDC(t, with("BYWARD_OIDC_SCOPES=groups, roles", "BYWARD_OIDC_NAME=Acme SSO"))
	if err != nil {
		t.Fatal(err)
	}
	if c.IdP != "keycloak" || c.OIDCIssuer != "https://sso.example.com/realms/acme" || c.OIDCClientID != "byward" || c.OIDCClientSecret != "s3cret-oidc" ||
		!slices.Equal(c.OIDCScopes, []string{"groups", "roles"}) || c.OIDCSubjectClaim != "sub" || c.OIDCName != "Acme SSO" || c.EntraClientID != "" {
		t.Fatalf("config %+v", c)
	}
}

// googleEnv is oidcBase at the google preset, which takes no issuer.
func googleEnv() []string {
	return with("BYWARD_IDP=google")(without("BYWARD_IDP", "BYWARD_OIDC_ISSUER")(slices.Clone(oidcBase)))
}

// Google needs no issuer: the preset knows it. Every other IdP needs one.
func TestGoogleDefaultsItsIssuer(t *testing.T) {
	c, _, err := Load(nil, googleEnv(), oidcFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDCIssuer != "https://accounts.google.com" {
		t.Fatalf("google without an issuer: %v", c)
	}
}

func TestAnOIDCIdPWithMissingOrConflictingSettingsRefusesToStart(t *testing.T) {
	for name, tc := range map[string]struct {
		change func([]string) []string
		want   string
	}{
		"an unknown IdP":                  {with("BYWARD_IDP=github"), "BYWARD_IDP: want entra, oidc, google, okta, auth0 or keycloak; got a value (6 characters, not shown): it is not one of them"},
		"no issuer":                       {without("BYWARD_OIDC_ISSUER"), "BYWARD_OIDC_ISSUER is required with BYWARD_IDP=keycloak"},
		"no client ID":                    {without("BYWARD_OIDC_CLIENT_ID"), "BYWARD_OIDC_CLIENT_ID is required with BYWARD_IDP=keycloak"},
		"a public client":                 {without("BYWARD_OIDC_CLIENT_SECRET_FILE"), "BYWARD_OIDC_CLIENT_SECRET_FILE or BYWARD_OIDC_CLIENT_KEY_FILE is required"},
		"a secret and a key":              {with("BYWARD_OIDC_CLIENT_KEY_FILE=/run/secrets/key.pem"), "BYWARD_OIDC_CLIENT_SECRET_FILE and BYWARD_OIDC_CLIENT_KEY_FILE are both set; give one of them"},
		"a key ID with no key":            {with("BYWARD_OIDC_CLIENT_KEY_ID=k1"), "BYWARD_OIDC_CLIENT_KEY_ID is set without BYWARD_OIDC_CLIENT_KEY_FILE"},
		"a key algorithm with no key":     {with("BYWARD_OIDC_CLIENT_KEY_ALG=RS256"), "BYWARD_OIDC_CLIENT_KEY_ALG is set without BYWARD_OIDC_CLIENT_KEY_FILE"},
		"an unknown key algorithm":        {withAKey("BYWARD_OIDC_CLIENT_KEY_ALG=RS384"), "BYWARD_OIDC_CLIENT_KEY_ALG: want PS256 or RS256 (an RSA key) or ES256 (an EC P-256 key); got a value (5 characters, not shown): it is not one of them"},
		"a key algorithm in lower case":   {withAKey("BYWARD_OIDC_CLIENT_KEY_ALG=rs256"), "BYWARD_OIDC_CLIENT_KEY_ALG: want PS256 or RS256 (an RSA key) or ES256 (an EC P-256 key); got a value (5 characters, not shown): it is not one of them"},
		"a scope with a quote":            {with(`BYWARD_OIDC_SCOPES=a"b`), `BYWARD_OIDC_SCOPES: want a scope such as openid or email; got entry 1 of 1 (3 characters, not shown): it has a character a scope token cannot hold: white space, a double quote, a backslash or one that is not printable ASCII`},
		"a scope with a backslash":        {with(`BYWARD_OIDC_SCOPES=a\b`), `BYWARD_OIDC_SCOPES: want a scope such as openid or email; got entry 1 of 1 (3 characters, not shown): it has a character a scope token cannot hold: white space, a double quote, a backslash or one that is not printable ASCII`},
		"a scope with a space":            {with("BYWARD_OIDC_SCOPES=a b"), `BYWARD_OIDC_SCOPES: want a scope such as openid or email; got entry 1 of 1 (3 characters, not shown): it has a character a scope token cannot hold: white space, a double quote, a backslash or one that is not printable ASCII`},
		"a scope with a tab":              {with("BYWARD_OIDC_SCOPES=openid,open\tid"), `BYWARD_OIDC_SCOPES: want a scope such as openid or email; got entry 2 of 2 (7 characters, not shown): it has a character a scope token cannot hold: white space, a double quote, a backslash or one that is not printable ASCII`},
		"a blank subject claim":           {with("BYWARD_OIDC_SUBJECT_CLAIM= "), "BYWARD_OIDC_SUBJECT_CLAIM: want a claim name such as sub; got a value (1 character, not shown): it is blank or has white space at an end"},
		"a padded roles claim":            {with("BYWARD_OIDC_ROLES_CLAIM= roles"), "BYWARD_OIDC_ROLES_CLAIM: want a claim name such as https://example.com/roles; got a value (6 characters, not shown): it is blank or has white space at an end"},
		"sub as the groups claim":         {with("BYWARD_OIDC_GROUPS_CLAIM=sub"), "BYWARD_OIDC_GROUPS_CLAIM: want a claim name such as https://example.com/groups; got sub: it is a claim of the sign-in itself, not roles or groups; name the claim the IdP sends them in"},
		"a roles claim padded at the end": {with("BYWARD_OIDC_ROLES_CLAIM=roles\t"), "BYWARD_OIDC_ROLES_CLAIM: want a claim name such as https://example.com/roles; got a value (6 characters, not shown): it is blank or has white space at an end"},
		"a blank groups claim":            {with("BYWARD_OIDC_GROUPS_CLAIM= "), "BYWARD_OIDC_GROUPS_CLAIM: want a claim name such as https://example.com/groups; got a value (1 character, not shown): it is blank or has white space at an end"},
		"a name too long":                 {with("BYWARD_OIDC_NAME=" + strings.Repeat("n", 81)), "BYWARD_OIDC_NAME: want text of at most 80 characters, without control or formatting characters; got a value (81 characters, not shown): it is too long"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadOIDC(t, tc.change)
			if !isConfigError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a configuration error containing %q", err, tc.want)
			}
		})
	}
}

// Entra and OIDC settings never mix: either way round, startup names the stray settings and
// BYWARD_IDP, so the operator sees both sides of the conflict.
func TestMixingEntraAndOIDCSettingsNamesBothSides(t *testing.T) {
	_, err := loadOIDC(t, with("BYWARD_ENTRA_TENANT=00000000-0000-0000-0000-0000000000a1", "BYWARD_ENTRA_CLIENT_SECRET_FILE=/run/secrets/oidc",
		"BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT=2027-11-06"))
	// A secret read from a file is named as the operator set it, with _FILE.
	if !isConfigError(err) || !strings.Contains(err.Error(), "BYWARD_ENTRA_TENANT, BYWARD_ENTRA_CLIENT_SECRET_FILE, BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT cannot be used with BYWARD_IDP=keycloak") ||
		!strings.Contains(err.Error(), "the entra IdP") {
		t.Fatalf("Entra settings with keycloak: %v", err)
	}
	_, err = load(t, nil, "BYWARD_OIDC_ISSUER=https://sso.example.com/realms/acme", "BYWARD_OIDC_SUBJECT_CLAIM=email")
	if !isConfigError(err) || !strings.Contains(err.Error(), "BYWARD_OIDC_ISSUER, BYWARD_OIDC_SUBJECT_CLAIM cannot be used with BYWARD_IDP=entra") ||
		!strings.Contains(err.Error(), "the oidc IdP") {
		t.Fatalf("OIDC settings with entra: %v", err)
	}
}

// The roles and groups claims are roles and groups for every OIDC IdP unless the operator names
// others (#286).
func TestTheRolesAndGroupsClaimsDefaultToRolesAndGroupsForEveryOIDCIdP(t *testing.T) {
	for _, idp := range append([]string{"oidc"}, OIDCPresets...) {
		t.Run(idp, func(t *testing.T) {
			c, err := loadOIDC(t, func(env []string) []string { return with("BYWARD_IDP=" + idp)(without("BYWARD_IDP")(env)) })
			if err != nil {
				t.Fatal(err)
			}
			if c.OIDCRolesClaim != "roles" || c.OIDCGroupsClaim != "groups" {
				t.Fatalf("roles claim %q, groups claim %q; want roles and groups", c.OIDCRolesClaim, c.OIDCGroupsClaim)
			}
		})
	}
}

// Named claims are read as the operator gives them, a namespaced URL included.
func TestTheRolesAndGroupsClaimSettingsAreReadAsNamed(t *testing.T) {
	c, err := loadOIDC(t, with("BYWARD_OIDC_ROLES_CLAIM=https://byward.dev/roles", "BYWARD_OIDC_GROUPS_CLAIM=https://byward.dev/groups"))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDCRolesClaim != "https://byward.dev/roles" || c.OIDCGroupsClaim != "https://byward.dev/groups" {
		t.Fatalf("roles claim %q, groups claim %q; want the named claims", c.OIDCRolesClaim, c.OIDCGroupsClaim)
	}
}

// A claim about the sign-in itself is never one about the user, for any claim setting. As roles or
// groups, aud and azp hold the proxy's client ID, so a gate on either would admit every user of the
// IdP. As the subject, nonce, jti or at_hash would give a user a new identity at each sign-in, exp,
// iat, nbf, auth_time or amr would let nobody sign in, and iss, aud or azp would make every user of
// the IdP one user (#1106); sub is the subject claim's default. The list is the test's own, not
// the code's.
func TestAClaimOfTheSignInItselfIsRefusedByEveryClaimSetting(t *testing.T) {
	signIn := []string{"iss", "sub", "aud", "azp", "exp", "iat", "nbf", "jti", "nonce", "auth_time", "acr", "amr", "sid", "at_hash", "c_hash"}
	gate := "it is a claim of the sign-in itself, not roles or groups; name the claim the IdP sends them in"
	for _, setting := range []struct{ name, example, allowed, why string }{
		{"BYWARD_OIDC_SUBJECT_CLAIM", "sub", "sub", "it is a claim of the sign-in itself, not the user's own; name the claim the IdP identifies each user by, such as sub or oid"},
		{"BYWARD_OIDC_ROLES_CLAIM", "https://example.com/roles", "", gate},
		{"BYWARD_OIDC_GROUPS_CLAIM", "https://example.com/groups", "", gate},
	} {
		for _, claim := range signIn {
			t.Run(setting.name+"="+claim, func(t *testing.T) {
				c, err := loadOIDC(t, with(setting.name+"="+claim))
				if claim == setting.allowed {
					if err != nil {
						t.Fatalf("err = %v, want %s accepted", err, claim)
					}
					if c.OIDCSubjectClaim != claim {
						t.Fatalf("subject claim %q, want %s", c.OIDCSubjectClaim, claim)
					}
					return
				}
				if want := setting.name + ": want a claim name such as " + setting.example + "; got " + claim + ": " + setting.why; !isConfigError(err) || !strings.Contains(err.Error(), want) {
					t.Fatalf("err = %v, want a configuration error containing %q", err, want)
				}
			})
		}
	}
}

// A claim of the user is read as the subject as the operator names it: an IdP's own ID claim, an
// address (which only warns, being one users can change) or a namespaced URL.
func TestTheSubjectClaimSettingIsReadAsNamed(t *testing.T) {
	for _, claim := range []string{"sub", "oid", "email", "https://byward.dev/user_id"} {
		t.Run(claim, func(t *testing.T) {
			c, err := loadOIDC(t, with("BYWARD_OIDC_SUBJECT_CLAIM="+claim))
			if err != nil {
				t.Fatalf("err = %v, want %s accepted", err, claim)
			}
			if c.OIDCSubjectClaim != claim {
				t.Fatalf("subject claim %q, want %s", c.OIDCSubjectClaim, claim)
			}
		})
	}
}

// A claim whose value many users share is refused as the subject: with hd (a Google Workspace domain),
// tid (an Entra tenant), org_id or org_name (an Auth0 Organization) or organization (a Keycloak one),
// every user of that domain, tenant or organization would be one user (#1256). As the roles or groups
// claim it merges nobody, so those settings accept it. The list is the test's own, not the code's.
func TestAClaimSharedByManyUsersIsRefusedOnlyAsTheSubjectClaim(t *testing.T) {
	for _, claim := range []string{"hd", "tid", "org_id", "org_name", "organization"} {
		t.Run("subject="+claim, func(t *testing.T) {
			_, err := loadOIDC(t, with("BYWARD_OIDC_SUBJECT_CLAIM="+claim))
			want := "BYWARD_OIDC_SUBJECT_CLAIM: want a claim name such as sub; got " + claim + ": it is a claim more than one user shares, not the user's own; name the claim the IdP identifies each user by, such as sub or oid"
			if !isConfigError(err) || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want a configuration error containing %q", err, want)
			}
		})
		t.Run("roles and groups="+claim, func(t *testing.T) {
			c, err := loadOIDC(t, with("BYWARD_OIDC_ROLES_CLAIM="+claim, "BYWARD_OIDC_GROUPS_CLAIM="+claim))
			if err != nil {
				t.Fatalf("err = %v, want %s accepted", err, claim)
			}
			if c.OIDCRolesClaim != claim || c.OIDCGroupsClaim != claim {
				t.Fatalf("roles claim %q, groups claim %q; want %s for both", c.OIDCRolesClaim, c.OIDCGroupsClaim, claim)
			}
		})
	}
}

// Entra's roles and groups claims are fixed, so naming others with Entra refuses to start, even
// when the name is the default (#286).
func TestTheRolesAndGroupsClaimSettingsAreRefusedWithEntra(t *testing.T) {
	_, err := load(t, nil, "BYWARD_OIDC_ROLES_CLAIM=roles", "BYWARD_OIDC_GROUPS_CLAIM=https://byward.dev/groups")
	if !isConfigError(err) || !strings.Contains(err.Error(), "BYWARD_OIDC_ROLES_CLAIM, BYWARD_OIDC_GROUPS_CLAIM cannot be used with BYWARD_IDP=entra") {
		t.Fatalf("the claim settings with entra: %v", err)
	}
}

// The default stays Entra, so existing deployments and the five-key quickstart are unchanged.
func TestEntraIsTheDefaultIdP(t *testing.T) {
	c, err := load(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.IdP != "entra" || c.OIDCIssuer != "" {
		t.Fatalf("default IdP: %+v", c)
	}
}

// A PEM key instead of a secret is read from its file, with its key ID.
func TestAnOIDCClientKeyIsReadFromItsFile(t *testing.T) {
	c, err := loadOIDC(t, withAKey("BYWARD_OIDC_CLIENT_KEY_ID=k1"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.OIDCClientKey, "BEGIN PRIVATE KEY") || c.OIDCClientKeyID != "k1" || c.OIDCClientSecret != "" {
		t.Fatalf("config %+v", c)
	}
}

// Each accepted client key algorithm is read as given; unset is none, the key type's default
// (#306).
func TestAnOIDCClientKeyAlgorithmIsRead(t *testing.T) {
	for _, alg := range []string{"", "PS256", "RS256", "ES256"} {
		t.Run("alg "+alg, func(t *testing.T) {
			var algEnv []string
			if alg != "" {
				algEnv = []string{"BYWARD_OIDC_CLIENT_KEY_ALG=" + alg}
			}
			c, err := loadOIDC(t, withAKey(algEnv...))
			if err != nil {
				t.Fatal(err)
			}
			if c.OIDCClientKeyAlg != alg {
				t.Fatalf("key algorithm %q, want %q", c.OIDCClientKeyAlg, alg)
			}
		})
	}
}

// --dev accepts an http IdP issuer on a loopback host, relaxing the oidc adapter (OIDCLoopbackHTTP)
// only together with a relaxation, so it is logged at startup (security invariant 12, #355); an
// https issuer, and http on loopback without --dev, relax and record nothing. (An http issuer
// elsewhere is refused at load: TestAnHTTPIssuerOffLoopbackIsRefusedAtLoad; so is one of another
// scheme, or one that does not parse: TestARefusedURLIsNeverShownButSaysWhy.)
func TestDevRecordsAnHTTPIdPIssuerOnLoopbackAsARelaxation(t *testing.T) {
	for _, tc := range []struct {
		name, issuer string
		dev, want    bool
	}{
		{"localhost over http", "http://localhost:8180/realms/byward", true, true},
		{"127.0.0.1 over http", "http://127.0.0.1:8180/realms/byward", true, true},
		{"127.0.0.1 over http, its scheme in capitals", "HTTP://127.0.0.1:8180/realms/byward", true, true}, // a URL's scheme is case-insensitive
		{"[::1] over http", "http://[::1]:8180/realms/byward", true, true},
		{"127.0.0.2 over http", "http://127.0.0.2:8180/realms/byward", true, true},        // any loopback address, as the adapter has it
		{"LOCALHOST over http (#482)", "http://LOCALHOST:8180/realms/byward", true, true}, // a host name in any case
		{"https", "https://sso.example.com/realms/acme", true, false},
		{"https on localhost", "https://localhost:8443/realms/byward", true, false},
		{"http on localhost without --dev", "http://localhost:8180/realms/byward", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kv := []string{"BYWARD_OIDC_ISSUER=" + tc.issuer}
			if tc.dev {
				kv = append(kv, "BYWARD_DEV=true")
			}
			c, err := loadOIDC(t, func(env []string) []string { return with(kv...)(without("BYWARD_OIDC_ISSUER")(env)) })
			if err != nil {
				t.Fatal(err)
			}
			want := "http IdP issuer on loopback (" + tc.issuer + "): discovery over http, and the IdP's sign-in page, token endpoint and signing keys over http too where it lists them on loopback"
			if got := slices.Contains(c.Relaxations, want); got != tc.want || c.OIDCLoopbackHTTP != tc.want {
				t.Fatalf("relaxations %q, adapter relaxed %v; want listed and relaxed = %v (%q)", c.Relaxations, c.OIDCLoopbackHTTP, tc.want, want)
			}
		})
	}
}

// An http issuer on a host that is not loopback is refused at load, with --dev or without, as the oidc
// adapter would refuse it at startup: by its scheme alone, the URL not shown.
func TestAnHTTPIssuerOffLoopbackIsRefusedAtLoad(t *testing.T) {
	const refusal = "BYWARD_OIDC_ISSUER: want the issuer URL, exactly as the IdP's discovery document states it, such as https://idp.example.com/realms/mcp; got http on a host that is not loopback: give https; an issuer is http only on a loopback host, with --dev"
	for _, tc := range []struct{ name, issuer string }{
		{"a private address", "http://10.0.0.5:8180/realms/byward"},
		{"a host ending in localhost", "http://evil-localhost:8180/realms/byward"},
		{"a subdomain named localhost", "http://localhost.idp.example/realms/byward"},
		{"another host", "http://sso.example.com/realms/acme"},
		{"localhost with a trailing dot", "http://localhost.:8180/realms/byward"}, // loopback only as written (#579)
		{"127.1, not in dotted decimal", "http://127.1:8180/realms/byward"},
		{"full-width localhost", "http://ｌｏｃａｌｈｏｓｔ:8180/realms/byward"}, // localhost only in ASCII, as Parse writes it
	} {
		for _, dev := range []string{"BYWARD_DEV=true", "BYWARD_DEV=false"} {
			t.Run(tc.name+", "+dev, func(t *testing.T) {
				_, err := loadOIDC(t, func(env []string) []string {
					return with("BYWARD_OIDC_ISSUER="+tc.issuer, dev)(without("BYWARD_OIDC_ISSUER")(env))
				})
				if !isConfigError(err) || err.Error() != refusal {
					t.Fatalf("err = %v\nwant %s", err, refusal)
				}
			})
		}
	}
}

// --dev accepts inline secrets and records them as a relaxation naming every setting (security
// invariant 12, #355's audit); without --dev it refuses to start.
func TestDevRecordsAnInlineSecretAsARelaxation(t *testing.T) {
	// The PEM key is file-only (ADR-0036 §2); the upstream credential may come from the environment.
	inline := func(env []string) []string {
		return with("BYWARD_OIDC_CLIENT_KEY=-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", "BYWARD_UPSTREAM_CREDENTIAL=k3y", "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key")(without("BYWARD_OIDC_CLIENT_SECRET_FILE")(env))
	}
	c, err := loadOIDC(t, func(env []string) []string { return with("BYWARD_DEV=true")(inline(env)) })
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.Relaxations, "inline secrets accepted: BYWARD_OIDC_CLIENT_KEY") || slices.ContainsFunc(c.Relaxations, func(r string) bool { return strings.Contains(r, "UPSTREAM_CREDENTIAL") }) {
		t.Fatalf("with --dev: relaxations %v; want only the file-only secret recorded as a development relaxation", c.Relaxations)
	}
	want := []EnvSecret{ // in registry order, so both are unset once loaded and the key's file form is hinted
		{Variable: "BYWARD_UPSTREAM_CREDENTIAL", From: "BYWARD_UPSTREAM_CREDENTIAL", FileForm: "BYWARD_UPSTREAM_CREDENTIAL_FILE"},
		{Variable: "BYWARD_OIDC_CLIENT_KEY", From: "BYWARD_OIDC_CLIENT_KEY", FileForm: "BYWARD_OIDC_CLIENT_KEY_FILE"},
	}
	if got := c.SecretsFromEnvironment(); !slices.Equal(got, want) {
		t.Errorf("SecretsFromEnvironment = %+v, want %+v", got, want)
	}
	if _, err := loadOIDC(t, inline); !isConfigError(err) || !strings.HasSuffix(err.Error(), "BYWARD_OIDC_CLIENT_KEY: secrets must come from a file (BYWARD_OIDC_CLIENT_KEY_FILE)") {
		t.Fatalf("without --dev: %v, want the file-only secret alone refused", err)
	}
}

// An issuer that loads is kept byte for byte, as the IdP's discovery document states it: never as
// url.Parse would write it again.
func TestAnIssuerIsKeptExactlyAsGiven(t *testing.T) {
	for _, issuer := range []string{"HTTPS://sso.example.com/realms/Acme", "https://sso.example.com/realms/a%20b", "https://sso.example.com:443/realms/acme/"} {
		c, err := loadOIDC(t, with("BYWARD_OIDC_ISSUER="+issuer))
		if err != nil {
			t.Fatalf("%s: %v", issuer, err)
		}
		if c.OIDCIssuer != issuer {
			t.Errorf("%s: kept as %q, want it exactly as given", issuer, c.OIDCIssuer)
		}
	}
}

// ID-JAG redemption is off unless asked for, and an OIDC IdP whose user key is sub, by default or as
// named, may turn it on (ADR-0034 §2, §8).
func TestAnOIDCIdPWhoseUserKeyIsSubMayRedeemIDJAGs(t *testing.T) {
	for name, tc := range map[string]struct {
		change func([]string) []string
		want   bool
	}{
		"off by default":           {change: nil},
		"on":                       {change: with("BYWARD_ID_JAG=true"), want: true},
		"on, sub named as the key": {change: with("BYWARD_ID_JAG=true", "BYWARD_OIDC_SUBJECT_CLAIM=sub"), want: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := loadOIDC(t, tc.change)
			if err != nil {
				t.Fatal(err)
			}
			if c.IDJAG != tc.want {
				t.Fatalf("IDJAG = %t, want %t", c.IDJAG, tc.want)
			}
		})
	}
}
