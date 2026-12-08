package config

import (
	"slices"
	"strings"
	"testing"
)

// ADR-0017: On-Behalf-Of is off by default, and its scopes are full URIs of one downstream API.
func TestOnBehalfOfSettings(t *testing.T) {
	c, err := load(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources[0].Upstream.OBOScopes) != 0 || c.Resources[0].Upstream.OBOHeader != "X-Byward-Downstream-Token" {
		t.Fatalf("defaults: scopes %q, header %q, want off and X-Byward-Downstream-Token", c.Resources[0].Upstream.OBOScopes, c.Resources[0].Upstream.OBOHeader)
	}
	for name, scopes := range map[string][]string{
		"Microsoft Graph":         {"https://graph.microsoft.com/User.Read", "https://graph.microsoft.com/Mail.Read"},
		"an API of one's own":     {"api://00000000-0000-0000-0000-0000000000aa/Files.Read"},
		"the resource's .default": {"https://graph.microsoft.com/.default"},
		// #196: Entra's first-party APIs are addressed by app ID, e.g. AKS's server app.
		"an app ID's .default":   {"6dae42f8-4368-4678-94ff-3960e28e3630/.default"},
		"an app ID's two scopes": {"2a72489c-aab2-4b65-b93a-a91edccf33b8/a", "2a72489c-aab2-4b65-b93a-a91edccf33b8/b"},
		"an app ID's scope":      {"2a72489c-aab2-4b65-b93a-a91edccf33b8/user_impersonation"},
	} {
		t.Run(name, func(t *testing.T) {
			const header = "X-Downstream" // set in lower case, canonicalised
			c, err := load(t, nil, "BYWARD_OBO_SCOPES="+strings.Join(scopes, " "), "BYWARD_OBO_HEADER=x-downstream")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Resources[0].Upstream.OBOScopes, scopes) || c.Resources[0].Upstream.OBOHeader != header {
				t.Fatalf("got scopes %q header %q, want %q %q", c.Resources[0].Upstream.OBOScopes, c.Resources[0].Upstream.OBOHeader, scopes, header)
			}
		})
	}
}

// #827: the downstream token goes in BYWARD_OBO_HEADER as Bearer <token> by default, or alone with
// bare, for an upstream that adds Bearer itself, with Entra's On-Behalf-Of or an oidc IdP's token
// exchange. Like BYWARD_OBO_HEADER, the form is read with On-Behalf-Of off too: a valid one loads, any
// other is refused, by variable and by flag.
func TestTheDownstreamTokensFormIsBearerOrBare(t *testing.T) {
	const obo, audience, scope = "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_OBO_AUDIENCE=argocd", "BYWARD_OBO_SCOPES=argocd"
	// loadWith loads env beside an Entra base, or with oidc beside a Keycloak one (no flags).
	loadWith := func(t *testing.T, oidc bool, args, env []string) (*Config, error) {
		t.Helper()
		if oidc {
			return loadOIDC(t, with(env...))
		}
		return load(t, args, env...)
	}
	for _, c := range []struct {
		name string
		oidc bool
		args []string
		env  []string
		want string
	}{
		{"by default", false, nil, []string{obo}, "bearer"},
		{"bearer", false, nil, []string{obo, "BYWARD_OBO_HEADER_VALUE=bearer"}, "bearer"},
		{"bare", false, nil, []string{obo, "BYWARD_OBO_HEADER_VALUE=bare"}, "bare"},
		{"bare by flag", false, []string{"--obo-header-value=bare"}, []string{obo}, "bare"},
		{"bare with On-Behalf-Of off", false, nil, []string{"BYWARD_OBO_HEADER_VALUE=bare"}, "bare"},
		{"by default with a token exchange", true, nil, []string{audience, scope}, "bearer"},
		{"bare with a token exchange", true, nil, []string{audience, scope, "BYWARD_OBO_HEADER_VALUE=bare"}, "bare"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := loadWith(t, c.oidc, c.args, c.env)
			if err != nil {
				t.Fatal(err)
			}
			if got.Resources[0].Upstream.OBOHeaderValue != c.want {
				t.Fatalf("OBOHeaderValue %q, want %q", got.Resources[0].Upstream.OBOHeaderValue, c.want)
			}
		})
	}
	for _, c := range []struct {
		name string
		oidc bool
		args []string
		env  []string
		want string
	}{
		{"another word", false, nil, []string{obo, "BYWARD_OBO_HEADER_VALUE=raw"},
			"BYWARD_OBO_HEADER_VALUE: want bearer or bare; got a value (3 characters, not shown): it is not one of them"},
		{"in capitals", false, nil, []string{obo, "BYWARD_OBO_HEADER_VALUE=Bare"},
			"BYWARD_OBO_HEADER_VALUE: want bearer or bare; got a value (4 characters, not shown): it is not one of them"},
		{"the prefix itself", false, []string{"--obo-header-value=Bearer"}, []string{obo},
			"--obo-header-value: want bearer or bare; got a value (6 characters, not shown): it is not one of them"},
		{"with On-Behalf-Of off", false, nil, []string{"BYWARD_OBO_HEADER_VALUE=raw"},
			"BYWARD_OBO_HEADER_VALUE: want bearer or bare; got a value (3 characters, not shown): it is not one of them"},
		{"with a token exchange", true, nil, []string{audience, scope, "BYWARD_OBO_HEADER_VALUE=raw"},
			"BYWARD_OBO_HEADER_VALUE: want bearer or bare; got a value (3 characters, not shown): it is not one of them"},
	} {
		t.Run("refused: "+c.name, func(t *testing.T) {
			if _, err := loadWith(t, c.oidc, c.args, c.env); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// #195: most Entra-protected MCP servers read the user's token from Authorization, so the
// downstream token may go there once the assertion and the upstream credential use other headers.
func TestOnBehalfOfMayUseAuthorizationOnceTheAssertionHasMoved(t *testing.T) {
	c, err := load(t, nil, "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_ASSERTION_HEADER=X-Byward-Assertion", "BYWARD_OBO_HEADER=authorization")
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.OBOHeader != "Authorization" || c.Resources[0].Upstream.AssertionHeader != "X-Byward-Assertion" {
		t.Fatalf("OBO header %q, assertion header %q, want Authorization and X-Byward-Assertion", c.Resources[0].Upstream.OBOHeader, c.Resources[0].Upstream.AssertionHeader)
	}
}

func TestOnBehalfOfSettingsAreRefusedWhenTheyCannotWork(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		want string
	}{
		{"offline_access", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read offline_access"}, "got entry 2 of 2, offline_access: it is a sign-in scope, not a downstream API's"},
		{"openid", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read openid"}, "got entry 2 of 2, openid: it is a sign-in scope, not a downstream API's"},
		{"profile", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read profile"}, "got entry 2 of 2, profile: it is a sign-in scope, not a downstream API's"},
		{"email", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read email"}, "got entry 2 of 2, email: it is a sign-in scope, not a downstream API's"},
		{"a bare scope", []string{"BYWARD_OBO_SCOPES=User.Read"}, "is not a scope URI"},
		{"no scope after the API", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/"}, "is not a scope URI"},
		{"two APIs", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read api://00000000-0000-0000-0000-0000000000aa/Files.Read"}, "got entries 1 and 2 of 2: they are for different APIs"},
		{"two APIs, then the first again", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read api://00000000-0000-0000-0000-0000000000aa/Files.Read https://graph.microsoft.com/Mail.Read"}, "got entries 1 and 2 of 3: they are for different APIs"},
		{"two APIs after a sign-in scope", []string{"BYWARD_OBO_SCOPES=openid https://graph.microsoft.com/User.Read api://00000000-0000-0000-0000-0000000000aa/Files.Read"}, "got entries 2 and 3 of 3: they are for different APIs"},
		{"a sign-in scope in another case, named as read", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read OpenID"}, "got entry 2 of 2, openid: it is a sign-in scope, not a downstream API's"},
		{"the assertion's header", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_ASSERTION_HEADER=X-Byward-Identity", "BYWARD_OBO_HEADER=x-byward-identity"}, "already carries"},
		{"Authorization while the assertion uses it", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_OBO_HEADER=Authorization"}, "already carries the identity assertion"},
		{"not a header name", []string{"BYWARD_OBO_HEADER=a b"}, "want a header name"},
		{"the assertion's header spelled with _", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_ASSERTION_HEADER=X-Byward-Identity", "BYWARD_OBO_HEADER=X_Byward_Identity"}, "already carries"},
		{"a plain identity header", []string{"BYWARD_OBO_HEADER=X-Byward-Subject"}, "plain identity headers"},
		{"plain http", []string{"BYWARD_OBO_SCOPES=http://graph.microsoft.com/User.Read"}, "is not a scope URI"},
		{"a scheme alone", []string{"BYWARD_OBO_SCOPES=api://x"}, "is not a scope URI"},
		{"an app ID and another API", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff-3960e28e3630/.default https://graph.microsoft.com/User.Read"}, "different APIs"},
		// Whether Entra counts api://<app ID> and <app ID> as one resource is unverified, so they do not mix.
		{"an app ID and its api:// form", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff-3960e28e3630/.default api://6dae42f8-4368-4678-94ff-3960e28e3630/x"}, "different APIs"},
		{"an api:// API and another app ID", []string{"BYWARD_OBO_SCOPES=api://2a72489c-aab2-4b65-b93a-a91edccf33b8/x 6dae42f8-4368-4678-94ff-3960e28e3630/.default"}, "different APIs"},
		{"two app IDs", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff-3960e28e3630/.default 2a72489c-aab2-4b65-b93a-a91edccf33b8/.default"}, "different APIs"},
		{"an app ID without a scope", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff-3960e28e3630/"}, "is not a scope URI"},
		{"an app ID with a path", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff-3960e28e3630/a/b"}, "is not a scope URI"},
		{"not an app ID", []string{"BYWARD_OBO_SCOPES=6dae42f8-4368-4678-94ff/.default"}, "is not a scope URI"},
		{"an API without a scope", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com"}, "is not a scope URI"},
		{"a host without a scope", []string{"BYWARD_OBO_SCOPES=https://graph"}, "is not a scope URI"},
		{"a scope without an API", []string{"BYWARD_OBO_SCOPES=https:///User.Read"}, "is not a scope URI"},
		{"an API without a host", []string{"BYWARD_OBO_SCOPES=https:///x/User.Read"}, "is not a scope URI"},
		{"an app ID URI without a host", []string{"BYWARD_OBO_SCOPES=api:///x/Files.Read"}, "is not a scope URI"},
		{"an empty path segment", []string{"BYWARD_OBO_SCOPES=https://graph.microsoft.com//User.Read"}, "is not a scope URI"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := load(t, nil, c.env...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
	t.Run("an IdP other than Entra", func(t *testing.T) {
		_, err := loadOIDC(t, with("BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read"))
		if err == nil || !strings.Contains(err.Error(), "BYWARD_OBO_SCOPES is set without BYWARD_OBO_AUDIENCE") {
			t.Fatalf("err = %v, want scopes without an audience refused with the OIDC IdP", err)
		}
	})
	t.Run("the upstream credential's header", func(t *testing.T) {
		_, err := loadCred(t, nil, "k-123", "BYWARD_UPSTREAM_CREDENTIAL_FILE="+credFile, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key",
			"BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_OBO_HEADER=x-api-key")
		if err == nil || !strings.Contains(err.Error(), "operator's upstream credential") {
			t.Fatalf("err = %v, want the credential's header refused", err)
		}
	})
	t.Run("Authorization while the upstream credential uses it", func(t *testing.T) {
		_, err := loadCred(t, nil, "k-123", "BYWARD_UPSTREAM_CREDENTIAL_FILE="+credFile, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=Authorization",
			"BYWARD_ASSERTION_HEADER=X-Byward-Assertion", "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read", "BYWARD_OBO_HEADER=Authorization")
		if err == nil || !strings.Contains(err.Error(), "operator's upstream credential") {
			t.Fatalf("err = %v, want the credential's header refused", err)
		}
	})
	t.Run("a header for a stdio upstream", func(t *testing.T) {
		_, _, err := Load(nil, stdioBase(`BYWARD_UPSTREAM_COMMAND=["/usr/bin/server"]`, "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read",
			"BYWARD_OBO_HEADER=X-Graph-Token"), baseFiles)
		if err == nil || !strings.Contains(err.Error(), "BYWARD_OBO_HEADER: a stdio upstream gets its downstream token from its token socket") {
			t.Fatalf("err = %v, want the header refused for a stdio upstream", err)
		}
	})
}

// #141: a stdio upstream asks its token socket for the downstream token, so On-Behalf-Of loads
// with one; the header keeps its default, unused.
func TestOnBehalfOfLoadsWithAStdioUpstream(t *testing.T) {
	c, _, err := Load(nil, stdioBase(`BYWARD_UPSTREAM_COMMAND=["/usr/bin/server"]`, "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read"), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources[0].Upstream.OBOScopes) != 1 || c.Resources[0].Upstream.Command == nil {
		t.Fatalf("scopes %q, command %q; want On-Behalf-Of with the stdio upstream", c.Resources[0].Upstream.OBOScopes, c.Resources[0].Upstream.Command)
	}
}

// ADR-0033 §4: an oidc IdP's token exchange is on with an audience; its scopes are plain names. Each
// IdP whose exchange cannot work as configured (without the scope, without an exchange client and a
// sign-in audience, or not verified yet) refuses to start with the fix, and Entra refuses an audience
// and an exchange client. The exchange client takes its secret or its key, never both, and the key's
// ID and algorithm only with the key (#775). Every other IdP loads.
func TestTheTokenExchangeIsReadAndRefusedWhereItCannotWork(t *testing.T) {
	const audience, scope = "BYWARD_OBO_AUDIENCE=downstream-api", "BYWARD_OBO_SCOPES=downstream-api"
	const client, secret, signIn = "BYWARD_OBO_CLIENT_ID=exchange-client", "BYWARD_OBO_CLIENT_SECRET_FILE=/run/secrets/oidc", "BYWARD_OIDC_AUDIENCE=https://byward.example.com/api"
	const key, keyID, keyAlg = "BYWARD_OBO_CLIENT_KEY_FILE=/run/secrets/key.pem", "BYWARD_OBO_CLIENT_KEY_ID=exchange-kid", "BYWARD_OBO_CLIENT_KEY_ALG=RS256"
	idpIs := func(name string) func([]string) []string {
		return func(env []string) []string { return append(without("BYWARD_IDP")(env), "BYWARD_IDP="+name) }
	}
	for _, c := range []struct {
		name   string
		idp    string // "" for entra
		env    []string
		refuse string   // in the error, each part between | ; "" loads
		scopes []string // loaded
	}{
		{name: "keycloak with an audience and its client scope", idp: "keycloak", env: []string{audience, scope}, scopes: []string{"downstream-api"}},
		{name: "keycloak with a separate exchange client", idp: "keycloak", env: []string{audience, scope, client, secret}, scopes: []string{"downstream-api"}},
		{name: "auth0 with its exchange client and sign-in audience", idp: "auth0", env: []string{audience, client, secret, signIn}},
		{name: "auth0 with its exchange client's key, key ID and algorithm", idp: "auth0", env: []string{audience, client, key, keyID, keyAlg, signIn}},
		{name: "keycloak with an exchange client's key alone", idp: "keycloak", env: []string{audience, scope, client, key}, scopes: []string{"downstream-api"}},
		{name: "plain oidc with an audience alone", idp: "oidc", env: []string{audience}},
		{name: "a sign-in audience alone", idp: "auth0", env: []string{signIn}},
		{name: "plain oidc with an audience and two scopes, kept as given", idp: "oidc", env: []string{audience, "BYWARD_OBO_SCOPES=read:Things write"}, scopes: []string{"read:Things", "write"}},
		{name: "an oidc IdP without either", idp: "keycloak"},
		{"keycloak without the client scope", "keycloak", []string{audience}, "BYWARD_OBO_AUDIENCE is set without BYWARD_OBO_SCOPES: Keycloak answers \"Requested audience not available\"", nil},
		{"scopes without an audience", "okta", []string{scope}, "BYWARD_OBO_SCOPES is set without BYWARD_OBO_AUDIENCE", nil},
		{"google", "google", []string{audience, scope}, "BYWARD_OBO_AUDIENCE is set, but Google has no user token exchange", nil},
		{"okta", "okta", []string{audience, client, secret}, "BYWARD_OBO_AUDIENCE is set, but byward's token exchange with Okta is not verified yet: Okta answers it only on an org with its NHI Authentication Tokens SKU (#774)", nil},
		{"auth0 without either", "auth0", []string{audience, scope},
			"BYWARD_OBO_AUDIENCE is set without BYWARD_OBO_CLIENT_ID: Auth0 lets only a Custom API client exchange a token|BYWARD_OBO_AUDIENCE is set without BYWARD_OIDC_AUDIENCE: without it Auth0 gives byward's sign-in an opaque access token", nil},
		{"auth0 without the sign-in audience", "auth0", []string{audience, client, secret}, "BYWARD_OBO_AUDIENCE is set without BYWARD_OIDC_AUDIENCE", nil},
		{"auth0 without the exchange client", "auth0", []string{audience, signIn},
			"BYWARD_OBO_AUDIENCE is set without BYWARD_OBO_CLIENT_ID: Auth0 lets only a Custom API client exchange a token, not byward's sign-in client; set BYWARD_OBO_CLIENT_ID and BYWARD_OBO_CLIENT_SECRET_FILE to the Custom API client", nil},
		{"auth0 with the exchange client's key but not its ID, told to set the ID beside the key", "auth0", []string{audience, key, signIn},
			"BYWARD_OBO_AUDIENCE is set without BYWARD_OBO_CLIENT_ID: Auth0 lets only a Custom API client exchange a token, not byward's sign-in client; set BYWARD_OBO_CLIENT_ID and BYWARD_OBO_CLIENT_KEY_FILE to the Custom API client", nil},
		{"an exchange client without its secret or key", "keycloak", []string{audience, scope, client}, "BYWARD_OBO_CLIENT_ID is set without BYWARD_OBO_CLIENT_SECRET_FILE or BYWARD_OBO_CLIENT_KEY_FILE: the exchange client authenticates with its own secret or key", nil},
		{"an exchange client with both a secret and a key", "keycloak", []string{audience, scope, client, secret, key}, "BYWARD_OBO_CLIENT_SECRET_FILE and BYWARD_OBO_CLIENT_KEY_FILE are both set; give one of them", nil},
		{"an exchange key without its client", "keycloak", []string{audience, scope, key}, "BYWARD_OBO_CLIENT_KEY_FILE is set without BYWARD_OBO_CLIENT_ID", nil},
		{"an exchange key ID without the key", "keycloak", []string{audience, scope, client, secret, keyID}, "BYWARD_OBO_CLIENT_KEY_ID is set without BYWARD_OBO_CLIENT_KEY_FILE", nil},
		{"an exchange key algorithm without the key", "keycloak", []string{audience, scope, client, secret, keyAlg}, "BYWARD_OBO_CLIENT_KEY_ALG is set without BYWARD_OBO_CLIENT_KEY_FILE", nil},
		{"an exchange key algorithm no key signs with", "keycloak", []string{audience, scope, client, key, "BYWARD_OBO_CLIENT_KEY_ALG=HS256"},
			"BYWARD_OBO_CLIENT_KEY_ALG: want PS256 or RS256 (an RSA key) or ES256 (an EC P-256 key)", nil},
		{"an exchange key without an audience", "keycloak", []string{client, key}, "BYWARD_OBO_CLIENT_ID and BYWARD_OBO_CLIENT_KEY_FILE are for the token exchange, which BYWARD_OBO_AUDIENCE turns on", nil},
		{"entra with an exchange client's key", "", []string{client, "BYWARD_OBO_CLIENT_KEY_FILE=/run/secrets/entra", keyID, keyAlg, "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read"},
			"BYWARD_OBO_CLIENT_KEY_FILE is set, but Entra's On-Behalf-Of is made by the sign-in app|BYWARD_OBO_CLIENT_KEY_ID is set, but Entra's|BYWARD_OBO_CLIENT_KEY_ALG is set, but Entra's", nil},
		{"an exchange secret without its client", "keycloak", []string{audience, scope, secret}, "BYWARD_OBO_CLIENT_SECRET_FILE is set without BYWARD_OBO_CLIENT_ID", nil},
		{"an exchange client without an audience", "keycloak", []string{client, secret}, "BYWARD_OBO_CLIENT_ID and BYWARD_OBO_CLIENT_SECRET_FILE are for the token exchange, which BYWARD_OBO_AUDIENCE turns on", nil},
		{"entra with an exchange client", "", []string{client, "BYWARD_OBO_CLIENT_SECRET_FILE=/run/secrets/entra", "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read"},
			"BYWARD_OBO_CLIENT_ID is set, but Entra's On-Behalf-Of is made by the sign-in app|BYWARD_OBO_CLIENT_SECRET_FILE is set, but Entra's On-Behalf-Of is made by the sign-in app", nil},
		{"entra with a sign-in audience", "", []string{signIn}, "BYWARD_OIDC_AUDIENCE cannot be used with BYWARD_IDP=entra", nil},
		{"a sign-in audience with white space", "auth0", []string{"BYWARD_OIDC_AUDIENCE=a b"}, "BYWARD_OIDC_AUDIENCE: want one audience, such as an Auth0 API identifier; got a value", nil},
		{"entra with an audience", "", []string{audience, "BYWARD_OBO_SCOPES=https://graph.microsoft.com/User.Read"}, "BYWARD_OBO_AUDIENCE is set, but Entra addresses the downstream API by its scope URIs", nil},
		{"a sign-in scope", "keycloak", []string{audience, "BYWARD_OBO_SCOPES=downstream-api offline_access"}, "BYWARD_OBO_SCOPES: want space-separated scope names of the downstream API, such as a Keycloak client scope; got entry 2 of 2, offline_access: it is a sign-in scope", nil},
		{"a sign-in scope in another case, named as read", "keycloak", []string{audience, "BYWARD_OBO_SCOPES=downstream-api OpenID"}, "got entry 2 of 2, openid: it is a sign-in scope", nil},
		{"a scope with a quote", "keycloak", []string{audience, `BYWARD_OBO_SCOPES=a"b`}, scopeCharsRefused, nil},
		{"an audience with white space", "keycloak", []string{"BYWARD_OBO_AUDIENCE=a b", scope}, "BYWARD_OBO_AUDIENCE: want one audience, such as a Keycloak client ID; got a value", nil},
		{"an audience with a trailing space", "keycloak", []string{"BYWARD_OBO_AUDIENCE=downstream-api ", scope}, "BYWARD_OBO_AUDIENCE: want one audience", nil},
		{"white space alone as the scopes", "oidc", []string{audience, "BYWARD_OBO_SCOPES=  "}, "BYWARD_OBO_SCOPES: want at least one entry; got a list of none", nil},
		{"a bad audience and a bad scope are both named", "keycloak", []string{"BYWARD_OBO_AUDIENCE=a b", `BYWARD_OBO_SCOPES=a"b`},
			"BYWARD_OBO_AUDIENCE: want one audience|BYWARD_OBO_SCOPES: want space-separated scope names", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var cfg *Config
			var err error
			if c.idp == "" {
				cfg, err = load(t, nil, c.env...)
			} else {
				cfg, err = loadOIDC(t, func(env []string) []string { return with(c.env...)(idpIs(c.idp)(env)) })
			}
			if c.refuse != "" {
				for _, want := range strings.Split(c.refuse, "|") {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("err = %v, want it to contain %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if on := cfg.Resources[0].Upstream.OBOAudience != ""; cfg.Resources[0].Upstream.DownstreamTokens() != on || on && cfg.Resources[0].Upstream.OBOAudience != "downstream-api" || !slices.Equal(cfg.Resources[0].Upstream.OBOScopes, c.scopes) {
				t.Fatalf("audience %q, scopes %q, downstream tokens %v; want scopes %q", cfg.Resources[0].Upstream.OBOAudience, cfg.Resources[0].Upstream.OBOScopes, cfg.Resources[0].Upstream.DownstreamTokens(), c.scopes)
			}
			wantClient, wantSecret, wantSignIn := "", "", ""
			if slices.Contains(c.env, client) {
				wantClient = "exchange-client"
			}
			if slices.Contains(c.env, secret) {
				wantSecret = "s3cret-oidc"
			}
			wantKey, wantKeyID, wantKeyAlg := slices.Contains(c.env, key), "", ""
			if slices.Contains(c.env, keyID) {
				wantKeyID = "exchange-kid"
			}
			if slices.Contains(c.env, keyAlg) {
				wantKeyAlg = "RS256"
			}
			if strings.HasPrefix(cfg.OBOClientKey, "-----BEGIN PRIVATE KEY-----") != wantKey || cfg.OBOClientKeyID != wantKeyID || cfg.OBOClientKeyAlg != wantKeyAlg {
				t.Fatalf("exchange key read: %v, key ID %q, algorithm %q; want %v, %q, %q", cfg.OBOClientKey != "", cfg.OBOClientKeyID, cfg.OBOClientKeyAlg, wantKey, wantKeyID, wantKeyAlg)
			}
			if slices.Contains(c.env, signIn) {
				wantSignIn = "https://byward.example.com/api"
			}
			if cfg.OBOClientID != wantClient || cfg.OBOClientSecret != wantSecret || cfg.OIDCAudience != wantSignIn {
				t.Fatalf("exchange client %q (secret read: %v), sign-in audience %q; want %q, %v, %q", cfg.OBOClientID, cfg.OBOClientSecret != "", cfg.OIDCAudience, wantClient, wantSecret != "", wantSignIn)
			}
		})
	}
}
