package registration

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/testutil/clientdocs"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

const cimdID = "https://app.example/oauth/client.json"

func TestOnlyClientIDURLsMeetingDraftSection3AreAccepted(t *testing.T) {
	for _, ok := range []string{
		"https://claude.ai/oauth/claude-code-client-metadata",
		"https://vscode.dev/oauth/client-metadata.json",
		"https://app.example:443/client", // a different client ID from the one without :443 (§3)
		"https://app.example/a/b/",
		"https://app.example/" + strings.Repeat("a", MaxCIMDURLLen-len("https://app.example/")), // exactly the limit
	} {
		if err := ValidateCIMDURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// Each refused ID is pinned to the full error it returns: a port with no host is refused for that
	// ahead of the user information and the port rules, and after the URL is found absolute (#625).
	for name, tc := range map[string]struct{ id, reason string }{
		"http":                          {"http://app.example/client", "must start with https://"},
		"no path":                       {"https://app.example", "must have a path other than /"},
		"root path":                     {"https://app.example/", "must have a path other than /"},
		"query":                         {"https://app.example/client?v=1", "must not have a query"},
		"fragment":                      {"https://app.example/client#x", "must not have a fragment"},
		"userinfo":                      {"https://user@app.example/client", "must not contain user information"},
		"dot segment":                   {"https://app.example/a/./client", "must not contain . or .. path segments"},
		"dot-dot segment":               {"https://app.example/a/../client", "must not contain . or .. path segments"},
		"escaped dot-dot":               {"https://app.example/a/%2e%2e/client", "must not contain . or .. path segments"},
		"other port":                    {"https://app.example:8443/client", "only port 443 is fetched"},
		"unicode host":                  {"https://bücher.example/client", "must be printable ASCII"},
		"space":                         {"https://app.example/a client", "must be printable ASCII"},
		"DEL":                           {"https://app.example/a\x7fb", "must be printable ASCII"},
		"too long":                      {"https://app.example/" + strings.Repeat("a", MaxCIMDURLLen-len("https://app.example/")+1), fmt.Sprintf("longer than %d characters", MaxCIMDURLLen)},
		"upper scheme":                  {"HTTPS://app.example/client", "must start with https://"},
		"no host":                       {"https:///client", "not an absolute URL"},
		"bad escape":                    {"https://app.example/%zz/client", "not an absolute URL"}, // fails only in url.Parse
		"port, no host":                 {"https://:443/client", "must have a host before its port"},
		"colon, no host":                {"https://:/client", "must have a host before its port"},
		"user info and a port, no host": {"https://u@:443/client", "must have a host before its port"},
		"another port, no host":         {"https://:8443/client", "must have a host before its port"},
		"a host of one dot":             {"https://./client", "must have a host name"},
		"a host of dots":                {"https://../client", "must have a host name"},
	} {
		want := "client ID metadata document URL: " + tc.reason
		if err := ValidateCIMDURL(tc.id); err == nil || err.Error() != want {
			t.Errorf("%s: ValidateCIMDURL(%q) = %v, want %q", name, tc.id, err, want)
		}
	}
}

// methodsOf is each published document's token endpoint auth methods as parsed: public clients,
// except ChatGPT's, which offers a signed assertion first (its preferred method) and none.
var methodsOf = map[string][]AuthMethod{"chatgpt": {PrivateKeyJWT, None}}

// grantsOf is each published document's grants as kept: authorization_code and refresh_token,
// and the jwt-bearer grant claude.ai's document lists (kept for a CIMD client, ADR-0034 §4; with
// none as its only method, its ID-JAG redemption is refused all the same).
var grantsOf = map[string][]string{"claude-ai": {"authorization_code", "refresh_token", GrantJWTBearer}}

// The documents real clients publish are accepted, with grants cut to what a CIMD client may use.
func TestRealClientDocumentsAreAccepted(t *testing.T) {
	for _, name := range clientdocs.Names {
		t.Run(name, func(t *testing.T) {
			d := clientdocs.Load(t, name)
			m, err := parseCIMD(d.ClientID, d.Body)
			if err != nil {
				t.Fatal(err)
			}
			want, ok := methodsOf[name]
			if !ok {
				want = []AuthMethod{None}
			}
			grants, ok := grantsOf[name]
			if !ok {
				grants = []string{"authorization_code", "refresh_token"}
			}
			if !slices.Equal(m.methods, want) || !slices.Equal(m.grants, grants) {
				t.Fatalf("methods %v (want %v), grants %v (want %v)", m.methods, want, m.grants, grants)
			}
			if err := MatchRedirect(m.redirects, d.Redirect); err != nil {
				t.Fatalf("redirect %s: %v", d.Redirect, err)
			}
		})
	}
}

// A jwks_uri on the guard's port, given or not, is kept: the SSRF guard will fetch it.
func TestAJWKSURIOnPort443IsAccepted(t *testing.T) {
	for _, uri := range []string{"https://app.example/jwks", "https://app.example:443/jwks"} {
		t.Run(uri, func(t *testing.T) {
			m, err := parseCIMD(cimdID, doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": uri}))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if m.jwksURI != uri {
				t.Fatalf("jwks_uri %q, want %q as given", m.jwksURI, uri)
			}
		})
	}
}

func doc(fields map[string]any) []byte {
	d := map[string]any{"client_id": cimdID, "client_name": "App", "redirect_uris": []string{"https://app.example/cb"}}
	for k, v := range fields {
		if v == nil {
			delete(d, k)
		} else {
			d[k] = v
		}
	}
	b, _ := json.Marshal(d)
	return b
}

func TestADocumentWithoutAMethodIsPublicWithOnlyTheCodeGrant(t *testing.T) {
	m, err := parseCIMD(cimdID, doc(nil))
	if err != nil {
		t.Fatal(err)
	}
	// §5: no method means none, never RFC 7591's client_secret_basic default.
	if !slices.Equal(m.methods, []AuthMethod{None}) || !slices.Equal(m.grants, []string{"authorization_code"}) || m.name != "App" {
		t.Fatalf("%+v", m)
	}
}

func TestUnsupportedListedAuthMethodsAreDroppedAndTheRestKept(t *testing.T) {
	// The single field comes first, then the list, each method once.
	m, err := parseCIMD(cimdID, doc(map[string]any{"token_endpoint_auth_method": "none", "token_endpoint_auth_methods_supported": []string{"tls_client_auth", "private_key_jwt", "none"},
		"jwks_uri": "https://app.example/jwks.json"}))
	if err != nil || !slices.Equal(m.methods, []AuthMethod{None, PrivateKeyJWT}) || m.jwksURI == "" {
		t.Fatalf("%+v, %v", m, err)
	}
}

// A CIMD client keeps the jwt-bearer grant its document lists, beside the code and refresh grants,
// so it may redeem an ID-JAG (ADR-0034 §4); a document that leaves it out does not get it.
func TestACIMDClientKeepsTheJWTBearerGrantItLists(t *testing.T) {
	for name, tc := range map[string]struct {
		grants    []string
		want      []string
		jwtBearer bool
	}{
		"listed":     {[]string{"authorization_code", GrantJWTBearer, "client_credentials"}, []string{"authorization_code", GrantJWTBearer}, true},
		"not listed": {[]string{"authorization_code", "refresh_token"}, []string{"authorization_code", "refresh_token"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := parseCIMD(cimdID, doc(map[string]any{"grant_types": tc.grants}))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(m.grants, tc.want) {
				t.Errorf("grants %v, want %v", m.grants, tc.want)
			}
			if c := (&metadataClient{grants: m.grants}); c.AllowsGrantType(GrantJWTBearer) != tc.jwtBearer {
				t.Errorf("AllowsGrantType(jwt-bearer) = %t, want %t", c.AllowsGrantType(GrantJWTBearer), tc.jwtBearer)
			}
		})
	}
}

func TestInvalidDocumentsAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		body []byte
		want string
	}{
		"client_id differs":                           {doc(map[string]any{"client_id": "https://evil.example/client.json"}), "does not match"},
		"client_id with user information and a query": {doc(map[string]any{"client_id": "https://u:SECRET@app.example/x?tok=SECRET"}), "client_id https://app.example/x does not match"},
		"a second redirect with user information":     {doc(map[string]any{"redirect_uris": []string{"https://app.example/cb", "https://u:SECRET@app.example/cb?tok=SECRET"}}), "redirect_uris[1]: redirect URI https://app.example/cb rejected: must not contain user information"},
		"client_id with :443":                         {doc(map[string]any{"client_id": "https://app.example:443/oauth/client.json"}), "does not match"},
		"no name":                                     {doc(map[string]any{"client_name": nil}), "client_name"},
		"blank name":                                  {doc(map[string]any{"client_name": "  "}), "client_name"},
		"name too long":                               {doc(map[string]any{"client_name": strings.Repeat("a", MaxClientNameLen+1)}), "client_name"},
		"control in name":                             {doc(map[string]any{"client_name": "App\u0007"}), "client_name"},
		"no redirects":                                {doc(map[string]any{"redirect_uris": nil}), "redirect_uris: between 1 and"},
		"custom scheme redirect":                      {doc(map[string]any{"redirect_uris": []string{"myapp://cb"}}), "redirect_uris[0]: redirect URI myapp://cb rejected"},
		"client secret":                               {doc(map[string]any{"client_secret": "s3cret"}), "client_secret"},
		"secret expiry":                               {doc(map[string]any{"client_secret_expires_at": 0}), "client_secret"},
		"symmetric method":                            {doc(map[string]any{"token_endpoint_auth_method": "client_secret_basic"}), "shared secret"},
		"symmetric among supported":                   {doc(map[string]any{"token_endpoint_auth_methods_supported": []string{"none", "client_secret_jwt"}}), "shared secret"},
		"only unsupported methods":                    {doc(map[string]any{"token_endpoint_auth_method": "tls_client_auth"}), "none of the listed"},
		"refresh grant without code grant":            {doc(map[string]any{"grant_types": []string{"refresh_token"}}), "grant_types: must include authorization_code"},
		"no authorization_code":                       {doc(map[string]any{"grant_types": []string{"client_credentials"}}), "authorization_code"},
		"no code response":                            {doc(map[string]any{"response_types": []string{"token"}}), "response_types"},
		"jwks and jwks_uri":                           {doc(map[string]any{"jwks": map[string]any{"keys": []any{}}, "jwks_uri": "https://app.example/jwks"}), "one, not both"},
		"private_key_jwt no keys":                     {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt"}), "jwks: required"},
		"jwks_uri with user info":                     {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://u:p@app.example/jwks"}), "jwks_uri: must be an https URL"},
		"jwks_uri without a host":                     {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https:///jwks"}), "jwks_uri: must be an https URL"},
		"unparsable jwks_uri":                         {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://app.example/%zz"}), "jwks_uri: must be an https URL"},
		"jwks_uri with a fragment":                    {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://app.example/jwks#k"}), "jwks_uri: must be an https URL"},
		"http jwks_uri":                               {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "http://app.example/jwks"}), "jwks_uri: must be an https URL"},
		"jwks_uri on another port":                    {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://app.example:8443/jwks"}), "jwks_uri: must be an https URL with a host, on port 443"},
		"inline private key":                          {doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": privateJWKS(t)}), "private key"},
		"trailing data":                               {append(doc(nil), []byte(` {}`)...), "trailing"},
		"not an object":                               {[]byte(`["x"]`), "not a JSON object"},
		"name of the wrong type":                      {[]byte(`{"client_id":"` + cimdID + `","client_name":7}`), "client_name: wrong JSON type (number)"},
		"redirect_uris of the wrong type":             {[]byte(`{"client_id":"` + cimdID + `","client_name":"A","redirect_uris":"https://app.example/cb"}`), "redirect_uris: wrong JSON type (string)"},
	} {
		t.Run(name, func(t *testing.T) {
			// The error is logged: a URL in it shows no user information or query.
			if _, err := parseCIMD(cimdID, tc.body); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func FuzzParseCIMD(f *testing.F) {
	for _, n := range clientdocs.Names {
		f.Add(clientdocs.Load(f, n).Body)
	}
	f.Add(doc(map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "none"}, "jwks_uri": "https://app.example/jwks"}))
	f.Fuzz(func(t *testing.T, body []byte) {
		var probe struct {
			ClientID string `json:"client_id"`
		}
		_ = json.Unmarshal(body, &probe)
		id := probe.ClientID
		if id == "" {
			id = cimdID
		}
		m, err := parseCIMD(id, body)
		if err != nil {
			return
		}
		if m.name == "" || len(m.redirects) == 0 || len(m.redirects) > MaxRedirectURIs || !slices.Contains(m.grants, "authorization_code") {
			t.Fatalf("accepted %+v", m)
		}
		for _, r := range m.redirects {
			if ValidateRedirect(r) != nil {
				t.Fatalf("invalid redirect accepted: %q", r)
			}
		}
		for _, meth := range m.methods {
			if meth != None && meth != PrivateKeyJWT {
				t.Fatalf("method %q accepted", meth)
			}
		}
		if slices.Contains(m.methods, PrivateKeyJWT) && len(m.jwks.Keys) == 0 && m.jwksURI == "" {
			t.Fatal("private_key_jwt without keys accepted")
		}
	})
}

func privateJWKS(t *testing.T) json.RawMessage {
	t.Helper()
	cert := fakeidp.NewCertificate(t)
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: cert.Key, KeyID: "k", Use: "sig"}}})
	return b
}

func TestANameAtTheLengthLimitIsAccepted(t *testing.T) {
	if _, err := parseCIMD(cimdID, doc(map[string]any{"client_name": strings.Repeat("a", MaxClientNameLen)})); err != nil {
		t.Fatal(err)
	}
}

// Every method the broker advertises for CIMD and DCR clients (MetadataAuthMethods) can be
// registered: a secret method, which the proxy never issues (ADR-0008 §2), would be refused here.
func TestEveryAdvertisedMethodCanBeRegistered(t *testing.T) {
	for _, method := range MetadataAuthMethods() {
		t.Run(method, func(t *testing.T) {
			fields := map[string]any{"token_endpoint_auth_method": method}
			if method == string(PrivateKeyJWT) {
				fields["jwks_uri"] = "https://app.example/jwks.json"
			}
			m, err := parseCIMD(cimdID, doc(fields))
			if err != nil || !slices.Equal(m.methods, []AuthMethod{AuthMethod(method)}) {
				t.Fatalf("registering %s: %v, %v", method, m, err)
			}
		})
	}
}
