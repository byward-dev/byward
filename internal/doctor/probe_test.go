package doctor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/rawanswer"
)

// proxy is a stand-in for the proxy's discovery; each field breaks one thing.
type proxy struct {
	resource       string // "" serves the target's resource
	issuer         string // "" serves the target's issuer
	noIssParameter bool
	misdirect      bool // 421 on everything
	redirectRoot   bool // the root resource metadata redirects
	noRoot         bool // the root resource metadata answers 404, as with a resources file
	noChallenge    bool // the 401 has no WWW-Authenticate
	challengeURL   string
	openMCP        bool // the MCP endpoint answers 200 without a token
	hugeMetadata   bool
	noRevocation   bool
	noS256         bool
	htmlMetadata   bool // every metadata document is an HTML page, as a misrouted ingress serves
	badLocation    bool // everything redirects to a Location the client cannot parse
	badTrailer     bool // every answer ends in a trailer line the transport refuses
	// jwksKey, when set, is the key ID the JWKS serves, and the server metadata names jwks_uri.
	jwksKey   string
	noJWKSURI bool   // jwks_uri left out although there is a JWKS
	jwks404   bool   // jwks_uri named, but nothing served there
	jwksURI   string // overrides the advertised jwks_uri
	// jwksMoved advertises a jwks_uri logs may not show (an @ in its query), in a directory of its
	// own, that redirects to a relative Location: it resolves to /jwks/moved only against the
	// jwks_uri as written.
	jwksMoved bool
	hugeJWKS  bool
	dropJWKS  bool // the connection breaks before the JWKS is answered
	// noOpenIDJWKS leaves jwks_uri out of the OpenID document only, keeping it in RFC 8414's.
	noOpenIDJWKS bool
	// mlKey, when set, is the key ID the ML-DSA JWKS serves, and jwks_uri names that document (#817).
	mlKey string
	// mlBody, when set, answers the ML-DSA JWKS path with 200 and this body, as a catch-all in front
	// of the proxy does.
	mlBody string
}

func (p proxy) handler(origin string) http.Handler {
	if p.badTrailer {
		return rawanswer.Handler(rawanswer.RefusedTrailer)
	}
	if p.badLocation {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://admin:SECRET/@login.example/x?state=SECRET")
			w.WriteHeader(http.StatusFound)
		})
	}
	resource, issuer := origin+"/mcp", origin
	if p.resource != "" {
		resource = p.resource
	}
	if p.issuer != "" {
		issuer = p.issuer
	}
	prm := func(w http.ResponseWriter, r *http.Request) {
		if p.htmlMetadata {
			_, _ = w.Write([]byte("<html>login</html>"))
			return
		}
		if p.hugeMetadata {
			_, _ = w.Write([]byte(`{"resource":"` + strings.Repeat("x", maxMetadata) + `"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": resource, "authorization_servers": []string{issuer}})
	}
	asm := func(w http.ResponseWriter, r *http.Request) {
		if p.htmlMetadata {
			_, _ = w.Write([]byte("<html>login</html>"))
			return
		}
		doc := map[string]any{"issuer": issuer, "authorization_response_iss_parameter_supported": !p.noIssParameter,
			"code_challenge_methods_supported": []string{"S256"}, "revocation_endpoint": issuer + "/revoke"}
		if p.hugeMetadata {
			doc["padding"] = strings.Repeat("x", maxMetadata)
		}
		if p.noS256 {
			doc["code_challenge_methods_supported"] = []string{"plain"}
		}
		if p.noRevocation {
			delete(doc, "revocation_endpoint")
		}
		openIDWithout := p.noOpenIDJWKS && r.URL.Path == "/.well-known/openid-configuration"
		if p.jwksKey != "" && !p.noJWKSURI && !openIDWithout {
			doc["jwks_uri"] = origin + "/.well-known/jwks.json?sig=SECRET" // shown without its query
			if p.jwksURI != "" {
				doc["jwks_uri"] = p.jwksURI
			}
			if p.jwksMoved {
				doc["jwks_uri"] = origin + "/jwks/keys.json?u=a@b&sig=SECRET"
			}
			if p.mlKey != "" {
				doc["jwks_uri"] = origin + "/.well-known/jwks-ml-dsa.json"
			}
		}
		_ = json.NewEncoder(w).Encode(doc)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", prm)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		if p.noRoot {
			http.NotFound(w, r)
			return
		}
		if p.redirectRoot {
			http.Redirect(w, r, "/elsewhere?state=s", http.StatusFound) // shown without its query
			return
		}
		prm(w, r)
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", asm)
	mux.HandleFunc("GET /.well-known/openid-configuration", asm)
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		if p.jwksKey == "" || p.jwks404 {
			http.NotFound(w, r)
			return
		}
		if p.dropJWKS {
			panic(http.ErrAbortHandler)
		}
		if p.hugeJWKS {
			_, _ = w.Write([]byte(`{"keys":[],"padding":"` + strings.Repeat("x", maxMetadata) + `"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "EC", "kid": p.jwksKey}}})
	})
	mux.HandleFunc("GET /.well-known/jwks-ml-dsa.json", func(w http.ResponseWriter, r *http.Request) {
		if p.mlBody != "" {
			_, _ = w.Write([]byte(p.mlBody))
			return
		}
		if p.mlKey == "" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "AKP", "kid": p.mlKey, "alg": "ML-DSA-65"}}})
	})
	mux.HandleFunc("GET /jwks/keys.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "moved?state=SECRET") // as sent: http.Redirect would make the path absolute
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if p.openMCP {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
			return
		}
		if !p.noChallenge {
			u := origin + "/.well-known/oauth-protected-resource/mcp"
			if p.challengeURL != "" {
				u = p.challengeURL
			}
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+u+`", scope="mcp"`)
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.misdirect {
			http.Error(w, "misdirected", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func probe(t *testing.T, p proxy) map[string]Result {
	t.Helper()
	return probeSigning(t, p, "")
}

// probeSigning probes a proxy whose identity assertions are signed by key ("": no assertion).
func probeSigning(t *testing.T, p proxy, key string) map[string]Result {
	t.Helper()
	return probeTarget(t, serve(t, p), http.DefaultClient, key)
}

// serve serves p and returns its origin.
func serve(t *testing.T, p proxy) (origin string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.handler(origin).ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	origin = srv.URL
	return origin
}

// The self-probe reads an answer of up to 64 KiB, the bound docs/reference/outbound-connections.md
// gives, as a literal, so moving maxMetadata fails here (#1241).
func TestTheSelfProbeReadsAnswersOfUpTo64KiB(t *testing.T) {
	for _, tc := range []struct {
		size    int
		refused bool
	}{{64 << 10, false}, {64<<10 + 1, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", tc.size)))
		}))
		t.Cleanup(srv.Close)
		p := prober{ctx: context.Background(), client: srv.Client()}
		r := p.do(http.MethodGet, srv.URL, nil, nil)
		if refused := r.err != nil && strings.Contains(r.err.Error(), "larger than"); refused != tc.refused || (!tc.refused && len(r.body) != tc.size) {
			t.Errorf("an answer of %d bytes: %d bytes read, err %v; want it refused: %v", tc.size, len(r.body), r.err, tc.refused)
		}
	}
}

// probeAt probes origin with client as given: SelfProbe itself must keep redirects unfollowed.
func probeAt(t *testing.T, origin string, client *http.Client) map[string]Result {
	t.Helper()
	return probeTarget(t, origin, client, "")
}

func probeTarget(t *testing.T, origin string, client *http.Client, key string) map[string]Result {
	t.Helper()
	res, _ := url.Parse(origin + "/mcp")
	return probeResults(t, client, Target{Resource: res, Issuer: origin, HostsSetting: "HOSTS_SETTING", AssertionKeyID: key})
}

// The probe names the signing algorithm and checks every JWKS document the proxy serves for the
// assertion: the one discovery names must hold the signing key, and each other must answer, for
// verifiers configured with its URL; a fix names the path that failed (#817).
func TestSelfProbeChecksEveryAssertionJWKSAndNamesTheAlgorithm(t *testing.T) {
	both := []string{"/.well-known/jwks.json", "/.well-known/jwks-ml-dsa.json"}
	for name, tc := range map[string]struct {
		p          proxy
		key, alg   string
		docs       []string
		status     Status
		inMessage  string
		inFix      string
		notMessage string
	}{
		"EC signs, one document": {proxy{jwksKey: "k1"}, "k1", "ES256", both[:1], Pass, "serves the signing key k1 (ES256)", "", "answers too"},
		"ML-DSA signs, both answer": {proxy{jwksKey: "k1", mlKey: "k2"}, "k2", "ML-DSA-65", both, Pass,
			"/.well-known/jwks-ml-dsa.json, which serves the signing key k2 (ML-DSA-65); ", "", ""},
		"ML-DSA signs, its document lacks the key": {proxy{jwksKey: "k1", mlKey: "k0"}, "k2", "ML-DSA-65", both, Fail,
			"does not serve the signing key k2", "route /.well-known/jwks-ml-dsa.json on this host to the proxy", ""},
		"EC signs, the ML-DSA document is missing": {proxy{jwksKey: "k1"}, "k1", "ES256", both, Fail, "/.well-known/jwks-ml-dsa.json answered 404", "", ""},
		"ML-DSA signs, the EC document is missing": {proxy{jwksKey: "k1", mlKey: "k2", jwks404: true}, "k2", "ML-DSA-65", both, Fail, "/.well-known/jwks.json answered 404", "", ""},
		"EC signs, an HTML page answers the ML-DSA document": {proxy{jwksKey: "k1", mlBody: "<!doctype html><title>app</title>"}, "k1", "ES256", both, Fail,
			"/.well-known/jwks-ml-dsa.json is not a JWKS", "route /.well-known/jwks-ml-dsa.json on this host to the proxy", ""},
		"EC signs, a JSON error answers the ML-DSA document": {proxy{jwksKey: "k1", mlBody: `{"error":"not found"}`}, "k1", "ES256", both, Fail,
			"/.well-known/jwks-ml-dsa.json is not a JWKS", "route /.well-known/jwks-ml-dsa.json on this host to the proxy", ""},
		"EC signs, the ML-DSA document is an empty set": {proxy{jwksKey: "k1", mlBody: `{"keys":[]}`}, "k1", "ES256", both, Pass,
			"/.well-known/jwks-ml-dsa.json answers too", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			origin := serve(t, tc.p)
			res, _ := url.Parse(origin + "/mcp")
			got := probeResults(t, http.DefaultClient, Target{Resource: res, Issuer: origin, HostsSetting: "HOSTS_SETTING",
				AssertionKeyID: tc.key, AssertionAlg: tc.alg, AssertionJWKS: tc.docs})[keysByDisco]
			if got.Status != tc.status || !strings.Contains(got.Message, tc.inMessage) || !strings.Contains(got.Fix, tc.inFix) ||
				(tc.notMessage != "" && strings.Contains(got.Message, tc.notMessage)) {
				t.Fatalf("%+v\nwant %s, message with %q, fix with %q", got, tc.status, tc.inMessage, tc.inFix)
			}
		})
	}
}

// probeResults are SelfProbe's results for target by name, and name/resource for a result about
// one resource of a resources file; each must be of class proxy.
func probeResults(t *testing.T, client *http.Client, target Target) map[string]Result {
	t.Helper()
	out := map[string]Result{}
	for _, r := range SelfProbe(context.Background(), client, target) {
		if r.Class != ClassProxy {
			t.Errorf("%s: class %q, want proxy", r.Name, r.Class)
		}
		key := r.Name
		if r.Resource != "" {
			key += "/" + r.Resource
		}
		out[key] = r
	}
	return out
}

const (
	prmInserted = "protected resource metadata (path-inserted)"
	prmRoot     = "protected resource metadata (root)"
	asRFC8414   = "authorization server metadata (RFC 8414)"
	asOpenID    = "authorization server metadata (OpenID)"
	challenge   = "unauthenticated MCP request"
	hostHeader  = "Host header"
	keysByDisco = "identity assertion keys (discovery)"
)

func TestSelfProbeOfAHealthyProxyPasses(t *testing.T) {
	got := probe(t, proxy{})
	for _, name := range []string{prmInserted, prmRoot, asRFC8414, asOpenID, challenge, hostHeader} {
		if got[name].Status != Pass {
			t.Errorf("%s: %+v, want pass", name, got[name])
		}
	}
	if len(got) != 6 {
		t.Errorf("%d checks, want 6", len(got))
	}
}

func TestSelfProbeNamesTheFixForEachMisconfiguration(t *testing.T) {
	cases := []struct {
		name      string
		p         proxy
		check     string
		inMessage string
		inFix     string
	}{
		{"resource is another URL", proxy{resource: "https://other.example/mcp"}, prmInserted, `want "http://127.0.0.1`, "set the public URL"},
		{"another issuer in resource metadata", proxy{issuer: "https://other.example"}, prmRoot, "authorization_servers", "another deployment"},
		{"another issuer in server metadata", proxy{issuer: "https://other.example"}, asOpenID, "issuer is", "not another server"},
		{"no iss parameter flag", proxy{noIssParameter: true}, asRFC8414, "authorization_response_iss_parameter_supported", "not another server"},
		{"no revocation endpoint", proxy{noRevocation: true}, asRFC8414, "revocation_endpoint", "not another server"},
		{"root metadata redirects, shown without its query", proxy{redirectRoot: true}, prmRoot, "/elsewhere)", "pass this path through unchanged"},
		{"Host refused", proxy{misdirect: true}, hostHeader, "421", "HOSTS_SETTING"},
		{"Host refused, on metadata", proxy{misdirect: true}, prmInserted, "answered 421", "HOSTS_SETTING"},
		{"401 without WWW-Authenticate", proxy{noChallenge: true}, challenge, "no resource_metadata", "WWW-Authenticate"},
		{"401 points elsewhere", proxy{challengeURL: "https://other.example/.well-known/oauth-protected-resource"}, challenge, "points at https://other.example", "public URL"},
		// What answered names the URL, so it is shown as a URL setting is (#1176): its parts marked, not
		// shown, and its path escaped, so a bidi override never reaches the terminal raw.
		{"401 points elsewhere, its parts marked", proxy{challengeURL: "https://other.example/prm;s=S3CRET?code=S3CRET#S3CRET"}, challenge, "points at https://other.example/prm;…?…#…, want", "public URL"},
		{"401 points elsewhere, its path escaped", proxy{challengeURL: "https://other.example/m\u202ecp"}, challenge, "points at https://other.example/m%E2%80%AEcp, want", "public URL"},
		{"MCP endpoint open", proxy{openMCP: true}, challenge, "answered 200, want 401", "not the upstream directly"},
		{"metadata too large", proxy{hugeMetadata: true}, prmInserted, "larger than", "pass this path through unchanged"},
		{"server metadata too large", proxy{hugeMetadata: true}, asRFC8414, "larger than", "pass this path through unchanged"},
		{"resource metadata is not JSON", proxy{htmlMetadata: true}, prmRoot, "is not JSON", "pass this path through unchanged"},
		{"server metadata is not JSON", proxy{htmlMetadata: true}, asOpenID, "is not JSON", "pass this path through unchanged"},
		{"no S256", proxy{noS256: true}, asRFC8414, "lacks S256", "not another server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := probe(t, tc.p)[tc.check]
			if r.Status != Fail || !strings.Contains(r.Message, tc.inMessage) || !strings.Contains(r.Fix, tc.inFix) || strings.Contains(r.Message, "S3CRET") {
				t.Fatalf("%s = %+v\nwant fail, message with %q, fix with %q", tc.check, r, tc.inMessage, tc.inFix)
			}
		})
	}
}

type refusing struct{}

func (refusing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrServerClosed
}

func TestSelfProbeOfAnUnreachableProxyFailsEveryRouteAndSaysStartIt(t *testing.T) {
	got := probeAt(t, "http://127.0.0.1:1", &http.Client{Transport: refusing{}})
	for _, name := range []string{prmInserted, prmRoot, asRFC8414, asOpenID, challenge} {
		if got[name].Status != Fail || !strings.Contains(got[name].Message, "cannot reach") || !strings.Contains(got[name].Fix, "start the proxy") {
			t.Errorf("%s: %+v", name, got[name])
		}
	}
	if got[hostHeader].Status != Skip {
		t.Errorf("Host check of a proxy that never answered: %+v, want skip", got[hostHeader])
	}
}

func TestSelfProbeSendsWhatClientsSend(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Mcp-Protocol-Version")+" auth="+r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	probeAt(t, srv.URL, http.DefaultClient)
	want := []string{
		"GET /.well-known/oauth-protected-resource/mcp " + protocolVersion + " auth=",
		"GET /.well-known/oauth-protected-resource " + protocolVersion + " auth=",
		"GET /.well-known/oauth-authorization-server " + protocolVersion + " auth=",
		"GET /.well-known/openid-configuration " + protocolVersion + " auth=",
		"POST /mcp " + protocolVersion + " auth=",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests\n%s\nwant\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

func TestSelfProbe404NamesTheRoute(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	if r := probeAt(t, srv.URL, http.DefaultClient)[prmInserted]; r.Status != Fail || !strings.Contains(r.Fix, "route /.well-known/") {
		t.Fatalf("%+v", r)
	}
}

// With an identity assertion, discovery must lead a verifier that uses nothing else to the signing
// key, as MCP Toolbox's generic auth does: openid-configuration names byward's issuer and a jwks_uri
// serving the key (ADR-0016 amendment, #207). Without one, the check is not run. What answered may not
// be the proxy, so every result shows the jwks_uri it named as logs may show it, and a redirect from it
// resolves against the jwks_uri as written.
func TestSelfProbeFollowsDiscoveryToTheAssertionKey(t *testing.T) {
	if got := probeSigning(t, proxy{jwksKey: "k1"}, "k1")[keysByDisco]; got.Status != Pass || !strings.Contains(got.Message, "serves the signing key k1") || strings.Contains(got.Message, "SECRET") {
		t.Fatalf("healthy: %+v", got)
	}
	if _, ran := probe(t, proxy{})[keysByDisco]; ran {
		t.Fatal("the check ran without an identity assertion")
	}
	for name, tc := range map[string]struct {
		p         proxy
		inMessage string
		inFix     string
	}{
		"no jwks_uri":                          {proxy{jwksKey: "k1", noJWKSURI: true}, "does not name the issuer", "pass this path through unchanged"},
		"another issuer":                       {proxy{jwksKey: "k1", issuer: "https://other.example"}, "does not name the issuer", "pass this path through unchanged"},
		"the JWKS is missing":                  {proxy{jwksKey: "k1", jwks404: true}, "/.well-known/jwks.json answered 404", "route /.well-known/"},
		"another key":                          {proxy{jwksKey: "k0"}, "does not serve the signing key k1", "route /.well-known/jwks.json on this host to the proxy"},
		"not JSON":                             {proxy{jwksKey: "k1", htmlMetadata: true}, "does not name the issuer", "pass this path through unchanged"},
		"discovery refused":                    {proxy{jwksKey: "k1", misdirect: true}, "answered 421", "HOSTS_SETTING"},
		"discovery too large":                  {proxy{jwksKey: "k1", hugeMetadata: true}, "larger than", "pass this path through unchanged"},
		"the JWKS too large":                   {proxy{jwksKey: "k1", hugeJWKS: true}, "larger than", "pass this path through unchanged"},
		"the JWKS connection broken":           {proxy{jwksKey: "k1", dropJWKS: true}, "/.well-known/jwks.json: ", "start the proxy"},
		"jwks_uri only in RFC 8414's document": {proxy{jwksKey: "k1", noOpenIDJWKS: true}, "does not name the issuer", "pass this path through unchanged"},
		"jwks_uri logs may not show, moved":    {proxy{jwksKey: "k1", jwksMoved: true}, "/jwks/moved)", "pass this path through unchanged"},
		"jwks_uri at another address":          {proxy{jwksKey: "k1", jwksURI: "http://127.0.0.1:1/.well-known/jwks.json"}, "names the jwks_uri http://127.0.0.1:1/.well-known/jwks.json, which is not on http://127.0.0.1:", "pass this path through unchanged"},
		"jwks_uri that does not parse":         {proxy{jwksKey: "k1", jwksURI: "http://admin:SECRET/@x/jwks"}, "names the jwks_uri <invalid URL>, which is not on", "pass this path through unchanged"},
	} {
		t.Run(name, func(t *testing.T) {
			got := probeSigning(t, tc.p, "k1")[keysByDisco]
			if got.Status != Fail || !strings.Contains(got.Message, tc.inMessage) || !strings.Contains(got.Fix, tc.inFix) || strings.Contains(got.Message+got.Fix, "SECRET") {
				t.Fatalf("%+v\nwant fail, message with %q, fix with %q, no SECRET", got, tc.inMessage, tc.inFix)
			}
		})
	}
}

// A proxy that does not answer fails the discovery check too, saying to start it.
func TestSelfProbeOfAnUnreachableProxyFailsTheDiscoveryCheck(t *testing.T) {
	got := probeTarget(t, "http://127.0.0.1:1", http.DefaultClient, "k1")[keysByDisco]
	if got.Status != Fail || !strings.Contains(got.Message, "cannot reach") || !strings.Contains(got.Fix, "start the proxy") {
		t.Fatalf("%+v", got)
	}
}

// A redirect names where it points, resolved against the probed URL, as logs may show it: a login
// page's Location can carry state or credentials.
func TestARedirectTargetIsShownAsLogsMay(t *testing.T) {
	const probed = "https://mcp.example.com/.well-known/x"
	for name, tc := range map[string]struct{ target, location, want string }{
		"a relative Location, resolved":                    {probed, "/elsewhere?state=SECRET", "https://mcp.example.com/elsewhere"},
		"user information and query dropped":               {probed, "https://u:SECRET@login.example/cb?state=SECRET", "https://login.example/cb"},
		"a Location that does not parse":                   {probed, "http://x/%zz?state=SECRET", "<invalid URL>"},
		"no Location":                                      {probed, "", "nowhere: no Location"},
		"a target that does not parse: the Location alone": {"%zz", "https://login.example/cb?state=SECRET", "https://login.example/cb"},
	} {
		if got := redirectTarget(tc.target, tc.location); got != tc.want {
			t.Errorf("%s: redirectTarget(%q, %q) = %q, want %q", name, tc.target, tc.location, got, tc.want)
		}
	}
}

// An answer the client refuses, a redirect to a Location it cannot parse or a trailer line it
// rejects, is reported by name, and no result quotes what the server sent, though the client's
// own error does.
func TestAnAnswerTheClientRefusesIsReportedWithoutQuotingIt(t *testing.T) {
	for name, tc := range map[string]struct {
		p     proxy
		names string // what some result's message calls the failure
	}{
		"an unparsable Location": {proxy{badLocation: true}, "failed to parse Location header"},
		"a refused trailer":      {proxy{badTrailer: true}, "malformed header or trailer line"},
	} {
		t.Run(name, func(t *testing.T) {
			results := probe(t, tc.p)
			saw := false
			for check, r := range results {
				if strings.Contains(r.Message+r.Fix, "SECRET") {
					t.Errorf("%s = %+v, quotes what the server sent", check, r)
				}
				saw = saw || strings.Contains(r.Message, tc.names)
			}
			if !saw {
				t.Fatalf("no result names %q: %+v", tc.names, results)
			}
		})
	}
}

// With a resources file each resource is probed at its own URL and its results name it; the root
// metadata must answer 404, and a document there fails, as something in front of the proxy serves it
// (ADR-0035 §5).
func TestSelfProbeOfAResourcesFileNamesEachResourceAndWantsNoRootMetadata(t *testing.T) {
	for _, c := range []struct {
		name   string
		root   bool // the root metadata serves a document
		status Status
	}{
		{"the root answers 404", false, Pass},
		{"the root serves a document", true, Fail},
	} {
		t.Run(c.name, func(t *testing.T) {
			origin := serve(t, proxy{noRoot: !c.root})
			res, _ := url.Parse(origin + "/mcp")
			got := probeResults(t, http.DefaultClient, Target{Resources: []NamedResource{{Name: "m", URL: res}}, Issuer: origin, HostsSetting: "HOSTS_SETTING"})
			for _, name := range []string{prmInserted + "/m", challenge + "/m", asRFC8414, asOpenID, hostHeader} {
				if got[name].Status != Pass {
					t.Errorf("%s: %+v, want pass", name, got[name])
				}
			}
			root := got[prmRoot]
			if root.Status != c.status || c.root && !strings.Contains(root.Fix, "something in front of it") {
				t.Errorf("root metadata: %+v, want %s", root, c.status)
			}
		})
	}
}

// The discovery document can come from something other than the proxy, so doctor fetches the keys it names only from
// the public URL's own scheme, host and port (#1321).
func TestSelfProbeFetchesTheKeysOnlyFromThePublicURLsOwnAddress(t *testing.T) {
	asked := make(chan string, 10)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.URL.String() }))
	t.Cleanup(elsewhere.Close)
	got := probeSigning(t, proxy{jwksKey: "k1", jwksURI: elsewhere.URL + "/.well-known/jwks.json"}, "k1")[keysByDisco]
	if got.Status != Fail || len(asked) != 0 {
		t.Fatalf("%+v, %d requests to the other address; want fail and none", got, len(asked))
	}
}

// Two URLs have one address when their scheme, host and port are the same, however each is written.
func TestSameOriginComparesSchemeHostAndPort(t *testing.T) {
	for url, want := range map[string]bool{
		"https://mcp.example.com/jwks": true, "https://MCP.example.com:443/jwks": true,
		"http://mcp.example.com/jwks": false, "https://mcp.example.com:8443/jwks": false, "https://other.example/jwks": false,
		"https://mcp.example.com.other.example/jwks": false, "https://mcp.example.com@other.example/jwks": false, "/jwks": false, "https:///jwks": false, "": false, "%": false,
	} {
		if got := sameOrigin(url, "https://mcp.example.com"); got != want {
			t.Errorf("sameOrigin(%q) = %v, want %v", url, got, want)
		}
	}
}
