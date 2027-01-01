package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/logging"
)

// Target is what the self-probe expects, from the proxy's configuration.
type Target struct {
	// Resource is the public MCP URL exactly as users enter it: the flat settings' one resource,
	// whose metadata the root serves too. Nil with a resources file.
	Resource *url.URL
	// Resources are a resources file's protected resources, each probed at its own URL; the root
	// metadata then answers 404, as no one resource owns it (ADR-0035 §5). Unused with Resource.
	Resources []NamedResource
	// Issuer is the broker's issuer.
	Issuer string
	// HostsSetting names the setting that lists extra accepted Host values, for the fix.
	HostsSetting string
	// AssertionKeyID is the key that signs identity assertions (an HTTP upstream); "" when there is
	// no assertion, and the discovery check is skipped.
	AssertionKeyID string
	// AssertionAlg is the signing key's algorithm, such as ES256 or ML-DSA-65.
	AssertionAlg string
	// AssertionJWKS are the paths of every JWKS document the proxy serves for the assertion (#817):
	// the one discovery names must hold the signing key, and every other must answer too, for
	// verifiers configured with its URL.
	AssertionJWKS []string
}

// NamedResource is a resources file's protected resource: its name and its public MCP URL.
type NamedResource struct {
	Name string
	URL  *url.URL
}

// maxMetadata bounds a metadata response (the 64 KB budget in docs/quality-lenses.md).
const maxMetadata = 64 << 10

// protocolVersion is sent on metadata requests, as the TypeScript SDK does (ADR-0013).
const protocolVersion = "2025-11-25"

const wellKnownResource = "/.well-known/oauth-protected-resource"

// SelfProbe fetches the proxy's metadata the way MCP clients do (ADR-0013 §8): protected resource
// metadata at the path-inserted and then the root URI (redirects are not followed), both authorization-server metadata
// documents, and an unauthenticated POST whose 401 must point at metadata that resolves. The URLs
// are built from the target here, as a client builds them, not taken from the proxy's code.
func SelfProbe(ctx context.Context, client *http.Client, t Target) []Result {
	// Redirects are reported, never followed: clients expect each document at its exact URL.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if t.Resource != nil {
		p := prober{ctx: ctx, client: &c, t: t, hostname: t.Resource.Host}
		origin := t.Resource.Scheme + "://" + t.Resource.Host
		pathInserted := origin + wellKnownResource + t.Resource.Path
		return p.finish([]Result{
			p.resourceMetadata(CheckResourceMetadataPathInserted, pathInserted, t.Resource),
			p.resourceMetadata(CheckResourceMetadataRoot, origin+wellKnownResource, t.Resource),
			p.serverMetadata(CheckServerMetadataRFC8414, strings.TrimSuffix(t.Issuer, "/")+"/.well-known/oauth-authorization-server"),
			p.serverMetadata(CheckServerMetadataOpenID, strings.TrimSuffix(t.Issuer, "/")+"/.well-known/openid-configuration"),
			p.challenge(t.Resource, pathInserted, origin+wellKnownResource),
		})
	}
	if len(t.Resources) == 0 {
		return nil
	}
	first := t.Resources[0].URL
	p := prober{ctx: ctx, client: &c, t: t, hostname: first.Host}
	origin := first.Scheme + "://" + first.Host
	var out []Result
	for _, r := range t.Resources {
		pathInserted := origin + wellKnownResource + r.URL.Path
		out = append(out, p.resourceMetadata(CheckResourceMetadataPathInserted, pathInserted, r.URL).For(r.Name), p.challenge(r.URL, pathInserted).For(r.Name))
	}
	out = append(out, p.noRootMetadata(origin+wellKnownResource),
		p.serverMetadata(CheckServerMetadataRFC8414, strings.TrimSuffix(t.Issuer, "/")+"/.well-known/oauth-authorization-server"),
		p.serverMetadata(CheckServerMetadataOpenID, strings.TrimSuffix(t.Issuer, "/")+"/.well-known/openid-configuration"))
	return p.finish(out)
}

// finish adds the checks that run after the metadata and challenge requests: the assertion keys'
// discovery, then the Host check, which reads what those requests got.
func (p *prober) finish(out []Result) []Result {
	t := p.t
	if t.AssertionKeyID != "" {
		out = append(out, p.assertionKeys(strings.TrimSuffix(t.Issuer, "/")+"/.well-known/openid-configuration"))
	}
	return append(out, p.host())
}

type prober struct {
	ctx      context.Context
	client   *http.Client
	t        Target
	hostname string // the public host every resource is reached at
	answered bool   // some request got a response
	misdHost bool   // a response was 421: the proxy did not accept the Host it was sent
}

// response is a fetched document; err is set when there was none worth reading.
type response struct {
	status int
	header http.Header
	body   []byte
	err    error
}

func (p *prober) do(method, target string, body io.Reader, header http.Header) response {
	req, err := http.NewRequestWithContext(p.ctx, method, target, body)
	if err != nil {
		return response{err: logging.URLError(err)}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := p.client.Do(req) // a redirect's unparsable Location fails here, quoted
	if err != nil {
		return response{err: logging.URLError(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	p.answered = true
	p.misdHost = p.misdHost || resp.StatusCode == http.StatusMisdirectedRequest
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	if err != nil {
		return response{status: resp.StatusCode, err: logging.BodyError(err)}
	}
	if len(b) > maxMetadata {
		return response{status: resp.StatusCode, err: fmt.Errorf("response is larger than %d bytes", maxMetadata)}
	}
	return response{status: resp.StatusCode, header: resp.Header, body: b}
}

// unreachable is the result for a request that got no response.
func (p *prober) unreachable(check Check, target string, err error) Result {
	return check.Result(Fail, "cannot reach "+logging.URL(target)+": "+err.Error(), "start the proxy, and check that the public URL's host resolves to it from where doctor runs")
}

// unexpected is the result for a response with the wrong status.
func (p *prober) unexpected(check Check, target string, r response, want int) Result {
	res := check.Result(Fail, fmt.Sprintf("%s answered %d, want %d", logging.URL(target), r.status, want), "")
	switch {
	case r.status == http.StatusMisdirectedRequest:
		res.Fix = "the proxy refused the Host header (421): make the reverse proxy in front of it forward the original Host, or add the Host it sends to " + p.t.HostsSetting
	case r.status >= 300 && r.status < 400:
		res.Message += " (redirect to " + redirectTarget(target, r.header.Get("Location")) + ")"
		res.Fix = "make whatever is in front of the proxy pass this path through unchanged; clients expect the document at this exact URL"
	case r.status == http.StatusNotFound:
		res.Fix = "route /.well-known/ on this host to the proxy; it is served by the proxy, not by the upstream"
	default:
		res.Fix = "check the proxy's log and whatever is in front of it for this request"
	}
	return res
}

// resourceMetadata fetches the protected resource metadata at target, which must name resource.
func (p *prober) resourceMetadata(check Check, target string, resource *url.URL) Result {
	r := p.do(http.MethodGet, target, nil, http.Header{"Mcp-Protocol-Version": {protocolVersion}})
	switch {
	case r.err != nil && r.status == 0:
		return p.unreachable(check, target, r.err)
	case r.err != nil:
		return check.Result(Fail, target+": "+r.err.Error(), "make whatever is in front of the proxy pass this path through unchanged; the proxy's own document is small")
	case r.status != http.StatusOK:
		return p.unexpected(check, target, r, http.StatusOK)
	}
	var doc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.Unmarshal(r.body, &doc); err != nil {
		return check.Result(Fail, target+" is not JSON: "+err.Error(), "make whatever is in front of the proxy pass this path through unchanged")
	}
	want := resource.String()
	switch {
	case doc.Resource != want:
		// RFC 9728 §3.3: a client must not use metadata whose resource differs.
		return check.Result(Fail, fmt.Sprintf("resource is %q, want %q; clients reject this metadata", doc.Resource, want), "set the public URL to the URL users enter, and make sure this host reaches this proxy")
	case len(doc.AuthorizationServers) == 0 || doc.AuthorizationServers[0] != p.t.Issuer:
		// Claude uses the first entry and does not fall back (ADR-0013).
		return check.Result(Fail, fmt.Sprintf("authorization_servers is %q, want %q first", doc.AuthorizationServers, p.t.Issuer), "make sure this host reaches this proxy and not another deployment")
	}
	return check.Result(Pass, target+" names resource "+want+" and issuer "+p.t.Issuer, "")
}

func (p *prober) serverMetadata(check Check, target string) Result {
	r := p.do(http.MethodGet, target, nil, http.Header{"Mcp-Protocol-Version": {protocolVersion}})
	switch {
	case r.err != nil && r.status == 0:
		return p.unreachable(check, target, r.err)
	case r.err != nil:
		return check.Result(Fail, target+": "+r.err.Error(), "make whatever is in front of the proxy pass this path through unchanged; the proxy's own document is small")
	case r.status != http.StatusOK:
		return p.unexpected(check, target, r, http.StatusOK)
	}
	var doc struct {
		Issuer             string   `json:"issuer"`
		IssParameter       bool     `json:"authorization_response_iss_parameter_supported"`
		CodeChallenge      []string `json:"code_challenge_methods_supported"`
		RevocationEndpoint string   `json:"revocation_endpoint"`
	}
	if err := json.Unmarshal(r.body, &doc); err != nil {
		return check.Result(Fail, target+" is not JSON: "+err.Error(), "make whatever is in front of the proxy pass this path through unchanged")
	}
	var problems []string
	if doc.Issuer != p.t.Issuer {
		// RFC 8414 §3.3: a client must not use metadata whose issuer differs.
		problems = append(problems, fmt.Sprintf("issuer is %q, want %q, so clients reject this metadata", doc.Issuer, p.t.Issuer))
	}
	if !doc.IssParameter {
		problems = append(problems, "authorization_response_iss_parameter_supported is not true")
	}
	if !slices.Contains(doc.CodeChallenge, "S256") {
		problems = append(problems, "code_challenge_methods_supported lacks S256")
	}
	if doc.RevocationEndpoint == "" {
		problems = append(problems, "revocation_endpoint is missing")
	}
	if len(problems) > 0 {
		return check.Result(Fail, strings.Join(problems, "; "), "make sure this host reaches this proxy and not another server")
	}
	return check.Result(Pass, target+" names issuer "+p.t.Issuer, "")
}

var resourceMetadataParam = regexp.MustCompile(`resource_metadata="([^"]*)"`)

// challenge sends an MCP request without a token to resource: the 401 must carry
// resource_metadata, one of accepted, and that URL must resolve to this resource's metadata
// (ADR-0013 §5, §8).
func (p *prober) challenge(resource *url.URL, accepted ...string) Result {
	check := CheckUnauthenticatedMCPRequest
	target := resource.String()
	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	r := p.do(http.MethodPost, target, body, http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {protocolVersion},
	})
	switch {
	case r.err != nil && r.status == 0:
		return p.unreachable(check, target, r.err)
	case r.status != http.StatusUnauthorized:
		res := p.unexpected(check, target, r, http.StatusUnauthorized)
		if r.status >= 200 && r.status < 300 {
			res.Fix = "the request reached an MCP server without a token: make sure the public URL reaches the proxy and not the upstream directly"
		}
		return res
	}
	m := resourceMetadataParam.FindStringSubmatch(r.header.Get("WWW-Authenticate"))
	if m == nil {
		return check.Result(Fail, "the 401 has no resource_metadata in WWW-Authenticate", "make whatever is in front of the proxy pass the WWW-Authenticate header through")
	}
	if !slices.Contains(accepted, m[1]) {
		// What answered may not be the proxy, so the URL it names is shown as a URL setting is: its
		// query, fragment and path parameters left out but marked, so a URL that differs only there still
		// reads as different from the one wanted (#1176). Its user information is left out unmarked.
		return check.Result(Fail, fmt.Sprintf("the 401 points at %s, want %s", logging.MarkedURL(m[1]), accepted[0]), "set the public URL to the URL users enter")
	}
	if res := p.resourceMetadata(check, m[1], resource); res.Status != Pass {
		return res
	}
	return check.Result(Pass, "401 with resource_metadata "+m[1]+", which resolves", "")
}

// host reports whether the proxy accepted the Host clients send; it runs after the requests above.
func (p *prober) host() Result {
	check := CheckHostHeader
	if !p.answered {
		return check.Result(Skip, "the proxy did not answer, so its Host check was not reached", "")
	}
	if p.misdHost {
		return check.Result(Fail, "the proxy answered 421: it did not accept the Host header it received for "+p.hostname, "make the reverse proxy in front of it forward the original Host, or add the Host it sends to "+p.t.HostsSetting)
	}
	return check.Result(Pass, "the proxy accepted Host "+p.hostname, "")
}

// noRootMetadata checks that the root protected resource metadata answers 404 with a resources
// file: no one resource owns it, and a document there would send clients of every resource to one
// (ADR-0035 §5).
func (p *prober) noRootMetadata(target string) Result {
	check := CheckResourceMetadataRoot
	r := p.do(http.MethodGet, target, nil, http.Header{"Mcp-Protocol-Version": {protocolVersion}})
	switch {
	case r.err != nil && r.status == 0:
		return p.unreachable(check, target, r.err)
	case r.status == http.StatusNotFound:
		return check.Result(Pass, target+" answers 404: with a resources file no one resource owns the root metadata", "")
	}
	res := p.unexpected(check, target, r, http.StatusNotFound)
	if r.status == http.StatusOK {
		res.Fix = "make sure this host reaches this proxy: with a resources file the proxy serves no root metadata, so something in front of it does"
	}
	return res
}

// sameOrigin reports whether the URLs a and b have one scheme, host and port, as host.Origin compares them.
func sameOrigin(a, b string) bool {
	u, errA := url.Parse(a)
	v, errB := url.Parse(b)
	return errA == nil && errB == nil && host.Origin(u.Scheme, u.Host) == host.Origin(v.Scheme, v.Host)
}

// assertionKeys follows OIDC discovery as a verifier that has nothing else does (MCP Toolbox's
// generic auth, OpenSearch's openid domain): the discovery document must name byward's issuer and a
// jwks_uri that serves the key signing the identity assertion (ADR-0016 amendment, #207).
func (p *prober) assertionKeys(target string) Result {
	check := CheckIdentityAssertionKeys
	r := p.do(http.MethodGet, target, nil, nil)
	switch {
	case r.err != nil && r.status == 0:
		return p.unreachable(check, target, r.err)
	case r.err != nil:
		return check.Result(Fail, target+": "+r.err.Error(), "make whatever is in front of the proxy pass this path through unchanged")
	case r.status != http.StatusOK:
		return p.unexpected(check, target, r, http.StatusOK)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(r.body, &doc); err != nil || doc.Issuer != p.t.Issuer || doc.JWKSURI == "" {
		return check.Result(Fail, target+" does not name the issuer "+p.t.Issuer+" and a jwks_uri, so a verifier that uses discovery cannot find the assertion keys", "make whatever is in front of the proxy pass this path through unchanged; the proxy's own document has both")
	}
	shown := logging.URL(doc.JWKSURI)         // what answered may not be the proxy, so the jwks_uri it names is shown as logs may
	if !sameOrigin(doc.JWKSURI, p.t.Issuer) { // so it is not fetched from another address either (#1321)
		return check.Result(Fail, target+" names the jwks_uri "+shown+", which is not on "+p.t.Issuer+": something other than the proxy answers there", "make whatever is in front of the proxy pass this path through unchanged; the proxy's own document names its keys on its own address")
	}
	k := p.do(http.MethodGet, doc.JWKSURI, nil, nil)
	switch {
	case k.err != nil && k.status == 0:
		return p.unreachable(check, doc.JWKSURI, k.err)
	case k.err != nil:
		return check.Result(Fail, shown+": "+k.err.Error(), "make whatever is in front of the proxy pass this path through unchanged")
	case k.status != http.StatusOK:
		return p.unexpected(check, doc.JWKSURI, k, http.StatusOK) // the raw URI is the base a relative redirect resolves against
	}
	type jwk struct {
		KeyID string `json:"kid"`
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	discovered := jwksPathOf(doc.JWKSURI)
	if err := json.Unmarshal(k.body, &set); err != nil || !slices.ContainsFunc(set.Keys, func(key jwk) bool { return key.KeyID == p.t.AssertionKeyID }) {
		return check.Result(Fail, shown+" does not serve the signing key "+p.t.AssertionKeyID+", so verifiers refuse every assertion", "route "+discovered+" on this host to the proxy, not to the upstream or another service")
	}
	// isJWKS: a JSON object with a keys array, empty included (the ES256 document while only ML-DSA
	// keys are loaded); a JSON catch-all such as {"error":"not found"} is not one.
	isJWKS := func(body []byte) bool {
		var other struct {
			Keys *[]json.RawMessage `json:"keys"`
		}
		return json.Unmarshal(body, &other) == nil && other.Keys != nil
	}
	others := ""
	for _, path := range p.t.AssertionJWKS {
		if path == discovered {
			continue
		}
		target := strings.TrimSuffix(p.t.Issuer, "/") + path
		switch o := p.do(http.MethodGet, target, nil, nil); {
		case o.err != nil && o.status == 0:
			return p.unreachable(check, target, o.err)
		case o.err != nil:
			return check.Result(Fail, target+": "+o.err.Error(), "make whatever is in front of the proxy pass this path through unchanged")
		case o.status != http.StatusOK:
			return p.unexpected(check, target, o, http.StatusOK)
		case !isJWKS(o.body):
			return check.Result(Fail, target+" is not a JWKS, so verifiers configured with it refuse the assertions its keys sign", "route "+path+" on this host to the proxy, not to the upstream or another service")
		}
		others += "; " + target + " answers too"
	}
	return check.Result(Pass, "discovery names "+shown+", which serves the signing key "+p.t.AssertionKeyID+" ("+p.t.AssertionAlg+")"+others, "")
}

// jwksPathOf is the path of a jwks_uri, for a fix that names where to route it; the proxy's default
// when it does not parse, which the fetch has already reported.
func jwksPathOf(uri string) string {
	if u, err := url.Parse(uri); err == nil && u.Path != "" {
		return u.Path
	}
	return "/.well-known/jwks.json"
}

// redirectTarget is where a redirect points, resolved against target, as logs may show it: a
// login page's Location can carry state or credentials.
func redirectTarget(target, location string) string {
	if location == "" {
		return "nowhere: no Location"
	}
	base, err := url.Parse(target)
	if err != nil {
		return logging.URL(location)
	}
	loc, err := base.Parse(location)
	if err != nil {
		return logging.InvalidURL
	}
	return logging.URL(loc.String())
}
