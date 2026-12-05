package fakeidp

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// KeyHeaders forges tokens that offer a verifier an attacker's key through each JOSE header that can
// name or carry one (RFC 7515 §4.1.2–4.1.6): jku and x5u point at it by URL, jwk and x5c embed it.
// byward takes keys only from a configured or discovered JWKS (ASVS 5.0.0 9.1.3), so a verifier
// must refuse every forgery, and never fetch either URL. The attacker's server serves the key at
// both URLs, so a verifier that followed one would find a key that verifies. It is on loopback:
// Fetches counts only a fetcher that would reach it, not one the SSRF guard stops first.
type KeyHeaders struct {
	cert    *Certificate
	srv     *httptest.Server
	fetches atomic.Int64
}

// NewKeyHeaders starts the attacker's server, closed when the test ends.
func NewKeyHeaders(t testing.TB) *KeyHeaders {
	t.Helper()
	k := &KeyHeaders{cert: NewCertificate(t)}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.fetches.Add(1)
		switch r.URL.Path {
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{k.jwk(r.URL.Query().Get("kid"))}})
		case "/cert.pem":
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: k.cert.X509.Raw})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(k.srv.Close)
	return k
}

// keyHeaders are the JOSE headers that can name or carry a key (RFC 7515 §4.1.2–4.1.6).
var keyHeaders = []string{"jku", "x5u", "jwk", "x5c"}

// Forge returns valid's header and claims signed with the attacker's key instead, once per key
// header, by the header's name. alg, kid and typ stay valid's, so only the key differs.
func (k *KeyHeaders) Forge(t testing.TB, valid string) map[string]string {
	t.Helper()
	j, err := parseJWS(valid)
	if err != nil {
		t.Fatalf("fakeidp: forge: %v", err)
	}
	forged := map[string]string{}
	for _, name := range keyHeaders {
		if _, ok := j.header[name]; ok {
			t.Fatalf("fakeidp: forge: the valid token already has a %s header", name)
		}
		h := map[string]any{name: k.offer(name, j.str("kid"))}
		for hk, hv := range j.header {
			h[hk] = hv
		}
		s, err := signRSA(k.cert.Key, j.str("alg"), h, j.claims)
		if err != nil {
			t.Fatalf("fakeidp: forge %s: %v", name, err)
		}
		forged[name] = s
	}
	return forged
}

// Refused forges valid once per key header and runs refused on each forgery, as a subtest named
// after the header; then it fails t if the attacker's server had a request. Whether valid itself is
// accepted is the caller's control: what accepted means differs by verifier.
func (k *KeyHeaders) Refused(t *testing.T, valid string, refused func(t *testing.T, header, forged string)) {
	t.Helper()
	forged := k.Forge(t, valid)
	for _, h := range keyHeaders {
		t.Run(h, func(t *testing.T) { refused(t, h, forged[h]) })
	}
	if n := k.Fetches(); n != 0 {
		t.Errorf("the attacker's server had %d requests, want none", n)
	}
}

// offer is the value of the key header name that offers the attacker's key for kid.
func (k *KeyHeaders) offer(name, kid string) any {
	switch name {
	case "jku":
		return k.srv.URL + "/jwks.json?kid=" + kid
	case "x5u":
		return k.srv.URL + "/cert.pem"
	case "jwk":
		return k.jwk(kid)
	default: // x5c
		return []string{base64.StdEncoding.EncodeToString(k.cert.X509.Raw)}
	}
}

// Fetches is how many requests the attacker's server has had.
func (k *KeyHeaders) Fetches() int64 { return k.fetches.Load() }

// jwk encodes the key as signingKey.jwk (jose.go) does, without its fixed alg: assertions are PS256.
func (k *KeyHeaders) jwk(kid string) map[string]any {
	pub := &k.cert.Key.PublicKey
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig",
		"n": b64.EncodeToString(pub.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}
}
