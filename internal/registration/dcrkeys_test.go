package registration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// A registered client's jwks_uri is fetched once, not on every authentication at /token and
// /revoke (#1176): each lookup of the client shares one key set until DCRKeysTTL, and another
// client has its own.
func TestARegisteredClientsKeysAreFetchedOnceUntilTheyExpire(t *testing.T) {
	e := newAuthEnv(t)
	var fetches atomic.Int32
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write([]byte(publicJWKS(t, e.cert)))
	}))
	t.Cleanup(keys.Close)
	clock := newClock()
	r := e.dcrRegistry(&http.Client{Transport: rewrite(keys.URL)}, clock.Now)
	authenticate := func(id string) {
		t.Helper()
		if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil {
			t.Fatalf("authenticating %s: %v", id, err)
		}
	}
	a, b := registerWithJWKSURI(t, r), registerWithJWKSURI(t, r)
	for range 3 { // a lookup alone, as at /authorize, neither fetches nor fills the cache
		if _, err := r.Client(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(r.keys.sets); n != 0 || fetches.Load() != 0 {
		t.Fatalf("lookups without an authentication: %d key sets, %d fetches, want none", n, fetches.Load())
	}
	for range 3 {
		authenticate(a)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("three authentications fetched the jwks_uri %d times, want once", got)
	}
	authenticate(b)
	if got := fetches.Load(); got != 2 {
		t.Fatalf("a second client: %d fetches in all, want its own one", got)
	}
	clock.Set(now.Add(DCRKeysTTL - time.Second))
	authenticate(a)
	if got := fetches.Load(); got != 2 {
		t.Fatalf("before DCRKeysTTL: %d fetches, want the kept key set", got)
	}
	clock.Set(now.Add(DCRKeysTTL))
	authenticate(a)
	if got := fetches.Load(); got != 3 {
		t.Fatalf("at DCRKeysTTL: %d fetches, want the key set fetched again", got)
	}
}

// A registered client that replaces its key under the same key ID, which KeySet refetches
// for only after an hour, authenticates with the new key once its kept key set expires, at DCRKeysTTL (#1230): it is
// locked out for at most a minute, not for as long as a longer-lived cache would keep the old key.
func TestARegisteredClientsReplacedKeyVerifiesWithinAMinute(t *testing.T) {
	if DCRKeysTTL != time.Minute {
		t.Fatalf("DCRKeysTTL (idp.MinJWKSRefresh) is %v; the docs and CHANGELOG say a minute, and the refetch for an unknown key ID at most once a minute", DCRKeysTTL)
	}
	e := newAuthEnv(t)
	signer := e.cert
	var served atomic.Pointer[string]
	jwks := publicJWKS(t, signer)
	served.Store(&jwks)
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*served.Load()))
	}))
	t.Cleanup(keys.Close)
	clock := newClock()
	r := e.dcrRegistry(&http.Client{Transport: rewrite(keys.URL)}, clock.Now)
	id := registerWithJWKSURI(t, r)
	authenticate := func() error { return e.authAs(t, r, id, signer, clock.Now()) }
	if err := authenticate(); err != nil {
		t.Fatalf("the first key: %v", err)
	}
	signer = fakeidp.NewCertificate(t) // a new key under the same key ID, k0
	rotated := publicJWKS(t, signer)
	served.Store(&rotated)
	clock.Set(now.Add(DCRKeysTTL - time.Second))
	if err := authenticate(); err == nil || !strings.Contains(err.Error(), "JWT signature") {
		t.Fatalf("the new key against the kept key set: %v, want the old key's signature failure the test bounds", err)
	}
	clock.Set(now.Add(DCRKeysTTL))
	if err := authenticate(); err != nil {
		t.Fatalf("the new key at DCRKeysTTL: %v, want the key set fetched again", err)
	}
}

// A CIMD client's key set lives as long as its document, a day at most, but a key the client withdraws
// is refused once the set is an hour old (#1300). The key server is the second copy of the one in
// TestARegisteredClientsReplacedKeyVerifiesWithinAMinute.
func TestACIMDClientsWithdrawnKeyIsRefusedAfterAnHour(t *testing.T) {
	e := newAuthEnv(t)
	var served atomic.Pointer[string]
	jwks := publicJWKS(t, e.cert)
	served.Store(&jwks)
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*served.Load()))
	}))
	t.Cleanup(keys.Close)
	clock := newClock()
	document := &fakeFetch{replies: map[string][]reply{cimdID: {{cache: "max-age=86400", body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks"})}}}}
	r := NewCIMDRegistry(CIMDConfig{Fetch: document, KeysClient: &http.Client{Transport: rewrite(keys.URL)}, JTI: e.jti, Now: clock.Now})
	authenticate := func() error { return e.authAs(t, r, cimdID, e.cert, clock.Now()) }
	if err := authenticate(); err != nil {
		t.Fatalf("while the key is listed: %v", err)
	}
	none := `{"keys":[]}`
	served.Store(&none)
	clock.Advance(time.Hour - time.Second)
	if err := authenticate(); err != nil {
		t.Fatalf("just under an hour after the last load: %v, want the set still in use", err)
	}
	clock.Advance(time.Second)
	if err := authenticate(); !errors.Is(err, ErrInvalidClient) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("an hour after the last load: %v, want the withdrawn key refused", err)
	}
	if n := document.calls.Load(); n != 1 {
		t.Fatalf("the document was fetched %d times: the refusal may be the new document's", n)
	}
}

// A client's jwks_uri that fails is not fetched again for the same authentication, though a 503 is
// worth retrying from an IdP (docs/reference/outbound-connections.md; #1253): the host is the
// client's, whether a registration or a CIMD document names it.
func TestAClientsJWKSURIIsNotRetried(t *testing.T) {
	e := newAuthEnv(t)
	var fetches unavailable
	keys := &http.Client{Transport: &fetches}
	clock := func() time.Time { return now }
	dcr := e.dcrRegistry(keys, clock)
	document := &fakeFetch{replies: map[string][]reply{cimdID: {{body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks"})}}}}
	for _, tc := range []struct {
		name string
		r    Registry
		id   string
	}{
		{"a registered client", dcr, registerWithJWKSURI(t, dcr)},
		{"a CIMD client", NewCIMDRegistry(CIMDConfig{Fetch: document, KeysClient: keys, JTI: e.jti, Now: clock}), cimdID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := fetches.Load()
			if err := e.authAs(t, tc.r, tc.id, e.cert, now); !errors.Is(err, ErrUnavailable) || fetches.Load() != before+1 {
				t.Fatalf("err %v after %d fetches, want ErrUnavailable after 1", err, fetches.Load()-before)
			}
		})
	}
}

// dcrRegistry is a DCR registry on an empty store that fetches each jwks_uri with keys.
func (e *authEnv) dcrRegistry(keys *http.Client, now func() time.Time) *DCRRegistry {
	return NewDCRRegistry(DCRConfig{Store: memory.New(), KeysClient: keys, JTI: e.jti, Now: now, Scopes: []string{"mcp"}})
}

// registerWithJWKSURI registers a private_key_jwt client whose keys are at a jwks_uri and returns its ID.
func registerWithJWKSURI(t *testing.T, r *DCRRegistry) string {
	t.Helper()
	reg, err := r.Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.example/jwks"}`))
	if err != nil {
		t.Fatal(err)
	}
	return reg.ClientID
}

// unavailable answers every request 503 and counts them, without a connection: a slow one would use
// up the time a retry has, and hide it.
type unavailable struct{ atomic.Int32 }

func (u *unavailable) RoundTrip(r *http.Request) (*http.Response, error) {
	u.Add(1)
	return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
}

// The cache holds at most MaxDCRKeySets: a full one drops the expired sets first, then the one used
// least recently, so registering many clients and authenticating each once cannot push out a client
// in steady use. A key set is kept per client and jwks_uri.
func TestTheRegisteredClientsKeySetsAreBounded(t *testing.T) {
	if MaxDCRKeySets != 1000 {
		t.Fatalf("MaxDCRKeySets %d, want the 1,000 docs/reference/outbound-connections.md gives (#1253)", MaxDCRKeySets)
	}
	clock := newClock()
	c := &dcrKeySets{now: clock.Now}
	const uri = "https://keys.example/jwks"
	a1, a2 := c.get("a", uri), c.get("a", uri)
	if a1 != a2 || a1 == c.get("a", "https://keys.example/other") || a1 == c.get("b", uri) {
		t.Fatal("want one key set per client and jwks_uri")
	}
	c = &dcrKeySets{now: clock.Now}
	first := c.get("0", uri)
	for i := 1; i < MaxDCRKeySets; i++ {
		clock.Advance(time.Millisecond)
		c.get(fmt.Sprint(i), uri)
	}
	clock.Advance(time.Millisecond)
	if c.get("0", uri) != first { // in use again: now the most recently used
		t.Fatal("a kept key set was rebuilt")
	}
	clock.Advance(time.Millisecond)
	c.get("one more", uri)
	if len(c.sets) != MaxDCRKeySets {
		t.Fatalf("%d key sets, want MaxDCRKeySets (%d)", len(c.sets), MaxDCRKeySets)
	}
	if _, ok := c.sets["1\x00"+uri]; ok {
		t.Fatal("the least recently used key set was kept past the cap")
	}
	if _, ok := c.sets["0\x00"+uri]; !ok {
		t.Fatal("the oldest key set, used since, was dropped instead of the least recently used")
	}
	second := c.sets["2\x00"+uri].keys
	clock.Advance(time.Millisecond)
	c.get("and another", uri)
	if c.get("2", uri) == second {
		t.Fatal("a dropped key set came back")
	}
	clock.Advance(DCRKeysTTL)
	c.get("after", uri)
	if len(c.sets) != 1 {
		t.Fatalf("%d key sets after every other one expired, want only the new one", len(c.sets))
	}
}
