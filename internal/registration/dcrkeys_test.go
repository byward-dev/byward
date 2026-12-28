package registration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store/memory"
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
	clock := now
	r := NewDCRRegistry(DCRConfig{Store: memory.New(), KeysClient: &http.Client{Transport: rewrite(keys.URL)}, JTI: e.jti,
		Now: func() time.Time { return clock }, Scopes: []string{"mcp"}})
	register := func() string {
		t.Helper()
		reg, err := r.Register(context.Background(), []byte(`{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.example/jwks"}`))
		if err != nil {
			t.Fatal(err)
		}
		return reg.ClientID
	}
	authenticate := func(id string) {
		t.Helper()
		cl, err := r.Client(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		form := e.assertion(t, e.cert, "PS256", map[string]any{"iss": id, "sub": id, "iat": clock.Unix(), "exp": clock.Add(2 * time.Minute).Unix()})
		form.Set("client_id", id)
		if _, err := cl.Authenticate(context.Background(), form, http.Header{}, audience, clock); err != nil {
			t.Fatalf("authenticating %s: %v", id, err)
		}
	}
	a, b := register(), register()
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
	clock = now.Add(DCRKeysTTL - time.Second)
	authenticate(a)
	if got := fetches.Load(); got != 2 {
		t.Fatalf("before DCRKeysTTL: %d fetches, want the kept key set", got)
	}
	clock = now.Add(DCRKeysTTL)
	authenticate(a)
	if got := fetches.Load(); got != 3 {
		t.Fatalf("at DCRKeysTTL: %d fetches, want the key set fetched again", got)
	}
}

// The cache holds at most MaxDCRKeySets: a full one drops the expired sets first, then the one used
// least recently, so registering many clients and authenticating each once cannot push out a client
// in steady use. A key set is kept per client and jwks_uri.
func TestTheRegisteredClientsKeySetsAreBounded(t *testing.T) {
	clock := now
	c := &dcrKeySets{now: func() time.Time { return clock }}
	const uri = "https://keys.example/jwks"
	a1, a2 := c.get("a", uri), c.get("a", uri)
	if a1 != a2 || a1 == c.get("a", "https://keys.example/other") || a1 == c.get("b", uri) {
		t.Fatal("want one key set per client and jwks_uri")
	}
	c = &dcrKeySets{now: func() time.Time { return clock }}
	first := c.get("0", uri)
	for i := 1; i < MaxDCRKeySets; i++ {
		clock = clock.Add(time.Millisecond)
		c.get(fmt.Sprint(i), uri)
	}
	clock = clock.Add(time.Millisecond)
	if c.get("0", uri) != first { // in use again: now the most recently used
		t.Fatal("a kept key set was rebuilt")
	}
	clock = clock.Add(time.Millisecond)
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
	clock = clock.Add(time.Millisecond)
	c.get("and another", uri)
	if c.get("2", uri) == second {
		t.Fatal("a dropped key set came back")
	}
	clock = clock.Add(DCRKeysTTL)
	c.get("after", uri)
	if len(c.sets) != 1 {
		t.Fatalf("%d key sets after every other one expired, want only the new one", len(c.sets))
	}
}
