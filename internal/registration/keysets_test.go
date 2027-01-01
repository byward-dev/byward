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

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/roundtrip"
)

// A registered client's jwks_uri is fetched once, not on every authentication at /token and
// /revoke (#1176): each lookup shares one key set, which is loaded again at DCRKeysTTL, and so does
// another client with the same jwks_uri (#1406).
func TestARegisteredClientsKeysAreFetchedOnceUntilTheyExpire(t *testing.T) {
	e := newAuthEnv(t)
	var fetches atomic.Int32
	keys := keyServer(t, func() string { fetches.Add(1); return publicJWKS(t, e.cert) })
	clock := newClock()
	r := e.dcrRegistry(keys, clock.Now)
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
	if n := len(r.cfg.Keys.sets); n != 0 || fetches.Load() != 0 {
		t.Fatalf("lookups without an authentication: %d key sets, %d fetches, want none", n, fetches.Load())
	}
	for range 3 {
		authenticate(a)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("three authentications fetched the jwks_uri %d times, want once", got)
	}
	authenticate(b)
	if got := fetches.Load(); got != 1 {
		t.Fatalf("a second client with the same jwks_uri: %d fetches in all, want the same key set", got)
	}
	clock.Set(now.Add(DCRKeysTTL - time.Second))
	authenticate(a)
	if got := fetches.Load(); got != 1 {
		t.Fatalf("before DCRKeysTTL: %d fetches, want the kept key set", got)
	}
	clock.Set(now.Add(DCRKeysTTL))
	authenticate(a)
	if got := fetches.Load(); got != 2 {
		t.Fatalf("at DCRKeysTTL: %d fetches, want the key set fetched again", got)
	}
}

// A registered client that replaces its key under the same key ID authenticates with the new key once its kept key set is loaded again, at DCRKeysTTL (#1230): it is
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
	clock := newClock()
	r := e.dcrRegistry(keyServer(t, func() string { return *served.Load() }), clock.Now)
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

// However long a CIMD client's document may be cached, a key the client withdraws is refused once the keys
// are an hour old (#1300).
func TestACIMDClientsWithdrawnKeyIsRefusedAfterAnHour(t *testing.T) {
	e := newAuthEnv(t)
	var served atomic.Pointer[string]
	jwks := publicJWKS(t, e.cert)
	served.Store(&jwks)
	clock := newClock()
	r, document := e.cimdRegistry(keyServer(t, func() string { return *served.Load() }), clock.Now, "max-age=86400", keysURI)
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

// A CIMD client's keys are loaded again once they are as old as its document may be cached, so a withdrawn
// key is refused then, not only after an hour.
func TestACIMDClientsWithdrawnKeyIsRefusedAfterItsDocumentsCacheTime(t *testing.T) {
	e := newAuthEnv(t)
	var served atomic.Pointer[string]
	jwks, none := publicJWKS(t, e.cert), `{"keys":[]}`
	served.Store(&jwks)
	clock := newClock()
	r, document := e.cimdRegistry(keyServer(t, func() string { return *served.Load() }), clock.Now, "max-age=60", keysURI)
	if err := e.authAs(t, r, cimdID, e.cert, clock.Now()); err != nil {
		t.Fatalf("while the key is listed: %v", err)
	}
	served.Store(&none)
	clock.Advance(MinCIMDTTL)
	err := e.authAs(t, r, cimdID, e.cert, clock.Now())
	if n := document.calls.Load(); n != 2 || !errors.Is(err, ErrInvalidClient) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err %v after %d document fetches, want the withdrawn key refused after 2", err, n)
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
	cimd, _ := e.cimdRegistry(keys, clock, "", keysURI)
	for _, tc := range []struct {
		name string
		r    Registry
		id   string
	}{
		{"a registered client", dcr, registerWithJWKSURI(t, dcr)},
		{"a CIMD client", cimd, cimdID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := fetches.Load()
			if err := e.authAs(t, tc.r, tc.id, e.cert, now); !errors.Is(err, ErrUnavailable) || fetches.Load() != before+1 {
				t.Fatalf("err %v after %d fetches, want ErrUnavailable after 1", err, fetches.Load()-before)
			}
		})
	}
}

// keyServer is the client that fetches every jwks_uri, as what jwks returns at the time.
func keyServer(t *testing.T, jwks func() string) *http.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(jwks())) }))
	t.Cleanup(srv.Close)
	return &http.Client{Transport: rewrite(srv.URL)}
}

// dcrRegistry is a DCR registry on an empty store that fetches each jwks_uri with keys.
func (e *authEnv) dcrRegistry(keys *http.Client, now func() time.Time) *DCRRegistry {
	return NewDCRRegistry(DCRConfig{Store: memory.New(), Keys: NewKeySets(keys, now), JTI: e.jti, Now: now, Scopes: []string{"mcp"}})
}

// keysURI is the jwks_uri of registerWithJWKSURI's clients, and of cimdRegistry's in most tests.
const keysURI = "https://keys.example/jwks"

// cimdRegistry is a CIMD registry whose client cimdID authenticates with the keys at a jwks_uri, which it
// fetches with keys. Each fetch of its document, cached as cache says, names the next of uris, and the
// last one from then on.
func (e *authEnv) cimdRegistry(keys *http.Client, now func() time.Time, cache string, uris ...string) (*CIMDRegistry, *fakeFetch) {
	f := &fakeFetch{replies: map[string][]reply{}}
	for _, uri := range uris {
		f.replies[cimdID] = append(f.replies[cimdID], reply{cache: cache, body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": uri})})
	}
	return NewCIMDRegistry(CIMDConfig{Fetch: f, Keys: NewKeySets(keys, now), JTI: e.jti, Now: now}), f
}

// registerWithJWKSURI registers a private_key_jwt client whose keys are at a jwks_uri and returns its ID.
func registerWithJWKSURI(t *testing.T, r *DCRRegistry) string {
	t.Helper()
	return registerWithKeysAt(t, r, keysURI)
}

func registerWithKeysAt(t *testing.T, r *DCRRegistry, uri string) string {
	t.Helper()
	reg, err := r.Register(context.Background(), keyedRegistration(`"jwks_uri":"`+uri+`"`))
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

// keysAt is a jwks_uri of its own for each name, at one site.
func keysAt(name any) string { return fmt.Sprintf("https://keys.example/%v", name) }

// The cache holds at most MaxKeySets: a full one drops the one used least recently. A key set is kept
// per jwks_uri.
func TestTheClientsKeySetsAreBounded(t *testing.T) {
	if MaxKeySets != 1000 {
		t.Fatalf("MaxKeySets %d, want the 1,000 docs/reference/outbound-connections.md gives (#1253)", MaxKeySets)
	}
	clock := newClock()
	c := NewKeySets(&http.Client{Transport: &unavailable{}}, clock.Now)
	get := func(uri string) *idp.KeySet {
		t.Helper()
		s, err := c.get(uri, false)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := get(keysAt(0))
	if first != get(keysAt(0)) || first == get(keysAt(1)) {
		t.Fatal("want one key set per jwks_uri")
	}
	c = NewKeySets(&http.Client{Transport: &unavailable{}}, clock.Now)
	start := clock.Now()
	first = get(keysAt(0))
	for i := 1; i < MaxKeySets; i++ {
		clock.Advance(time.Millisecond)
		if s := get(keysAt(i)); i == 2 {
			_, _ = s.Key(context.Background(), "k") // the only one whose jwks_uri is requested
		}
	}
	clock.Advance(time.Millisecond)
	if get(keysAt(0)) != first { // in use again: now the most recently used
		t.Fatal("a kept key set was rebuilt")
	}
	clock.Advance(time.Millisecond)
	get(keysAt("one more"))
	if len(c.sets) != MaxKeySets {
		t.Fatalf("%d key sets, want MaxKeySets (%d)", len(c.sets), MaxKeySets)
	}
	if _, ok := c.sets[keysAt(1)]; ok {
		t.Fatal("the least recently used key set was kept past the cap")
	}
	if _, ok := c.sets[keysAt(0)]; !ok {
		t.Fatal("the oldest key set, used since, was dropped instead of the least recently used")
	}
	clock.Advance(time.Millisecond)
	get(keysAt("and another"))
	if s, err := c.get(keysAt(2), false); !errors.Is(err, idp.ErrKeysUnavailable) || !keysTransient(err) {
		t.Fatalf("a key set dropped within a minute of its request: %v, %v; want it unavailable for now", s, err)
	}
	clock.Advance(time.Millisecond)
	get(keysAt("yet another"))                                    // drops 3, whose jwks_uri nobody asked for
	get(keysAt(3))                                                // so it is built again at once
	clock.Set(start.Add(2*time.Millisecond + idp.MinJWKSRefresh)) // a minute after its request, not after it was dropped
	get(keysAt(2))
}

// The cap holds when every key set is of a client in use: the one used least recently goes. Clients not
// in use then take one place between them, however many there are (#1308).
func TestTheKeySetsOfClientsInUseAreBoundedToo(t *testing.T) {
	clock := newClock()
	c := NewKeySets(nil, clock.Now)
	get := func(name string, inUse bool) {
		t.Helper()
		clock.Advance(time.Millisecond)
		if _, err := c.get(keysAt(name), inUse); err != nil {
			t.Fatal(err)
		}
	}
	for i := range MaxKeySets {
		get(fmt.Sprint(i), true)
	}
	get("one-more-in-use", true)
	for i := range 3 {
		get(fmt.Sprint("stranger-", i), false)
	}
	if len(c.sets) != MaxKeySets {
		t.Fatalf("%d key sets, want MaxKeySets (%d)", len(c.sets), MaxKeySets)
	}
	for name, want := range map[string]bool{"0": false, "1": false, "2": true, "one-more-in-use": true, "stranger-1": false, "stranger-2": true} {
		if _, ok := c.sets[keysAt(name)]; ok != want {
			t.Errorf("the key set of %q kept: %v, want %v", name, ok, want)
		}
	}
}

// A key set counts as that of a client in use from that client's next lookup on, also when it was built
// before (#1308), and a stranger who names the same jwks_uri later does not undo that (#1406).
func TestAClientThatComesIntoUseKeepsItsKeySet(t *testing.T) {
	clock := newClock()
	c := NewKeySets(nil, clock.Now)
	get := func(name string, inUse bool) *idp.KeySet {
		t.Helper()
		clock.Advance(time.Millisecond)
		keys, err := c.get(keysAt(name), inUse)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	first := get("client", false)
	get("client", true)
	get("client", false)
	for i := range MaxKeySets {
		get(fmt.Sprint("stranger-", i), false)
	}
	if get("client", true) != first {
		t.Fatal("strangers pushed out the key set of a client that came into use")
	}
}

// A client in its first sign-in authenticates before it counts as in use. Its code redemption then
// marks the key set that loaded, so strangers do not push it out before the client's next request (#1406).
func TestAFirstSignInKeepsTheClientsKeySet(t *testing.T) {
	e := newAuthEnv(t)
	for name, client := range map[string]func(*http.Client, func() time.Time) (Registry, *KeySets, string){
		"registered": func(keys *http.Client, now func() time.Time) (Registry, *KeySets, string) {
			r := e.dcrRegistry(keys, now)
			return r, r.cfg.Keys, registerWithJWKSURI(t, r)
		},
		"CIMD": func(keys *http.Client, now func() time.Time) (Registry, *KeySets, string) {
			r, _ := e.cimdRegistry(keys, now, "max-age=86400", keysURI)
			return r, r.cfg.Keys, cimdID
		},
	} {
		t.Run(name, func(t *testing.T) {
			clock := newClock()
			var fetches atomic.Int32
			r, sets, id := client(keyServer(t, func() string { fetches.Add(1); return publicJWKS(t, e.cert) }), clock.Now)
			if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil {
				t.Fatal(err)
			}
			cl, err := r.Client(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if err := cl.(interface { // as the broker asks for it
				RecordUse(context.Context, time.Time) error
			}).RecordUse(context.Background(), clock.Now()); err != nil {
				t.Fatal(err)
			}
			for i := range MaxKeySets {
				clock.Advance(time.Millisecond)
				if _, err := sets.get(keysAt(i), false); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil || fetches.Load() != 1 {
				t.Fatalf("after strangers filled the cache: %v after %d fetches, want the kept keys", err, fetches.Load())
			}
		})
	}
}

// A CIMD client someone signed in with stays in use when its document names another jwks_uri, so strangers
// do not push that key set out either (#1406).
func TestASignedInCIMDClientsNewKeySetIsInUse(t *testing.T) {
	e := newAuthEnv(t)
	clock := newClock()
	const moved = "https://keys.example/moved"
	r, _ := e.cimdRegistry(keyServer(t, func() string { return publicJWKS(t, e.cert) }), clock.Now, "max-age=60", keysURI, moved)
	auth := func() {
		t.Helper()
		if err := e.authAs(t, r, cimdID, e.cert, clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	auth()
	if r.cfg.Keys.sets[keysURI].inUse {
		t.Error("the key set is in use before any sign-in")
	}
	r.recordUse(cimdID)
	clock.Advance(time.Minute)
	auth() // its document, fetched again, names the other jwks_uri
	if !r.cfg.Keys.sets[moved].inUse {
		t.Error("the signed-in client's new key set is not in use")
	}
}

// sharedKeys is a registered client and the CIMD client cimdID, whose document is cached as cache says,
// with one jwks_uri, and the registries they are in.
func (e *authEnv) sharedKeys(t *testing.T, keys *http.Client, now func() time.Time, cache string) (dcr *DCRRegistry, cimd *CIMDRegistry, registered string) {
	t.Helper()
	dcr = e.dcrRegistry(keys, now)
	cimd, _ = e.cimdRegistry(keys, now, cache, keysURI)
	cimd.cfg.Keys = dcr.cfg.Keys
	return dcr, cimd, registerWithJWKSURI(t, dcr)
}

// A stranger who names a client's jwks_uri first, spelled so that the key host refuses it, does not decide
// where the client's keys are fetched from (#1406).
func TestAStrangersSpellingOfAJWKSURIDoesNotLockTheClientOut(t *testing.T) {
	e := newAuthEnv(t)
	for name, spelling := range map[string]string{
		"a dot after the host":   "https://keys.example./jwks",
		"the host in upper case": "https://KEYS.example/jwks",
		"the path in upper case": "https://keys.example/JWKS",
		"a query string":         "https://keys.example/jwks?x",
		"a slash after the path": "https://keys.example/jwks/",
		"the port":               "https://keys.example:443/jwks",
		"an escape in the path":  "https://keys.example/%6Awks",
	} {
		t.Run(name, func(t *testing.T) {
			clock := newClock()
			next := keyServer(t, func() string { return publicJWKS(t, e.cert) }).Transport
			r := e.dcrRegistry(&http.Client{Transport: roundtrip.Func(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != keysURI {
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
				}
				return next.RoundTrip(r)
			})}, clock.Now)
			stranger, client := registerWithKeysAt(t, r, spelling), registerWithJWKSURI(t, r)
			if err := e.authAs(t, r, stranger, e.cert, clock.Now()); !errors.Is(err, ErrKeysRefused) {
				t.Fatalf("the spelling the key host refuses: %v, want ErrKeysRefused", err)
			}
			if err := e.authAs(t, r, client, e.cert, clock.Now()); err != nil {
				t.Fatalf("the client after it: %v", err)
			}
		})
	}
}

// Any number of clients that name one jwks_uri cost its host one request a minute, so a stranger who
// registers many with someone else's does not use up that site's budget (#1406).
func TestClientsThatShareAJWKSURICostOneRequestAMinute(t *testing.T) {
	e := newAuthEnv(t)
	clock := newClock()
	var fetches atomic.Int32
	dcr, cimd, _ := e.sharedKeys(t, keyServer(t, func() string { fetches.Add(1); return publicJWKS(t, e.cert) }), clock.Now, "max-age=86400")
	ids := make([]string, MaxKeySets)
	for i := range ids {
		ids[i] = registerWithJWKSURI(t, dcr)
	}
	form := e.assertion(t, fakeidp.NewCertificate(t), "PS256", nil)
	for minute := range 3 {
		for _, id := range ids {
			cl, err := dcr.Client(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			form.Set("client_id", id)
			if _, err := cl.Authenticate(context.Background(), form, http.Header{}, audience, clock.Now()); err == nil {
				t.Fatal("a made-up assertion was accepted")
			}
		}
		if err := e.authAs(t, cimd, cimdID, e.cert, clock.Now()); err != nil {
			t.Fatalf("the real client: %v", err)
		}
		if n := int(fetches.Load()); n != minute+1 {
			t.Fatalf("minute %d: %d requests in all, want one a minute", minute+1, n)
		}
		clock.Advance(time.Minute)
	}
}

// A stranger who names a client's jwks_uri can spend its one request a minute, for a made-up key ID or
// by registering: the client's new key is then seen at most a minute late, whenever it comes (#1406).
func TestStrangersDelayAClientsNewKeyByAMinuteAtMost(t *testing.T) {
	clock := newClock()
	var served atomic.Pointer[string]
	old := fakeidp.NewCertificate(t)
	before, after := publicJWKS(t, old), publicJWKS(t, old, fakeidp.NewCertificate(t))
	served.Store(&before)
	sets := NewKeySets(keyServer(t, func() string { return *served.Load() }), clock.Now)
	client := clientKeySet{sets: sets, uri: keysURI, rule: idp.Freshness{Reload: time.Hour, Failed: 24 * time.Hour}, inUse: func() bool { return true }}
	stranger := clientKeySet{sets: sets, uri: keysURI, rule: idp.Freshness{Reload: DCRKeysTTL}, inUse: func() bool { return false }}
	if _, err := stranger.Key(context.Background(), "made-up"); !errors.Is(err, idp.ErrUnknownKey) {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	served.Store(&after) // k1 is new, a second after the stranger spent the minute
	for waited := time.Duration(0); ; waited += time.Second {
		_, _ = stranger.Key(context.Background(), "made-up")
		_, err := client.Key(context.Background(), "k1")
		if err == nil {
			if waited != 59*time.Second {
				t.Fatalf("the new key was seen after %v, want 59s", waited)
			}
			break
		}
		if waited >= time.Minute {
			t.Fatalf("the new key after %v: %v, want it seen within a minute", waited, err)
		}
		clock.Advance(time.Second)
	}
}

// Clients that share a key set keep their own rule for it, whichever asks first (#1406): while the key
// host fails, a registered client's keys are refused once a minute old, and a CIMD client's, its document
// fetched again or not, once a day old; while a limit holds the request back, both once an hour old. A
// request held back after one that failed does not bring the registered client's back. So no mix of the two
// keeps a withdrawn key in use for longer.
func TestClientsThatShareAKeySetKeepTheirOwnRule(t *testing.T) {
	e := newAuthEnv(t)
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		cache            string
		failing          time.Duration // how long the requests fail; then they are held back
		registered, cimd time.Duration
	}{
		"the key host fails": {"max-age=86400", 2 * day, time.Minute, day},
		"the key host fails, the document is fetched again": {"max-age=60", 2 * day, time.Minute, day},
		"the requests are held back":                        {"max-age=86400", 0, time.Hour, time.Hour},
		"held back, the document is fetched again":          {"max-age=60", 0, time.Hour, time.Hour},
		"one fails, the next are held back":                 {"max-age=60", 2 * time.Minute, time.Minute, time.Hour},
	} {
		for _, cimdFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, CIMD first %v", name, cimdFirst), func(t *testing.T) {
				clock := newClock()
				start := clock.Now()
				var broken atomic.Bool
				server := keyServer(t, func() string { return publicJWKS(t, e.cert) })
				next := server.Transport
				keys := &http.Client{Transport: roundtrip.Func(func(r *http.Request) (*http.Response, error) {
					switch {
					case broken.Load() && clock.Now().Sub(start) >= tc.failing:
						return nil, idp.ErrNotSent
					case broken.Load():
						return (&unavailable{}).RoundTrip(r)
					}
					return next.RoundTrip(r)
				})}
				dcr, cimd, registered := e.sharedKeys(t, keys, clock.Now, tc.cache)
				type client struct {
					name  string
					r     Registry
					id    string
					until time.Duration
				}
				clients := []client{{"registered", dcr, registered, tc.registered}, {"CIMD", cimd, cimdID, tc.cimd}}
				if cimdFirst {
					clients[0], clients[1] = clients[1], clients[0]
				}
				for _, age := range []time.Duration{0, time.Minute - time.Second, time.Minute, 2 * time.Minute, time.Hour - time.Second, time.Hour, time.Hour + time.Minute, day - time.Second, day, day + time.Hour} {
					clock.Set(start.Add(age))
					for _, c := range clients {
						if err := e.authAs(t, c.r, c.id, e.cert, clock.Now()); (err == nil) != (age < c.until) || (err != nil && !errors.Is(err, ErrUnavailable)) {
							t.Errorf("%s, keys %v old: %v, want them used until %v old, then ErrUnavailable", c.name, age, err, c.until)
						}
					}
					broken.Store(true)
				}
			})
		}
	}
}

// The record of dropped key sets is bounded: a full one forgets those a minute old, then the oldest.
func TestTheRecordOfDroppedKeySetsIsBounded(t *testing.T) {
	if maxDroppedKeySets != 10_000 {
		t.Fatalf("maxDroppedKeySets %d, want one for each of the 10,000 clients that can be registered", maxDroppedKeySets)
	}
	c := NewKeySets(nil, newClock().Now)
	at := newClock().Now()
	for i := range maxDroppedKeySets {
		c.remember(fmt.Sprint(i), at.Add(time.Duration(i)*time.Microsecond), at)
	}
	later := at.Add(time.Second)
	c.remember("one more", later, later)
	_, oldest := c.dropped["0"]
	_, next := c.dropped["1"]
	if len(c.dropped) != maxDroppedKeySets || oldest || !next {
		t.Fatalf("%d dropped key sets, the oldest kept %v, the next %v; want %d without the oldest", len(c.dropped), oldest, next, maxDroppedKeySets)
	}
	later = later.Add(DCRKeysTTL)
	c.remember("after", later, later)
	if len(c.dropped) != 1 {
		t.Fatalf("%d dropped key sets once every other was a minute old, want only the new one", len(c.dropped))
	}
}

// More registered clients than the cache holds, asked in turn, have each jwks_uri fetched once a
// minute, as docs/reference/outbound-connections.md says, not at every request (#1308). A site each,
// so the budget per site is not what holds.
func TestCyclingThroughRegisteredClientsFetchesEachKeySetOnceAMinute(t *testing.T) {
	e := newAuthEnv(t)
	var fetches unavailable
	clock := newClock()
	r := e.dcrRegistry(NewFetchLimits(clock.Now).Client(&http.Client{Transport: &fetches}), clock.Now)
	ids := make([]string, MaxKeySets+1)
	for i := range ids {
		reg, err := r.Register(context.Background(), keyedRegistration(fmt.Sprintf(`"jwks_uri":"https://k%d.example/jwks"`, i)))
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = reg.ClientID
	}
	form := e.assertion(t, e.cert, "PS256", nil) // the keys are asked for before its claims are read
	cycle := func() {
		t.Helper()
		for _, id := range ids {
			cl, err := r.Client(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			form.Set("client_id", id)
			if _, err := cl.Authenticate(context.Background(), form, http.Header{}, audience, clock.Now()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("while its key host fails: %v, want ErrUnavailable", err)
			}
			clock.Advance(time.Millisecond)
		}
	}
	cycle()
	cycle()
	if n := int(fetches.Load()); n != len(ids) {
		t.Fatalf("%d fetches for %d clients asked twice within a minute, want one each", n, len(ids))
	}
	clock.Advance(DCRKeysTTL)
	cycle()
	if n := int(fetches.Load()); n != 2*len(ids) {
		t.Fatalf("%d fetches after another minute, want %d", n, 2*len(ids))
	}
}

// Assertions that nobody can verify, naming more jwks_uris than the cache holds, do not push out
// the key set of a client that has redeemed a code, nor once it is due for its next request: that one is
// counted as a held set's, when the site's requests for new ones are used up (#1308).
func TestMadeUpAssertionsDoNotPushOutTheKeysOfAClientInUse(t *testing.T) {
	e := newAuthEnv(t)
	clock := newClock()
	var fetches atomic.Int32
	limits := NewFetchLimits(clock.Now)
	r := e.dcrRegistry(limits.Client(keyServer(t, func() string { fetches.Add(1); return publicJWKS(t, e.cert) })), clock.Now)
	id := registerWithJWKSURI(t, r)
	cl, err := r.Client(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.(*dcrClient).RecordUse(context.Background(), clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil {
		t.Fatal(err)
	}
	form := e.assertion(t, fakeidp.NewCertificate(t), "PS256", nil)
	named := 0
	madeUp := func() {
		t.Helper()
		clock.Advance(time.Millisecond)
		named++
		other, err := r.Client(context.Background(), registerWithKeysAt(t, r, keysAt(named)))
		if err != nil {
			t.Fatal(err)
		}
		form.Set("client_id", other.ID())
		if _, err := other.Authenticate(context.Background(), form, http.Header{}, audience, clock.Now()); err == nil {
			t.Fatal("a made-up assertion was accepted")
		}
	}
	for range MaxKeySets {
		madeUp()
	}
	before := fetches.Load()
	if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil || fetches.Load() != before {
		t.Fatalf("the client in use: %v after %d more fetches, want its kept keys", err, fetches.Load()-before)
	}
	clock.Advance(DCRKeysTTL)
	madeUp() // the full cache makes room while the client's set is due
	useUp(t, limits, "keys.example", newFetches, MaxFetchesPerSite-1)
	before = fetches.Load()
	if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil || fetches.Load() != before+1 {
		t.Fatalf("the client in use, its set due: %v after %d more fetches, want one", err, fetches.Load()-before)
	}
}

// A registered client's minute runs from the request for its keys, not from when a limit first held one
// back, so its jwks_uri is never requested twice within a minute (#1308).
func TestARegisteredClientsMinuteRunsFromItsRequest(t *testing.T) {
	e := newAuthEnv(t)
	clock := newClock()
	var fetches atomic.Int32
	limits := NewFetchLimits(clock.Now)
	r := e.dcrRegistry(limits.Client(keyServer(t, func() string { fetches.Add(1); return publicJWKS(t, e.cert) })), clock.Now)
	id := registerWithJWKSURI(t, r)
	useUp(t, limits, "keys.example", newFetches, MaxFetchesPerSite)
	if err := e.authAs(t, r, id, e.cert, clock.Now()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("held back: %v, want ErrUnavailable", err)
	}
	for _, step := range []struct {
		after time.Duration
		want  int32
	}{{59 * time.Second, 1}, {time.Second, 1}, {58 * time.Second, 1}, {time.Second, 2}} {
		clock.Advance(step.after)
		if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil || fetches.Load() != step.want {
			t.Fatalf("%v later: %v after %d requests, want %d", step.after, err, fetches.Load(), step.want)
		}
	}
}
