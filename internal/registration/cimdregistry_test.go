package registration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"code.dny.dev/ssrf"
	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/ssrfguard"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// fakeFetch answers each URL with the next scripted reply (the last one repeats) and counts fetches.
type fakeFetch struct {
	mu      sync.Mutex
	replies map[string][]reply
	calls   atomic.Int32
	max     atomic.Int64  // the size limit of the last fetch
	gate    chan struct{} // when set, every fetch waits for it
	gated   string        // when set, only the fetches of URLs with this prefix wait for gate
}

type reply struct {
	body  []byte
	cache string
	err   error
}

func (f *fakeFetch) Get(ctx context.Context, url string, maxBytes int64) (*ssrfguard.Response, error) {
	f.calls.Add(1)
	f.max.Store(maxBytes)
	if f.gate != nil && strings.HasPrefix(url, f.gated) {
		select {
		case <-f.gate:
			if err := ctx.Err(); err != nil { // a cancelled fetch always loses, not at random
				return nil, err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return nil, errors.New("fakeFetch: the gate never opened")
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	rs := f.replies[url]
	if len(rs) == 0 {
		return nil, &ssrfguard.StatusError{Code: http.StatusNotFound}
	}
	r := rs[0]
	if len(rs) > 1 {
		f.replies[url] = rs[1:]
	}
	if r.err != nil {
		return nil, r.err
	}
	if int64(len(r.body)) > maxBytes {
		return nil, ssrfguard.ErrTooLarge
	}
	return &ssrfguard.Response{Header: http.Header{"Cache-Control": {r.cache}}, Body: r.body}, nil
}

func newClock() *fakeclock.Clock { return fakeclock.New(time.Unix(1_800_000_000, 0)) }

func ok(cache string) reply { return reply{body: doc(nil), cache: cache} }
func transient() reply {
	return reply{err: &ssrfguard.StatusError{Code: http.StatusServiceUnavailable}}
}
func gone() reply       { return reply{err: &ssrfguard.StatusError{Code: http.StatusNotFound}} }
func forbidden() reply  { return reply{err: &ssrfguard.StatusError{Code: http.StatusForbidden}} }
func invalidDoc() reply { return reply{body: []byte(`{"client_id":"https://other.example/x"}`)} }
func newReg(f *fakeFetch, c *fakeclock.Clock, trusted, allowed []string) *CIMDRegistry {
	return NewCIMDRegistry(CIMDConfig{Fetch: f, TrustedHosts: trusted, AllowedHosts: allowed, JTI: NewStoreJTICache(memory.New()), Now: c.Now})
}

// step is one lookup after advancing the clock: whether it fetches and what it answers.
type step struct {
	after   time.Duration
	fetches int32 // total fetches after this step
	err     error // nil, ErrUnknownClient or ErrUnavailable
}

func TestCIMDCacheFollowsTheDocumentAndTheDraft(t *testing.T) {
	// The cache steps are literals: a copy is cached 1 min to 24 h, as docs/reference/outbound-connections.md
	// says. The error rows step MinCIMDRetry, which no doc gives a number for.
	for name, tc := range map[string]struct {
		replies []reply
		steps   []step
	}{
		"max-age is honoured": {[]reply{ok("public, max-age=300")}, []step{
			{0, 1, nil}, {299 * time.Second, 1, nil}, {time.Second, 2, nil}}},
		"VS Code's no-store,no-cache,max-age=0 is reused for the minimum": {[]reply{ok("no-store,no-cache,max-age=0")}, []step{
			{0, 1, nil}, {59 * time.Second, 1, nil}, {time.Second, 2, nil}}},
		"no header gets the minimum": {[]reply{ok("")}, []step{{0, 1, nil}, {59 * time.Second, 1, nil}, {time.Second, 2, nil}}},
		"a short max-age is raised to the minimum": {[]reply{ok("max-age=30")}, []step{
			{0, 1, nil}, {59 * time.Second, 1, nil}, {time.Second, 2, nil}}},
		"no-cache wins over a long max-age": {[]reply{ok("no-cache, max-age=300")}, []step{{0, 1, nil}, {59 * time.Second, 1, nil}, {time.Second, 2, nil}}},
		"no-store wins over a long max-age": {[]reply{ok("no-store, max-age=300")}, []step{{0, 1, nil}, {60 * time.Second, 2, nil}}},
		"a long max-age is clamped to a day": {[]reply{ok("max-age=31536000")}, []step{
			{0, 1, nil}, {24*time.Hour - time.Second, 1, nil}, {time.Second, 2, nil}}},
		"an error is not kept, and is refetched after MinCIMDRetry": {[]reply{gone(), ok("max-age=300")}, []step{
			{0, 1, ErrUnknownClient}, {MinCIMDRetry, 2, nil}}},
		"an invalid document is not kept, and is refetched after MinCIMDRetry": {[]reply{invalidDoc(), ok("max-age=300")}, []step{
			{0, 1, ErrUnknownClient}, {MinCIMDRetry, 2, nil}}},
		"a transient failure serves the last valid copy": {[]reply{ok("max-age=60"), transient()}, []step{
			{0, 1, nil}, {time.Minute, 2, nil}, {MaxCIMDStale - time.Minute - time.Second, 3, nil}, {time.Second, 3, ErrUnavailable}, {MinCIMDRetry, 4, ErrUnavailable}}},
		"a 4xx drops the cached copy, and the retry gap holds": {[]reply{ok("max-age=60"), gone()}, []step{
			{0, 1, nil}, {time.Minute, 2, ErrUnknownClient}, {time.Second, 2, ErrUnknownClient}}},
		"an invalid refetch drops the cached copy, and the retry gap holds": {[]reply{ok("max-age=60"), invalidDoc()}, []step{
			{0, 1, nil}, {time.Minute, 2, ErrUnknownClient}, {time.Second, 2, ErrUnknownClient}}},
		"a failing URL is not fetched again until MinCIMDRetry": {[]reply{transient()}, []step{
			{0, 1, ErrUnavailable}, {MinCIMDRetry - time.Second, 1, ErrUnavailable}, {time.Second, 2, ErrUnavailable}}},
		"a too large document is refused":                                    {[]reply{{body: doc(map[string]any{"pad": strings.Repeat("a", MaxCIMDDocBytes)})}}, []step{{0, 1, ErrUnknownClient}}},
		"an address the guard refuses is an unknown client, not unavailable": {[]reply{{err: ssrfguard.ErrRefused}}, []step{{0, 1, ErrUnknownClient}}},
		"a 404 stays an unknown client, not unavailable, during the retry gap": {[]reply{gone()}, []step{
			{0, 1, ErrUnknownClient}, {time.Second, 1, ErrUnknownClient}, {MinCIMDRetry, 2, ErrUnknownClient}}},
		"the last valid copy is served during the retry gap": {[]reply{ok("max-age=60"), transient()}, []step{
			{0, 1, nil}, {time.Minute, 2, nil}, {time.Second, 2, nil}}},
		"a 429 keeps the cached copy": {[]reply{ok("max-age=60"), {err: &ssrfguard.StatusError{Code: http.StatusTooManyRequests}}}, []step{
			{0, 1, nil}, {time.Minute, 2, nil}}},
		"a 403 keeps the cached copy for a day": {[]reply{ok("max-age=60"), forbidden()}, []step{
			{0, 1, nil}, {time.Minute, 2, nil}, {MaxCIMDStale - time.Minute, 3, ErrUnavailable}}},
		"a 403 without a copy is unavailable, not an unknown client": {[]reply{forbidden(), ok("")}, []step{
			{0, 1, ErrUnavailable}, {MinCIMDRetry, 2, nil}}},
		"a 410 drops the cached copy": {[]reply{ok("max-age=60"), {err: &ssrfguard.StatusError{Code: http.StatusGone}}}, []step{
			{0, 1, nil}, {time.Minute, 2, ErrUnknownClient}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeFetch{replies: map[string][]reply{cimdID: tc.replies}}
			c := newClock()
			r := newReg(f, c, nil, nil)
			for i, s := range tc.steps {
				c.Advance(s.after)
				cl, err := r.Client(context.Background(), cimdID)
				if (s.err == nil) != (err == nil) || (s.err != nil && !errors.Is(err, s.err)) || f.calls.Load() != s.fetches {
					t.Fatalf("step %d: err = %v (want %v), fetches = %d (want %d)", i, err, s.err, f.calls.Load(), s.fetches)
				}
				if err == nil && (cl.ID() != cimdID || !slices.Equal(cl.AuthMethods(), []AuthMethod{None})) {
					t.Fatalf("step %d: client %s, methods %v", i, cl.ID(), cl.AuthMethods())
				}
			}
		})
	}
}

func TestConcurrentLookupsShareOneFetch(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {ok("max-age=300")}}, gate: make(chan struct{})}
	c := newClock()
	r := newReg(f, c, nil, nil)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.Client(context.Background(), cimdID)
			errs <- err
		}()
	}
	waitForFetches(t, f, 1)
	waitForWaiters(t, r, 7) // every other lookup joined the fetch in flight
	close(f.gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestTrustFollowsTheOperatorsHostLists(t *testing.T) {
	const other = "https://other.example/client.json"
	for name, tc := range map[string]struct {
		trusted, allowed []string
		id               string
		trust            TrustLevel
		refused          bool
	}{
		"trusted host":                     {trusted: []string{"app.example"}, id: cimdID, trust: Verified},
		"upper-case host in the client ID": {trusted: []string{"app.example"}, id: "https://App.Example/oauth/client.json", trust: Verified},
		"trusted host, any case":           {trusted: []string{"App.Example"}, id: cimdID, trust: Verified},
		"any other host":                   {trusted: []string{"other.example"}, id: cimdID, trust: Domain},
		"allowed host":                     {allowed: []string{"app.example"}, id: cimdID, trust: Domain},
		"not on the allowlist":             {allowed: []string{"app.example"}, id: other, refused: true},
		"trusted counts as allowed":        {trusted: []string{"other.example"}, allowed: []string{"app.example"}, id: other, trust: Verified},
		"a subdomain is another host":      {trusted: []string{"example"}, id: cimdID, trust: Domain},
		"a parent is not trusted, either":  {trusted: []string{"oauth.app.example"}, id: cimdID, trust: Domain},
		// A2: one trailing dot on the client ID's host names the same host.
		"trusted, with a trailing dot":      {trusted: []string{"app.example"}, id: "https://app.example./oauth/client.json", trust: Verified},
		"allowed, with a trailing dot":      {allowed: []string{"app.example"}, id: "https://app.example./oauth/client.json", trust: Domain},
		"only one trailing dot is folded":   {trusted: []string{"app.example"}, id: "https://app.example../oauth/client.json", trust: Domain},
		"two trailing dots are not allowed": {allowed: []string{"app.example"}, id: "https://app.example../oauth/client.json", refused: true},
		// A percent-encoded Unicode host is refused, even where its xn-- form or its strings.ToLower
		// fold is listed: Go's fetcher dials its IDNA form, another host (#1172).
		"a Unicode host is not its trusted xn-- form": {trusted: []string{"xn--bcher-kva.example"}, id: "https://b%C3%BCcher.example/oauth/client.json", refused: true},
		"a Unicode host is not its allowed xn-- form": {allowed: []string{"xn--bcher-kva.example"}, id: "https://b%C3%BCcher.example/oauth/client.json", refused: true},
		"İ is not the trusted i it lowers to":         {trusted: []string{"evil.example"}, id: "https://ev%C4%B0l.example/oauth/client.json", refused: true},
		"İ is not the allowed i it lowers to":         {allowed: []string{"evil.example"}, id: "https://EV%C4%B0L.example/oauth/client.json", refused: true},
		"the Kelvin sign is not the trusted k":        {trusted: []string{"xn--bcher-kva.example"}, id: "https://xn--bcher-%E2%84%AAva.example/oauth/client.json", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			otherDoc := doc(map[string]any{"client_id": other})
			f := &fakeFetch{replies: map[string][]reply{cimdID: {ok("")}, other: {{body: otherDoc}}}}
			if _, ok := f.replies[tc.id]; !ok {
				f.replies[tc.id] = []reply{{body: doc(map[string]any{"client_id": tc.id})}}
			}
			c := newClock()
			cl, err := newReg(f, c, tc.trusted, tc.allowed).Client(context.Background(), tc.id)
			if tc.refused {
				if !errors.Is(err, ErrUnknownClient) || f.calls.Load() != 0 {
					t.Fatalf("err = %v, fetches = %d: want refused before fetching", err, f.calls.Load())
				}
				return
			}
			if err != nil || cl.Trust() != tc.trust || cl.ID() != tc.id {
				t.Fatalf("err = %v, client %v: want trust %v and ID %s", err, cl, tc.trust, tc.id)
			}
		})
	}
}

// A2 folds the trailing dot only for the trust check: the document's client_id must still be its URL
// exactly, so a document at https://app.example./… naming https://app.example/… is refused (the
// trust table's "trusted, with a trailing dot" row is the document naming itself).
func TestATrailingDotClientIDNeedsADocumentNamingItExactly(t *testing.T) {
	const dotted = "https://app.example./oauth/client.json"
	f := &fakeFetch{replies: map[string][]reply{dotted: {{body: doc(map[string]any{"client_id": cimdID})}}}}
	_, err := newReg(f, newClock(), []string{"app.example"}, nil).Client(context.Background(), dotted)
	if !errors.Is(err, ErrUnknownClient) || !errors.Is(err, ErrMetadataRefused) || !strings.Contains(err.Error(), "does not match the document URL") || f.calls.Load() != 1 {
		t.Fatalf("err = %v after %d fetches, want the fetched document refused for its client_id", err, f.calls.Load())
	}
}

func TestNonCIMDAndInvalidIDsAreNotFetched(t *testing.T) {
	f := &fakeFetch{}
	c := newClock()
	r := newReg(f, c, nil, nil)
	for _, id := range []string{"static-app", "http://app.example/client", "https://app.example/client?x=1", "https://:443/client"} {
		if _, err := r.Client(context.Background(), id); !errors.Is(err, ErrUnknownClient) {
			t.Errorf("%s: err = %v", id, err)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatalf("fetches = %d", f.calls.Load())
	}
}

func TestChainAsksStaticClientsFirst(t *testing.T) {
	// A static client may use a URL as its ID; the static registry answers without a fetch.
	static, err := LoadStatic("/c.json", files{"/c.json": `{"clients":[{"client_id":"` + cimdID + `","client_name":"Static","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]},
		{"client_id":"static-app","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"]}]}`}.read, NewStoreJTICache(memory.New()))
	if err != nil {
		t.Fatal(err)
	}
	const other = "https://app.example/other.json"
	f := &fakeFetch{replies: map[string][]reply{other: {{body: doc(map[string]any{"client_id": other})}}}}
	ch := Chain{static, newReg(f, newClock(), nil, nil)}
	if cl, err := ch.Client(context.Background(), cimdID); err != nil || cl.Name() != "Static" || f.calls.Load() != 0 {
		t.Fatalf("URL-shaped static client: %v %v, fetches %d", cl, err, f.calls.Load())
	}
	if cl, err := ch.Client(context.Background(), other); err != nil || cl.ID() != other {
		t.Fatalf("cimd: %v %v", cl, err)
	}
	if _, err := ch.Client(context.Background(), "nobody"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("unknown: %v", err)
	}
}

// A document listing several methods lets the client use any of them (draft -03 §5); keys come
// inline or from jwks_uri.
func TestCIMDClientsAuthenticateWithAnyListedMethod(t *testing.T) {
	e := newAuthEnv(t)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(publicJWKS(t, e.cert))) }))
	t.Cleanup(good.Close)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(down.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(gone.Close)
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	t.Cleanup(garbage.Close)
	jwksAt := map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks"}
	var weakSet jose.JSONWebKeySet
	_ = json.Unmarshal([]byte(weakJWKS(t)), &weakSet)
	weakSet.Keys[0].KeyID = "k0" // the assertion's kid: the key is found, then refused by the key rules
	weak, _ := json.Marshal(weakSet)
	weakKeys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(weak) }))
	t.Cleanup(weakKeys.Close)
	both := []string{"private_key_jwt", "none"}
	for name, tc := range map[string]struct {
		fields   map[string]any
		jwtOK    bool
		noneOK   bool
		keysFrom string
		keys     *http.Client // instead of keysFrom
		jwtErr   string       // in the private_key_jwt error, when set
		// unavailable: the private_key_jwt failure is temporary (ErrUnavailable, a 503 at /token);
		// otherwise any failure is a definite refusal.
		unavailable bool
		refused     bool // the keys are definitely unusable (ErrKeysRefused), not the assertion
	}{
		"inline keys, both methods": {fields: map[string]any{"token_endpoint_auth_methods_supported": both, "jwks": json.RawMessage(publicJWKS(t, e.cert))}, jwtOK: true, noneOK: true},
		"jwks_uri, jwt only":        {fields: map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks"}, jwtOK: true, keysFrom: good.URL},
		"none only":                 {fields: nil, noneOK: true},
		// A keys host that fails for now is a temporary failure, not a refused authentication.
		"jwks_uri answering 503":          {fields: jwksAt, keysFrom: down.URL, unavailable: true},
		"jwks_uri unreachable":            {fields: jwksAt, keysFrom: "", unavailable: true},
		"jwks_uri answering 404":          {fields: jwksAt, keysFrom: gone.URL, refused: true},
		"jwks_uri not JSON":               {fields: jwksAt, keysFrom: garbage.URL, refused: true},
		"jwks_uri serving a weak RSA key": {fields: jwksAt, keysFrom: weakKeys.URL, refused: true}, // breaks the registered-key rules
		// jwks_uri goes through the SSRF guard (whose refusal the key set's error carries as text).
		"jwks_uri on a private address": {fields: map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://127.0.0.1/jwks"},
			keys: ssrfguard.New(ssrfguard.Config{}).HTTPClient(), jwtErr: ssrf.ErrProhibitedIP.Error(), refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			keysClient := tc.keys
			if keysClient == nil {
				keysClient = &http.Client{Transport: rewrite(tc.keysFrom)}
			}
			f := &fakeFetch{replies: map[string][]reply{cimdID: {{body: doc(tc.fields)}}}}
			r := NewCIMDRegistry(CIMDConfig{Fetch: f, Keys: NewKeySets(keysClient, func() time.Time { return now }), JTI: e.jti, Now: func() time.Time { return now }})
			c, err := r.Client(context.Background(), cimdID)
			if err != nil {
				t.Fatal(err)
			}
			form := e.assertion(t, e.cert, "PS256", map[string]any{"iss": cimdID, "sub": cimdID})
			form.Set("client_id", cimdID)
			_, err = c.Authenticate(context.Background(), form, http.Header{}, audience, now)
			if (err == nil) != tc.jwtOK || (tc.jwtErr != "" && !strings.Contains(fmt.Sprint(err), tc.jwtErr)) || errors.Is(err, ErrUnavailable) != tc.unavailable || errors.Is(err, ErrKeysRefused) != tc.refused {
				t.Fatalf("private_key_jwt: err = %v, want ok %v (error containing %q), temporary %v, keys refused %v", err, tc.jwtOK, tc.jwtErr, tc.unavailable, tc.refused)
			}
			if _, err := c.Authenticate(context.Background(), url.Values{"client_id": {cimdID}}, http.Header{}, audience, now); (err == nil) != tc.noneOK {
				t.Fatalf("none: err = %v, want ok %v", err, tc.noneOK)
			}
		})
	}
}

// rewrite sends every request to target (a plain-HTTP test server); "" fails every request.
type rewrite string

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if r == "" {
		return nil, errors.New("no key server")
	}
	u, _ := url.Parse(string(r))
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(out)
}

// Keys fetched from a jwks_uri get the registered-JWKS rules: public keys only, RSA ≥ MinRSABits.
func TestKeysFromAJWKSURIFollowTheRegisteredKeyRules(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	var weak jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(weakJWKS(t)), &weak); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		key jose.JSONWebKey
		ok  bool
	}{
		"public RSA 2048": {key: jose.JSONWebKey{Key: &cert.Key.PublicKey, KeyID: "k", Use: "sig"}, ok: true},
		"private key":     {key: jose.JSONWebKey{Key: cert.Key, KeyID: "k", Use: "sig"}},
		"weak RSA":        {key: jose.JSONWebKey{Key: weak.Keys[0].Key, KeyID: "k", Use: "sig"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := clientKeys{fixedKey{tc.key}}.Key(context.Background(), "k")
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrKeysRefused)) {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

type fixedKey struct{ k jose.JSONWebKey }

func (f fixedKey) Key(context.Context, string) (*jose.JSONWebKey, error) { return &f.k, nil }

func TestFetchOutcomesAreObserved(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {gone(), invalidDoc(), transient(), ok("")}}}
	c := newClock()
	r, outcomes := newObservedReg(f, c)
	for _, d := range []time.Duration{0, time.Second, MinCIMDRetry, MinCIMDRetry, MinCIMDRetry} {
		c.Advance(d)
		_, _ = r.Client(context.Background(), cimdID)
	}
	want := []string{FetchRefused, FetchRateLimited, FetchInvalid, FetchUnavailable, FetchOK}
	if got := outcomes(); !slices.Equal(got, want) {
		t.Fatalf("outcomes %v, want %v", got, want)
	}
}

// The retry gap is per URL: another URL is still fetched while one is waiting.
func TestTheRetryGapIsPerURL(t *testing.T) {
	const other = "https://app.example/other.json"
	f := &fakeFetch{replies: map[string][]reply{cimdID: {transient()}, other: {{body: doc(map[string]any{"client_id": other})}}}}
	c := newClock()
	r := newReg(f, c, nil, nil)
	if _, err := r.Client(context.Background(), cimdID); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if cl, err := r.Client(context.Background(), other); err != nil || cl.ID() != other || f.calls.Load() != 2 {
		t.Fatalf("other URL: %v, %v, fetches %d", cl, err, f.calls.Load())
	}
}

// Lookups waiting on a fetch get its failure, and a waiter whose request ends gives up at once.
func TestWaitersGetTheFetchOutcomeOrGiveUp(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {transient()}}, gate: make(chan struct{})}
	c := newClock()
	r := newReg(f, c, nil, nil)
	first := make(chan error, 1)
	go func() { _, err := r.Client(context.Background(), cimdID); first <- err }()
	waitForFetches(t, f, 1)
	waiter := make(chan error, 1)
	go func() { _, err := r.Client(context.Background(), cimdID); waiter <- err }()
	waitForWaiters(t, r, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := r.Client(ctx, cimdID); !errors.Is(err, ErrUnavailable) || time.Since(start) > time.Second {
		t.Fatalf("cancelled waiter: %v after %v, want ErrUnavailable at once", err, time.Since(start))
	}
	close(f.gate)
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fetching lookup: %v", err)
	}
	if err := <-waiter; !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "rate-limited") {
		t.Fatalf("waiting lookup: %v, want the fetch's own failure", err)
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

// No more than MaxFetchesInFlight fetches run at once; the next one is busy (unavailable) at once.
func TestFetchesInFlightAreCapped(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}, gate: make(chan struct{})}
	ids := docIDsAt(f, MaxFetchesInFlight+1, "", "https://h%d.example/c.json") // one per host: the global cap, not the host's
	r, outcomes := newObservedReg(f, newClock())
	var wg sync.WaitGroup
	for _, id := range ids[:MaxFetchesInFlight] {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.Client(context.Background(), id) }()
	}
	waitForFetches(t, f, MaxFetchesInFlight)
	_, err := r.Client(context.Background(), ids[MaxFetchesInFlight])
	close(f.gate)
	wg.Wait()
	if !errors.Is(err, ErrUnavailable) || f.calls.Load() != 16 || !slices.Contains(outcomes(), FetchBusy) { // the documented cap
		t.Fatalf("err = %v, fetches = %d, outcomes %v", err, f.calls.Load(), outcomes())
	}
}

// One slow site holds at most MaxFetchesInFlightPerSite fetch slots: its further lookups are busy
// without a fetch, and another host's client still resolves (#1173). Before the cap, one host's
// distinct URLs could hold all MaxFetchesInFlight slots.
func TestOneSlowSiteHoldsAtMostItsShareOfTheFetchSlots(t *testing.T) {
	const slow = "https://slow.example/"
	f := &fakeFetch{replies: map[string][]reply{}, gate: make(chan struct{}), gated: slow}
	ids := docIDsAt(f, MaxFetchesInFlight, "", slow+"c%d.json")
	other := docIDsAt(f, 1, "", "https://other.example/c%d.json")[0]
	r, outcomes := newObservedReg(f, newClock())
	var wg sync.WaitGroup
	for _, id := range ids[:MaxFetchesInFlightPerSite] {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.Client(context.Background(), id) }()
	}
	waitForFetches(t, f, MaxFetchesInFlightPerSite)
	for _, id := range ids[MaxFetchesInFlightPerSite:] {
		if _, err := r.Client(context.Background(), id); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: err = %v, want busy (ErrUnavailable)", id, err)
		}
	}
	cl, err := r.Client(context.Background(), other)
	busy := slices.Contains(outcomes(), FetchBusy)
	calls := f.calls.Load()
	close(f.gate)
	wg.Wait()
	if err != nil || cl.ID() != other {
		t.Fatalf("the other host's client: %v, %v; want it resolved while the slow host is fetching", cl, err)
	}
	if calls != 3 || !busy { // the documented cap (outbound-connections.md): 2 per site
		t.Fatalf("%d fetches, busy seen %v; want 2 from the slow host and 1 from the other, and busy outcomes", calls, busy)
	}
}

// The per-host cap is per site: subdomains of one registrable domain share it, and two
// registrable domains under one multi-label public suffix do not (#1173).
func TestTheFetchCapIsSharedBySubdomainsOfOneSite(t *testing.T) {
	for name, tc := range map[string]struct {
		busy, other string // the first fills the cap, the second's host shares it or not
		shared      bool
	}{
		"subdomains share one cap":        {busy: "https://a%d.slow.example/c.json", other: "https://b.slow.example/c.json", shared: true},
		"the bare domain shares it too":   {busy: "https://a%d.slow.example/c.json", other: "https://slow.example/c.json", shared: true},
		"under a multi-label suffix":      {busy: "https://a%d.x.co.uk/c.json", other: "https://y.co.uk/c.json"},
		"another domain has its own":      {busy: "https://a%d.slow.example/c.json", other: "https://fast.example/c.json"},
		"an IP address is its own site":   {busy: "https://203.0.113.7/c%d.json", other: "https://198.51.113.7/c.json"}, // EffectiveTLDPlusOne refuses both; neither is "113.7"
		"a public suffix is its own site": {busy: "https://github.io/c%d.json", other: "https://co.uk/c.json"},
		// An IP address is keyed by the address dialled, not its spelling: an IPv4-mapped IPv6 address
		// is dialled as the IPv4 one, and an IPv6 address shares its /64 (ratelimit.Key).
		"an IPv6 address spelt another way":     {busy: "https://[2001:db8::1]/c%d.json", other: "https://[2001:db8:0::1]/c.json", shared: true},
		"an IPv6 address with leading zeros":    {busy: "https://[2001:db8::1]/c%d.json", other: "https://[2001:0db8::1]/c.json", shared: true},
		"an IPv6 address in the same /64":       {busy: "https://[2001:db8::1]/c%d.json", other: "https://[2001:db8::2]/c.json", shared: true},
		"an IPv6 address in another /64":        {busy: "https://[2001:db8::1]/c%d.json", other: "https://[2001:db8:0:1::1]/c.json"},
		"an IPv4-mapped address":                {busy: "https://203.0.113.7/c%d.json", other: "https://[::ffff:203.0.113.7]/c.json", shared: true},
		"an IPv4-mapped address in full":        {busy: "https://203.0.113.7/c%d.json", other: "https://[0:0:0:0:0:ffff:cb00:7107]/c.json", shared: true},
		"an IPv4-mapped address in hex":         {busy: "https://[::ffff:cb00:7107]/c%d.json", other: "https://203.0.113.7/c.json", shared: true},
		"an IPv4-mapped address spelt two ways": {busy: "https://[::ffff:203.0.113.7]/c%d.json", other: "https://[::ffff:cb00:7107]/c.json", shared: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeFetch{replies: map[string][]reply{}, gate: make(chan struct{})}
			ids := docIDsAt(f, MaxFetchesInFlightPerSite, "", tc.busy)
			other := tc.other
			f.replies[other] = []reply{{body: doc(map[string]any{"client_id": other})}}
			r := newReg(f, newClock(), nil, nil)
			var wg sync.WaitGroup
			for _, id := range ids {
				wg.Add(1)
				go func() { defer wg.Done(); _, _ = r.Client(context.Background(), id) }()
			}
			waitForFetches(t, f, MaxFetchesInFlightPerSite)
			done := make(chan error, 1)
			go func() { _, err := r.Client(context.Background(), other); done <- err }()
			var err error
			if tc.shared {
				err = <-done // busy at once, with no fetch
			} else {
				waitForFetches(t, f, MaxFetchesInFlightPerSite+1) // its own cap: it fetches
			}
			calls := f.calls.Load()
			close(f.gate)
			wg.Wait()
			if !tc.shared {
				err = <-done
			}
			if tc.shared != errors.Is(err, ErrUnavailable) || tc.shared != (calls == MaxFetchesInFlightPerSite) {
				t.Fatalf("%s: err %v after %d fetches; want shared cap %v", other, err, calls, tc.shared)
			}
		})
	}
}

// A lookup answered busy never fetched, so it records no attempt: once a slot frees, the next
// lookup fetches at once instead of being rate-limited for MinCIMDRetry (#1173).
func TestABusyLookupDoesNotLockTheURLOut(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}, gate: make(chan struct{})}
	ids := docIDs(f, MaxFetchesInFlightPerSite+1, "")
	r := newReg(f, newClock(), nil, nil) // the clock never moves: any recorded attempt would gate the retry
	var wg sync.WaitGroup
	for _, id := range ids[:MaxFetchesInFlightPerSite] {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.Client(context.Background(), id) }()
	}
	waitForFetches(t, f, MaxFetchesInFlightPerSite)
	late := ids[MaxFetchesInFlightPerSite]
	if _, err := r.Client(context.Background(), late); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want busy", err)
	}
	close(f.gate)
	wg.Wait()
	idle(t, r)
	if cl, err := r.Client(context.Background(), late); err != nil || cl.ID() != late {
		t.Fatalf("after the slots freed: %v, %v; want the client fetched, not rate-limited", cl, err)
	}
	if n := f.calls.Load(); n != MaxFetchesInFlightPerSite+1 {
		t.Fatalf("%d fetches, want %d: the busy lookup fetches nothing, the retry once", n, MaxFetchesInFlightPerSite+1)
	}
}

// A lookup under WithoutFetch is answered from a copy the registry holds, fresh or stale, and
// otherwise is ErrUnavailable with no fetch and no attempt recorded (#1173).
func TestALookupWithoutFetchUsesOnlyAHeldCopy(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	ids := docIDs(f, 2, "max-age=60")
	held, unheld := ids[0], ids[1]
	c := newClock()
	r := newReg(f, c, nil, nil)
	if _, err := r.Client(context.Background(), held); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct { // in order: the clock only moves forward
		name  string
		after time.Duration
	}{{"fresh", 0}, {"stale", time.Minute + MinCIMDRetry}} {
		c.Advance(step.after)
		if cl, err := r.Client(WithoutFetch(context.Background()), held); err != nil || cl.ID() != held {
			t.Errorf("%s copy: %v, %v; want it served", step.name, cl, err)
		}
	}
	if _, err := r.Client(WithoutFetch(context.Background()), unheld); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no copy: err = %v, want ErrUnavailable", err)
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("%d fetches, want only the first lookup's", n)
	}
	if cl, err := r.Client(context.Background(), unheld); err != nil || cl.ID() != unheld {
		t.Fatalf("an ordinary lookup after it: %v, %v; want it fetched, not rate-limited", cl, err)
	}
}

// A lookup under WithoutFetch never waits on a fetch already running for its URL: with no copy held
// it is ErrUnavailable at once, so a throttled /authorize answers without waiting on the document
// host (#1173).
func TestALookupWithoutFetchDoesNotWaitOnAFetchInFlight(t *testing.T) {
	r, f, open := gated(t, ok(""))
	done := make(chan error, 1)
	go func() { _, err := r.Client(context.Background(), cimdID); done <- err }()
	waitForFetches(t, f, 1)
	_, err := r.Client(WithoutFetch(context.Background()), cimdID) // the gate is still shut
	open()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v while the fetch is in flight; want ErrUnavailable at once", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the ordinary lookup: %v", err)
	}
}

// A full cache drops the document used least recently, whichever expires first, so clients looked up
// once cannot push out one in use, nor the stale copy that serves it while its host is down (#1339).
func TestAFullCacheDropsTheDocumentUsedLeastRecently(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration // of the kept document at its last use; it is fresh for a minute
	}{{"used while fresh", 30 * time.Second}, {"used while stale", 2 * time.Minute}} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeFetch{replies: map[string][]reply{}}
			ids := docIDsAt(f, MaxCIMDEntries+1, "max-age=86400", "https://c%d.example/c.json") // a site each: no budget is in play
			f.replies[ids[0]][0].cache = "max-age=60"                                           // the first in, and the first to expire
			c := newClock()
			r := newReg(f, c, nil, nil)
			for _, id := range ids[:MaxCIMDEntries] {
				if _, err := r.Client(context.Background(), id); err != nil {
					t.Fatal(err)
				}
				c.Advance(time.Millisecond)
			}
			held := func(id string) bool {
				_, err := r.Client(WithoutFetch(context.Background()), id)
				return err == nil
			}
			c.Advance(tc.age)
			if !held(ids[0]) {
				t.Fatal("no copy of the first document before the cache was full")
			}
			c.Advance(time.Millisecond)
			if _, err := r.Client(context.Background(), ids[MaxCIMDEntries]); err != nil {
				t.Fatal(err)
			}
			if len(r.entries) != MaxCIMDEntries {
				t.Errorf("a full cache holds %d entries, want exactly %d", len(r.entries), MaxCIMDEntries)
			}
			if !held(ids[0]) {
				t.Error("the document in use was dropped")
			}
			if held(ids[1]) {
				t.Error("the document used least recently was kept")
			}
		})
	}
}

// A full cache drops the documents of clients nobody signed in with first, however recently they
// were looked up, and a client keeps its mark when its document is fetched again (#1308).
func TestAFullCacheKeepsTheClientsSomeoneSignedInWith(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	ids := docIDsAt(f, 2*MaxCIMDEntries, "max-age=60", "https://c%d.example/c.json")
	c := newClock()
	r := newReg(f, c, nil, nil)
	lookup := func(id string) Client {
		t.Helper()
		cl, err := r.Client(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		c.Advance(time.Millisecond)
		return cl
	}
	u, ok := lookup(ids[0]).(interface { // as the broker asks for it
		RecordUse(context.Context, time.Time) error
	})
	if !ok {
		t.Fatal("a CIMD client does not record its use")
	}
	if err := u.RecordUse(context.Background(), c.Now()); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Minute)
	lookup(ids[0]) // fetched again
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("%d fetches, want the document fetched again", n)
	}
	for _, id := range ids[1:] { // twice as many as fit, each used later than ids[0]
		lookup(id)
	}
	held := func(id string) bool {
		_, err := r.Client(WithoutFetch(context.Background()), id)
		return err == nil
	}
	if !held(ids[0]) {
		t.Error("the client someone signed in with was dropped for clients nobody did")
	}
	if last := ids[len(ids)-1]; !held(last) || held(ids[1]) || len(r.entries) != MaxCIMDEntries {
		t.Errorf("newest held %v, oldest held %v, %d entries; want the newest %d", held(last), held(ids[1]), len(r.entries), MaxCIMDEntries)
	}
}

// When every held client was signed in with, the one used least recently makes room.
func TestAFullCacheOfSignedInClientsDropsTheOneUsedLeastRecently(t *testing.T) {
	c := newClock()
	r := newReg(&fakeFetch{}, c, nil, nil)
	for i := range 3 {
		r.entries[fmt.Sprint(i)] = &cimdEntry{used: c.Now().Add(-time.Duration(i) * time.Second), signedIn: true}
	}
	r.evictOne()
	if _, kept := r.entries["2"]; kept || len(r.entries) != 2 {
		t.Fatalf("held %v, want the client used least recently, 2, dropped", r.entries)
	}
}

// A site gets MaxFetchesPerSite fetches a minute for documents that are not held, with no attempt
// recorded for the lookups past it. A document that is held is still fetched again, and other sites
// have their own budget (#1308).
func TestMadeUpURLsOnASiteAreLimitedAMinute(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	own, other := docIDsAt(f, 1, "max-age=60", "https://www.app.example/real%d.json")[0], docIDsAt(f, 1, "", "https://other.example/c%d.json")[0]
	c := newClock()
	r, outcomes := newObservedReg(f, c)
	if _, err := r.Client(context.Background(), own); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Minute)
	before := f.calls.Load()
	for i := range 90 {
		_, _ = r.Client(context.Background(), fmt.Sprintf("https://app.example/x/%d", i))
	}
	if n := f.calls.Load() - before; n != 60 { // the number outbound-connections.md gives
		t.Fatalf("%d fetches from one site in a minute, want 60", n)
	}
	if n := len(slices.DeleteFunc(outcomes(), func(o string) bool { return o != FetchRateLimited })); n != 30 {
		t.Errorf("%d rate_limited outcomes, want 30", n)
	}
	if _, err := r.Client(context.Background(), "https://app.example/x/89"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a lookup past the budget: %v, want ErrUnavailable", err)
	}
	before = f.calls.Load()
	if _, err := r.Client(context.Background(), own); err != nil || f.calls.Load() != before+1 {
		t.Errorf("the site's own client: %v after %d fetches, want its document fetched again", err, f.calls.Load()-before)
	}
	if _, err := r.Client(context.Background(), other); err != nil {
		t.Errorf("another site's client: %v", err)
	}
	c.Advance(time.Second) // one more fetch is earned, for a URL that was refused a second ago
	before = f.calls.Load()
	if _, err := r.Client(context.Background(), "https://app.example/x/89"); f.calls.Load() != before+1 {
		t.Errorf("a second later: %v with no fetch; want the refused lookup not to have locked its URL out", err)
	}
}

// A site's held documents are fetched again 600 times a minute, however many there are. One past that
// is served from the held copy, and the site's new documents have their own budget (#1308).
func TestHeldDocumentsOfASiteAreRefetchedALimitedNumberOfTimesAMinute(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	ids := docIDsAt(f, 602, "max-age=3600", "https://app.example/c%d.json")
	c := newClock()
	r, outcomes := newObservedReg(f, c)
	lookup := func(id string) {
		t.Helper()
		if _, err := r.Client(context.Background(), id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	held, unseen := ids[:601], ids[601]
	for _, id := range held {
		lookup(id)
		c.Advance(time.Second) // a new document's budget comes back at one a second
	}
	c.Advance(time.Hour)
	before := f.calls.Load()
	for _, id := range held {
		lookup(id)
	}
	if n := f.calls.Load() - before; n != 600 { // the number outbound-connections.md gives
		t.Fatalf("%d of %d held documents fetched again at once, want 600", n, len(held))
	}
	if o := outcomes(); o[len(o)-1] != FetchRateLimited {
		t.Errorf("the lookup past the budget counts as %q, want %q", o[len(o)-1], FetchRateLimited)
	}
	lookup(unseen)
	if n := f.calls.Load() - before; n != 601 {
		t.Errorf("%d fetches, want the site's new document fetched too", n)
	}
}

// Refreshing a document in a full cache drops no other, and the log of failed attempts stays
// bounded too.
func TestARefreshInAFullCacheDropsNothingAndTheAttemptLogIsBounded(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	ids := docIDsAt(f, MaxCIMDEntries, "max-age=3600", "https://c%d.example/c.json")
	c := newClock()
	r := newReg(f, c, nil, nil)
	for _, id := range ids {
		if _, err := r.Client(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		c.Advance(time.Millisecond)
	}
	c.Advance(time.Hour)
	before := f.calls.Load()
	// ids[2] is not the one used least recently, so an eviction would drop another.
	if _, err := r.Client(context.Background(), ids[2]); err != nil || len(r.entries) != MaxCIMDEntries {
		t.Fatalf("refreshing a cached entry in a full cache: %v, %d entries, want %d", err, len(r.entries), MaxCIMDEntries)
	}
	if n := f.calls.Load() - before; n != 1 {
		t.Fatalf("%d fetches for the refresh, want 1", n)
	}
	for i := range 2 * MaxCIMDEntries {
		_, _ = r.Client(context.Background(), fmt.Sprintf("https://missing%d.example/c.json", i))
		c.Advance(MinCIMDRetry / 100)
	}
	if len(r.attempts) > MaxCIMDEntries+1 {
		t.Fatalf("attempt log holds %d URLs", len(r.attempts))
	}
}

// waitForWaiters blocks until n lookups wait on the fetch in flight for cimdID.
func waitForWaiters(t *testing.T, r *CIMDRegistry, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.mu.Lock()
		call := r.inflight[cimdID]
		joined := call != nil && call.waiters >= n
		r.mu.Unlock()
		if joined {
			return
		}
	}
	t.Fatalf("%d lookups never joined the fetch", n)
}

// The fetch is shared and detached: the request that started it leaves as soon as its own context
// ends, like any waiter, while the fetch goes on and serves the others and the cache.
func TestTheSharedFetchOutlivesTheRequestThatStartedIt(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {ok("max-age=300")}}, gate: make(chan struct{})}
	r := newReg(f, newClock(), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := r.Client(ctx, cimdID); first <- err }()
	waitForFetches(t, f, 1)
	waiter := make(chan error, 1)
	go func() { _, err := r.Client(context.Background(), cimdID); waiter <- err }()
	waitForWaiters(t, r, 1)
	cancel()
	// The fetch is still held at the gate: the lookup that started it returns anyway.
	select {
	case err := <-first:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("the lookup that started the fetch, after its request ended: %v; want ErrUnavailable", err)
		}
	case <-time.After(time.Second): // well under the fake's 5 s gate
		t.Fatal("the lookup that started the fetch still waits for it after its request ended")
	}
	close(f.gate)
	if err := <-waiter; err != nil {
		t.Fatalf("waiter: %v", err)
	}
	if _, err := r.Client(context.Background(), cimdID); err != nil || f.calls.Load() != 1 {
		t.Fatalf("cached lookup: %v, fetches %d", err, f.calls.Load())
	}
}

// When every fetch slot is busy, a client with a copy inside the stale window keeps working.
func TestABusyRefetchServesTheLastValidCopy(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	ids := docIDsAt(f, MaxFetchesInFlight+1, "max-age=60", "https://h%d.example/c.json")
	c := newClock()
	r, outcomes := newObservedReg(f, c)
	last := ids[MaxFetchesInFlight]
	if _, err := r.Client(context.Background(), last); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Minute) // expired, inside the stale window
	f.gate = make(chan struct{})
	var wg sync.WaitGroup
	for _, id := range ids[:MaxFetchesInFlight] {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.Client(context.Background(), id) }()
	}
	waitForFetches(t, f, MaxFetchesInFlight+1)
	cl, err := r.Client(context.Background(), last)
	close(f.gate)
	wg.Wait()
	if err != nil || cl.ID() != last || !slices.Contains(outcomes(), FetchBusy) {
		t.Fatalf("client %v, err %v, outcomes %v", cl, err, outcomes())
	}
}

// waitForFetches blocks until f has started n fetches.
func waitForFetches(t *testing.T, f *fakeFetch, n int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if f.calls.Load() >= n {
			return
		}
	}
	t.Fatalf("%d fetches started, want %d", f.calls.Load(), n)
}

// docIDs gives f a valid document for n URLs on one host and returns them.
func docIDs(f *fakeFetch, n int, cache string) []string {
	return docIDsAt(f, n, cache, "https://app.example/c%d.json")
}

// docIDsAt gives f a valid document for the n URLs format makes of 0 to n-1 and returns them.
func docIDsAt(f *fakeFetch, n int, cache, format string) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf(format, i)
		f.replies[ids[i]] = []reply{{body: doc(map[string]any{"client_id": ids[i]}), cache: cache}}
	}
	return ids
}

// newObservedReg is a registry whose fetch outcomes are recorded; outcomes returns them so far.
func newObservedReg(f *fakeFetch, c *fakeclock.Clock) (r *CIMDRegistry, outcomes func() []string) {
	var mu sync.Mutex
	var got []string
	r = NewCIMDRegistry(CIMDConfig{Fetch: f, JTI: NewStoreJTICache(memory.New()), Now: c.Now,
		Observe: func(o string) { mu.Lock(); got = append(got, o); mu.Unlock() }})
	return r, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(got) }
}

// Pruning the attempt log only forgets attempts older than the retry gap: with more than
// MaxCIMDEntries failures inside one gap, an early one is still not refetched.
func TestPruningKeepsAttemptsInsideTheRetryGap(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{}}
	c := newClock()
	r := newReg(f, c, nil, nil)
	url := func(i int) string { return fmt.Sprintf("https://missing%d.example/c.json", i) }
	for i := range MaxCIMDEntries + 2 { // the last insertions prune
		_, _ = r.Client(context.Background(), url(i))
		c.Advance(MinCIMDRetry / (2 * MaxCIMDEntries))
	}
	n := f.calls.Load()
	if _, err := r.Client(context.Background(), url(0)); !errors.Is(err, ErrUnknownClient) || f.calls.Load() != n {
		t.Fatalf("a failure inside the retry gap was refetched after pruning: %v, fetches %d -> %d", err, n, f.calls.Load())
	}
}

// Documents are fetched with the draft's 5 KB limit (§10.11), as docs/quality-lenses.md gives it; the
// guard enforces whatever limit it is given, so the registry's value is what matters.
func TestDocumentsAreFetchedWithTheFiveKilobyteLimit(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {ok("")}}}
	if _, err := newReg(f, newClock(), nil, nil).Client(context.Background(), cimdID); err != nil {
		t.Fatal(err)
	}
	if got := f.max.Load(); got != 5<<10 {
		t.Fatalf("fetched with a %d-byte limit, want 5120", got)
	}
}

// ErrMetadataRefused is reserved for a document that was fetched, or definitely refused, and found
// unacceptable; refresh revokes grants only for it.
func TestOnlyARefusedDocumentIsErrMetadataRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		id      string
		allowed []string
		reply   reply
		refused bool
	}{
		"a 404":                         {id: cimdID, reply: gone(), refused: true},
		"an invalid document":           {id: cimdID, reply: invalidDoc(), refused: true},
		"an address the guard refuses":  {id: cimdID, reply: reply{err: ssrfguard.ErrRefused}, refused: true},
		"a host off the allowlist":      {id: cimdID, allowed: []string{"other.example"}, reply: ok("")},
		"a client ID that is not valid": {id: "https://app.example/client?x=1", reply: ok("")},
		"a static client ID":            {id: "static-app", reply: ok("")},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeFetch{replies: map[string][]reply{tc.id: {tc.reply}}}
			c := newClock()
			r := newReg(f, c, nil, tc.allowed)
			_, err := r.Client(context.Background(), tc.id)
			if !errors.Is(err, ErrUnknownClient) || errors.Is(err, ErrMetadataRefused) != tc.refused {
				t.Fatalf("err = %v, want ErrUnknownClient, refused document %v", err, tc.refused)
			}
			if tc.refused { // still a refused document during the retry gap
				c.Advance(time.Second)
				if _, err := r.Client(context.Background(), tc.id); !errors.Is(err, ErrMetadataRefused) {
					t.Fatalf("during the retry gap: %v", err)
				}
			}
		})
	}
}

// panicFetch panics on every fetch, counting them.
type panicFetch struct{ calls *atomic.Int32 }

func (f panicFetch) Get(context.Context, string, int64) (*ssrfguard.Response, error) {
	f.calls.Add(1)
	panic("fetcher bug")
}

// The shared fetch runs where no HTTP handler's recover reaches: a panic in it is a fetch failure
// for the lookup (ErrUnavailable), not the end of the process, and the lookup is not left stuck.
func TestAPanickingFetchIsAnUnavailableClientNotACrash(t *testing.T) {
	calls, c := new(atomic.Int32), newClock()
	r := NewCIMDRegistry(CIMDConfig{Fetch: panicFetch{calls}, JTI: NewStoreJTICache(memory.New()), Now: c.Now})
	if got, err := r.Client(context.Background(), cimdID); !errors.Is(err, ErrUnavailable) || got != nil {
		t.Fatalf("lookup with a panicking fetch: %v, %v; want no client and ErrUnavailable", got, err)
	}
	// The shared fetch was released, so a later lookup fetches again rather than waiting on it.
	c.Advance(MinCIMDRetry)
	if _, err := r.Client(context.Background(), cimdID); !errors.Is(err, ErrUnavailable) || calls.Load() != 2 {
		t.Fatalf("lookup after the panic: %v, fetches %d; want ErrUnavailable from a second fetch", err, calls.Load())
	}
}

// panicAfter fetches through f until panicking is set, then panics, counting the panics.
type panicAfter struct {
	f         *fakeFetch
	panicking *atomic.Bool
	panics    *atomic.Int32
}

func (p panicAfter) Get(ctx context.Context, url string, maxBytes int64) (*ssrfguard.Response, error) {
	if p.panicking.Load() {
		p.panics.Add(1)
		panic("fetcher bug")
	}
	return p.f.Get(ctx, url, maxBytes)
}

// A panicking refetch is a transient failure like any other: a copy inside the stale window still
// serves, rather than an error for the lookups that happened to share that fetch.
func TestAPanickingRefetchServesTheStaleCopy(t *testing.T) {
	f := &fakeFetch{replies: map[string][]reply{cimdID: {ok("max-age=60")}}}
	panicking, panics, c := new(atomic.Bool), new(atomic.Int32), newClock()
	r := NewCIMDRegistry(CIMDConfig{Fetch: panicAfter{f, panicking, panics}, JTI: NewStoreJTICache(memory.New()), Now: c.Now})
	if _, err := r.Client(context.Background(), cimdID); err != nil {
		t.Fatal(err)
	}
	c.Advance(2 * time.Minute) // expired, inside MaxCIMDStale
	panicking.Store(true)
	if got, err := r.Client(context.Background(), cimdID); err != nil || got == nil || got.ID() != cimdID || panics.Load() != 1 {
		t.Fatalf("lookup whose refetch panics: %v, %v, %d panics; want the stale copy from a refetch that panicked", got, err, panics.Load())
	}
}
