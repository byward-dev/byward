package registration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
)

// A lookup refused because the site's slots are taken uses up none of its 60 fetches, and a fetch
// for a document that is held needs a slot too.
func TestABusySiteKeepsItsBudget(t *testing.T) {
	l := NewFetchLimits(newClock().Now)
	first, err1 := l.start("slow.example", newFetches)
	second, err2 := l.start("slow.example", newFetches)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	for range 60 {
		if _, err := l.start("slow.example", newFetches); !errors.Is(err, errFetchesBusy) {
			t.Fatalf("a third fetch at once: %v, want busy", err)
		}
	}
	if _, err := l.start("slow.example", heldRefetches); !errors.Is(err, errFetchesBusy) {
		t.Fatalf("a third fetch at once, for a held document: %v, want busy", err)
	}
	first()
	second()
	for i := range 58 {
		done, err := l.start("slow.example", newFetches)
		if err != nil {
			t.Fatalf("fetch %d of the minute: %v, want 60 sent", i+3, err)
		}
		done()
	}
	if _, err := l.start("slow.example", newFetches); !errors.Is(err, errFetchesLimited) {
		t.Fatalf("a 61st fetch: %v, want it limited", err)
	}
}

// useUp takes n fetches of site from budget, at once.
func useUp(t *testing.T, l *FetchLimits, site, budget string, n int) {
	t.Helper()
	for range n {
		done, err := l.start(site, budget)
		if err != nil {
			t.Fatal(err)
		}
		done()
	}
}

// While both of a key host's budgets are used up, a client keeps authenticating with the keys byward
// holds until they are an hour old, as docs/reference/outbound-connections.md says, and no longer, or
// whoever uses the budgets up would keep a withdrawn key in use (#1308). That holds for a key set due
// again by its own age, with a new document, and as a registered client's each minute. Keys at a
// jwks_uri the document no longer names are not used.
func TestKeysHeldBackByALimitAreUsedForAnHourAtMost(t *testing.T) {
	e := newAuthEnv(t)
	const uri = "https://keys.example/jwks"
	cimd := func(cache string, uris ...string) func(*testing.T, *http.Client, func() time.Time) (Registry, string) {
		return func(_ *testing.T, keys *http.Client, now func() time.Time) (Registry, string) {
			f := &fakeFetch{replies: map[string][]reply{}}
			for _, u := range uris {
				f.replies[cimdID] = append(f.replies[cimdID], reply{cache: cache, body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": u})})
			}
			return NewCIMDRegistry(CIMDConfig{Fetch: f, KeysClient: keys, JTI: e.jti, Now: now}), cimdID
		}
	}
	for name, tc := range map[string]struct {
		client func(*testing.T, *http.Client, func() time.Time) (Registry, string)
		kept   bool
	}{
		"CIMD, one document":                   {cimd("max-age=86400", uri), true},
		"CIMD, document fetched again":         {cimd("max-age=60", uri), true},
		"CIMD, new document, another jwks_uri": {cimd("max-age=60", uri, uri+"/new"), false},
		"registered": {func(t *testing.T, keys *http.Client, now func() time.Time) (Registry, string) {
			r := e.dcrRegistry(keys, now)
			return r, registerWithJWKSURI(t, r)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			clock := newClock()
			limits := NewFetchLimits(newClock().Now) // its clock stands still: no budget comes back
			r, id := tc.client(t, limits.Client(keyServer(t, func() string { return publicJWKS(t, e.cert) })), clock.Now)
			if err := e.authAs(t, r, id, e.cert, clock.Now()); err != nil {
				t.Fatal(err)
			}
			useUp(t, limits, "keys.example", newFetches, MaxFetchesPerSite-1)
			useUp(t, limits, "keys.example", heldRefetches, MaxHeldRefetchesPerSite)
			for _, step := range []struct {
				after time.Duration
				kept  bool
			}{{time.Minute, true}, {time.Minute, true}, {58*time.Minute - time.Second, true}, {time.Second, false}, {12 * time.Hour, false}} {
				clock.Advance(step.after)
				if err := e.authAs(t, r, id, e.cert, clock.Now()); (err == nil) != (tc.kept && step.kept) || (err != nil && !errors.Is(err, ErrUnavailable)) {
					t.Fatalf("%v after the keys were loaded: %v, want them used %v, else ErrUnavailable", clock.Now().Sub(newClock().Now()), err, tc.kept && step.kept)
				}
			}
		})
	}
}

// Requests for new key sets do not hold back the reload of one that byward holds: a key withdrawn at a
// site whose 60 a minute are used up is refused once the set is an hour old (#1308).
func TestNewKeySetsDoNotHoldBackTheReloadOfAHeldOne(t *testing.T) {
	e := newAuthEnv(t)
	clock := newClock()
	var served atomic.Pointer[string]
	jwks, none := publicJWKS(t, e.cert), `{"keys":[]}`
	served.Store(&jwks)
	limits := NewFetchLimits(newClock().Now)
	f := &fakeFetch{replies: map[string][]reply{cimdID: {{cache: "max-age=86400", body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks"})}}}}
	r := NewCIMDRegistry(CIMDConfig{Fetch: f, KeysClient: limits.Client(keyServer(t, func() string { return *served.Load() })), JTI: e.jti, Now: clock.Now})
	if err := e.authAs(t, r, cimdID, e.cert, clock.Now()); err != nil {
		t.Fatal(err)
	}
	useUp(t, limits, "keys.example", newFetches, MaxFetchesPerSite-1)
	served.Store(&none)
	clock.Advance(time.Hour)
	if err := e.authAs(t, r, cimdID, e.cert, clock.Now()); !errors.Is(err, ErrInvalidClient) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("the withdrawn key: %v, want it refused by the reloaded set", err)
	}
}

// answers is a transport that answers 200 with an empty body and counts the requests by host.
type answers map[string]int

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	a[r.URL.Host]++
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
}

func limitedGet(t *testing.T, c *http.Client, url string) (*http.Response, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.Do(r) //nolint:bodyclose // the caller holds the slot until it closes the body
}

// A key-set request holds its slot until its body is closed: 2 from one site and 16 in all, as
// docs/reference/outbound-connections.md says. One past a limit is not sent.
func TestKeySetRequestsHoldTheirSlotUntilTheBodyIsClosed(t *testing.T) {
	sent := answers{}
	c := NewFetchLimits(newClock().Now).Client(&http.Client{Transport: sent})
	var open []*http.Response
	get := func(url string) error {
		res, err := limitedGet(t, c, url) //nolint:bodyclose // closed below
		if err == nil {
			open = append(open, res)
		}
		return err
	}
	for i := range 2 {
		if err := get(fmt.Sprintf("https://a%d.slow.example/jwks", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := get("https://slow.example/jwks"); !errors.Is(err, idp.ErrNotSent) || sent["slow.example"] != 0 {
		t.Fatalf("a third request to one site: %v, sent %d; want it not sent", err, sent["slow.example"])
	}
	for i := range 14 {
		if err := get(fmt.Sprintf("https://h%d.example/jwks", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := get("https://other.example/jwks"); !errors.Is(err, idp.ErrNotSent) {
		t.Fatalf("a 17th request at once: %v, want it not sent", err)
	}
	_ = open[0].Body.Close()
	_ = open[0].Body.Close() // gives its slot back once
	if err := get("https://slow.example/jwks"); err != nil {
		t.Fatalf("once a slot is free: %v", err)
	}
	if err := get("https://slow.example/jwks"); !errors.Is(err, idp.ErrNotSent) {
		t.Fatalf("the site's third at once again: %v, want it not sent", err)
	}
	for _, res := range open {
		_ = res.Body.Close()
	}
}

// Every spelling of a jwks_uri's host shares the site's 60 requests a minute, a Unicode one that the
// transport maps to ASCII included.
func TestEverySpellingOfAKeyHostSharesItsBudget(t *testing.T) {
	c := NewFetchLimits(newClock().Now).Client(&http.Client{Transport: answers{}})
	hosts := []string{"xn--bcher-kva.example", "b\u00fccher.example", "B\u00dcCHER.example", "b%C3%BCcher.example", "keys.b\u00fccher.example."}
	for i := range 61 {
		res, err := limitedGet(t, c, "https://"+hosts[i%len(hosts)]+"/jwks")
		if err == nil {
			_ = res.Body.Close()
		}
		if (i < 60) != (err == nil) {
			t.Fatalf("request %d to %s: %v; want 60 sent and the next not", i+1, hosts[i%len(hosts)], err)
		}
	}
}

// failing is a transport that fails, or panics.
type failing struct{ panics bool }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) {
	if f.panics {
		panic("transport bug")
	}
	return nil, errors.New("connection refused")
}

// A request that fails or panics gives its slot back.
func TestAFailedKeySetRequestGivesItsSlotBack(t *testing.T) {
	for name, tr := range map[string]failing{"an error": {}, "a panic": {panics: true}} {
		t.Run(name, func(t *testing.T) {
			l := NewFetchLimits(newClock().Now)
			c := l.Client(&http.Client{Transport: tr})
			for range 3 { // one more than a site holds at once
				func() {
					defer func() { _ = recover() }()
					if _, err := limitedGet(t, c, "https://keys.example/jwks"); errors.Is(err, idp.ErrNotSent) { //nolint:bodyclose // there is no response
						t.Fatalf("a slot was not given back: %v", err)
					}
				}()
			}
			if len(l.running) != 0 {
				t.Fatalf("slots still held: %v", l.running)
			}
		})
	}
}
