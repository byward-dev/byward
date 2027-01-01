package registration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
)

// A lookup refused because the site's slots are taken uses up none of its 60 fetches, and a fetch outside
// the budget, for a document that is held, still needs a slot.
func TestABusySiteKeepsItsBudget(t *testing.T) {
	l := NewFetchLimits(newClock().Now)
	first, err1 := l.start("slow.example", true)
	second, err2 := l.start("slow.example", true)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	for range 60 {
		if _, err := l.start("slow.example", true); !errors.Is(err, errFetchesBusy) {
			t.Fatalf("a third fetch at once: %v, want busy", err)
		}
	}
	if _, err := l.start("slow.example", false); !errors.Is(err, errFetchesBusy) {
		t.Fatalf("a third fetch at once, for a held document: %v, want busy", err)
	}
	first()
	second()
	for i := range 58 {
		done, err := l.start("slow.example", true)
		if err != nil {
			t.Fatalf("fetch %d of the minute: %v, want 60 sent", i+3, err)
		}
		done()
	}
	if _, err := l.start("slow.example", true); !errors.Is(err, errFetchesLimited) {
		t.Fatalf("a 61st fetch: %v, want it limited", err)
	}
}

// A client keeps authenticating with the keys byward holds when they are due again while others have used
// up its key host's budget: a CIMD client whose document was fetched again, and a registered one a
// minute on. Keys at a jwks_uri the document no longer names are not used.
func TestAClientKeepsItsKeysWhileItsKeyHostsBudgetIsUsedUp(t *testing.T) {
	e := newAuthEnv(t)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(publicJWKS(t, e.cert))) }))
	t.Cleanup(good.Close)
	at := func(uri string) reply {
		return reply{cache: "max-age=60", body: doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": uri})}
	}
	const uri = "https://keys.example/jwks"
	for name, tc := range map[string]struct {
		client func(t *testing.T, keys *http.Client, now func() time.Time) (Registry, string)
		kept   bool
	}{
		"CIMD, same jwks_uri": {func(_ *testing.T, keys *http.Client, now func() time.Time) (Registry, string) {
			return NewCIMDRegistry(CIMDConfig{Fetch: &fakeFetch{replies: map[string][]reply{cimdID: {at(uri)}}}, KeysClient: keys, JTI: e.jti, Now: now}), cimdID
		}, true},
		"CIMD, another jwks_uri": {func(_ *testing.T, keys *http.Client, now func() time.Time) (Registry, string) {
			return NewCIMDRegistry(CIMDConfig{Fetch: &fakeFetch{replies: map[string][]reply{cimdID: {at(uri), at(uri + "/new")}}}, KeysClient: keys, JTI: e.jti, Now: now}), cimdID
		}, false},
		"registered": {func(t *testing.T, keys *http.Client, now func() time.Time) (Registry, string) {
			r := e.dcrRegistry(keys, now)
			return r, registerWithJWKSURI(t, r)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			start := newClock().Now()
			var age atomic.Int64
			limits := NewFetchLimits(func() time.Time { return start }) // no budget comes back
			keys := limits.Client(&http.Client{Transport: rewrite(good.URL)})
			now := func() time.Time { return start.Add(time.Duration(age.Load())) }
			r, id := tc.client(t, keys, now)
			if err := e.authAs(t, r, id, e.cert, now()); err != nil {
				t.Fatal(err)
			}
			for i := range 59 {
				res, err := limitedGet(t, keys, fmt.Sprintf("https://other%d.keys.example/jwks", i))
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
			}
			for _, at := range []time.Duration{time.Minute, 2 * time.Minute} {
				age.Store(int64(at))
				if err := e.authAs(t, r, id, e.cert, now()); (err == nil) != tc.kept || (err != nil && !errors.Is(err, ErrUnavailable)) {
					t.Fatalf("after %v: %v, want the held keys used %v, else ErrUnavailable", at, err, tc.kept)
				}
			}
		})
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
