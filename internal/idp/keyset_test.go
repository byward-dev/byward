package idp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// jwksServer proxies a fake IdP's JWKS, counts fetches, and can fail them or hold them open.
type jwksServer struct {
	srv     *httptest.Server
	hits    atomic.Int32
	done    atomic.Int32 // fetches that have finished, served or not
	fail    atomic.Bool
	gate    atomic.Pointer[chan struct{}] // when set, a fetch waits on it
	entered chan struct{}                 // receives one value per fetch that reaches the gate
}

func newJWKSServer(t *testing.T, f *fakeidp.IdP) *jwksServer {
	t.Helper()
	js := &jwksServer{entered: make(chan struct{}, 64)}
	js.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		js.hits.Add(1)
		defer js.done.Add(1)
		if g := js.gate.Load(); g != nil {
			js.entered <- struct{}{}
			select {
			case <-*g:
			case <-r.Context().Done():
				return
			}
		}
		if js.fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		resp, err := http.Get(f.JWKSURL(""))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		var body json.RawMessage
		_ = json.NewDecoder(resp.Body).Decode(&body)
		_, _ = w.Write(body)
	}))
	t.Cleanup(js.srv.Close)
	return js
}

// hold makes fetches wait until the returned release is called; release also runs at cleanup
// (before the server closes), so a failing test never hangs on a held fetch.
func (js *jwksServer) hold(t *testing.T) (release func()) {
	g := make(chan struct{})
	js.gate.Store(&g)
	release = sync.OnceFunc(func() { close(g) })
	t.Cleanup(release)
	return release
}

func testClock() *fakeclock.Clock { return fakeclock.New(fixedNow) }

func noBackoff() *Fetcher {
	f := NewFetcher(nil)
	f.Backoff = 0
	return f
}

func TestKeySetRateLimitsRefetchForUnknownKid(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	c := testClock()
	ks := NewKeySet(NewFetcher(nil), js.srv.URL, c.Now)
	ctx := context.Background()
	if _, err := ks.Key(ctx, jwksKid(t, f)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := ks.Key(ctx, "unknown"); !errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("unknown kid with a healthy JWKS must be unknown, not unavailable: %v", err)
		}
	}
	if n := js.hits.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1 (cached, rate-limited)", n)
	}
	f.RotateKeys(t)
	// A minute as a literal, as docs/reference/outbound-connections.md gives it, so moving
	// MinJWKSRefresh fails here (#1241).
	c.Advance(time.Minute - time.Nanosecond)
	if _, err := ks.Key(ctx, jwksKid(t, f)); err == nil || js.hits.Load() != 1 {
		t.Fatalf("just under a minute after the first fetch: err %v, fetches = %d; want no refetch", err, js.hits.Load())
	}
	c.Advance(time.Nanosecond)
	if _, err := ks.Key(ctx, jwksKid(t, f)); err != nil {
		t.Fatalf("rotated key not found after the interval: %v", err)
	}
	if n := js.hits.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}
}

func TestKeySetKeepsLastGoodSetWhileTheIdPIsDownAndRecovers(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	c := testClock()
	ks := NewKeySet(noBackoff(), js.srv.URL, c.Now)
	ctx := context.Background()
	kid := jwksKid(t, f)
	if _, err := ks.Key(ctx, kid); err != nil {
		t.Fatal(err)
	}
	js.fail.Store(true)
	c.Advance(MinJWKSRefresh)
	if _, err := ks.Key(ctx, "other"); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("miss while the IdP is down: %v", err)
	}
	hits := js.hits.Load()
	if _, err := ks.Key(ctx, "other"); !errors.Is(err, ErrKeysUnavailable) || js.hits.Load() != hits {
		t.Fatalf("second miss in the interval: %v, fetches %d -> %d", err, hits, js.hits.Load())
	}
	if _, err := ks.Key(ctx, kid); err != nil {
		t.Fatalf("last good key lost: %v", err)
	}
	js.fail.Store(false)
	c.Advance(MinJWKSRefresh)
	if _, err := ks.Key(ctx, "other"); !errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("after recovery a missing kid must be unknown, not unavailable: %v", err)
	}
}

func TestKeySetFirstFetchFailureIsUnavailableAndNotRetriedWithinInterval(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	js.fail.Store(true)
	ks := NewKeySet(noBackoff(), js.srv.URL, testClock().Now)
	_, err := ks.Key(context.Background(), "k")
	if !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("err = %v, want unavailable with the fetch cause", err)
	}
	hits := js.hits.Load()
	if _, err := ks.Key(context.Background(), "k"); !errors.Is(err, ErrKeysUnavailable) || js.hits.Load() != hits {
		t.Fatalf("second call: %v, fetches %d -> %d", err, hits, js.hits.Load())
	}
}

// Before the fix, a cancelled caller recorded the refetch time, so after a rotation every later
// caller got "unknown key id" for MinJWKSRefresh.
func TestKeySetRefetchCompletesAfterCallerCancels(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	c := testClock()
	ks := NewKeySet(NewFetcher(nil), js.srv.URL, c.Now)
	if _, err := ks.Key(context.Background(), jwksKid(t, f)); err != nil {
		t.Fatal(err)
	}
	f.RotateKeys(t)
	c.Advance(MinJWKSRefresh)
	rotated := jwksKid(t, f)
	release := js.hold(t) // the refetch cannot finish before the cancelled caller notices
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ks.Key(cancelled, rotated); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("cancelled caller: %v", err)
	}
	release()
	if _, err := ks.Key(context.Background(), rotated); err != nil {
		t.Fatalf("live caller after a cancelled one: %v", err)
	}
	if n := js.hits.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2 (the warm-up and one refetch)", n)
	}
}

func TestKeySetWaitingCallerDeadlineIsUnavailable(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	release := js.hold(t)
	ks := NewKeySet(NewFetcher(nil), js.srv.URL, testClock().Now)
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0)) // already past
	defer cancel()
	if _, err := ks.Key(ctx, "k"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err = %v", err)
	}
	<-js.entered
	release()
	_, _ = ks.Key(context.Background(), "k") // waits for the background refetch to finish
}

// With a client that has no timeout, the refetch's own deadline is the only bound on a hung IdP.
func TestKeySetRefetchDeadlineEndsAHungFetch(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	js.hold(t) // never released during the test: the IdP hangs
	fe := NewFetcher(&http.Client{})
	fe.Retries = 0
	ks := NewKeySet(fe, js.srv.URL, testClock().Now)
	ks.refetchTimeout = 20 * time.Millisecond
	// The caller's own bound is far longer, so ending in time proves the refetch deadline worked.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := ks.Key(ctx, "k"); !errors.Is(err, ErrKeysUnavailable) || ctx.Err() != nil {
		t.Fatalf("hung IdP: %v (caller context: %v), want the refetch to time out before the caller does", err, ctx.Err())
	}
	// The refetch has ended, so a second miss does not wait: an already-cancelled context is
	// never consulted.
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := ks.Key(cancelled, "k"); !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, context.Canceled) {
		t.Fatalf("second miss waited on a refetch: %v", err)
	}
}

func TestKeySetCachedLookupInAFreshSetIsNotBlockedByARefetch(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	c := testClock()
	ks := NewKeySet(NewFetcher(nil), js.srv.URL, c.Now)
	old := jwksKid(t, f)
	if _, err := ks.Key(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	release := js.hold(t)
	c.Advance(MinJWKSRefresh)
	waiting := make(chan struct{}, 2)
	ks.onWait = func() { waiting <- struct{}{} }
	missed := make(chan error, 1)
	go func() { _, err := ks.Key(context.Background(), "rotated-away"); missed <- err }()
	<-js.entered // the refetch is in flight and held
	<-waiting    // by the caller of the absent key
	// The cancelled context ends a wait at once, so a lookup that waits fails below instead of hanging.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ks.Key(cancelled, old); err != nil {
		t.Fatalf("cached lookup during a refetch: %v", err)
	}
	if len(waiting) != 0 {
		t.Fatal("cached lookup waited for the refetch")
	}
	if n := js.done.Load(); n != 1 { // only the warm-up has finished: the refetch is still held
		t.Fatalf("cached lookup returned after the held refetch ended (%d fetches done)", n)
	}
	release()
	if err := <-missed; err == nil || errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("rotated-away kid: %v, want unknown kid", err)
	}
}

func TestKeySetConcurrentMissesShareOneRefetch(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	release := js.hold(t)
	ks := NewKeySet(NewFetcher(nil), js.srv.URL, testClock().Now)
	const callers = 8
	waiting := make(chan struct{}, callers)
	ks.onWait = func() { waiting <- struct{}{} }
	kid := jwksKid(t, f)
	errs := make(chan error, callers)
	for range callers {
		go func() { _, err := ks.Key(context.Background(), kid); errs <- err }()
	}
	for range callers { // every caller is waiting on a refetch while the first fetch is held
		<-waiting
	}
	release()
	for range callers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if n := js.hits.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times for %d concurrent misses, want 1", n, callers)
	}
}

func TestKeySetLookupUsesOnlySigningKeys(t *testing.T) {
	sig := func(kid string) map[string]any {
		k := map[string]any{}
		raw, _ := json.Marshal(jose.JSONWebKey{Key: &fakeidp.NewCertificate(t).Key.PublicKey, KeyID: kid, Use: "sig"})
		_ = json.Unmarshal(raw, &k)
		return k
	}
	withUse := func(k map[string]any, use string) map[string]any {
		if use == "" {
			delete(k, "use")
		} else {
			k["use"] = use
		}
		return k
	}
	for name, tc := range map[string]struct {
		keys  []map[string]any
		kid   string
		found bool
	}{
		"one sig key, no kid":       {keys: []map[string]any{sig("a")}, found: true},
		"two sig keys, no kid":      {keys: []map[string]any{sig("a"), sig("b")}},
		"one enc key, no kid":       {keys: []map[string]any{withUse(sig("a"), "enc")}},
		"enc key with matching kid": {keys: []map[string]any{withUse(sig("a"), "enc")}, kid: "a"},
		"key without use":           {keys: []map[string]any{withUse(sig("a"), "")}, kid: "a", found: true},
		"enc and sig, no kid":       {keys: []map[string]any{withUse(sig("a"), "enc"), sig("b")}, found: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"keys": tc.keys})
			}))
			defer srv.Close()
			_, err := NewKeySet(NewFetcher(nil), srv.URL, func() time.Time { return fixedNow }).Key(context.Background(), tc.kid)
			if (err == nil) != tc.found {
				t.Fatalf("err = %v, want found %v", err, tc.found)
			}
		})
	}
}

// limitedTransport does not send a request while refusing is set.
type limitedTransport struct{ refusing atomic.Bool }

func (l *limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if l.refusing.Load() {
		return nil, ErrNotSent
	}
	return http.DefaultTransport.RoundTrip(r)
}

// limitedFetcher is noBackoff with a limitedTransport, which is returned too.
func limitedFetcher() (*limitedTransport, *Fetcher) {
	l, f := &limitedTransport{}, noBackoff()
	f.Client = &http.Client{Transport: l}
	return l, f
}

// A fetch that a limit of the client held back is no fetch: the lookup is unavailable, and the next
// one tries again at once instead of a MinJWKSRefresh later (#1308).
func TestKeySetRetriesAtOnceAfterARequestThatWasNotSent(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	limited, fetcher := limitedFetcher()
	limited.refusing.Store(true)
	ks := NewKeySet(fetcher, js.srv.URL, testClock().Now)
	if _, err := ks.Key(context.Background(), "k"); !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, ErrNotSent) {
		t.Fatalf("err = %v, want unavailable, not sent", err)
	}
	limited.refusing.Store(false)
	if _, err := ks.Key(context.Background(), "k"); !errors.Is(err, ErrUnknownKey) || js.hits.Load() != 1 {
		t.Fatalf("the next lookup: %v after %d fetches, want the key set fetched, without that key", err, js.hits.Load())
	}
}

// A set whose reload was not sent is used until it is an hour old, and not for a day, as after a reload
// that failed (#1308).
func TestKeySetPastAnHourIsUnavailableWhileItsReloadIsNotSent(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	limited, fetcher := limitedFetcher()
	c := testClock()
	ks := NewKeySet(fetcher, js.srv.URL, c.Now)
	kid := jwksKid(t, f)
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatal(err)
	}
	limited.refusing.Store(true)
	c.Advance(time.Hour - time.Nanosecond)
	if _, err := ks.Key(context.Background(), "other"); !errors.Is(err, ErrKeysUnavailable) { // a reload held back before then
		t.Fatalf("an unknown key: %v, want unavailable", err)
	}
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatalf("just under an hour: %v, want the held key", err)
	}
	c.Advance(time.Nanosecond)
	for range 2 {
		if _, err := ks.Key(context.Background(), kid); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("at an hour: %v, want unavailable", err)
		}
	}
	limited.refusing.Store(false)
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatalf("once the reload is sent: %v", err)
	}
}

// A reload that failed leaves the keys in use for a day, but once a later one is not sent they are not,
// however lately the other failed (#1308).
func TestKeySetPastAnHourIsUnavailableOnceAReloadAfterAFailedOneIsNotSent(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	limited, fetcher := limitedFetcher()
	c := testClock()
	ks := NewKeySet(fetcher, js.srv.URL, c.Now)
	kid := jwksKid(t, f)
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Hour)
	js.fail.Store(true)
	if _, err := ks.Key(context.Background(), kid); err != nil {
		t.Fatalf("after a reload that failed: %v, want the held key", err)
	}
	limited.refusing.Store(true)
	c.Advance(time.Minute)
	_, _ = ks.Key(context.Background(), kid) // starts the reload that is held back, without waiting for it
	for deadline := time.Now().Add(10 * time.Second); ks.LastRequest().Equal(c.Now()); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the held-back reload never ended")
		}
	}
	if _, err := ks.Key(context.Background(), kid); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("once a reload was held back: %v, want unavailable", err)
	}
}

// A lookup brings its own rule (#1406): once the keys are f.Reload old they are loaded again, and used until
// f.Failed old while that fails, or JWKSReloadAge old while it is not sent. A zero Failed uses none.
func TestKeyAtGoesByTheLookupsRule(t *testing.T) {
	minute, hour := Freshness{Reload: time.Minute}, Freshness{Reload: time.Hour, Failed: MaxJWKSAge}
	for name, tc := range map[string]struct {
		rule          Freshness
		age           time.Duration
		sent          bool // the reload is sent, and fails
		found, reload bool
	}{
		"younger than Reload":             {minute, time.Minute - time.Nanosecond, true, true, false},
		"failed, no Failed":               {minute, time.Minute, true, false, true},
		"failed, younger than Failed":     {hour, MaxJWKSAge - time.Nanosecond, true, true, true},
		"failed, at Failed":               {hour, MaxJWKSAge, true, false, true},
		"not due for the other rule":      {hour, time.Minute, true, true, false},
		"not sent, no Failed":             {minute, time.Hour - time.Nanosecond, false, true, true},
		"not sent, no Failed, at an hour": {minute, time.Hour, false, false, true},
		"not sent, at an hour":            {hour, time.Hour, false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := fakeidp.New(t, fakeidp.Generic)
			js := newJWKSServer(t, f)
			limited, fetcher := limitedFetcher()
			c := testClock()
			ks := NewKeySet(fetcher, js.srv.URL, c.Now)
			kid := jwksKid(t, f)
			if _, err := ks.KeyAt(context.Background(), kid, tc.rule); err != nil {
				t.Fatal(err)
			}
			js.fail.Store(true)
			limited.refusing.Store(!tc.sent)
			c.Advance(tc.age)
			for range 2 { // the second finds the reload's outcome
				if _, err := ks.KeyAt(context.Background(), kid, tc.rule); (err == nil) != tc.found || (err != nil && !errors.Is(err, ErrKeysUnavailable)) {
					t.Fatalf("err = %v, want the key used: %v, else unavailable", err, tc.found)
				}
			}
			if sent := js.hits.Load() > 1; sent != (tc.reload && tc.sent) {
				t.Fatalf("reload sent: %v, want %v", sent, tc.reload && tc.sent)
			}
		})
	}
}

// A reload that is not sent brings no key back that a failed one ended, until a reload succeeds (#1406): else
// whoever uses a limit up would undo a client's withdrawal of its key set.
func TestAReloadThatIsNotSentBringsNoKeyBack(t *testing.T) {
	f := fakeidp.New(t, fakeidp.Generic)
	js := newJWKSServer(t, f)
	limited, fetcher := limitedFetcher()
	c := testClock()
	ks := NewKeySet(fetcher, js.srv.URL, c.Now)
	kid := jwksKid(t, f)
	strict, lenient := Freshness{Reload: time.Minute}, Freshness{Reload: time.Minute, Failed: MaxJWKSAge}
	for i, step := range []struct {
		after           time.Duration
		fails, held     bool
		strict, lenient bool // the key is used
	}{
		{0, false, false, true, true},
		{time.Minute, true, false, false, true},
		{time.Minute, true, true, false, true},
		{time.Minute, true, true, false, true},
		{time.Minute, false, false, true, true},
		{time.Hour - time.Nanosecond, true, true, true, true}, // no failure since the last load
		{time.Nanosecond, true, true, false, false},
	} {
		c.Advance(step.after)
		js.fail.Store(step.fails)
		limited.refusing.Store(step.held)
		for _, l := range []struct {
			name string
			rule Freshness
			used bool
		}{{"no Failed", strict, step.strict}, {"a day", lenient, step.lenient}} {
			if _, err := ks.KeyAt(context.Background(), kid, l.rule); (err == nil) != l.used || (err != nil && !errors.Is(err, ErrKeysUnavailable)) {
				t.Errorf("step %d, %s: %v, want the key used: %v, else unavailable", i, l.name, err, l.used)
			}
		}
	}
}

type panickingTransport struct{}

func (panickingTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("boom") }

func TestKeySetRefetchPanicBecomesUnavailable(t *testing.T) {
	ks := NewKeySet(NewFetcher(&http.Client{Transport: panickingTransport{}}), "https://idp.example/keys", testClock().Now)
	if _, err := ks.Key(context.Background(), "k"); !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("err = %v, want ErrKeysUnavailable wrapping the recovered panic", err)
	}
}
