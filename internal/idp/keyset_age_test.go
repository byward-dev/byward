package idp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// jwksTransport is a JWKS in memory, which asks to be cached for a day as Entra's does, for tests on
// synctest's clock: jwksServer's connections would keep that clock from advancing. Its fields are set
// between lookups, never during one.
type jwksTransport struct {
	keys   []jose.JSONWebKey
	answer string        // when set, the body instead of the keys
	down   bool          // answer 503
	delay  time.Duration // how long an answer takes; past the client's timeout, there is none
	cached string        // when set, a cache on the way holds this body, and answers unless told no-cache

	mu   sync.Mutex
	hits int
}

func (u *jwksTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u.mu.Lock()
	u.hits++
	u.mu.Unlock()
	select {
	case <-time.After(u.delay):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	if u.down {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Request: r}, nil
	}
	body := u.answer
	if u.cached != "" && r.Header.Get("Cache-Control") != "no-cache" {
		body = u.cached
	}
	if body == "" {
		b, err := json.Marshal(map[string]any{"keys": u.keys})
		if err != nil {
			return nil, err
		}
		body = string(b)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"max-age=86400"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (u *jwksTransport) fetches() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits
}

// withdraw removes kid from the JWKS.
func (u *jwksTransport) withdraw(kid string) {
	u.keys = slices.DeleteFunc(slices.Clone(u.keys), func(k jose.JSONWebKey) bool { return k.KeyID == kid })
}

// inKeySet runs do on a fake clock with a key set that has just loaded the keys a and b. Each fetch is
// one request, never retried, of at most 5 s.
func inKeySet(t *testing.T, do func(t *testing.T, ks *KeySet, u *jwksTransport)) {
	t.Helper()
	u := &jwksTransport{}
	for _, kid := range []string{"a", "b"} {
		u.keys = append(u.keys, jose.JSONWebKey{Key: &fakeidp.NewCertificate(t).Key.PublicKey, KeyID: kid, Use: "sig"})
	}
	synctest.Test(t, func(t *testing.T) {
		ks := NewKeySet(&Fetcher{Client: &http.Client{Transport: u, Timeout: 5 * time.Second}}, "https://idp.example/keys", time.Now)
		if got := keyState(ks, "a"); got != "ok" {
			t.Fatalf("setup: %s", got)
		}
		defer time.Sleep(6 * time.Second) // a fetch still running ends: the bubble waits for its goroutines
		do(t, ks, u)
	})
}

// keyState looks kid up, lets a reload the lookup left running end, and names the outcome.
func keyState(ks *KeySet, kid string) string {
	defer synctest.Wait()
	_, err := ks.Key(context.Background(), kid)
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrKeysUnavailable):
		return "unavailable"
	case errors.Is(err, ErrUnknownKey):
		return "unknown"
	}
	return err.Error()
}

// The hours are literals, as ADR-0011 and docs/reference/outbound-connections.md give them, so moving
// JWKSReloadAge or MaxJWKSAge fails here.
func TestKeySetReloadsAnHourOldSetAndDropsAWithdrawnKey(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		u.withdraw("a")
		time.Sleep(time.Hour - time.Nanosecond)
		if got := keyState(ks, "a"); got != "ok" || u.fetches() != 1 {
			t.Fatalf("just under an hour old: %s after %d fetches, want ok after 1", got, u.fetches())
		}
		time.Sleep(time.Nanosecond)
		if got := keyState(ks, "a"); got != "unknown" || u.fetches() != 2 {
			t.Fatalf("the withdrawn key at an hour: %s after %d fetches, want unknown after 2", got, u.fetches())
		}
		if got := keyState(ks, "b"); got != "ok" || u.fetches() != 2 {
			t.Fatalf("the key still listed: %s after %d fetches, want ok after 2", got, u.fetches())
		}
	})
}

// The JWKS allows caching for a day, so a cache between byward and the IdP could answer a reload.
func TestAReloadIsNotAnsweredByACacheOnTheWay(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		old, err := json.Marshal(map[string]any{"keys": u.keys})
		if err != nil {
			t.Fatal(err)
		}
		u.cached = string(old)
		u.withdraw("a")
		time.Sleep(time.Hour)
		if got := keyState(ks, "a"); got != "unknown" {
			t.Fatalf("the withdrawn key: %s, want unknown", got)
		}
	})
}

func TestKeySetKeepsTheOldSetADayWhenReloadsFail(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		start := time.Now()
		u.down = true
		for _, tc := range []struct {
			at   time.Duration
			want string
		}{
			{time.Hour, "ok"},
			{12 * time.Hour, "ok"},
			{24*time.Hour - time.Nanosecond, "ok"},
			{24 * time.Hour, "unavailable"},
			{48 * time.Hour, "unavailable"},
		} {
			time.Sleep(tc.at - time.Since(start))
			if got := keyState(ks, "a"); got != tc.want {
				t.Errorf("%v after the last load: %s, want %s", tc.at, got, tc.want)
			}
		}
		u.down = false
		time.Sleep(time.Minute)
		if got := keyState(ks, "a"); got != "ok" {
			t.Errorf("once the JWKS answers again: %s, want ok", got)
		}
	})
}

// Every caller that comes while a slow reload runs waits for that one, until the fetch's own limit at
// most, and is then served from the old set; the tries after it cost no caller any time.
func TestASlowJWKSDelaysCallersOnceByAtMostOneFetch(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(time.Hour)
		u.delay = time.Hour // never answers in time
		start := time.Now()
		var callers sync.WaitGroup
		for i := range 20 {
			callers.Go(func() {
				time.Sleep(time.Duration(i) * 100 * time.Millisecond)
				if _, err := ks.Key(context.Background(), "a"); err != nil {
					t.Errorf("caller %d: %v", i, err)
				}
				if d := time.Since(start); d != 5*time.Second {
					t.Errorf("caller %d was served after %v, want 5s, when the running fetch ends", i, d)
				}
			})
		}
		callers.Wait()
		if d := time.Since(start); d != 5*time.Second || u.fetches() != 2 {
			t.Fatalf("20 callers were served after %v and %d fetches, want 5s and 2", d, u.fetches())
		}
		for range 10 {
			time.Sleep(time.Minute)
			before := time.Now()
			if _, err := ks.Key(context.Background(), "a"); err != nil || time.Since(before) != 0 {
				t.Fatalf("a caller during the outage: %v after %v, want the key at once", err, time.Since(before))
			}
		}
		if n := u.fetches(); n < 5 {
			t.Fatalf("%d fetches in 10 minutes of outage: the reload is no longer tried", n)
		}
	})
}

// Whether a caller has waited for the outage already goes by its own rule, not by the one for an IdP's keys.
func TestAnOutageCostsOneWaitByTheLookupsRule(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		u.down, u.delay = true, 2*time.Second
		for i, want := range []time.Duration{2 * time.Second, 0, 0} {
			time.Sleep(time.Minute)
			start := time.Now()
			if _, err := ks.KeyAt(t.Context(), "a", Freshness{Reload: time.Minute, Failed: MaxJWKSAge}); err != nil || time.Since(start) != want {
				t.Errorf("caller %d: %v after %v, want the key after %v", i+1, err, time.Since(start), want)
			}
			time.Sleep(3 * time.Second) // the reload ends
		}
	})
}

func TestASetThatTurnsADayOldDuringTheWaitIsNoLongerUsed(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(24*time.Hour - 2*time.Second)
		u.delay = time.Hour
		if got := keyState(ks, "a"); got != "unavailable" {
			t.Fatalf("%s, want unavailable", got)
		}
	})
}

// A caller that need not wait during an outage gets no key from a set exactly a day old either.
func TestASetADayOldIsNotUsedWithoutAWait(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		start := time.Now()
		u.down = true
		time.Sleep(MaxJWKSAge - 30*time.Minute)
		if got := keyState(ks, "a"); got != "ok" {
			t.Fatalf("half an hour before: %s, want ok", got)
		}
		time.Sleep(time.Until(start.Add(MaxJWKSAge)))
		if got := keyState(ks, "a"); got != "unavailable" {
			t.Fatalf("at a day: %s, want unavailable", got)
		}
	})
}

// The waits ADR-0011 gives: for the IdP's keys, and for a client's, whose fetches are not retried.
func TestTheLongestWaitForAReloadIsTheDocumentedOne(t *testing.T) {
	if d := NewFetcher(nil).budget(); d > 18*time.Second {
		t.Errorf("the IdP's keys: %v, want at most 18s", d)
	}
	if d := (&Fetcher{Client: &http.Client{}}).budget(); d != 6*time.Second {
		t.Errorf("a client's keys: %v, want 6s", d)
	}
}

// Without the wait, the first token after a quiet time would be checked against the old set although
// the JWKS answers again.
func TestKeySetWaitsForAReloadAfterAQuietHourOfAnOutage(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(time.Hour)
		u.down = true
		if got := keyState(ks, "a"); got != "ok" {
			t.Fatalf("setup: %s during the outage", got)
		}
		u.down = false
		u.withdraw("a")
		time.Sleep(time.Hour)
		if got := keyState(ks, "a"); got != "unknown" {
			t.Fatalf("the withdrawn key, on the first lookup in an hour: %s, want unknown", got)
		}
	})
}

// A failed reload for an unknown key, before the set was due, is not the due one's failure.
func TestKeySetWaitsForItsDueReloadAfterAnEarlierFailure(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(50 * time.Minute)
		u.down = true
		if got := keyState(ks, "other"); got != "unavailable" {
			t.Fatalf("setup: an unknown key during the outage: %s", got)
		}
		u.down = false
		u.withdraw("a")
		time.Sleep(10 * time.Minute)
		if got := keyState(ks, "a"); got != "unknown" {
			t.Fatalf("the withdrawn key when the set is due: %s, want unknown", got)
		}
	})
}

// Both kinds of reload share one limit, so a load for an unknown key must count as the age's too, or
// a client sending unknown key IDs all the time could keep a withdrawn key in use.
func TestUnknownKeyIDsCannotKeepAWithdrawnKeyInUse(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		start := time.Now()
		for time.Since(start) < 59*time.Minute {
			time.Sleep(10 * time.Second)
			keyState(ks, "other")
		}
		u.withdraw("a")
		for i := 0; ; i++ {
			keyState(ks, "other")
			if keyState(ks, "a") != "ok" {
				break
			}
			if i == 6 {
				t.Fatal("the withdrawn key is still used a minute later")
			}
			time.Sleep(10 * time.Second)
		}
		if n, most := u.fetches(), 1+int(time.Since(start)/time.Minute); n > most {
			t.Fatalf("%d fetches in %v, want at most one a minute (%d)", n, time.Since(start), most)
		}
	})
}

func TestADueSetAndUnknownKeyIDsShareOneFetchAMinuteDuringAnOutage(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(time.Hour)
		u.down = true
		before := u.fetches()
		for range 60 { // 10 minutes
			if known, unknown := keyState(ks, "a"), keyState(ks, "other"); known != "ok" || unknown != "unavailable" {
				t.Fatalf("known key %s, unknown key %s; want ok and unavailable", known, unknown)
			}
			time.Sleep(10 * time.Second)
		}
		if n := u.fetches() - before; n != 10 {
			t.Fatalf("%d fetches in 10 minutes for both, want 10", n)
		}
	})
}

func TestALoadForAnUnknownKeyRestartsTheHour(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(30 * time.Minute)
		keyState(ks, "other")
		u.withdraw("a")
		time.Sleep(59 * time.Minute)
		if got := keyState(ks, "a"); got != "ok" || u.fetches() != 2 {
			t.Fatalf("59 minutes after the last load: %s after %d fetches, want ok after 2", got, u.fetches())
		}
		time.Sleep(time.Minute)
		if got := keyState(ks, "a"); got != "unknown" || u.fetches() != 3 {
			t.Fatalf("an hour after the last load: %s after %d fetches, want unknown after 3", got, u.fetches())
		}
	})
}

func TestACallerWhoseContextEndsDuringADueReloadGetsTheCachedKey(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		time.Sleep(time.Hour)
		u.delay = 4 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		if _, err := ks.Key(ctx, "a"); err != nil || time.Since(start) != time.Second {
			t.Fatalf("%v after %v, want the key when the context ends", err, time.Since(start))
		}
	})
}

// An answer that says nothing about the keys leaves the set in use, as a failed reload does; a set
// that lists none withdraws them all.
func TestOnlyAKeySetReplacesTheKeys(t *testing.T) {
	for answer, want := range map[string]string{
		" ": "ok", "{}": "ok", "null": "ok", `{"keys":null}`: "ok", `{"keys":{}}`: "ok", "[]": "ok", "<html>": "ok", `{"error":"busy"}`: "ok",
		`{"keys":[]}`: "unknown",
	} {
		t.Run(answer, func(t *testing.T) {
			inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
				time.Sleep(time.Hour)
				u.answer = answer
				if got := keyState(ks, "a"); got != want || u.fetches() != 2 {
					t.Fatalf("%s after %d fetches, want %s after 2", got, u.fetches(), want)
				}
				u.answer = ""
				time.Sleep(time.Minute)
				if got := keyState(ks, "a"); got != "ok" {
					t.Fatalf("a minute later, the keys listed again: %s, want ok", got)
				}
			})
		})
	}
}

// A set whose keys have moved is loaded again at its next use, a minute after the last load at the
// earliest, and the caller waits for that; when the new URL fails, callers wait once, as at an hour.
func TestAMovedSetIsReloadedAtItsNextUse(t *testing.T) {
	const moved = "https://idp.example/moved"
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		ks.locate = func(context.Context) string { return moved }
		ks.MovedTo(moved)
		u.withdraw("a")
		u.delay = 2 * time.Second
		if got := keyState(ks, "a"); got != "ok" || u.fetches() != 1 {
			t.Errorf("within a minute of the last load: %s after %d fetches, want the old set still", got, u.fetches())
		}
		time.Sleep(time.Minute)
		if got := keyState(ks, "a"); got != "unknown" || u.fetches() != 2 {
			t.Errorf("a minute after it: %s after %d fetches, want the withdrawn key refused by the reload", got, u.fetches())
		}
		time.Sleep(time.Hour - time.Second)
		if got := keyState(ks, "b"); got != "ok" || u.fetches() != 2 {
			t.Errorf("within an hour of the load from the new URL: %s after %d fetches, want no other", got, u.fetches())
		}
	})
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		ks.MovedTo(moved)
		u.down, u.delay = true, 2*time.Second
		time.Sleep(time.Minute)
		for i, want := range []time.Duration{2 * time.Second, 0, 0} {
			start := time.Now()
			if _, err := ks.Key(t.Context(), "a"); err != nil || time.Since(start) != want {
				t.Errorf("caller %d while the new URL fails: %v after %v, want the old key after %v", i+1, err, time.Since(start), want)
			}
			time.Sleep(time.Minute + 2*time.Second)
		}
	})
}

// A set that moved more than once, back included, is fresh once loaded from the last URL.
func TestASetMovedTwiceIsLoadedOnceFromEachURL(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		for i, at := range []string{"https://idp.example/moved", "https://idp.example/keys"} {
			ks.locate = func(context.Context) string { return at }
			ks.MovedTo(at)
			time.Sleep(time.Minute)
			for range 3 {
				keyState(ks, "a")
				time.Sleep(10 * time.Minute)
			}
			if u.fetches() != 2+i {
				t.Errorf("after move %d: %d fetches, want %d", i+1, u.fetches(), 2+i)
			}
		}
	})
}

// A set already due, whose reload has just failed, is no more due for a move: callers have had their wait.
func TestAMoveAfterAFailedReloadBringsNoSecondWait(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		u.down, u.delay = true, 2*time.Second
		time.Sleep(time.Hour)
		for i, want := range []time.Duration{2 * time.Second, 0} {
			start := time.Now()
			if _, err := ks.Key(t.Context(), "a"); err != nil || time.Since(start) != want {
				t.Errorf("caller %d: %v after %v, want the old key after %v", i+1, err, time.Since(start), want)
			}
			time.Sleep(time.Second)
			ks.MovedTo("https://idp.example/moved")
			time.Sleep(time.Minute)
		}
	})
}

// A load from the old URL that ends after the keys moved does not count as a load of the moved set.
func TestALoadFromTheOldURLThatEndsAfterTheMoveLeavesTheSetDue(t *testing.T) {
	const old, moved = "https://idp.example/keys", "https://idp.example/moved"
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		u.delay = 2 * time.Second
		time.Sleep(time.Hour)
		go func() {
			time.Sleep(time.Second)
			ks.MovedTo(moved)
		}()
		if got := keyState(ks, "a"); got != "ok" {
			t.Fatalf("the load from %s: %s", old, got)
		}
		ks.locate = func(context.Context) string { return moved }
		u.withdraw("a")
		time.Sleep(time.Minute)
		if got := keyState(ks, "a"); got != "unknown" || u.fetches() != 3 {
			t.Errorf("a minute later: %s after %d fetches, want the withdrawn key refused by a load from the new URL", got, u.fetches())
		}
	})
}

func TestAFailedReloadIsLoggedWithTheSetsAgeAndEnd(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		logs := &logsink.Buffer{}
		ks.LogFailedReloads(slog.New(slog.NewJSONHandler(logs, nil)))
		lines := func() []map[string]any { return logsink.Records[map[string]any](t, logs.String()) }
		end := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		u.down = true
		time.Sleep(2 * time.Hour)
		for range 3 {
			keyState(ks, "a")
			keyState(ks, "other")
		}
		time.Sleep(22 * time.Hour)
		keyState(ks, "a")
		got := lines()
		if len(got) != 2 {
			t.Fatalf("%d lines for two failed reloads:\n%s", len(got), logs.String())
		}
		for i, want := range []string{
			"the keys loaded 2h0m0s ago are used until " + end + ", unless a later try succeeds",
			"the keys loaded 24h0m0s ago have not been used since " + end + ", so tokens the IdP signed are refused, unless a later try succeeds",
		} {
			if got[i]["level"] != "WARN" || got[i]["reason"] != want || got[i]["error"] != "GET https://idp.example/keys: status 503" {
				t.Errorf("line %d: %v\nwant reason %q", i+1, got[i], want)
			}
		}
	})
}

// A first load that fails leaves no set to keep: the callers' own errors say so.
func TestAFailedFirstLoadIsNotLoggedAsAReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := &logsink.Buffer{}
		ks := NewKeySet(&Fetcher{Client: &http.Client{Transport: &jwksTransport{down: true}}}, "https://idp.example/keys", time.Now)
		ks.LogFailedReloads(slog.New(slog.NewJSONHandler(logs, nil)))
		if got := keyState(ks, "a"); got != "unavailable" || logs.String() != "" {
			t.Fatalf("%s, logged %q; want unavailable and nothing logged", got, logs.String())
		}
	})
}

// A log output that blocks must hold up no lookup, so the warning is written after the lock and the
// waiting callers are released. The test runs the reload itself: a caller of Key would take the lock
// at the moment the watch tries it.
func TestAFailedReloadIsLoggedAfterTheLockAndTheCallersAreReleased(t *testing.T) {
	inKeySet(t, func(t *testing.T, ks *KeySet, u *jwksTransport) {
		done := make(chan struct{})
		var locked, released bool
		logs := logsink.NewWatch(func([]byte) bool { return true }, func() {
			if locked = !ks.mu.TryLock(); !locked {
				ks.mu.Unlock()
			}
			select {
			case <-done:
				released = true
			default:
			}
		})
		ks.LogFailedReloads(slog.New(slog.NewJSONHandler(logs, nil)))
		u.down = true
		time.Sleep(time.Hour)
		ks.refetch(context.Background(), done)
		if lines := strings.Count(logs.String(), "\n"); lines != 1 || locked || !released {
			t.Fatalf("%d lines, key set locked: %v, callers released: %v; want 1 line, unlocked, released", lines, locked, released)
		}
	})
}
