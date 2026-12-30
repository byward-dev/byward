package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// agedEnv is newEnv whose adapter's clock can move on, and whose log is kept.
type agedEnv struct {
	*env
	clock *fakeclock.Clock
	logs  *logsink.Buffer
}

func newAgedEnv(t *testing.T, opts ...fakeidp.Option) *agedEnv {
	t.Helper()
	clock, logs := fakeclock.New(now()), &logsink.Buffer{}
	e := newEnv(t, Config{Now: clock.Now}, opts...)
	e.fake.Set(fakeidp.WithClock(clock.Now))
	e.p.fetch.Backoff = 0
	e.p.LogFailedKeyReloads(slog.New(slog.NewJSONHandler(logs, nil)))
	e.ready(t)
	return &agedEnv{env: e, clock: clock, logs: logs}
}

// logged waits for a line with want in it: it is written after the callers are served.
func (e *agedEnv) logged(t *testing.T, want string) {
	t.Helper()
	poll.Until(t, "the log to say "+want, 5*time.Second, time.Millisecond, func() bool { return strings.Contains(e.logs.String(), want) })
}

func (e *agedEnv) authURL(t *testing.T) string {
	t.Helper()
	u, err := e.p.AuthCodeURL(context.Background(), idp.Login{State: "s", Nonce: "n", CodeVerifier: fakeidp.NewGUID() + fakeidp.NewGUID()})
	if err != nil {
		t.Fatal(err)
	}
	base, _, _ := strings.Cut(u, "?")
	return base
}

// An IdP that moves its endpoints is followed once the document byward has is an hour old, and a
// sign-in started before then finishes at the new token endpoint.
func TestTheSignInEndpointsFollowAChangedDocumentAfterAnHour(t *testing.T) {
	e := newAgedEnv(t)
	before := e.authURL(t)
	moved := e.fake.Issuer() + "/moved/authorize"
	e.fake.Set(fakeidp.WithDiscoveryMember("authorization_endpoint", moved))
	tokenURL := e.fake.TokenURL("") + "?moved=1"
	e.fake.Set(fakeidp.WithDiscoveryMember("token_endpoint", tokenURL))
	e.clock.Advance(time.Hour - time.Second)
	if got := e.authURL(t); got != before {
		t.Fatalf("just under an hour after the read: %s, want %s still", got, before)
	}
	login := idp.Login{State: "s", Nonce: "n", CodeVerifier: fakeidp.NewGUID() + fakeidp.NewGUID()}
	back := signIn(t, e.env, login)
	e.clock.Advance(time.Second)
	var asked []string
	e.p.fetch.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			asked = append(asked, r.URL.String())
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	if _, _, err := e.p.Callback(context.Background(), back, login); err != nil {
		t.Fatalf("the sign-in started before the change: %v", err)
	}
	if len(asked) != 1 || asked[0] != tokenURL {
		t.Errorf("the code went to %v, want %s", asked, tokenURL)
	}
	if got := e.authURL(t); got != moved {
		t.Errorf("an hour after the read: %s, want %s", got, moved)
	}
	e.logged(t, "authorization_endpoint is now "+moved+"; token_endpoint is now "+e.fake.TokenURL(""))
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A document byward would refuse at the first read, or can't read, leaves the old one in use as a
// whole, says so in the log, and is asked for again a minute later.
func TestARefusedOrUnreadableDocumentLeavesTheOldOneInUse(t *testing.T) {
	for name, tc := range map[string]struct {
		member string
		value  any
		down   bool
		want   string // in the warning
	}{
		"another issuer":                     {member: "issuer", value: "https://other.example", want: "does not match configured"},
		"no authorization endpoint":          {member: "authorization_endpoint", want: "endpoint"},
		"no token endpoint":                  {member: "token_endpoint", want: "endpoint"},
		"no jwks_uri":                        {member: "jwks_uri", want: "endpoint"},
		"a token endpoint over http":         {member: "token_endpoint", value: "http://idp.example/token", want: "must use https"},
		"a token endpoint with a user in it": {member: "token_endpoint", value: "https://u:p@idp.example/token", want: "endpoint"},
		"an answer that is no document":      {member: "issuer", value: 1, want: "oidc discovery"},
		"an IdP that does not answer":        {down: true, want: "oidc discovery"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAgedEnv(t)
			before, moved := e.authURL(t), e.fake.Issuer()+"/moved/authorize"
			if tc.member != "authorization_endpoint" { // the good part of a refused document is not taken either
				e.fake.Set(fakeidp.WithDiscoveryMember("authorization_endpoint", moved))
			}
			if tc.member != "" {
				e.fake.Set(fakeidp.WithDiscoveryMember(tc.member, tc.value))
			}
			reads := 0
			up := e.p.fetch.Client
			e.p.fetch.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				reads++
				if tc.down {
					return nil, fmt.Errorf("no route to %s", r.URL.Host)
				}
				return http.DefaultTransport.RoundTrip(r)
			})}
			e.clock.Advance(time.Hour)
			for range 3 {
				if got := e.authURL(t); got != before {
					t.Fatalf("%s, want the old document's %s", got, before)
				}
			}
			if reads != 1 {
				t.Errorf("%d reads within a minute, want 1", reads)
			}
			e.logged(t, "stays in use, unless a later try succeeds")
			lines := logsink.Records[map[string]any](t, e.logs.String())
			if len(lines) != 1 || lines[0]["level"] != "WARN" || !strings.Contains(fmt.Sprint(lines[0]["error"]), tc.want) || !strings.Contains(fmt.Sprint(lines[0]["reason"]), "read 1h0m0s ago") {
				t.Errorf("want one warning with the age and %q:\n%s", tc.want, e.logs.String())
			}
			// A good document is taken at the next try, which nobody waits for after a failure.
			e.p.fetch.Client = up
			e.fake.Set(fakeidp.WithDiscoveryMember("issuer", e.fake.Issuer()), fakeidp.WithDiscoveryMember("authorization_endpoint", moved),
				fakeidp.WithDiscoveryMember("token_endpoint", e.fake.TokenURL("")), fakeidp.WithDiscoveryMember("jwks_uri", e.fake.JWKSURL("")))
			e.clock.Advance(time.Minute)
			poll.Until(t, "the good document to be taken", 5*time.Second, time.Millisecond, func() bool { return e.authURL(t) == moved })
		})
	}
}

// Whether a callback without iss is refused follows the document too, and the log names the change,
// since dropping the promise relaxes a check while byward runs. An iss that is there is always compared.
func TestTheIssPromiseFollowsTheDocumentAndTheLogSaysSo(t *testing.T) {
	const member = "authorization_response_iss_parameter_supported"
	for name, tc := range map[string]struct {
		was, is bool
		log     string
	}{
		"dropped":    {was: true, is: false, log: member + " is no longer true, so a callback without iss is accepted"},
		"newly made": {was: false, is: true, log: member + " is now true, so a callback without iss is refused"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAgedEnv(t, fakeidp.WithIssParameter(true), fakeidp.WithDiscoveryMember(member, tc.was))
			callback := func(iss string) error {
				login := idp.Login{State: "s", Nonce: "n", CodeVerifier: fakeidp.NewGUID() + fakeidp.NewGUID()}
				back := signIn(t, e.env, login)
				back.Del("iss")
				if iss != "" {
					back.Set("iss", iss)
				}
				_, _, err := e.p.Callback(context.Background(), back, login)
				return err
			}
			if err := callback(""); (err != nil) != tc.was {
				t.Fatalf("before the change, a callback without iss: %v; want it refused: %v", err, tc.was)
			}
			e.fake.Set(fakeidp.WithDiscoveryMember(member, tc.is))
			e.clock.Advance(time.Hour)
			if err := callback(""); (err != nil) != tc.is {
				t.Errorf("after the change, a callback without iss: %v; want it refused: %v", err, tc.is)
			}
			if err := callback("https://other.example"); err == nil {
				t.Error("after the change, a callback with another issuer's iss is accepted")
			}
			e.logged(t, tc.log)
		})
	}
}

// The ID-JAG issuer's own document (okta preset) is read again as the configured issuer's is, so keys
// it moved are followed.
func TestTheIDJAGIssuersMovedKeysAreFollowed(t *testing.T) {
	first, second := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now)), fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now))
	const origin = "https://org.example"
	var mu sync.Mutex
	keys := first
	clock, logs := fakeclock.New(now()), &logsink.Buffer{}
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			at := "/first"
			if keys == second {
				at = "/second"
			}
			return jsonResponse(r, `{"issuer":"`+origin+`","authorization_endpoint":"`+origin+`/a","token_endpoint":"`+origin+`/t","jwks_uri":"`+origin+at+`"}`), nil
		case "/first":
			return http.DefaultTransport.RoundTrip(get(r.Context(), first.JWKSURL("")))
		case "/second":
			return http.DefaultTransport.RoundTrip(get(r.Context(), second.JWKSURL("")))
		}
		return nil, fmt.Errorf("unexpected request to %s", r.URL)
	})}
	p, err := New(Config{Preset: "okta", Issuer: origin + "/oauth2/default", ClientID: "c", RedirectURL: redirect, HTTPClient: client, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	p.LogFailedKeyReloads(slog.New(slog.NewJSONHandler(logs, nil)))
	verify := func(signer *fakeidp.IdP) error {
		_, _, err := p.VerifyIDJAG(context.Background(), signer.MintWithHeader("RS256", TypIDJAG, idjagClaims(origin, first.User())), broker)
		return err
	}
	if err := verify(first); err != nil {
		t.Fatalf("setup: %v", err)
	}
	mu.Lock()
	keys = second
	mu.Unlock()
	clock.Advance(time.Minute)
	if err := verify(second); err != nil {
		t.Errorf("a token signed by a key at the new URL: %v", err)
	}
	if err := verify(first); err == nil {
		t.Error("a token signed by a key only the old URL has is accepted")
	}
	poll.Until(t, "the change to be logged", 5*time.Second, time.Millisecond, func() bool {
		return strings.Contains(logs.String(), "jwks_uri is now "+origin+"/second")
	})
}

func get(ctx context.Context, u string) *http.Request {
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	return r
}

// slowIdP is an IdP in memory, for tests on synctest's clock. Its fields are set between calls.
type slowIdP struct {
	document, keys time.Duration // how long each answer takes
	panics         bool          // reading the document panics

	mu    sync.Mutex
	reads int // of the document
}

const slowIssuer = "https://idp.example"

func (s *slowIdP) RoundTrip(r *http.Request) (*http.Response, error) {
	d := s.keys
	if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
		d = s.document
		s.mu.Lock()
		s.reads++
		s.mu.Unlock()
		if s.panics {
			panic("reading the document")
		}
	}
	select {
	case <-time.After(d):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	if strings.HasSuffix(r.URL.Path, "/keys") {
		return jsonResponse(r, `{"keys":[]}`), nil
	}
	return jsonResponse(r, `{"issuer":"`+slowIssuer+`","authorization_endpoint":"`+slowIssuer+`/a","token_endpoint":"`+slowIssuer+`/t","jwks_uri":"`+slowIssuer+`/keys"}`), nil
}

func (s *slowIdP) documentReads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func inSlowIdP(t *testing.T, do func(t *testing.T, p *Provider, s *slowIdP)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		s := &slowIdP{}
		p, err := New(Config{Issuer: slowIssuer, ClientID: "c", RedirectURL: redirect, HTTPClient: &http.Client{Transport: s, Timeout: idp.DefaultTimeout}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Ready(context.Background()); err != nil {
			t.Fatal(err)
		}
		do(t, p, s)
		time.Sleep(time.Minute) // a read still running ends before the bubble does
	})
}

// waited is how long a call that needs the document takes.
func waited(t *testing.T, ctx context.Context, p *Provider) time.Duration {
	t.Helper()
	start := time.Now()
	if err := p.Ready(ctx); err != nil {
		t.Errorf("with a document in use: %v", err)
	}
	return time.Since(start)
}

func TestCallersShareOneReadOfADueDocumentAndWaitForIt(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = 3 * time.Second
		time.Sleep(time.Hour)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if d := waited(t, t.Context(), p); d != 3*time.Second {
					t.Errorf("waited %v, want the read's 3s", d)
				}
			})
		}
		wg.Wait()
		if n := s.documentReads(); n != 2 {
			t.Errorf("%d reads, want the first and one more", n)
		}
	})
}

// An IdP whose document hangs costs callers one wait of 5 s, not one per try, until none was tried for
// an hour.
func TestAHangingDocumentDelaysCallersOnce(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = time.Hour
		time.Sleep(time.Hour)
		if d := waited(t, t.Context(), p); d != 5*time.Second {
			t.Errorf("the first caller waited %v, want 5s", d)
		}
		for range 3 {
			waited(t, t.Context(), p)
			synctest.Wait()
		}
		if n := s.documentReads(); n != 2 {
			t.Errorf("%d reads just after a failed one, want none for a minute", n)
		}
		for range 3 {
			time.Sleep(time.Minute + 5*time.Second) // a minute after the last try ended
			if d := waited(t, t.Context(), p); d != 0 {
				t.Errorf("a caller after a failed try waited %v, want 0", d)
			}
		}
		time.Sleep(time.Minute)
		if n := s.documentReads(); n != 5 {
			t.Errorf("%d reads, want one a minute after each: the first, the due one and three more", n)
		}
		time.Sleep(time.Hour)
		if d := waited(t, t.Context(), p); d != 5*time.Second {
			t.Errorf("the first caller after a quiet hour waited %v, want 5s", d)
		}
	})
}

// A caller that leaves gets the old document, and the read it shared goes on: the next try is an hour away,
// not a minute.
func TestACallerWhoseContextEndsDuringAReadGetsTheOldDocumentAndTheReadGoesOn(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = 3 * time.Second
		time.Sleep(time.Hour)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if d := waited(t, ctx, p); d != time.Second {
			t.Errorf("waited %v, want the context's 1s", d)
		}
		time.Sleep(2 * time.Minute)
		d := waited(t, t.Context(), p)
		synctest.Wait() // a read this call began has asked the IdP
		if n := s.documentReads(); d != 0 || n != 2 {
			t.Errorf("two minutes later: waited %v, %d reads; want the document the shared read brought", d, n)
		}
	})
}

func TestAPanicWhileReadingTheDocumentAgainLeavesTheOldOneInUse(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.panics = true
		time.Sleep(time.Hour)
		waited(t, t.Context(), p)
	})
}

// The longest a token can wait for the IdP's keys is the 23 s ADR-0011 gives: one try for the document
// and three for the keys, all hanging.
func TestTheLongestWaitForTheKeysIsTheDocumentedOne(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		_, _ = p.doc.keys.Key(t.Context(), "k")
		s.document, s.keys = time.Hour, time.Hour
		time.Sleep(time.Minute)
		start := time.Now()
		_, err := p.doc.keys.Key(t.Context(), "k")
		if d := time.Since(start); err == nil || d < 20*time.Second || d > 23*time.Second {
			t.Errorf("%v after %v, want an error after 20 to 23 s", err, d)
		}
	})
}
