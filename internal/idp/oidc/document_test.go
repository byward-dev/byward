package oidc

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/roundtrip"
)

// agedEnv is newEnv whose adapter's clock can move on, whose requests are seen, and whose log is kept.
type agedEnv struct {
	*env
	clock *fakeclock.Clock
	logs  *logsink.Buffer
	idp   *watchedIdP
}

// watchedIdP passes byward's requests on to the fake and notes them.
type watchedIdP struct {
	mu    sync.Mutex
	down  bool     // no request gets through
	reads int      // of the discovery document
	posts []string // where token requests went
}

func (w *watchedIdP) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
		w.reads++
	}
	if r.Method == http.MethodPost {
		w.posts = append(w.posts, r.URL.String())
	}
	if w.down {
		return nil, fmt.Errorf("no route to %s", r.URL.Host)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (w *watchedIdP) setDown(down bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.down = down
}

// seen returns the reads of the document and the token requests so far, and starts again at none.
func (w *watchedIdP) seen() (reads int, posts []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	reads, posts = w.reads, w.posts
	w.reads, w.posts = 0, nil
	return reads, posts
}

func newAgedEnv(t *testing.T, opts ...fakeidp.Option) *agedEnv {
	t.Helper()
	clock, logs, w := fakeclock.New(now()), &logsink.Buffer{}, &watchedIdP{}
	e := newEnv(t, Config{Now: clock.Now, HTTPClient: &http.Client{Transport: w}}, opts...)
	e.fake.Set(fakeidp.WithClock(clock.Now))
	e.p.fetch.Backoff = 0
	e.p.LogFailedKeyReloads(slog.New(slog.NewJSONHandler(logs, nil)))
	e.ready(t)
	w.seen()
	return &agedEnv{env: e, clock: clock, logs: logs, idp: w}
}

// logged waits for a line with want in it: it is written after the callers are served.
func logged(t *testing.T, logs *logsink.Buffer, want string) {
	t.Helper()
	poll.Until(t, "the log to say "+want, 5*time.Second, time.Millisecond, func() bool { return strings.Contains(logs.String(), want) })
}

// onlyChange waits for the log to say the document changed, and checks that it says that alone.
func onlyChange(t *testing.T, e *agedEnv, want string) {
	t.Helper()
	logged(t, e.logs, "the IdP's discovery document changed")
	lines := logsink.Records[map[string]any](t, e.logs.String())
	if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["reason"] != "the document of "+e.fake.Issuer()+": "+want {
		t.Errorf("logged:\n%s\nwant one INFO line: %s", e.logs.String(), want)
	}
}

func authURL(t *testing.T, p *Provider) string {
	t.Helper()
	u, err := p.AuthCodeURL(context.Background(), login)
	if err != nil {
		t.Fatal(err)
	}
	base, _, _ := strings.Cut(u, "?")
	return base
}

// An IdP that moves its endpoints is followed once the document byward has is an hour old, by whichever
// request comes first then; a sign-in under way finishes at the new token endpoint.
func TestTheEndpointsFollowAChangedDocumentAfterAnHour(t *testing.T) {
	ctx := context.Background()
	for name, first := range map[string]func(e *agedEnv, back url.Values, held idp.Tokens) error{
		"a sign-in's start": func(e *agedEnv, _ url.Values, _ idp.Tokens) error {
			u, err := e.p.AuthCodeURL(ctx, login)
			if err == nil && !strings.HasPrefix(u, e.fake.Issuer()+"/moved/authorize?") {
				err = fmt.Errorf("it starts at %s, not at the moved endpoint", u)
			}
			return err
		},
		"a callback": func(e *agedEnv, back url.Values, _ idp.Tokens) error {
			_, _, err := e.p.Callback(ctx, back, login)
			return err
		},
		"a refresh": func(e *agedEnv, _ url.Values, held idp.Tokens) error {
			_, _, err := e.p.Refresh(ctx, held.RefreshToken)
			return err
		},
		"a token exchange": func(e *agedEnv, _ url.Values, held idp.Tokens) error {
			_, _ = e.p.TokenExchange(ctx, "user", held.AccessToken, downstreamAPI) // only where it goes matters here
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAgedEnv(t, fakeidp.WithIssParameter(true))
			_, held, err := e.p.Callback(ctx, signIn(t, e.env, login), login)
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			before, moved, tokenURL := authURL(t, e.p), e.fake.Issuer()+"/moved/authorize", e.fake.TokenURL("")+"?moved=1"
			e.fake.Set(fakeidp.WithDiscoveryMember("authorization_endpoint", moved+"?moved=1"), fakeidp.WithDiscoveryMember("token_endpoint", tokenURL))
			e.clock.Advance(time.Hour - time.Second)
			if got := authURL(t, e.p); got != before {
				t.Fatalf("just under an hour after the read: %s, want %s still", got, before)
			}
			back := signIn(t, e.env, login)
			e.idp.seen()
			e.clock.Advance(time.Second)
			if err := first(e, back, held); err != nil {
				t.Errorf("%v", err)
			}
			if _, posts := e.idp.seen(); name != "a sign-in's start" && !slices.Equal(posts, []string{tokenURL}) {
				t.Errorf("it went to %v, want %s", posts, tokenURL)
			}
			if got := authURL(t, e.p); got != moved {
				t.Errorf("a sign-in then starts at %s, want %s", got, moved)
			}
			onlyChange(t, e, "authorization_endpoint is now "+moved+"; token_endpoint changed in a part not shown here: "+e.fake.TokenURL("")) // its query
		})
	}
}

// A document byward would refuse at the first read, or can't read, leaves the old one in use as a
// whole, says so in the log, and is asked for again a minute later.
func TestARefusedOrUnreadableDocumentLeavesTheOldOneInUse(t *testing.T) {
	for name, tc := range map[string]struct {
		member string
		value  any // nil leaves the member out
		down   bool
		want   string // in the warning
	}{
		"another issuer":                     {member: "issuer", value: "https://other.example", want: "does not match configured"},
		"no authorization endpoint":          {member: "authorization_endpoint", want: "authorization_endpoint is missing"},
		"no token endpoint":                  {member: "token_endpoint", want: "token_endpoint is missing"},
		"no jwks_uri":                        {member: "jwks_uri", want: "jwks_uri is missing"},
		"a token endpoint over http":         {member: "token_endpoint", value: "http://idp.example/token", want: "token_endpoint: http://idp.example/token must use https"},
		"a token endpoint with a user in it": {member: "token_endpoint", value: "https://u:p@idp.example/token", want: "holds a user name or password"},
		"an issuer that is no string":        {member: "issuer", value: 1, want: "wrong JSON type"},
		"an IdP that does not answer":        {down: true, want: "no route to"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAgedEnv(t)
			before, moved := authURL(t, e.p), e.fake.Issuer()+"/moved/authorize"
			if tc.member != "authorization_endpoint" { // the good part of a refused document is not taken either
				e.fake.Set(fakeidp.WithDiscoveryMember("authorization_endpoint", moved))
			}
			if tc.member != "" {
				e.fake.Set(fakeidp.WithDiscoveryMember(tc.member, tc.value))
			}
			e.idp.setDown(tc.down)
			e.clock.Advance(time.Hour)
			for range 3 {
				if got := authURL(t, e.p); got != before {
					t.Fatalf("%s, want the old document's %s", got, before)
				}
			}
			logged(t, e.logs, "stays in use, unless a later try succeeds")
			if reads, _ := e.idp.seen(); reads != 1 {
				t.Errorf("%d reads within a minute, want 1", reads)
			}
			lines := logsink.Records[map[string]any](t, e.logs.String())
			if len(lines) != 1 || lines[0]["level"] != "WARN" || !strings.Contains(fmt.Sprint(lines[0]["error"]), tc.want) || !strings.Contains(fmt.Sprint(lines[0]["reason"]), "read 1h0m0s ago") {
				t.Errorf("want one warning with the age and %q:\n%s", tc.want, e.logs.String())
			}
			if strings.Contains(e.logs.String(), "u:p") {
				t.Errorf("the log shows an endpoint's user information:\n%s", e.logs.String())
			}
			// A good document is taken at the next try, which nobody waits for after a failure.
			e.idp.setDown(false)
			e.fake.Set(fakeidp.WithDiscoveryMember("issuer", e.fake.Issuer()), fakeidp.WithDiscoveryMember("authorization_endpoint", moved),
				fakeidp.WithDiscoveryMember("token_endpoint", e.fake.TokenURL("")), fakeidp.WithDiscoveryMember("jwks_uri", e.fake.JWKSURL("")))
			e.clock.Advance(time.Minute)
			poll.Until(t, "the good document to be taken", 5*time.Second, time.Millisecond, func() bool { return authURL(t, e.p) == moved })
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
				back := signIn(t, e.env, login)
				back.Del("iss")
				if iss != "" {
					back.Set("iss", iss)
				}
				_, _, err := e.p.Callback(context.Background(), back, login)
				return err
			}
			if err := callback(""); refusedForIss(err) != tc.was || err != nil && !tc.was {
				t.Fatalf("before the change, a callback without iss: %v; want it refused: %v", err, tc.was)
			}
			e.fake.Set(fakeidp.WithDiscoveryMember(member, tc.is))
			e.clock.Advance(time.Hour)
			if err := callback(""); refusedForIss(err) != tc.is || err != nil && !tc.is {
				t.Errorf("after the change, a callback without iss: %v; want it refused: %v", err, tc.is)
			}
			if err := callback("https://other.example"); !refusedForIss(err) {
				t.Errorf("after the change, a callback with another issuer's iss: %v, want it refused", err)
			}
			onlyChange(t, e, tc.log)
		})
	}
}

func refusedForIss(err error) bool {
	return err != nil && strings.Contains(err.Error(), "iss mismatch")
}

// The ID-JAG issuer's own document (okta preset) is read again as the configured issuer's is, so keys
// it moved are followed.
func TestTheIDJAGIssuersMovedKeysAreFollowed(t *testing.T) {
	first, second := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now)), fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now))
	const origin = "https://org.example"
	var mu sync.Mutex
	keys := first
	clock, logs := fakeclock.New(now()), &logsink.Buffer{}
	client := &http.Client{Transport: roundtrip.Func(func(r *http.Request) (*http.Response, error) {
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
	logged(t, logs, "jwks_uri is now "+origin+"/second")
}

func get(ctx context.Context, u string) *http.Request {
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	return r
}

// slowIdP is an IdP in memory, for tests on synctest's clock, as jwksTransport in internal/idp is a JWKS
// (inSlowIdP is the second copy of inKeySet there). Its fields are set between calls.
type slowIdP struct {
	document, keys time.Duration     // how long each answer takes
	panics         bool              // reading the document panics
	jwksPath       string            // where the document says the keys are, "" for /keys
	sets           map[string]string // the JWKS at each path, query included; no keys where it has none

	mu    sync.Mutex
	reads int // of the document
	loads int // of the keys
}

const slowIssuer = "https://idp.example"

func (s *slowIdP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "" {
		return nil, fmt.Errorf("no host in %q", r.URL)
	}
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
	if !strings.HasSuffix(r.URL.Path, "/openid-configuration") {
		s.mu.Lock()
		s.loads++
		s.mu.Unlock()
		return jsonResponse(r, cmp.Or(s.sets[r.URL.RequestURI()], `{"keys":[]}`)), nil
	}
	return jsonResponse(r, `{"issuer":"`+slowIssuer+`","authorization_endpoint":"`+slowIssuer+`/a","token_endpoint":"`+slowIssuer+`/t","jwks_uri":"`+slowIssuer+cmp.Or(s.jwksPath, "/keys")+`"}`), nil
}

func (s *slowIdP) keyLoads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loads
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
func TestAHangingDocumentDelaysCallersOncePerQuietHour(t *testing.T) {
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

// While the document can't be read, the keys are loaded from the URL the old one names, and the old one
// serves sign-ins, for longer than the day an old key set is used.
func TestAnUnreadableDocumentStopsNeitherTheKeysNorSignIns(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = time.Hour
		time.Sleep(25 * time.Hour)
		if got := authURL(t, p); got != slowIssuer+"/a" {
			t.Errorf("a sign-in starts at %s, want the old document's endpoint", got)
		}
		time.Sleep(time.Minute)
		if _, err := p.doc.keys.Key(t.Context(), "k"); !errors.Is(err, idp.ErrUnknownKey) {
			t.Errorf("a key: %v, want it unknown in the keys just loaded", err)
		}
	})
}

// A load of the keys can read the document in vain just before it is an hour old. A sign-in within the
// minute after that finds it due, with no read to wait for.
func TestADocumentTriedJustBeforeItIsDueDelaysNoCaller(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = time.Hour
		time.Sleep(59*time.Minute + 30*time.Second)
		_, _ = p.doc.keys.Key(t.Context(), "k") // its read ends 5 s later
		time.Sleep(40 * time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if d := waited(t, ctx, p); d != 0 {
			t.Errorf("waited %v, want 0", d)
		}
	})
}

// An unchanged document is not logged, and each failed read is.
func TestTheLogTellsOfEachFailedReadAndOfNoUnchangedDocument(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		logs := &logsink.Buffer{}
		p.LogFailedKeyReloads(slog.New(slog.NewJSONHandler(logs, nil)))
		time.Sleep(time.Hour)
		waited(t, t.Context(), p)
		synctest.Wait()
		if s.documentReads() != 2 || logs.String() != "" {
			t.Errorf("after reading the same document again (%d reads):\n%s", s.documentReads(), logs.String())
		}
		s.document = time.Hour
		time.Sleep(time.Hour)
		for range 3 {
			waited(t, t.Context(), p)
			time.Sleep(time.Minute + 5*time.Second)
		}
		if n := strings.Count(logs.String(), "reading the IdP's discovery document again failed"); n != 3 {
			t.Errorf("%d warnings for 3 failed reads:\n%s", n, logs.String())
		}
	})
}

func setOf(t *testing.T, kid string) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(mustJSON(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: kid, Use: "sig"}}}))
}

// The document can fail just before the hourly load of the keys, which then takes the old URL. A
// withdrawn key is refused all the same once a document with the new URL is taken, not an hour later.
// The new URL is loaded once then, and not again each minute.
func TestAMoveMissedByTheHourlyLoadIsFollowedOnceTheDocumentIsTaken(t *testing.T) {
	for name, moved := range map[string]string{"another path": "/moved", "another query, which logs don't show": "/keys?v=2"} {
		t.Run(name, func(t *testing.T) {
			inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
				s.sets = map[string]string{"/keys": setOf(t, "old"), moved: setOf(t, "new")}
				key := func(kid string) error { _, err := p.doc.keys.Key(t.Context(), kid); return err }
				if err := key("old"); err != nil {
					t.Fatalf("setup: %v", err)
				}
				s.jwksPath, s.document = moved, time.Hour
				time.Sleep(time.Hour)
				waited(t, t.Context(), p) // the document's one try fails
				if err := key("old"); err != nil {
					t.Fatalf("the hourly load from the old URL: %v", err)
				}
				s.document = 0
				time.Sleep(time.Minute)
				waited(t, t.Context(), p) // the next one is taken, in the background
				synctest.Wait()
				if err := key("old"); !errors.Is(err, idp.ErrUnknownKey) {
					t.Errorf("the withdrawn key, a minute after the hour: %v, want it unknown", err)
				}
				for range 5 {
					if err := key("new"); err != nil {
						t.Errorf("the new key: %v", err)
					}
					time.Sleep(2 * time.Minute)
				}
				if n := s.keyLoads(); n != 3 {
					t.Errorf("%d loads of the keys, want 3: the first, the hourly one and one from the new URL", n)
				}
			})
		})
	}
}

// An unchanged document read again on its own, after a failed read, brings no load of the keys.
func TestAnUnchangedDocumentLeavesTheKeysAsTheyAre(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.sets = map[string]string{"/keys": setOf(t, "k")}
		key := func() {
			t.Helper()
			if _, err := p.doc.keys.Key(t.Context(), "k"); err != nil {
				t.Errorf("the key: %v", err)
			}
			synctest.Wait()
		}
		key()
		s.document = time.Hour
		time.Sleep(time.Hour)
		waited(t, t.Context(), p) // the document's one try fails
		key()                     // so the hourly load does without it
		s.document = 0
		time.Sleep(time.Minute)
		waited(t, t.Context(), p)
		synctest.Wait()
		key()
		time.Sleep(time.Minute)
		key()
		if r, l := s.documentReads(), s.keyLoads(); r != 3 || l != 2 {
			t.Errorf("%d reads of the document and %d loads of the keys, want 3 and 2: the first and the hourly one", r, l)
		}
	})
}

// The first load of the keys uses the document just read, and one that comes before any document
// reads it.
func TestTheFirstLoadOfTheKeysNeedsOneReadOfTheDocument(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.sets = map[string]string{"/keys": setOf(t, "k")}
		key := func(p *Provider) error { _, err := p.doc.keys.Key(t.Context(), "k"); return err }
		fresh := func() *Provider {
			p, err := New(p.cfg)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		if err := key(p); err != nil || s.documentReads() != 1 {
			t.Errorf("after a sign-in's read: %v, %d reads in all, want the key and 1", err, s.documentReads())
		}
		if err := key(fresh()); err != nil || s.documentReads() != 2 {
			t.Errorf("before any other read: %v, %d reads in all, want the key and 2", err, s.documentReads())
		}
		s.document = time.Hour
		if err := key(fresh()); !errors.Is(err, idp.ErrKeysUnavailable) {
			t.Errorf("when that read fails: %v, want the keys unavailable", err)
		}
	})
}

// A document tried in vain within the hour, for a load of the keys, still makes the first caller at the
// hour wait for the next read.
func TestAFailedReadWithinTheHourDoesNotKeepTheFirstCallerAtTheHourFromWaiting(t *testing.T) {
	inSlowIdP(t, func(t *testing.T, p *Provider, s *slowIdP) {
		s.document = time.Hour
		time.Sleep(30 * time.Minute)
		_, _ = p.doc.keys.Key(t.Context(), "k")
		s.document = 3 * time.Second
		time.Sleep(30 * time.Minute)
		if d := waited(t, t.Context(), p); d != 3*time.Second {
			t.Errorf("waited %v, want the read's 3s", d)
		}
	})
}

// A caller that leaves gets the old document, and the read it shared goes on: the next try is an hour away,
// not a minute.
func TestACallerWhoseContextEndsDuringAReadIsServedAndTheReadGoesOn(t *testing.T) {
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
		before := authURL(t, p)
		s.panics = true
		time.Sleep(time.Hour)
		if got := authURL(t, p); got != before || s.documentReads() != 2 {
			t.Errorf("%s after %d reads, want %s after a second read", got, s.documentReads(), before)
		}
	})
}

// The longest a token can wait for the IdP's keys is the 23 s ADR-0011 gives: one try for the document
// and three for the keys, all hanging.
func TestAWaitForTheKeysTakesAtMost23Seconds(t *testing.T) {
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
