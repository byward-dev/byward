package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
	"github.com/byward-dev/byward/internal/token"
)

// streamsEndWithin is how long after its token ended a stream may go on in these tests: a deny-list
// sync, every 5 s, and the shortened check, with room for a loaded machine.
const streamsEndWithin = 20 * time.Second

// streamProxy is a running proxy with a direct resource.
type streamProxy struct {
	running runningProxy
	wired   *broker.Config
	cfg     *config.Config
	// getVersion is the MCP-Protocol-Version its GET streams are opened with: 2025-11-25 has them end
	// at their token's expiry; "", empty, which byward takes for none as an earlier client may send,
	// has them outlive it.
	getVersion string
}

// startStreamProxy runs it as production does (New, Run), on a SQLite store, with the IdP's refresh faked.
func startStreamProxy(t *testing.T, args, env []string) streamProxy {
	t.Helper()
	every := streamTokenCheck
	streamTokenCheck = 100 * time.Millisecond
	t.Cleanup(func() { streamTokenCheck = every })
	cfg, _, err := config.Load(args, append(env, "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	wired := captureBroker(t, func(c broker.Config) broker.Config { c.IdP = refreshingIdP{c.IdP}; return c })
	logs := newTLSLog()
	s, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	return streamProxy{running: startRun(t, s, logs), wired: wired, cfg: cfg}
}

func (p streamProxy) do(t *testing.T, method, path string, header http.Header, body string) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, "http://"+p.running.addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host, r.Header = "mcp.example.com", header
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

// heldStream is an open stream: each event it delivers, and its end.
type heldStream struct {
	name   string
	events <-chan string // closed once the stream has ended
	first  string        // its first event
}

// open opens a stream and waits for its first event.
func (p streamProxy) open(t *testing.T, name, method, tok, session, body string) heldStream {
	t.Helper()
	s, status := p.tryOpen(t, name, method, tok, session, body)
	if status != http.StatusOK {
		t.Fatalf("%s: status %d", name, status)
	}
	return s
}

// tryOpen is open, or the status that is not 200. Its requests are openStream's and openListen's
// (gateway_legacy_test.go), at another address.
func (p streamProxy) tryOpen(t *testing.T, name, method, tok, session, body string) (heldStream, int) {
	t.Helper()
	h := mcpHeader(tok)
	h.Set("MCP-Protocol-Version", "2025-11-25")
	if method == http.MethodGet {
		h.Set("MCP-Protocol-Version", p.getVersion)
	}
	if body == toolsListen {
		h.Set("MCP-Protocol-Version", "2026-07-28")
		h.Set("Mcp-Method", "subscriptions/listen")
	}
	if session != "" {
		h.Set("Mcp-Session-Id", session)
	}
	res := p.do(t, method, "/mcp", h, body)
	if res.StatusCode != http.StatusOK {
		return heldStream{}, res.StatusCode
	}
	s := heldStream{name: name, events: ssedata.Read(res.Body)}
	s.first = s.next(t)
	return s, http.StatusOK
}

func (s heldStream) next(t *testing.T) string {
	t.Helper()
	d, ok := ssedata.Next(t, s.events, s.name+": event", 15*time.Second)
	if !ok {
		t.Fatalf("%s: the stream ended", s.name)
	}
	return d
}

// ends waits for each stream's end.
func ends(t *testing.T, streams ...heldStream) {
	t.Helper()
	deadline := time.After(streamsEndWithin)
	for _, s := range streams {
		for open := true; open; {
			select {
			case _, open = <-s.events:
			case <-deadline:
				t.Fatalf("%s: still open %v after its token ended", s.name, streamsEndWithin)
			}
		}
	}
}

// refusedRefreshEndsStreams opens a GET stream and a listen at p with an aging token of a user the IdP has
// disabled, and checks that the refresh of its grant, at refreshAt, is refused and ends them.
func (p streamProxy) refusedRefreshEndsStreams(t *testing.T, refreshAt *Servers) {
	t.Helper()
	const n = "ff" // offboardedSubject's
	rt := seedSignedInUserAs(t, p.wired, n, offboardedSubject, time.Now().Add(-5*time.Second))
	tok, streams := p.aging(t, p.userToken(t, n), p.both("refresh refused by the IdP"))
	p.refused(t, tok)
	goOn(t, streams...)
	if code, body := postRefresh(t, refreshAt, rt); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the refresh: %d %v, want 400 invalid_grant", code, body["error"])
	}
	ends(t, streams...)
}

// signIn gives user n an access token and its grant's refresh token.
func (p streamProxy) signIn(t *testing.T, n string) (access, refresh string) {
	t.Helper()
	code, body := postRefresh(t, p.running.s, seedSignedInUserAs(t, p.wired, n, streamUser(n), time.Now().Add(-5*time.Second)))
	access, _ = body["access_token"].(string)
	refresh, _ = body["refresh_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("refresh: %d", code)
	}
	return access, refresh
}

func streamUser(n string) string { return fixtureTenant + ":11111111-1111-1111-1111-1111111111" + n }

// revokeUser revokes user n as the command does. A cut-off covers the tokens issued up to its second.
func (p streamProxy) revokeUser(t *testing.T, n string) {
	t.Helper()
	if _, _, _, err := RevokeUser(context.Background(), p.cfg, discard, streamUser(n)); err != nil {
		t.Fatal(err)
	}
}

// userToken makes, as sealAccessFor does ones that last, user n's access tokens as the broker sealed
// them an hour ago, for its grant n, each refused for its expiry from at.
func (p streamProxy) userToken(t *testing.T, n string) func(at time.Time) string {
	return func(at time.Time) string {
		t.Helper()
		tok, err := proxySealer(t, p.cfg).Seal(token.Access, token.Claims{GrantID: n, Subject: streamUser(n), IssuedAt: at.Add(-time.Hour),
			ExpiresAt: at.Add(-token.Leeway), ClientID: "test-app"})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
}

// opener opens streams with tok; false when tok is refused.
type opener func(t *testing.T, p streamProxy, tok string) ([]heldStream, bool)

// aging opens streams with a token of mint's that is refused a few seconds later. On a slow machine it can
// be refused before they are open; a token that lasts longer is then tried.
func (p streamProxy) aging(t *testing.T, mint func(at time.Time) string, open opener) (string, []heldStream) {
	t.Helper()
	for _, in := range []time.Duration{4 * time.Second, 12 * time.Second, 40 * time.Second} {
		tok := mint(time.Now().Add(in))
		if streams, ok := open(t, p, tok); ok {
			return tok, streams
		}
	}
	t.Fatal("every token was refused before its streams were open")
	return "", nil
}

// one opens a single stream.
func one(name, method, session, body string) opener {
	return func(t *testing.T, p streamProxy, tok string) ([]heldStream, bool) {
		t.Helper()
		s, status := p.tryOpen(t, name, method, tok, session, body)
		if status != http.StatusOK && status != http.StatusUnauthorized {
			t.Fatalf("%s: status %d", name, status)
		}
		return []heldStream{s}, status == http.StatusOK
	}
}

// refused waits until a new request with tok gets 401.
func (p streamProxy) refused(t *testing.T, tok string) {
	t.Helper()
	poll.Until(t, "a new request with the token to be refused", time.Minute, 100*time.Millisecond, func() bool {
		return p.do(t, http.MethodPost, "/mcp", mcpHeader(tok), `{"jsonrpc":"2.0","id":1,"method":"ping"}`).StatusCode == http.StatusUnauthorized
	})
}

// goOn checks that each stream outlives many checks of its token.
func goOn(t *testing.T, streams ...heldStream) {
	t.Helper()
	for end := time.Now().Add(10 * streamTokenCheck); time.Now().Before(end); {
		for _, s := range streams {
			s.next(t)
		}
	}
}

// pushing is an HTTP upstream that answers every request but a ping with a stream of events, until finish
// is closed, which ends it with "result".
func pushing(t *testing.T, finish <-chan struct{}) *fakeupstream.Server {
	t.Helper()
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), `"ping"`) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-finish:
				_, _ = io.WriteString(w, "data: result\n\n")
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	return up
}

// both opens a GET stream and a subscriptions/listen.
func (p streamProxy) both(how string) opener {
	return func(t *testing.T, p streamProxy, tok string) ([]heldStream, bool) {
		t.Helper()
		get, ok := one(how+", GET", http.MethodGet, "", "")(t, p, tok)
		if !ok {
			return nil, false
		}
		listen, ok := one(how+", listen", http.MethodPost, "", toolsListen)(t, p, tok)
		return append(get, listen...), ok
	}
}

// A direct HTTP resource's GET stream and subscriptions/listen end once their token's user, grant or
// every user is revoked, though the upstream goes on sending (#1301). Its expiry alone ends neither a listen
// nor a GET that names no version, and does not keep a later revocation from ending them. A call in
// flight goes on: its answer is let finish.
func TestADirectHTTPResourcesStreamsEndWhenTheirTokenIsRevokedEvenOnceExpired(t *testing.T) {
	finish := make(chan struct{})
	p := startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, finish).URL+"/mcp"))
	fresh, _ := p.signIn(t, "a1")
	_, refresh := p.signIn(t, "a2")
	p.signIn(t, "a3")
	ofUser, ok := p.both("revoke-user")(t, p, fresh)
	if !ok {
		t.Fatal("a fresh token is refused")
	}
	user, expired := p.aging(t, p.userToken(t, "a1"), p.both("revoke-user, expired"))
	ofUser = append(ofUser, expired...)
	grant, ofGrant := p.aging(t, p.userToken(t, "a2"), p.both("grant revoked, expired"))
	all, ofAll := p.aging(t, p.userToken(t, "a3"), p.both("revoke-all, expired"))
	call := p.open(t, "call", http.MethodPost, fresh, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}`)
	answered := make(chan string, 1)
	go func() { // its client reads on, until its answer is over
		last := ""
		for d := range call.events {
			last = d
		}
		answered <- last
	}()

	for _, tok := range []string{user, grant, all} {
		p.refused(t, tok)
	}
	goOn(t, slices.Concat(ofUser, ofGrant, ofAll)...)

	p.revokeUser(t, "a1")
	form := url.Values{"token": {refresh}, "client_id": {"test-app"}}
	if res := p.do(t, http.MethodPost, "/revoke", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, form.Encode()); res.StatusCode != http.StatusOK {
		t.Fatalf("/revoke: status %d", res.StatusCode)
	}
	ends(t, slices.Concat(ofUser, ofGrant)...)
	goOn(t, ofAll...) // another user's
	if _, err := RevokeAll(context.Background(), p.cfg, discard); err != nil {
		t.Fatal(err)
	}
	ends(t, ofAll...)

	select {
	case last := <-answered:
		t.Fatalf("the call was cut off after %q", last)
	default:
	}
	close(finish)
	select {
	case last := <-answered:
		if last != "result" {
			t.Fatalf("the call's last event %q, want its result", last)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the call's answer did not end")
	}
}

// A client that renews its token loses its streams once the IdP refuses the user: that refusal revokes
// the grant.
func TestADirectResourcesStreamsEndWhenTheIdPRefusesTheirUsersRefresh(t *testing.T) {
	p := startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, nil).URL+"/mcp"))
	p.refusedRefreshEndsStreams(t, p.running.s)
}

// An app-only caller has no grant: its listen, and its GET stream opened without a version, at a
// direct HTTP resource outlive its token's expiry and byward's age bound on it, and revoke-user with
// its key, or revoke-all, ends them.
func TestAnAppOnlyCallersStreamsEndWhenItIsRevokedEvenOnceItsTokenExpired(t *testing.T) {
	first, second := fakeidp.NewGUID(), fakeidp.NewGUID()
	fake := fixtureEntra(t)
	useIdPClient(t, fake.HTTPClient())
	p := startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, nil).URL+"/mcp", "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=MCP.Invoke"))
	// Each app has a token refused for its exp, and one refused for its age, long before its exp.
	streams := func(how, app string) []heldStream {
		issued := func(iat, exp time.Time) string {
			return fake.Mint(entraClaims(app, app, 0, map[string]any{"iat": iat.Unix(), "nbf": iat.Unix(), "exp": exp.Unix()}))
		}
		expired, ofExpired := p.aging(t, func(at time.Time) string { return issued(at.Add(-time.Hour), at.Add(-idp.Leeway)) }, p.both(how+", expired"))
		old, ofOld := p.aging(t, func(at time.Time) string { return issued(at.Add(-store.AppTokenMaxAge), at.Add(time.Hour)) }, p.both(how+", past the age bound"))
		p.refused(t, expired)
		p.refused(t, old)
		return append(ofExpired, ofOld...)
	}
	ofOne, ofTwo := streams("revoke-user", first), streams("revoke-all", second)
	goOn(t, slices.Concat(ofOne, ofTwo)...)
	if _, _, _, err := RevokeUser(context.Background(), p.cfg, discard, fixtureTenant+":"+first); err != nil {
		t.Fatal(err)
	}
	ends(t, ofOne...)
	goOn(t, ofTwo...)
	if _, err := RevokeAll(context.Background(), p.cfg, discard); err != nil {
		t.Fatal(err)
	}
	ends(t, ofTwo...)
}

// A direct stdio resource's listen, and its GET stream opened without a version, outlive their token's expiry and end on revoke-user.
func TestADirectStdioResourcesStreamsEndWhenTheirTokenIsRevokedEvenOnceExpired(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		flag string
		// opener may first ready the upstream process, whose start can be slow, with fresh, a token that lasts.
		opener func(t *testing.T, p streamProxy, fresh string) opener
	}{
		"GET without a version": {"-mcp", func(t *testing.T, p streamProxy, fresh string) opener {
			res := p.do(t, http.MethodPost, "/mcp", mcpHeader(fresh), initializeBody)
			_, _ = io.Copy(io.Discard, res.Body)
			session := res.Header.Get("Mcp-Session-Id")
			h := mcpHeader(fresh)
			h.Set("Mcp-Session-Id", session)
			// Queued until a GET opens, for its first event: once, however many tokens are tried.
			_, _ = io.Copy(io.Discard, p.do(t, http.MethodPost, "/mcp", h, `{"jsonrpc":"2.0","id":1,"method":"announce"}`).Body)
			return one("GET", http.MethodGet, session, "")
		}},
		"2026-07-28 listen": {"-modern", func(*testing.T, streamProxy, string) opener {
			return one("listen", http.MethodPost, "", toolsListen)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			p := startStreamProxy(t, []string{"--", bin, c.flag}, stdioAuthEnv(t))
			fresh, _ := p.signIn(t, "b1")
			tok, streams := p.aging(t, p.userToken(t, "b1"), c.opener(t, p, fresh))
			p.refused(t, tok)
			select {
			case <-streams[0].events:
				t.Fatal("its expiry ended the stream, or it got an event")
			case <-time.After(10 * streamTokenCheck):
			}
			p.revokeUser(t, "b1")
			ends(t, streams...)
		})
	}
}

// A 2025-11-25 client's GET stream of a direct resource starts with an event ID and ends once its token is
// refused for its expiry, with nothing revoked.
func TestADirectResourcesGETStreamOfA20251125ClientEndsWhenItsTokenIsRefused(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	for name, start := range map[string]func(t *testing.T) (p streamProxy, session string){
		"HTTP": func(t *testing.T) (streamProxy, string) {
			return startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, nil).URL+"/mcp")), ""
		},
		"stdio": func(t *testing.T) (streamProxy, string) {
			p := startStreamProxy(t, []string{"--", bin, "-mcp"}, stdioAuthEnv(t))
			fresh, _ := p.signIn(t, "c1")
			res := p.do(t, http.MethodPost, "/mcp", mcpHeader(fresh), initializeBody)
			_, _ = io.Copy(io.Discard, res.Body)
			return p, res.Header.Get("Mcp-Session-Id")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, session := start(t)
			p.getVersion = "2025-11-25"
			var first string
			tok, streams := p.aging(t, p.userToken(t, "c1"), func(t *testing.T, p streamProxy, tok string) ([]heldStream, bool) {
				s, status := p.tryOpen(t, "GET", http.MethodGet, tok, session, "")
				first = s.first
				return []heldStream{s}, status == http.StatusOK
			})
			if first != "" {
				t.Errorf("first event %q, want a priming event's empty data", first)
			}
			ends(t, streams...)
			if code := p.do(t, http.MethodPost, "/mcp", mcpHeader(tok), `{"jsonrpc":"2.0","id":1,"method":"ping"}`).StatusCode; code != http.StatusUnauthorized {
				t.Errorf("a request right after the end: %d, want 401: a client would open the stream again with the same token", code)
			}
		})
	}
}

// The check runs as often as a gateway's, at each keep-alive period; the how-to's 20 s is this and a
// deny-list sync.
func TestADirectResourcesQuietStreamsAreCheckedEvery15Seconds(t *testing.T) {
	if streamTokenCheck != 15*time.Second {
		t.Fatalf("checked every %v, want 15s", streamTokenCheck)
	}
}
