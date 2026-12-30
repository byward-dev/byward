package server

import (
	"bufio"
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
	"github.com/byward-dev/byward/internal/token"
)

// streamsEndWithin is how long after its token ended a stream may go on in these tests: a deny-list
// sync, every 5 s, and the shortened check, with room for a loaded machine.
const streamsEndWithin = 20 * time.Second

const listenBody = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"toolsListChanged":true}}}`

// streamProxy is a direct resource run as production runs it (New, Run) on a SQLite store; only the
// IdP's refresh is faked.
type streamProxy struct {
	running runningProxy
	wired   *broker.Config
	cfg     *config.Config
}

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
	return streamProxy{startRun(t, s, logs), wired, cfg}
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
	events chan string // closed once the stream has ended
}

// open opens a stream and waits for its first event.
func (p streamProxy) open(t *testing.T, name, method, tok, session, body string) heldStream {
	t.Helper()
	h := mcpHeader(tok)
	h.Set("MCP-Protocol-Version", "2025-11-25")
	if body == listenBody {
		h.Set("MCP-Protocol-Version", "2026-07-28")
		h.Set("Mcp-Method", "subscriptions/listen")
	}
	if session != "" {
		h.Set("Mcp-Session-Id", session)
	}
	res := p.do(t, method, "/mcp", h, body)
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("%s: status %d %s", name, res.StatusCode, b)
	}
	s := heldStream{name, make(chan string)}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		defer close(s.events)
		for sc := bufio.NewScanner(res.Body); sc.Scan(); {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				select {
				case s.events <- d:
				case <-stop:
					return
				}
			}
		}
	}()
	s.next(t)
	return s
}

func (s heldStream) next(t *testing.T) string {
	t.Helper()
	select {
	case d, ok := <-s.events:
		if !ok {
			t.Fatalf("%s: the stream ended", s.name)
		}
		return d
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: no event", s.name)
		return ""
	}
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

// offboarded opens a GET stream and a listen at p with an aging token of a user the IdP has disabled, and
// checks that the refresh of its grant, at refreshAt, is refused and ends them.
func (p streamProxy) offboarded(t *testing.T, refreshAt *Servers) {
	t.Helper()
	const n = "ff" // offboardedSubject's
	rt := seedSignedInUserAs(t, p.wired, n, offboardedSubject, time.Now().Add(-5*time.Second))
	tok := p.aging(t, n)
	streams := p.both(t, "refresh refused by the IdP", tok)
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
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := RevokeUser(context.Background(), p.cfg, discard, streamUser(n)); err != nil {
		t.Fatal(err)
	}
}

// aging is user n's access token as the broker sealed it an hour ago, for its grant n: refused, for its
// age, in about 6 s.
func (p streamProxy) aging(t *testing.T, n string) string {
	t.Helper()
	now := time.Now()
	tok, err := proxySealer(t, p.cfg).Seal(token.Access, token.Claims{GrantID: n, Subject: streamUser(n), IssuedAt: now.Add(-time.Hour),
		ExpiresAt: now.Add(6*time.Second - token.Leeway), ClientID: "test-app"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// refused waits until a new request with tok gets 401.
func (p streamProxy) refused(t *testing.T, tok string) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if p.do(t, http.MethodPost, "/mcp", mcpHeader(tok), `{"jsonrpc":"2.0","id":1,"method":"ping"}`).StatusCode == http.StatusUnauthorized {
			return
		}
	}
	t.Fatal("the token is still accepted for a new request")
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

// both opens a GET stream and a subscriptions/listen with tok.
func (p streamProxy) both(t *testing.T, how, tok string) []heldStream {
	t.Helper()
	return []heldStream{p.open(t, how+", GET", http.MethodGet, tok, "", ""), p.open(t, how+", listen", http.MethodPost, tok, "", listenBody)}
}

// A direct HTTP resource's GET stream and subscriptions/listen end once their token's user, grant or
// every user is revoked, though the upstream goes on sending (#1301). Its expiry alone does not end them,
// and does not keep a later revocation from ending them. A call in flight goes on: its answer is let
// finish.
func TestADirectHTTPResourcesStreamsEndWhenTheirTokenIsRevokedEvenOnceExpired(t *testing.T) {
	finish := make(chan struct{})
	p := startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, finish).URL+"/mcp"))
	fresh, _ := p.signIn(t, "a1")
	_, refresh := p.signIn(t, "a2")
	p.signIn(t, "a3")
	user, grant, all := p.aging(t, "a1"), p.aging(t, "a2"), p.aging(t, "a3")
	ofUser := append(p.both(t, "revoke-user", fresh), p.both(t, "revoke-user, expired", user)...)
	ofGrant, ofAll := p.both(t, "grant revoked, expired", grant), p.both(t, "revoke-all, expired", all)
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
	p.offboarded(t, p.running.s)
}

// The same for an app-only caller, which has no grant: its streams outlive its token's expiry and byward's
// age bound on it, and revoke-user with its key, or revoke-all, ends them.
func TestAnAppOnlyCallersStreamsEndWhenItIsRevokedEvenOnceItsTokenExpired(t *testing.T) {
	const one, two = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithTenantID(fixtureTenant), fakeidp.WithClient(fakeidp.Client{ID: fixtureClientID}))
	orig := idpHTTPClient
	idpHTTPClient = fake.HTTPClient()
	t.Cleanup(func() { idpHTTPClient = orig })
	p := startStreamProxy(t, nil, append(authEnv(t), "BYWARD_UPSTREAM_URL="+pushing(t, nil).URL+"/mcp", "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=MCP.Invoke"))
	mint := func(app string, iat, exp time.Time) string {
		return fake.Mint(map[string]any{"iss": "https://login.microsoftonline.com/" + fixtureTenant + "/v2.0", "aud": fixtureClientID, "tid": fixtureTenant,
			"oid": app, "sub": app, "azp": app, "ver": "2.0", "idtyp": "app", "roles": []string{"MCP.Invoke"},
			"iat": iat.Unix(), "nbf": iat.Unix(), "exp": exp.Unix()})
	}
	// Both are refused in about 8 s: one for its exp, one for its age, long before its exp.
	streams := func(how, app string) (toks []string, open []heldStream) {
		at := time.Now().Add(8 * time.Second)
		expired, old := mint(app, at.Add(-time.Hour), at.Add(-idp.Leeway)), mint(app, at.Add(-store.AppTokenMaxAge), at.Add(time.Hour))
		return []string{expired, old}, append(p.both(t, how+", expired", expired), p.both(t, how+", past the age bound", old)...)
	}
	toksOne, ofOne := streams("revoke-user", one)
	toksTwo, ofTwo := streams("revoke-all", two)
	for _, tok := range append(toksOne, toksTwo...) {
		p.refused(t, tok)
	}
	goOn(t, slices.Concat(ofOne, ofTwo)...)
	if _, _, err := RevokeUser(context.Background(), p.cfg, discard, fixtureTenant+":"+one); err != nil {
		t.Fatal(err)
	}
	ends(t, ofOne...)
	goOn(t, ofTwo...)
	if _, err := RevokeAll(context.Background(), p.cfg, discard); err != nil {
		t.Fatal(err)
	}
	ends(t, ofTwo...)
}

// A direct stdio resource's streams do the same, in both eras.
func TestADirectStdioResourcesStreamsEndWhenTheirTokenIsRevokedEvenOnceExpired(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		flag string
		open func(t *testing.T, p streamProxy, tok string) heldStream
	}{
		"2025-11-25 GET": {"-mcp", func(t *testing.T, p streamProxy, tok string) heldStream {
			res := p.do(t, http.MethodPost, "/mcp", mcpHeader(tok), initializeBody)
			_, _ = io.Copy(io.Discard, res.Body)
			session := res.Header.Get("Mcp-Session-Id")
			h := mcpHeader(tok)
			h.Set("Mcp-Session-Id", session)
			_, _ = io.Copy(io.Discard, p.do(t, http.MethodPost, "/mcp", h, `{"jsonrpc":"2.0","id":1,"method":"announce"}`).Body)
			return p.open(t, "GET", http.MethodGet, tok, session, "")
		}},
		"2026-07-28 listen": {"-modern", func(t *testing.T, p streamProxy, tok string) heldStream {
			return p.open(t, "listen", http.MethodPost, tok, "", listenBody)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			p := startStreamProxy(t, []string{"--", bin, c.flag}, stdioAuthEnv(t))
			p.signIn(t, "b1")
			tok := p.aging(t, "b1")
			s := c.open(t, p, tok)
			p.refused(t, tok)
			select {
			case <-s.events:
				t.Fatal("its expiry ended the stream, or it got an event")
			case <-time.After(10 * streamTokenCheck):
			}
			p.revokeUser(t, "b1")
			ends(t, s)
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
