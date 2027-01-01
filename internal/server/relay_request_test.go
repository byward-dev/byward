package server

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/rawhttp2"
	"github.com/byward-dev/byward/internal/testutil/testcert"
	"github.com/byward-dev/byward/internal/token"
)

// A space or a non-ASCII byte that an HTTP/2 client puts in its query reaches an HTTP/1.1 upstream encoded, in a
// request line it can read (#1321).
func TestAnHTTP2QueryReachesAnHTTP1UpstreamEncoded(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
	cfg := anonymous(t, append([]string{"BYWARD_UPSTREAM_URL=" + up.URL + "/upstream", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="}, tlsSettings(t, cert)...)...)
	logs := newTLSLog()
	s, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", runPublic(t, s, logs), &tls.Config{RootCAs: cert.Roots, ServerName: "localhost", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c := rawhttp2.Open(t, conn)
	c.Send(t, 1, &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Path: "/mcp?a b HTTP/1.1\xff"}, Host: "localhost:8443", Header: mcpHeader("")}, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	poll.Until(t, "the upstream to get a request it can read", 10*time.Second, 5*time.Millisecond, func() bool { return len(up.Requests()) == 1 })
	if got, _ := up.Last(); got.RawQuery != "a%20b%20HTTP/1.1%FF" {
		t.Fatalf("the upstream got the query %q, want it encoded", got.RawQuery)
	}
}

// The request ID a client gets is the one in byward's log, and byward's Vary stands, whether or not the upstream
// sends a 103 before its answer (#1321).
func TestAnUpstreamsAnswerNeverReplacesTheRequestIDOrVary(t *testing.T) {
	for name, hint := range map[string]bool{"an answer alone": false, "a 103, then an answer": true} {
		t.Run(name, func(t *testing.T) {
			a := newAssertingLogged(t, "json", "BYWARD_ALLOWED_ORIGINS=https://app.example")
			a.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if hint {
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.Header().Set("X-Request-Id", "chosen-by-upstream")
				w.Header().Set("Vary", "Accept")
				_, _ = io.WriteString(w, "{}")
			}
			srv := httptest.NewServer(a.public)
			t.Cleanup(srv.Close)
			now := time.Now()
			tok, err := a.sealer.Seal(token.Access, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code",
				Roles: []string{"byward.user"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			req := mcpRequest(context.Background(), srv, tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
			req.Header.Set("Origin", "https://app.example")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			srv.Close() // waits for the request line
			logged := regexp.MustCompile(`"msg":"request","request_id":"([^"]+)"`).FindStringSubmatch(a.logs.String())
			if logged == nil || res.StatusCode != http.StatusOK {
				t.Fatalf("status %d; log %s", res.StatusCode, a.logs)
			}
			if got := res.Header.Values("X-Request-Id"); !slices.Equal(got, logged[1:]) {
				t.Errorf("X-Request-Id %q, want only the logged %q", got, logged[1])
			}
			if got := res.Header.Values("Vary"); !slices.Equal(got, []string{"Origin", "Accept"}) {
				t.Errorf("Vary %q, want byward's Origin once, beside the upstream's Accept", got)
			}
		})
	}
}

// A signed-in client's token sent in the query too is refused under every name an upstream may read as
// access_token, so it never reaches the upstream (#1321).
func TestATokenInTheQueryTooIsRefusedUnderEveryNameOfIt(t *testing.T) {
	e := newOBOEnv(t, graphUserRead)
	tok := e.signIn(t)["access_token"].(string)
	for _, key := range []string{"access_token", "access.token", "access_token%5B%5D", "Access_Token"} {
		before := len(e.up.Requests())
		res := e.send(t, http.DefaultClient, "POST", "/mcp?"+key+"="+tok, strings.NewReader(oboToolsCall), mcpHeader(tok))
		_ = res.Body.Close()
		if relayed := len(e.up.Requests()) - before; res.StatusCode != http.StatusBadRequest || relayed != 0 {
			t.Errorf("?%s=<token>: %d, %d requests relayed; want 400 and none", key, res.StatusCode, relayed)
		}
	}
}
