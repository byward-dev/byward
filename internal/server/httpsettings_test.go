package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/token"
)

// walkStall is the header that makes the walk's upstream send no headers for 2s.
const walkStall = "X-Walk-Stall"

// walkUpstream answers the walk's requests: at once, or after 2s for a request carrying walkStall.
func walkUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(walkStall) != "" {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
}

// walkCall is the MCP request body of each walk exchange.
const walkCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"walk"}}`

// walkRequest is the MCP request each walk exchange sends to target, with header.
func walkRequest(target string, header http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(walkCall))
	r.Header = http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}}
	for k, v := range header {
		r.Header[k] = v
	}
	return r
}

// Every HTTP upstream setting reaches the relay it configures, in each way newUpstream builds one:
// without authentication, with the identity assertion, and with On-Behalf-Of too (#751). Each
// setting is given alone, with a value other than its default (with any setting it needs to show, in
// also), to the whole proxy, New, and an MCP request through its public listener must show it at the
// upstream. A setting with no row fails the walk, so a new one cannot be left unwired. The shape is
// TestEveryStdioSettingReachesTheAdapterItConfigures's (#732).
func TestEveryHTTPUpstreamSettingReachesTheRelayItConfigures(t *testing.T) {
	// exchange is one request through the proxy: its answer, and what the upstream received.
	type exchange struct {
		answer string
		got    fakeupstream.Request
	}
	type send func(header http.Header) exchange
	credential := credentialFile(t, 0o600)
	rows := map[string]struct {
		value   func(upstream string) string
		also    []string
		observe func(send) any
		want    any
	}{
		"upstream-url": {func(u string) string { return u + "/walk" }, nil, func(s send) any { return s(nil).got.Path }, "/walk"},
		"upstream-header-timeout": {func(string) string { return "1s" }, nil, func(s send) any {
			return strings.Contains(s(http.Header{walkStall: {"1"}}).answer, "did not answer in time")
		}, true},
		"upstream-credential": {func(string) string { return credential }, nil,
			func(s send) any { return s(nil).got.Header.Get("Authorization") }, upstreamCredential},
		"upstream-credential-header": {func(string) string { return "X-Walk-Key" }, []string{"BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credential},
			func(s send) any { return s(nil).got.Header.Get("X-Walk-Key") }, upstreamCredential},
		"upstream-strip-headers": {func(string) string { return "X-Walk-Strip" }, nil, func(s send) any {
			return s(http.Header{"X-Walk-Strip": {"from the client"}}).got.Header.Get("X-Walk-Strip")
		}, ""},
	}
	// Each mode starts the proxy in front of the upstream at upstreamURL with the settings in env, and
	// returns how to send a request through its public listener. With authentication the assertion
	// has its own header, so the operator credential may use Authorization.
	const assertionHeader = "BYWARD_ASSERTION_HEADER=X-Byward-Identity"
	modes := []struct {
		name  string
		start func(t *testing.T, upstreamURL string, env []string) func(http.Header) string
	}{
		{"without authentication", func(t *testing.T, upstreamURL string, env []string) func(http.Header) string {
			s, err := New(context.Background(), loadNoAuthConfig(t, upstreamURL, env...), slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			if s.closeStore != nil {
				t.Cleanup(func() { _ = s.closeStore() })
			}
			return func(header http.Header) string {
				w := httptest.NewRecorder()
				s.Public.Handler.ServeHTTP(w, walkRequest("http://127.0.0.1:8080/mcp", header))
				return w.Body.String()
			}
		}},
		{"with the identity assertion", func(t *testing.T, upstreamURL string, env []string) func(http.Header) string {
			a := newAsserting(t, append([]string{assertionHeader, "BYWARD_UPSTREAM_URL=" + upstreamURL}, env...)...)
			now := time.Now()
			tok, err := a.sealer.Seal(token.Access, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			return func(header http.Header) string {
				r := walkRequest("https://mcp.example.com/mcp", header)
				r.Header.Set("Authorization", "Bearer "+tok)
				w := httptest.NewRecorder()
				a.public.ServeHTTP(w, r)
				return w.Body.String()
			}
		}},
		{"with On-Behalf-Of", func(t *testing.T, upstreamURL string, env []string) func(http.Header) string {
			e := newOBOEnvWith(t, graphUserRead, append([]string{assertionHeader, "BYWARD_UPSTREAM_URL=" + upstreamURL}, env...))
			access, _ := e.signIn(t)["access_token"].(string)
			return func(header http.Header) string {
				_, body := e.mcp(t, access, walkCall, header)
				return body
			}
		}},
	}
	// build starts mode's proxy with the settings set gives for its upstream's URL.
	build := func(t *testing.T, start func(*testing.T, string, []string) func(http.Header) string, set func(upstream string) []string) send {
		t.Helper()
		up := fakeupstream.New()
		t.Cleanup(up.Close)
		up.Handler = walkUpstream
		do := start(t, up.URL+"/mcp", set(up.URL))
		return func(header http.Header) exchange {
			t.Helper()
			before := len(up.Requests())
			answer := do(header)
			got := up.Requests()
			if len(got) != before+1 {
				t.Fatalf("the upstream got %d requests, want 1", len(got)-before)
			}
			return exchange{answer: answer, got: got[len(got)-1]}
		}
	}
	walked := map[string]bool{}
	for _, s := range config.SettingsIn(config.GroupHTTPUpstream) {
		walked[s.Name] = true
		row, ok := rows[s.Name]
		if !ok {
			t.Errorf("no row says how a request through the relay shows %s: add one", s.Name)
			continue
		}
		for _, m := range modes {
			t.Run(m.name+"/"+s.Name, func(t *testing.T) {
				if got := row.observe(build(t, m.start, func(string) []string { return row.also })); reflect.DeepEqual(got, row.want) {
					t.Fatalf("without %s the upstream already sees %v: the row's value must not be the default", s.Name, got)
				}
				given := func(u string) []string { return append(slices.Clone(row.also), s.EnvToSet()+"="+row.value(u)) }
				if got := row.observe(build(t, m.start, given)); !reflect.DeepEqual(got, row.want) {
					t.Fatalf("%s reached the upstream as %v, want %v", s.EnvToSet(), got, row.want)
				}
			})
		}
	}
	for name := range rows {
		if !walked[name] {
			t.Errorf("the row for %s names no HTTP upstream setting", name)
		}
	}
}
