package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// forgedForwarding are the headers a client sends in these tests: each of forwardingHeaders
// in internal/upstream/relay/relay_test.go, forged.
var forgedForwarding = http.Header{"X-Real-Ip": {"forged"}, "True-Client-Ip": {"forged"}, "X-Client-Ip": {"forged"}, "Client-Ip": {"forged"},
	"Cf-Connecting-Ip": {"forged"}, "Cf-Connecting-Ipv6": {"forged"}, "Fastly-Client-Ip": {"forged"}, "X-Cluster-Client-Ip": {"forged"},
	"X-Forwarded": {"forged"}, "Forwarded-For": {"forged"}, "X-Appengine-User-Ip": {"forged"}, "Cf-Pseudo-Ipv4": {"forged"}, "Fly-Client-Ip": {"forged"}, "Do-Connecting-Ip": {"forged"},
	"X-Original-Url": {"forged"}, "X-Rewrite-Url": {"forged"}, "X-Original-Host": {"forged"}, "X-Host": {"forged"},
	"X-Http-Method-Override": {"forged"}, "X-Http-Method": {"forged"}, "X-Method-Override": {"forged"}}

// checkForwarding fails unless h, what an upstream got, holds of forgedForwarding's names only those
// own names, each once, with the value the proxy set: one that starts with own's.
func checkForwarding(t *testing.T, request string, h http.Header, own map[string]string) {
	t.Helper()
	for name := range forgedForwarding {
		got := h.Values(name)
		prefix, ours := own[name]
		switch {
		case !ours && len(got) != 0:
			t.Errorf("%s: the client's %s %q reached the upstream", request, name, got)
		case ours && (len(got) != 1 || !strings.HasPrefix(got[0], prefix) || strings.Contains(got[0], "forged")):
			t.Errorf("%s: %s has %d values, want the proxy's own alone, starting %q", request, name, len(got), prefix)
		}
	}
}

// #1176: through the wired proxy, no client-address, URL-override or method-override header of the
// client's reaches a direct upstream, and one the operator names for the identity assertion, the
// upstream credential or the On-Behalf-Of token carries the proxy's value alone.
func TestAClientsForwardingHeadersNeverReachADirectUpstream(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  []string
		own  map[string]string
	}{
		{"the default headers", nil, nil},
		{"headers the proxy sets", []string{"BYWARD_ASSERTION_HEADER=X-Real-IP", "BYWARD_OBO_HEADER=X-Original-Host",
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Client-IP", "BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credentialFile(t, 0o600)},
			map[string]string{"X-Real-Ip": "Bearer ", "X-Original-Host": "Bearer ", "X-Client-Ip": upstreamCredential}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOBOEnvWith(t, graphUserRead, tc.env)
			access := e.signIn(t)["access_token"].(string)
			if status, body := e.mcp(t, access, oboToolsCall, forgedForwarding); status != http.StatusOK {
				t.Fatalf("MCP request: %d %s", status, body)
			}
			headers := e.upstreamHeaders()
			if len(headers) != 1 {
				t.Fatalf("the upstream got %d requests, want 1", len(headers))
			}
			checkForwarding(t, "tools/call", headers[0], tc.own)
		})
	}
}

// #1176: no such header of a client's reaches a gateway resource's upstreams, on any request: the era
// probe, a list, a call, and, at a 2025-11-25 upstream, the initialize, the GET that listens and the
// DELETE at shutdown. The headers byward sets are its own on each. The gateway builds these requests
// itself and copies only Mcp-Param-* from the client's, so this fails only when it copies more and
// the relay's strip fails too.
func TestAClientsForwardingHeadersNeverReachAGatewayUpstream(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, exchange: true, keys: map[string]map[string]any{
		"b": {"assertion-header": "X-Real-IP", "upstream-credential-header": "X-Client-IP",
			"obo-audience": "api-b", "obo-scopes": []string{"api-b"}, "obo-header": "X-Original-Host"},
	}})
	legacy := legacyUpstream()
	e.ups[resourceB].Handler = legacy.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	public := e.public
	e.public = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range forgedForwarding {
			r.Header[k] = slices.Clone(v)
		}
		public.ServeHTTP(w, r)
	})
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", got)
	}
	for _, tool := range []string{"a_x", "b_y"} {
		if call := readAnswer(t, e.modern(access, "tools/call", tool)); len(call.Result.Content) != 1 {
			t.Fatalf("%s: %+v", tool, call)
		}
	}
	sid := legacySession(t, e.public, gatewayResource, access)
	if got := readAnswer(t, legacyRPC(t, e.public, gatewayResource, access, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("a 2025-11-25 client's tools %v, want a_x and b_y", got)
	}
	eventually(t, "b's GET stream", func() bool { legacy.Lock(); defer legacy.Unlock(); return len(legacy.Gets) > 0 })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.srv.closeUpstream(ctx); err != nil {
		t.Fatalf("closeUpstream: %v", err)
	}
	for _, u := range []struct {
		res   string
		wants []string // what each upstream must have been sent, or the test checks nothing
		own   map[string]string
	}{
		{resourceA, []string{"server/discover", "tools/list", "tools/call"}, nil},
		{resourceB, []string{"server/discover", "initialize", "tools/list", "tools/call", http.MethodGet, http.MethodDelete},
			map[string]string{"X-Real-Ip": "Bearer ", "X-Client-Ip": "key-for-b", "X-Original-Host": "Bearer "}},
	} {
		sent := map[string]bool{} // by HTTP method
		for _, r := range e.ups[u.res].Requests() {
			sent[r.Method] = true
			checkForwarding(t, r.Method+" "+string(r.Body), r.Header, u.own)
		}
		for _, m := range u.wants {
			if !sent[m] && len(methodRequests(e.ups[u.res], m)) == 0 {
				t.Errorf("%s got no %s", u.res, m)
			}
		}
	}
}
