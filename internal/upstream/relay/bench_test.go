package relay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

// benchKey is the context key the benchmark's injects read, as the server's assertion and
// downstream-token injects read theirs.
type benchKey string

// BenchmarkRewrite is the relay's Rewrite of an MCP tool call (ADR-0024 §10), with no header of
// ours, with an identity assertion, and with an assertion and a downstream token. Each iteration
// also clones the inbound request, as ReverseProxy does before Rewrite. Minting the assertion is
// BenchmarkMint's, and getting the downstream token is the IdP's; here both are ready strings.
func BenchmarkRewrite(b *testing.B) {
	target, err := url.Parse("http://upstream.internal:8080/mcp")
	if err != nil {
		b.Fatal(err)
	}
	set := func(header string, key benchKey) func(context.Context, http.Header) {
		return func(ctx context.Context, h http.Header) {
			if v, ok := ctx.Value(key).(string); ok {
				h.Set(header, v)
			}
		}
	}
	assertion := set("X-Byward-Assertion", "assertion")
	downstream := set("X-Downstream-Token", "downstream")
	ctx := context.WithValue(context.Background(), benchKey("assertion"), "Bearer "+strings.Repeat("a", 800))
	ctx = context.WithValue(ctx, benchKey("downstream"), "Bearer "+strings.Repeat("d", 1500))
	in := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://byward.example.com/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`))
	for k, v := range map[string]string{
		"Authorization": "Bearer byw_at_" + strings.Repeat("t", 300), "Content-Type": "application/json",
		"Accept": "application/json, text/event-stream", "Mcp-Session-Id": strings.Repeat("s", 120),
		"Mcp-Protocol-Version": "2025-11-25", "User-Agent": "claude-code/2.1", "Traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"X-Forwarded-For": "203.0.113.7", "Origin": "https://claude.ai",
	} {
		in.Header.Set(k, v)
	}
	for _, tc := range []struct {
		name   string
		inject []func(context.Context, http.Header)
	}{
		{"headers=none", nil},
		{"headers=assertion", []func(context.Context, http.Header){assertion}},
		{"headers=assertion+downstream", []func(context.Context, http.Header){assertion, downstream}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			r := rewrite(*target, options{strip: map[string]bool{"X-Byward-Assertion": true, "X-Downstream-Token": true}, inject: tc.inject})
			for b.Loop() {
				pr := &httputil.ProxyRequest{In: in, Out: in.Clone(ctx)}
				r(pr)
				if pr.Out.Header.Get("Authorization") != "" || pr.Out.URL.Host != target.Host {
					b.Fatal("not rewritten")
				}
			}
		})
	}
}
