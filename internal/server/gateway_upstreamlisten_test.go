package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// listeningUpstream is h, a 2026-07-28 upstream, that also holds a subscriptions/listen open: it
// acknowledges it, tells opened, and then sends each message of notices on it. It is the gateway
// package's listenedUpstream (internal/gateway/upstreamlisten_test.go) over a real handler; this is
// the 2nd copy.
func listeningUpstream(h http.HandlerFunc, opened chan<- struct{}, notices <-chan string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"subscriptions/listen"`) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n"))
		_ = http.NewResponseController(w).Flush()
		opened <- struct{}{}
		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-notices:
				_, _ = w.Write([]byte("event: message\ndata: " + msg + "\n\n"))
				_ = http.NewResponseController(w).Flush()
			}
		}
	}
}

// #1122, ADR-0036 §10 as amended: a client's listen at the gateway resource holds its caller's listen
// to each 2026-07-28 HTTP upstream, through the whole proxy: what upstream a then sends on it reaches
// the client's listen, and the upstream's listen carries none of the client's token (invariant 1)
// and is counted as a stream (admit, by its Mcp-Method).
func TestAModernUpstreamsListChangeReachesTheClientsListenThroughTheProxy(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	opened, notices := make(chan struct{}, 4), make(chan string)
	e.ups[resourceA].Handler = listeningUpstream(gatewayUpstream(e.down[resourceA], "x"), opened, notices)
	srv := httptest.NewTLSServer(e.public)
	t.Cleanup(srv.Close)
	access, _ := e.tokenFor(gatewayResource)
	client := &http.Client{Transport: &bearerOver{bearer: access, srv: srv}}
	res := openListen(t, client, access)
	t.Cleanup(func() { _ = res.Body.Close() })
	if res.StatusCode != http.StatusOK {
		t.Fatalf("listen: %d", res.StatusCode)
	}
	data := ssedata.Read(res.Body)
	if d, _ := ssedata.Next(t, data, "the acknowledgement", 5*time.Second); !strings.Contains(d, "notifications/subscriptions/acknowledged") {
		t.Fatalf("first event %s, want the acknowledgement", d)
	}
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream a got no listen")
	}
	notices <- `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	want := `{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
	if d, _ := ssedata.Next(t, data, "a's tools change", 5*time.Second); d != want {
		t.Errorf("event %s, want %s", d, want)
	}
	listens := methodRequests(e.ups[resourceA], "subscriptions/listen")
	if len(listens) != 1 {
		t.Fatalf("a got %d listens, want 1", len(listens))
	}
	h := listens[0].Header
	if got := h.Get("Mcp-Method"); got != "subscriptions/listen" {
		t.Errorf("the listen's Mcp-Method %q, want subscriptions/listen, which admit counts as a stream", got)
	}
	for k, vs := range h {
		for _, v := range vs {
			if strings.Contains(v, access) {
				t.Errorf("the listen's %s carries the client's token", k)
			}
		}
	}
	if bytes.Contains(listens[0].Body, []byte(access)) {
		t.Error("the listen's body carries the client's token")
	}
}
