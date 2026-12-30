package relay

import (
	"cmp"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// expiring is asAlice (tokenend_test.go) with a token that ends ttl after each arrives.
func expiring(h http.Handler, ttl time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice", ExpiresAt: time.Now().Add(ttl)})))
	})
}

// directEnd is a direct resource's rule: only a primed stream ends at its token's expiry.
func directEnd() Option {
	return WithTokenEnd(&resource.TokenEnd{Now: time.Now, Every: 10 * time.Millisecond, OutlivesExpiry: true})
}

// A 2025-11-25 GET's event stream starts with byward's event ID and ends at its token's expiry. Any other
// answer is the upstream's bytes alone, and outlives the expiry.
func TestOnlyA20251125GETsEventStreamIsPrimedAndEndsAtItsExpiry(t *testing.T) {
	const event = "id: 9\ndata: x\n\n"
	for name, c := range map[string]struct {
		method, version, contentType, encoding, length string
		status                                         int
		primed                                         bool
	}{
		"an event stream":     {primed: true},
		"with a charset":      {contentType: "text/event-stream; charset=utf-8", primed: true},
		"with a length":       {length: "15", primed: true},
		"an earlier revision": {version: "2025-06-18"},
		"a POST":              {method: http.MethodPost},
		"not an event stream": {contentType: "text/plain"},
		"compressed":          {encoding: "br"},
		"not a 200":           {status: http.StatusAccepted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ttl := 200 * time.Millisecond
			if c.primed {
				ttl = 2 * time.Second // room for the upstream's event to come through before the end
			}
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			finish := make(chan struct{})
			up.Handler = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", cmp.Or(c.contentType, "text/event-stream"))
				if c.encoding != "" {
					w.Header().Set("Content-Encoding", c.encoding)
				}
				if c.length != "" {
					w.Header().Set("Content-Length", c.length)
				}
				w.WriteHeader(max(c.status, http.StatusOK))
				_, _ = io.WriteString(w, event)
				_ = http.NewResponseController(w).Flush()
				if c.length != "" {
					return
				}
				select {
				case <-r.Context().Done():
				case <-finish:
				}
			}
			srv := httptest.NewServer(expiring(relayTo(t, up, "/mcp", directEnd()), ttl))
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, cmp.Or(c.method, http.MethodGet), srv.URL, nil)
			req.Header.Set("MCP-Protocol-Version", cmp.Or(c.version, "2025-11-25"))
			req.Header.Set("Accept-Encoding", "br")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			ended := make(chan string, 1)
			go func() {
				b, err := io.ReadAll(res.Body)
				if err != nil {
					b = append(b, "broke: "+err.Error()...)
				}
				ended <- string(b)
			}()
			if !c.primed {
				select {
				case got := <-ended:
					t.Fatalf("ended with %q, want it to outlive its token's expiry", got)
				case <-time.After(400 * time.Millisecond):
				}
				close(finish)
			}
			got := <-ended
			if want := map[bool]string{true: `^id: byw_ev_[A-Z2-7]{26}\ndata: \n\n` + event + `$`, false: `^` + event + `$`}[c.primed]; !regexp.MustCompile(want).MatchString(got) {
				t.Errorf("answered %q, want %s", got, want)
			}
		})
	}
}

// A stream gets its event ID as it opens, though the upstream sends nothing, and a revocation ends it before
// its token expires.
func TestAQuietStreamIsPrimedAtOnceAndEndsWhenItsTokenIsRevoked(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}
	var revoked atomic.Bool
	end := &resource.TokenEnd{Now: time.Now, Every: 10 * time.Millisecond, OutlivesExpiry: true, Revoked: func(resource.Identity) bool { return revoked.Load() }}
	srv := httptest.NewServer(expiring(relayTo(t, up, "/mcp", WithTokenEnd(end)), time.Hour))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data := ssedata.Read(res.Body)
	if d, ok := ssedata.Next(t, data, "priming event", 10*time.Second); !ok || d != "" {
		t.Fatalf("first event %q, %v; want a priming event", d, ok)
	}
	revoked.Store(true)
	if d, ok := ssedata.Next(t, data, "end of the stream", 10*time.Second); ok {
		t.Errorf("event %q after the revocation, want the stream's end", d)
	}
}

// A stream whose token ended before the upstream's headers came still brings byward's event ID, with the
// upstream's own that it resumes from: without it, a go-sdk client that resumes a call's answer gives the
// call up.
func TestAStreamWhoseTokenEndedBeforeItsHeadersStillGetsItsEventID(t *testing.T) {
	const ttl = 10 * time.Millisecond
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * ttl)
		w.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}
	srv := httptest.NewServer(expiring(relayTo(t, up, "/mcp", directEnd()), ttl))
	t.Cleanup(srv.Close)
	event := regexp.MustCompile(`^id: (.*)\ndata: \n\n$`)
	for range 10 { // the end races the first read
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		req.Header.Set("Last-Event-ID", "42")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		cancel()
		if m := event.FindSubmatch(body); err != nil || m == nil || mcpstream.UpstreamEventID(string(m[1])) != "42" {
			t.Fatalf("stream %q, %v; want only a priming event that carries 42", body, err)
		}
	}
}

// The upstream sees only event IDs of its own: byward's is taken off, and the one it carries put back. The next
// stream's ID carries that on, so a second lost stream still resumes from there.
func TestTheUpstreamGetsOnlyItsOwnLastEventID(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	got := make(chan []string, 1)
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Values("Last-Event-ID")
		w.Header().Set("Content-Type", "text/event-stream")
	}
	srv := httptest.NewServer(expiring(relayTo(t, up, "/mcp", directEnd()), time.Hour))
	t.Cleanup(srv.Close)
	id := regexp.MustCompile(`^id: (.*)\n`)
	last := func(event []byte) string { return string(id.FindSubmatch(event)[1]) }
	for name, c := range map[string]struct{ sent, want string }{
		"none":                         {"", ""},
		"the upstream's":               {"42", "42"},
		"byward's":                     {last(mcpstream.PrimingEvent("")), ""},
		"byward's, carrying one":       {last(mcpstream.PrimingEvent("42")), "42"},
		"byward's, carrying a newline": {"byw_ev_X.YQ0KYjogYw", ""},
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			req.Header.Set("MCP-Protocol-Version", "2025-11-25")
			if c.sent != "" {
				req.Header.Set("Last-Event-ID", c.sent)
			}
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if c.want != "" {
				want = []string{c.want}
			}
			if v := <-got; len(v) != len(want) || len(v) == 1 && v[0] != want[0] {
				t.Errorf("the upstream got %q, want %q", v, want)
			}
			if carried := mcpstream.UpstreamEventID(last(body)); carried != c.want {
				t.Errorf("the next ID carries %q, want %q", carried, c.want)
			}
		})
	}
}

// A real go-sdk client keeps its session past the six ended streams it gives up at, at a real go-sdk server that
// keeps events and so refuses an ID it never gave, and hears a notification on its newest stream.
func TestTheGoSDKClientsSessionOutlivesItsTokens(t *testing.T) {
	t.Parallel() // it waits out the client's reconnect delays
	s := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "x"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{EventStore: mcp.NewMemoryEventStore(nil)})
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = sdk.ServeHTTP
	var gets atomic.Int64
	relayed := expiring(relayTo(t, up, "/mcp", directEnd()), 100*time.Millisecond)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets.Add(1)
		}
		relayed.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	heard := make(chan struct{}, 16)
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, &mcp.ClientOptions{ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { heard <- struct{}{} }})
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	lost := make(chan error, 1)
	go func() { lost <- cs.Wait() }()
	for gets.Load() < 9 {
		select {
		case err := <-lost:
			t.Fatalf("the session was lost after %d streams: %v", gets.Load(), err)
		case <-ctx.Done():
			t.Fatalf("only %d streams", gets.Load())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := cs.ListTools(ctx, nil); err != nil {
		t.Fatalf("after %d streams: %v", gets.Load(), err)
	}
	mcp.AddTool(s, &mcp.Tool{Name: "y"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	select {
	case <-heard:
	case <-ctx.Done():
		t.Fatal("a list change was not heard")
	}
}
