package relay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// Once a stream's token has ended, a GET stream and a subscriptions/listen end cleanly, an endless busy one
// too, and the upstream's request with them; a call in flight, its streamed answer included, finishes.
func TestAStreamEndsWithItsTokenAndACallFinishes(t *testing.T) {
	const listen = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{}}`
	tooLong := strings.Replace(listen, "{}", `{"x":"`+strings.Repeat("x", captureLimit)+`"}`, 1) // to read its method from
	for name, c := range map[string]struct {
		method, body, header string
		quiet, ends          bool
	}{
		"a GET":                                {method: http.MethodGet, ends: true},
		"a quiet GET":                          {method: http.MethodGet, quiet: true, ends: true},
		"a listen":                             {method: http.MethodPost, body: listen, header: "subscriptions/listen", ends: true},
		"a listen without its header":          {method: http.MethodPost, body: listen, ends: true},
		"a listen under another call's header": {method: http.MethodPost, body: listen, header: "tools/call", ends: true},
		"a listen known only by its header":    {method: http.MethodPost, body: tooLong, header: "subscriptions/listen", ends: true},
		"a call":                               {method: http.MethodPost, body: toolsCall, header: "tools/call"},
	} {
		t.Run(name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			finish, gone := make(chan struct{}), make(chan struct{})
			up.Handler = func(w http.ResponseWriter, r *http.Request) {
				defer close(gone)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				for i := 0; ; i++ {
					if i == 0 || !c.quiet {
						_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
						_ = http.NewResponseController(w).Flush()
					}
					select {
					case <-finish:
						_, _ = io.WriteString(w, "data: result\n\n")
						return
					case <-r.Context().Done():
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			var revoked atomic.Bool
			end := &resource.TokenEnd{Now: time.Now, Every: 10 * time.Millisecond, Revoked: func(id resource.Identity) bool { return id.Subject == "alice" && revoked.Load() }}
			h := relayTo(t, up, "/mcp", WithTokenEnd(end))
			cut := make(chan logging.CutOff, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				logging.Observe(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice"})), h, func(_ int, c logging.CutOff) { cut <- c })
			}))
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, c.method, srv.URL, strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			if c.header != "" {
				req.Header.Set("Mcp-Method", c.header)
			}
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			pr, pw := io.Pipe()
			readErr := make(chan error, 1)
			go func() { _, err := io.Copy(pw, res.Body); readErr <- err; _ = pw.Close() }()
			data := ssedata.Read(pr)
			if d, ok := ssedata.Next(t, data, "first event", 10*time.Second); !ok || d != "0" {
				t.Fatalf("first event %q, %v", d, ok)
			}
			if !c.quiet { // many checks pass while the token is good
				for range 10 {
					if _, ok := ssedata.Next(t, data, "event", 10*time.Second); !ok {
						t.Fatal("the stream ended before its token did")
					}
				}
			}
			revoked.Store(true)
			last := ""
			if !c.ends {
				for range 30 { // over many checks
					if _, ok := ssedata.Next(t, data, "event of a call in flight", 10*time.Second); !ok {
						t.Fatal("the call was cut off")
					}
				}
				close(finish)
			}
			for {
				d, ok := ssedata.Next(t, data, "end of the stream", 10*time.Second)
				if !ok {
					break
				}
				last = d
				if ctx.Err() != nil {
					t.Fatal("the stream still delivers")
				}
			}
			if err := <-readErr; err != nil {
				t.Errorf("the stream broke with %v, want a clean end", err)
			}
			if !c.ends && last != "result" {
				t.Errorf("the call's last event %q, want its result", last)
			}
			select {
			case <-gone:
			case <-time.After(10 * time.Second):
				t.Error("the upstream's request is still open")
			}
			if got := <-cut; got != "" {
				t.Errorf("recorded as cut off %q, want none", got)
			}
		})
	}
}
