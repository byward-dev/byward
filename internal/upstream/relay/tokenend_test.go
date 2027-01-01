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
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// Once a stream's token has ended, a GET stream and a subscriptions/listen end cleanly, an endless busy one
// too, and the upstream's request with them; a call in flight, its streamed answer included, finishes.
// A body that byward cannot read as a call for certain, but an upstream may read as a listen, ends as one. So
// does a call too long to read, but only once its token is revoked.
func TestAStreamEndsWithItsTokenAndACallFinishes(t *testing.T) {
	const listen = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{}}`
	tooLong := strings.Replace(listen, "{}", `{"x":"`+strings.Repeat("x", captureLimit)+`"}`, 1) // to read its method from
	for name, c := range map[string]struct {
		method, body, header string
		quiet, ends          bool
		good                 bool // its token is never revoked
	}{
		"a GET":                                {method: http.MethodGet, ends: true},
		"a quiet GET":                          {method: http.MethodGet, quiet: true, ends: true},
		"a GET with a call's body":             {method: http.MethodGet, body: toolsCall, ends: true},
		"a listen":                             {method: http.MethodPost, body: listen, header: "subscriptions/listen", ends: true},
		"a listen without its header":          {method: http.MethodPost, body: listen, ends: true},
		"a listen under another call's header": {method: http.MethodPost, body: listen, header: "tools/call", ends: true},
		"a call under a listen's header":       {method: http.MethodPost, body: toolsCall, header: "subscriptions/listen", ends: true},
		"a long listen without its header":     {method: http.MethodPost, body: tooLong, ends: true},
		"a listen after long whitespace":       {method: http.MethodPost, body: strings.Repeat(" ", captureLimit) + listen, ends: true},
		"a listen with a second method":        {method: http.MethodPost, body: strings.Replace(listen, `"params"`, `"Method":"tools/call","params"`, 1), header: "tools/call", ends: true},
		"a listen with bytes after it":         {method: http.MethodPost, body: listen + "\n{}", ends: true},
		"a listen without jsonrpc":             {method: http.MethodPost, body: strings.Replace(listen, `"jsonrpc":"2.0",`, "", 1), ends: true},
		"a call":                               {method: http.MethodPost, body: toolsCall, header: "tools/call"},
		"a long call":                          {method: http.MethodPost, body: overCapture, header: "tools/call", good: true},
		"a long call whose token is revoked":   {method: http.MethodPost, body: overCapture, header: "tools/call", ends: true},
		"a call padded past the capture":       {method: http.MethodPost, body: padded, header: "tools/call", ends: true},
		"a call as long as the capture":        {method: http.MethodPost, body: toolsCall + strings.Repeat(" ", captureLimit-len(toolsCall)), header: "tools/call"},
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
			srv := httptest.NewServer(asAlice(func(w http.ResponseWriter, r *http.Request) {
				logging.Observe(w, r, h, func(_ int, c logging.CutOff) { cut <- c })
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
			revoked.Store(!c.good)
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

// quietStream is an upstream's event stream that sends its headers and then nothing until the request ends.
func quietStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	_ = http.NewResponseController(w).Flush()
	<-r.Context().Done()
}

// asAlice serves h's requests as signed-in user alice's.
func asAlice(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice"})))
	})
}

// A token revoked while the upstream withholds its headers ends the stream as they arrive, not one check
// later.
func TestAStreamWhoseTokenIsRevokedBeforeItsHeadersEndsAsTheyArrive(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	asked, headers := make(chan struct{}), make(chan struct{})
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		select {
		case <-headers:
		case <-r.Context().Done():
			return
		}
		quietStream(w, r)
	}
	var revoked atomic.Bool
	h := relayTo(t, up, "/mcp", WithTokenEnd(&resource.TokenEnd{Now: time.Now, Every: time.Hour, Revoked: func(resource.Identity) bool { return revoked.Load() }}))
	srv := httptest.NewServer(asAlice(h.ServeHTTP))
	t.Cleanup(srv.Close)
	go func() {
		<-asked
		revoked.Store(true)
		close(headers)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Errorf("the stream broke with %v, want a clean end", err)
	}
}

// A stream's token is no longer checked once its client has left: a direct stream has no expiry to end the
// checks, so they would go on for each stream ever opened.
func TestAStreamsTokenIsNotCheckedOnceItsClientLeft(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = quietStream
	var checks atomic.Int64
	h := relayTo(t, up, "/mcp", WithTokenEnd(&resource.TokenEnd{Now: time.Now, Every: 5 * time.Millisecond, Revoked: func(resource.Identity) bool { checks.Add(1); return false }}))
	left := make(chan struct{})
	srv := httptest.NewServer(asAlice(func(w http.ResponseWriter, r *http.Request) {
		defer close(left)
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	res, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	poll.Until(t, "three checks", 10*time.Second, time.Millisecond, func() bool { return checks.Load() >= 3 })
	_ = res.Body.Close()
	select {
	case <-left:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay still serves the stream")
	}
	poll.Until(t, "the checks to stop", 10*time.Second, time.Millisecond, func() bool {
		n := checks.Load()
		time.Sleep(100 * time.Millisecond) // 20 checks
		return checks.Load() == n
	})
}
