package mcpstream

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// failingWriter is a ResponseWriter whose Write or Flush fails once broken names it, as when the
// client has gone but the request's context has not ended. It records each write deadline, and whether
// one was in force at every write and flush; a cut sets its deadline from a goroutine of its own. The stdio
// bridge's brokenWriter (internal/upstream/stdio/sse_test.go) is the first copy, with that bridge's
// extras.
type failingWriter struct {
	header    http.Header
	body      bytes.Buffer
	broken    string // "", "write" or "flush": what fails
	mu        sync.Mutex
	deadlines []time.Time
	unbounded bool // a write or flush was made with no deadline in force
}

func (w *failingWriter) checkBound() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n := len(w.deadlines); n == 0 || writedeadlines.IsLift(w.deadlines[n-1]) {
		w.unbounded = true
	}
}

var errBrokenPipe = errors.New("broken pipe")

func (w *failingWriter) Header() http.Header { return w.header }

func (w *failingWriter) WriteHeader(int) {}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.checkBound()
	if w.broken == "write" {
		return 0, errBrokenPipe
	}
	return w.body.Write(p)
}

// FlushError is what http.ResponseController calls in preference to Flush.
func (w *failingWriter) FlushError() error {
	w.checkBound()
	if w.broken == "flush" {
		return errBrokenPipe
	}
	return nil
}

func (w *failingWriter) SetWriteDeadline(d time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, d)
	return nil
}

func TestAStreamStartsAsAnUnbufferedEventStream(t *testing.T) {
	rec := httptest.NewRecorder()
	Start(context.Background(), rec)
	if rec.Code != http.StatusOK || !rec.Flushed {
		t.Fatalf("status %d, flushed %v; want 200, flushed", rec.Code, rec.Flushed)
	}
	for k, want := range map[string]string{"Content-Type": "text/event-stream", "X-Accel-Buffering": "no"} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s %q, want %q", k, got, want)
		}
	}
}

func TestEachWriteIsOneFramedEvent(t *testing.T) {
	for _, c := range []struct{ name, msg, want string }{
		{"a message", `{"a":1}`, "event: message\ndata: {\"a\":1}\n\n"},
		{"a bare CR, which would end an SSE line, left out", "{\"a\":\r 1,\r\r\"b\":2}", "event: message\ndata: {\"a\": 1,\"b\":2}\n\n"},
		{"a CRLF left out", "{\"a\":1}\r\n", "event: message\ndata: {\"a\":1}\n\n"},
		{"no CR: written as given", `{ "a" : 1 }`, "event: message\ndata: { \"a\" : 1 }\n\n"},
		{"a keep-alive: a comment line", "", ":\r\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s := Start(context.Background(), rec)
			var err error
			if c.msg == "" {
				err = s.KeepAlive()
			} else {
				err = s.Write([]byte(c.msg))
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := rec.Body.String(); got != c.want {
				t.Fatalf("wrote %q, want %q", got, c.want)
			}
		})
	}
}

// discardWriter takes an answer and keeps nothing of it.
type discardWriter struct {
	header http.Header
	writes int
}

func (w *discardWriter) Header() http.Header         { return w.header }
func (w *discardWriter) Write(b []byte) (int, error) { w.writes++; return len(b), nil }
func (w *discardWriter) WriteHeader(int)             {}
func (w *discardWriter) Flush()                      {}

// A message is not copied, with CRs or without: a copy would be held as long as the write takes, and not counted.
// Measured as in internal/resource's TestATokenOfManySegmentsCostsNoMemoryForEach.
func TestAWriteDoesNotCopyItsMessage(t *testing.T) {
	for _, cr := range []string{"", "\r"} {
		msg := []byte("{\"a\":" + cr + "\"" + strings.Repeat("y", 10<<20) + "\"" + cr + "}")
		s := Start(context.Background(), &discardWriter{header: http.Header{}})
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := s.Write(msg); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
			t.Errorf("with %q in it, a write of a 10 MiB message allocated %d bytes", cr, got)
		}
	}
}

// The pieces between many CRs go out together: behind a gateway each write costs a hand-over to another goroutine.
func TestAMessageOfManyCRsTakesFewWrites(t *testing.T) {
	w := &discardWriter{header: http.Header{}}
	if err := Start(context.Background(), w).Write([]byte("[" + strings.Repeat("1,\r", 1<<20) + "1]")); err != nil {
		t.Fatal(err)
	}
	if w.writes > 1<<10 {
		t.Errorf("a message of 3 MiB took %d writes", w.writes)
	}
}

// Each event, keep-alive and priming event sets its own deadline, WriteTimeout (30 s) from its start, and lifts it
// once written: a client that stops reading cannot hold a stream's goroutine past it, and a quiet
// stream is not reset when it passes (#1200).
func TestEachWriteIsBoundedByWriteTimeout(t *testing.T) {
	if WriteTimeout != 30*time.Second || KeepAliveInterval != 15*time.Second {
		t.Fatalf("WriteTimeout %v, KeepAliveInterval %v; want 30s and 15s", WriteTimeout, KeepAliveInterval)
	}
	for op, do := range map[string]func(Writer) error{
		"an event":        func(s Writer) error { return s.Write([]byte(`{}`)) },
		"a keep-alive":    Writer.KeepAlive,
		"a priming event": Writer.Prime,
	} {
		t.Run(op, func(t *testing.T) {
			w := &failingWriter{header: http.Header{}}
			start := time.Now()
			s := Start(context.Background(), w)
			if len(w.deadlines) != 2 || w.unbounded || !writedeadlines.IsLift(w.deadlines[1]) ||
				w.deadlines[0].Before(start.Add(WriteTimeout)) || w.deadlines[0].After(time.Now().Add(WriteTimeout)) {
				t.Fatalf("Start set deadlines %v, want WriteTimeout for its flush, then the lift", w.deadlines)
			}
			w.deadlines = nil
			for i := range 2 {
				before := time.Now()
				if err := do(s); err != nil {
					t.Fatal(err)
				}
				if len(w.deadlines) != 2*(i+1) {
					t.Fatalf("%d deadlines set after %d writes, want a deadline and its lift for each", len(w.deadlines), i+1)
				}
				d, lifted := w.deadlines[2*i], w.deadlines[2*i+1]
				if d.Before(before.Add(WriteTimeout)) || d.After(time.Now().Add(WriteTimeout)) {
					t.Fatalf("deadline %v; want WriteTimeout (%v) from the write's start (%v)", d, WriteTimeout, before)
				}
				if !writedeadlines.IsLift(lifted) {
					t.Fatalf("after the write the deadline is %v, want it lifted", lifted)
				}
				if w.unbounded {
					t.Fatal("a write or its flush was made with no deadline in force, want it lifted only after the flush")
				}
			}
		})
	}
}

// An event, a keep-alive or a priming event that cannot be written, at its write or at its flush, records its stream
// as cut off with client_closed: its MCP client is gone (#533). One that is written records nothing.
func TestAWriteThatFailsRecordsItsStreamAsClientClosed(t *testing.T) {
	for op, do := range map[string]func(Writer) error{
		"an event":        func(s Writer) error { return s.Write([]byte(`{}`)) },
		"a keep-alive":    Writer.KeepAlive,
		"a priming event": Writer.Prime,
	} {
		for _, broken := range []string{"", "write", "flush"} {
			name, want := op+", written", logging.CutOff("")
			if broken != "" {
				name, want = op+", its "+broken+" failing", logging.ClientClosed
			}
			t.Run(name, func(t *testing.T) {
				w := &failingWriter{header: http.Header{}}
				var got logging.CutOff
				logging.Observe(w, httptest.NewRequest(http.MethodGet, "/mcp", nil), http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					s := Start(r.Context(), rw)
					w.broken = broken
					if err := do(s); (err != nil) != (broken != "") {
						t.Errorf("error %v; want one only when the writer fails", err)
					}
				}), func(_ int, c logging.CutOff) { got = c })
				if got != want {
					t.Errorf("recorded as cut off %q; want %q", got, want)
				}
			})
		}
	}
}

// A cut write's deadline must not stay for the next one. Which of the cut and the write's end comes
// first is random, so it runs many times.
func TestAWriteThatIsCutLeavesNoDeadlineBehind(t *testing.T) {
	cut, cancel := context.WithCancel(t.Context())
	cancel()
	for range 200 {
		w := &failingWriter{header: http.Header{}}
		s := Start(t.Context(), w)
		_ = s.WriteUntil(cut, []byte(`{}`))
		w.mu.Lock()
		if n := len(w.deadlines); !slices.ContainsFunc(w.deadlines, func(d time.Time) bool { return d.Before(time.Now()) }) || !writedeadlines.IsLift(w.deadlines[n-1]) {
			t.Errorf("deadlines %v, want the cut's among them and none at the end", w.deadlines)
		}
		w.mu.Unlock()
	}
}
