package gateway

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// slowFlushes is an answer whose second flush of an event, the first keep-alive, stays under way for
// a while, as one waiting for its client to read does. It counts the lifts that reach the connection
// meanwhile: each would take the deadline of the write under way.
type slowFlushes struct {
	*httptest.ResponseRecorder
	mu      sync.Mutex
	events  int  // the body writes flushed
	pending bool // the body has bytes to flush
	slow    bool // the slow flush is under way
	lifted  chan struct{}
	lifts   int
}

func (w *slowFlushes) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending = true
	return w.ResponseRecorder.Write(b)
}

func (w *slowFlushes) FlushError() error {
	w.mu.Lock()
	if w.pending {
		w.pending = false
		w.events++
	}
	if w.events != 2 || w.slow {
		w.mu.Unlock()
		return nil
	}
	w.slow = true
	w.mu.Unlock()
	select {
	case <-w.lifted:
	case <-time.After(1500 * time.Millisecond): // well past the list's timeout, when the call lifts
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.slow = false
	w.events++ // one slow flush only
	return nil
}

func (w *slowFlushes) SetWriteDeadline(at time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.slow && writedeadlines.IsLift(at) {
		if w.lifts++; w.lifts == 1 {
			close(w.lifted)
		}
	}
	return nil
}

// #1200: an upstream may ask a 2025-11-25 client for input while the call's tool lists are fetched,
// so the client's event stream and its keep-alives are under way when the call lifts its answer's
// write deadline. The lift waits for a write under way: taking that write's deadline would hold it,
// and the call's answer behind it, for as long as the client does not read, with no slot to count it.
func TestALiftWaitsForTheStreamsWriteUnderWay(t *testing.T) {
	t.Parallel()
	l := &fakelegacy.Upstream{Ask: "elicitation/create", ListAsk: true}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) { c.ListTimeout, c.keepAlive = time.Second, 10*time.Millisecond })
	sid := initialized(t, g, "tid:oid")
	w := &slowFlushes{ResponseRecorder: httptest.NewRecorder(), lifted: make(chan struct{})}
	// a_x is the other upstream's tool: l's list, which asks, times out, and the call goes on without it
	legacyPost(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { typed(g).ServeHTTP(w, r) }), "tid:oid", sid,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"a_x","arguments":{}}}`)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.events < 3 {
		t.Fatalf("the stream flushed %d events, want the request, a slow keep-alive and the answer: %s", w.events, w.Body)
	}
	if w.lifts != 0 {
		t.Error("the write deadline was lifted while a keep-alive was being written, want the lift to wait for it")
	}
}
