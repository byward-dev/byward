//go:build linux || darwin

package stdio

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// unreadClient is a client that reads the small parts of its stream and no large one until it is told
// to read, as one whose connection's buffers are full. A write deadline that passes ends its write.
type unreadClient struct {
	*httptest.ResponseRecorder
	gone  <-chan struct{} // closed: it has left
	reads chan struct{}   // closed: it reads

	mu  sync.Mutex
	cut chan struct{} // closed: the deadline has passed
}

func newUnreadClient(ctx context.Context) *unreadClient {
	return &unreadClient{gone: ctx.Done(), ResponseRecorder: httptest.NewRecorder(), reads: make(chan struct{}), cut: make(chan struct{})}
}

func (c *unreadClient) Write(p []byte) (int, error) {
	if len(p) > 4<<10 {
		c.mu.Lock()
		cut := c.cut
		c.mu.Unlock()
		select {
		case <-c.reads:
		case <-c.gone:
			return 0, syscall.EPIPE
		case <-cut:
			return 0, os.ErrDeadlineExceeded
		}
	}
	return c.ResponseRecorder.Write(p)
}

func (c *unreadClient) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !d.After(time.Now()) {
		close(c.cut)
	} else if isClosed(c.cut) {
		c.cut = make(chan struct{})
	}
	return nil
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// openCall is one request of a test's, in flight.
type openCall struct {
	client *unreadClient
	failed func() string // why byward says it failed, for the audit
	done   chan struct{}
}

// open sends a request whose client reads nothing large until it is told to.
func (b *bridgeHarness) open(t *testing.T, user, session, body string, header ...string) *openCall {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &openCall{client: newUnreadClient(ctx), done: make(chan struct{})}
	ctx, c.failed = answer.WatchFailure(ctx)
	go func() {
		defer close(c.done)
		b.bridge.ServeHTTP(c.client, b.request(ctx, http.MethodPost, user, session, body, header...))
	}()
	return c
}

// ended waits for the request to end and returns what its client got.
func (c *openCall) ended(t *testing.T) string {
	t.Helper()
	select {
	case <-c.done:
		return c.client.Body.String()
	case <-time.After(guard):
		t.Fatal("the request did not end")
		return ""
	}
}

// join starts user's process, or session, in the era.
func (e writeEra) join(t *testing.T, b *bridgeHarness, user string) (session string) {
	t.Helper()
	if e.name == "legacy" {
		return b.initialize(t, user)
	}
	body := modernBody(`0`, "echo", "", "")
	b.serveInTime(user, "", body, modernHeaders(body)...)
	return ""
}

// open is bridgeHarness.open for a request of the era's.
func (e writeEra) open(t *testing.T, b *bridgeHarness, user, session, id, method, params string) *openCall {
	t.Helper()
	body, headers := e.request(id, method, `"progressToken":"t"`, params)
	return b.open(t, user, session, body, headers...)
}

// serve answers alice's request of the era's to w.
func (e writeEra) serve(t *testing.T, b *bridgeHarness, w http.ResponseWriter, id, method, params string) {
	t.Helper()
	session := ""
	if e.name == "legacy" {
		session = b.session()
	}
	body, headers := e.request(id, method, `"progressToken":"t"`, params)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	b.bridge.ServeHTTP(w, b.request(ctx, http.MethodPost, "alice", session, body, headers...))
}

func (e writeEra) openLarge(t *testing.T, b *bridgeHarness, user, session string, n, size, answer int) *openCall {
	t.Helper()
	return e.open(t, b, user, session, `1`, "large", fmt.Sprintf(`"n":%d,"size":%d,"answer":%d`, n, size, answer))
}

// onlySession initializes user's, the harness's only session, and returns it.
func (b *bridgeHarness) onlySession(t *testing.T, user string) *session {
	t.Helper()
	return b.sessionOf(b.initialize(t, user))
}

// sessionOf is the session with the ID sid.
func (b *bridgeHarness) sessionOf(sid string) *session {
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	return b.bridge.sessions[sid]
}

// userConnOf is what id's modern-era requests share.
func (b *bridgeHarness) userConnOf(id Identity) *userConn {
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	return b.bridge.users[userProcessKey(id)]
}

// message is msg as if the process had written it.
func (p *Process) message(msg string) *parcel {
	m := p.load.parcel()
	m.msg = []byte(msg)
	m.grow(len(msg))
	return m
}

func large(id string, n, size, answer int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"large","params":{"n":%d,"size":%d,"answer":%d}}`, id, n, size, answer)
}

// limit makes byward hold at most max bytes of every process's messages.
func (b *bridgeHarness) limit(max int) {
	l := b.m.pool.backlog
	l.mu.Lock()
	defer l.mu.Unlock()
	l.max = max
}

// waiting is how many bytes byward holds, of every process's messages.
func (b *bridgeHarness) waiting() (n int) {
	l := b.m.pool.backlog
	l.mu.Lock()
	defer l.mu.Unlock()
	for l := range l.loads {
		n += l.bytes
	}
	return n
}

// waits waits until n messages of the process's, whole, are on their way to clients.
func (l *load) waits(t *testing.T, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("%d messages to wait", n), func() bool {
		l.b.mu.Lock()
		defer l.b.mu.Unlock()
		return l.messages == n && l.routed == l.bytes
	})
}

func (b *bridgeHarness) holds(t *testing.T, bytes int) {
	t.Helper()
	eventually(t, fmt.Sprintf("byward to hold %d bytes", bytes), func() bool { return b.waiting() >= bytes })
}

func wantStops(t *testing.T, b *bridgeHarness, users ...string) {
	t.Helper()
	stops := b.log.with("stopping upstream process")
	var got []string
	for _, s := range stops {
		got = append(got, fmt.Sprint(s.attrs["user_key"], " ", s.attrs["reason"]))
	}
	var want []string
	for _, u := range users {
		want = append(want, u+" messages_full")
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stops %v, want %v", got, want)
	}
}

// wantDropsForTheStop checks that n notifications were dropped, all for a process's stop and not as a client left.
func wantDropsForTheStop(t *testing.T, b *bridgeHarness, n int) {
	t.Helper()
	recs := b.log.with("upstream notification dropped")
	for _, r := range recs {
		if r.attrs["reason"] != "messages_full" {
			t.Errorf("dropped with reason %v, want messages_full", r.attrs["reason"])
		}
	}
	if len(recs) != n {
		t.Errorf("%d notifications dropped, want %d", len(recs), n)
	}
}

// One user's eight processes with clients that do not read must not cost another user a large answer:
// byward stops one of the eight, and its open requests hear why.
func TestPastBywardsLimitTheUserWhoHoldsTheMostLosesTheirLargestProcess(t *testing.T) {
	const k = 1 << 10
	b := newBridge(t, nil)
	b.limit(1600 * k)
	type session struct {
		id          string
		large, hold *openCall
	}
	var alices []session
	for range 8 {
		s := session{id: b.initialize(t, "alice")}
		s.large = b.open(t, "alice", s.id, large(`1`, 2, 80*k, 1))
		alices = append(alices, s)
	}
	b.holds(t, 8*2*80*k)
	for i := range alices { // after the large one: notifications go to a session's oldest request
		alices[i].hold = b.open(t, "alice", alices[i].id, `{"jsonrpc":"2.0","id":"h","method":"hold"}`)
	}
	eventually(t, "the calls to be held", func() bool { return len(b.log.with("upstream stderr")) == 8 })
	wantStops(t, b) // none yet
	bobs := b.initialize(t, "bob")
	answer := b.open(t, "bob", bobs, large(`1`, 0, 0, 400*k))
	eventually(t, "a process to be stopped", func() bool { return len(b.log.with("stopping upstream process")) > 0 })
	eventually(t, "the stopped process's stream to end, though its client reads nothing", func() bool {
		return slices.ContainsFunc(alices, func(s session) bool { return isClosed(s.large.done) })
	})

	close(answer.client.reads)
	if got := answer.ended(t); strings.Count(got, "y") < 400*k {
		t.Fatalf("bob got %d bytes, want the whole answer", len(got))
	}
	ended := 0
	for _, s := range alices {
		select {
		case <-s.large.done:
			ended++
			if got := s.hold.ended(t); !strings.Contains(got, "upstream process exited") {
				t.Errorf("the stopped process's other request got %q, want why it ended", got)
			}
		default:
			close(s.large.client.reads)
			s.large.ended(t)
			if got := b.serveInTime("alice", s.id, `{"jsonrpc":"2.0","id":2,"method":"echo","params":{"x":1}}`).Body.String(); !strings.Contains(got, `"x":1`) {
				t.Errorf("another of alice's sessions got %q, want its answer", got)
			}
		}
	}
	if ended != 1 {
		t.Errorf("%d of alice's sessions ended, want 1", ended)
	}
	wantDropsForTheStop(t, b, 2)
	wantStops(t, b, alice.Subject)
}

// A single message never costs anyone their process, whatever its size.
func TestOneMessageOverBywardsLimitIsRelayedWhenNothingElseWaits(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, 0)
			b.limit(1 << 10)
			if got := send(`1`, "large", `"answer":1000000`).Body.String(); strings.Count(got, "y") < 1000000 {
				t.Fatalf("got %d bytes, want the whole answer", len(got))
			}
			wantStops(t, b)
		})
	}
}

// An answer over the limit by itself stops nothing. Once another user's waits too, the process of the user who
// holds more is stopped, once, and the other answer arrives whole. Under the limit both do.
func TestTwoUsersLargeAnswersAtOnce(t *testing.T) {
	const k = 1 << 10
	for _, c := range []struct {
		name  string
		limit int
		stops []string
	}{
		{"one over the limit by itself", 550 * k, []string{alice.Subject}},
		{"over the limit together", 1000 * k, []string{alice.Subject}},
		{"under it", 1200 * k, nil},
	} {
		for _, era := range writeEras {
			t.Run(c.name+", "+era.name, func(t *testing.T) {
				b := era.new(t, nil)
				as, bs := era.join(t, b, "alice"), era.join(t, b, "bob")
				b.limit(c.limit)
				a := era.openLarge(t, b, "alice", as, 0, 0, 600*k)
				b.holds(t, 600*k)
				hold := era.open(t, b, "alice", as, `"h"`, "hold", "")
				b.saidOnStderr(t, "holding")
				wantStops(t, b)
				o := era.openLarge(t, b, "bob", bs, 0, 0, 500*k)
				if c.stops != nil {
					a.ended(t)
					if got := a.failed(); got != answer.FailedExited {
						t.Errorf("the cut call is recorded as failed for %q, want %q", got, answer.FailedExited)
					}
					if got := hold.ended(t); !strings.Contains(got, "upstream process exited") {
						t.Errorf("the stopped process's other request got %q, want why it ended", got)
					}
				} else {
					b.holds(t, 1100*k)
					close(a.client.reads)
					if got := a.ended(t); strings.Count(got, "y") < 600*k {
						t.Errorf("alice got %d bytes, want the whole answer", len(got))
					}
				}
				close(o.client.reads)
				if got := o.ended(t); strings.Count(got, "y") < 500*k {
					t.Errorf("bob got %d bytes, want the whole answer", len(got))
				}
				wantStops(t, b, c.stops...)
				warns := b.log.with("stdio messages over byward's memory limit: stopping the largest process of the user who holds the most")
				if len(warns) != len(c.stops) || len(warns) == 1 && warns[0].attrs["reason"] != "messages_full" {
					t.Errorf("warnings %v, want one with the reason messages_full for each of %d stops", warns, len(c.stops))
				}
			})
		}
	}
}

// A GET stream whose client does not read is cut like a request's once its process is stopped.
func TestAnUnreadGETStreamEndsWhenItsProcessIsStopped(t *testing.T) {
	const k = 1 << 10
	b := newBridge(t, nil)
	b.limit(1000 * k)
	s := b.onlySession(t, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	get := &openCall{client: newUnreadClient(ctx), done: make(chan struct{})}
	go func() {
		defer close(get.done)
		b.bridge.ServeHTTP(get.client, b.request(ctx, http.MethodGet, "alice", b.session(), ""))
	}()
	eventually(t, "the GET stream to open", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.getStream != nil })
	s.route(s.p.message(`{"jsonrpc":"2.0","method":"n","params":{"x":"` + strings.Repeat("x", 600*k) + `"}}`))
	bob := writeEras[0].openLarge(t, b, "bob", b.initialize(t, "bob"), 0, 0, 500*k)
	get.ended(t)
	wantDropsForTheStop(t, b, 1)
	close(bob.client.reads)
	bob.ended(t)
	wantStops(t, b, alice.Subject)
}

// An initialize's error, which is plain JSON and no stream, is cut too: its client may read no more of it than
// another's of its stream.
func TestAnUnreadInitializeErrorEndsWhenItsProcessIsStopped(t *testing.T) {
	const k = 1 << 10
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=largeerror"} })
	b.limit(1000 * k)
	calls := []*openCall{b.open(t, "alice", "", initialize)}
	b.holds(t, 600*k)
	calls = append(calls, b.open(t, "bob", "", initialize))
	eventually(t, "one of them to end, though its client reads nothing", func() bool { return isClosed(calls[0].done) != isClosed(calls[1].done) })
	for _, c := range calls {
		if isClosed(c.done) {
			continue
		}
		close(c.client.reads)
		if got := c.ended(t); strings.Count(got, "e") < 600*k || c.client.Header().Get("Content-Length") != strconv.Itoa(len(got)) {
			t.Errorf("the other got %d bytes with Content-Length %q, want the whole error", len(got), c.client.Header().Get("Content-Length"))
		}
	}
}

// startClient is a client during whose stream's start something happens, before anything is written to it.
type startClient struct {
	*httptest.ResponseRecorder
	once   sync.Once
	during func()
	leaves bool // it is gone after that: its writes fail

	mu  sync.Mutex
	cut bool // a write deadline has passed
}

func (c *startClient) FlushError() error { c.once.Do(c.during); return nil }

func (c *startClient) Write(p []byte) (int, error) {
	if c.leaves {
		return 0, syscall.EPIPE
	}
	return c.ResponseRecorder.Write(p)
}

func (c *startClient) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cut = c.cut || !d.After(time.Now())
	return nil
}

// A process stopped just before its answer goes out never leaves an answer that ends with nothing: the client
// gets the answer, or why there is none, or a stream that breaks off.
func TestAStopAsTheAnswerGoesOutIsNeverSilent(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			for range 20 {
				b, _ := era.start(t, 0)
				c := &startClient{ResponseRecorder: httptest.NewRecorder()}
				c.during = func() {
					p := b.process(t)
					p.load.waits(t, 1)
					p.load.stop()
					waitDone(t, p)
				}
				era.serve(t, b, c, `1`, "echo", "")
				c.mu.Lock()
				if c.Body.Len() == 0 && !c.cut {
					t.Error("an empty answer")
				}
				c.mu.Unlock()
			}
		})
	}
}

// An answer whose client leaves while what came before it is written is no longer held. That nothing stays
// counted, the harness checks. Which of the two the request takes first is random.
func TestAClientThatLeavesBeforeTheAnswersTurnLeavesNothingCounted(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			for range 20 {
				b, _ := era.start(t, 0)
				c := &startClient{ResponseRecorder: httptest.NewRecorder(), leaves: true}
				c.during = func() { b.process(t).load.waits(t, 2) }
				era.serve(t, b, c, `1`, "large", `"n":1,"size":9,"answer":9`)
			}
		})
	}
}

// A client that does not read can outlast its process: what byward still holds of it is given up as well.
func TestTheAnswerOfAnExitedProcessIsDroppedForTheLimit(t *testing.T) {
	const k = 1 << 10
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, 0)
			b.limit(1000 * k)
			as := b.session()
			a := era.openLarge(t, b, "alice", as, 0, 0, 600*k)
			b.holds(t, 600*k)
			send(`2`, "echo", "") // the large answer is whole: the process wrote this one after it
			p := b.process(t)
			_ = syscall.Kill(-p.pid, syscall.SIGKILL)
			waitDone(t, p)
			if n := b.waiting(); n < 600*k {
				t.Fatalf("byward holds %d bytes after the exit, want the answer", n)
			}
			bob := era.openLarge(t, b, "bob", era.join(t, b, "bob"), 0, 0, 500*k)
			a.ended(t)
			close(bob.client.reads)
			if got := bob.ended(t); strings.Count(got, "y") < 500*k {
				t.Errorf("bob got %d bytes, want the whole answer", len(got))
			}
		})
	}
}

// writesOn has a stopped fake process write more than a pipe holds, which works only while byward reads its output.
func (p *Process) writesOn(t *testing.T, b *bridgeHarness) {
	t.Helper()
	_ = syscall.Kill(p.pid, syscall.SIGUSR1)
	b.saidOnStderr(t, "wrote on")
}

// A process stopped while byward is still reading its message, for all processes' sum or the message's
// own size. That nothing of it stays counted, the harness checks when it ends.
func TestAProcessStoppedInTheMiddleOfItsMessageLeavesNothingCounted(t *testing.T) {
	const k = 1 << 10
	t.Run("over the sum", func(t *testing.T) {
		b := newBridge(t, nil)
		as, bs := b.initialize(t, "alice"), b.initialize(t, "bob")
		b.limit(1000 * k)
		bob := writeEras[0].openLarge(t, b, "bob", bs, 0, 0, 300*k)
		b.holds(t, 300*k)
		if got := writeEras[0].openLarge(t, b, "alice", as, 0, 0, 5000*k).ended(t); strings.Contains(got, "y") {
			t.Errorf("alice got %d bytes of an answer that was never whole", len(got))
		}
		close(bob.client.reads)
		bob.ended(t)
		wantStops(t, b, alice.Subject)
	})
	t.Run("over the sum, and it writes no more", func(t *testing.T) {
		// It outlives its stop, as the fake clock never fires the kill timers: its exit frees nothing here.
		b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-stubborn"} })
		as, bs := b.initialize(t, "alice"), b.initialize(t, "bob")
		b.limit(1000 * k)
		stopped := b.sessionOf(as).p
		call := b.open(t, "alice", as, `{"jsonrpc":"2.0","id":1,"method":"partial","params":{"n":614400}}`)
		b.holds(t, 550*k) // all but what is less than one read
		bob := writeEras[0].openLarge(t, b, "bob", bs, 0, 0, 500*k)
		call.ended(t)
		eventually(t, "the unfinished line to be freed", func() bool { return b.waiting() < 550*k })
		if b.m.Len() != 2 {
			t.Errorf("%d processes, want 2: the stopped one still running", b.m.Len())
		}
		stopped.writesOn(t, b)
		close(bob.client.reads)
		bob.ended(t)
		wantStops(t, b, alice.Subject)
	})
	t.Run("over its own size", func(t *testing.T) {
		b := newBridge(t, func(c *Config) { c.MaxMessageBytes = 100 * k })
		writeEras[0].openLarge(t, b, "alice", b.initialize(t, "alice"), 0, 0, 300*k).ended(t)
	})
	t.Run("over its own size, and it writes on", func(t *testing.T) {
		b := newBridge(t, func(c *Config) { c.MaxMessageBytes, c.Command = 100*k, []string{fakeBin, "-mcp", "-stubborn"} })
		as := b.initialize(t, "alice")
		stopped := b.sessionOf(as).p
		b.open(t, "alice", as, `{"jsonrpc":"2.0","id":1,"method":"partial","params":{"n":204800}}`)
		eventually(t, "the process to be stopped", stopped.isStopping)
		stopped.writesOn(t, b)
	})
}

// An answer that waits when its process ends still reaches a client that reads slowly.
func TestAnAnswerWaitingWhenItsProcessEndsGoesOut(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			for range 10 { // which of the two the request sees first is random
				b, _ := era.start(t, 0)
				session := ""
				var ended func() bool
				if era.name == "legacy" {
					session = b.session()
					ended = b.sessionOf(session).isEnded
				} else {
					user := b.userConnOf(alice)
					ended = func() bool { return isClosed(user.ended) }
				}
				c := era.openLarge(t, b, "alice", session, 1, 80<<10, 9)
				p := b.process(t)
				p.load.waits(t, 2) // the notification, and the answer behind it
				_ = syscall.Kill(-p.pid, syscall.SIGKILL)
				eventually(t, "the process's output to end", ended)
				close(c.client.reads)
				if got := c.ended(t); !strings.Contains(got, "yyyyyyyyy") {
					t.Fatalf("got %d bytes without the answer", len(got))
				}
			}
		})
	}
}

// What waits for one process's client is limited in bytes: past it notifications are dropped, and the
// answer still arrives.
func TestNotificationsPastTheProcessesBytesAreDroppedAndTheAnswerIsNot(t *testing.T) {
	const mib = 1 << 20
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, _ := era.start(t, 0)
			c := era.openLarge(t, b, "alice", b.session(), 24, mib, 9)
			const dropped = "upstream notification dropped"
			eventually(t, "the last notifications to be dropped", func() bool { return len(b.log.with(dropped)) == 24-16 })
			for _, r := range b.log.with(dropped) {
				if r.attrs["reason"] != "bytes_full" {
					t.Errorf("dropped with reason %v, want bytes_full", r.attrs["reason"])
				}
			}
			// the last one is logged before it is freed
			eventually(t, "byward to hold no more than about 16 MiB", func() bool { return b.waiting() <= 17*mib })
			close(c.client.reads)
			if got := c.ended(t); !strings.Contains(got, "yyyyyyyyy") || strings.Count(got, `"progress":`) != 16 {
				t.Errorf("got %d notifications in %d bytes, want 16 and the answer", strings.Count(got, `"progress":`), len(got))
			}
			wantStops(t, b)
		})
	}
}

// A client's id or progress token, put back into what its process wrote, counts as what it is: it may be far
// longer than byward's, and then each message byward holds is longer than the line it came as.
func TestAClientsLongIDOrTokenCountsInEachMessage(t *testing.T) {
	const long = 1 << 20
	str := `"` + strings.Repeat("T", long) + `"`
	for _, c := range []struct {
		name, body string
		held       int // at least, of the messages that wait behind the first
	}{
		{"progress token, past the process's limit", modernBody(`1`, "burst", `"progressToken":`+str, `"n":64`), 14 * long},
		{"id of a request", modernBody(str, "large", `"progressToken":"t"`, `"n":1,"size":9000,"answer":9`), 0}, // the request may have taken the answer already
		{"id of a request with an ambiguous answer", modernBody(str, "dupid", "", ""), 0},
		{"id of a listen", modernBody(str, "subscriptions/listen", "", `"notifications":{"toolsListChanged":true}`), 10 * long},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, send := writeEras[1].start(t, 0)
			call := b.open(t, "alice", "", c.body, modernHeaders(c.body)...)
			if strings.Contains(c.body, "subscriptions/listen") {
				b.holds(t, long) // its acknowledgement, in its client's hands
				send(`2`, "teardown", "")
			}
			user := b.userConnOf(alice)
			held := 0
			eventually(t, "the messages to wait", func() bool {
				user.mu.Lock() // nothing is handed to the request meanwhile, and its client takes nothing
				defer user.mu.Unlock()
				held = 0
				for _, q := range user.byID {
					for _, c := range []chan *parcel{q.out, q.final} {
						for range len(c) {
							select {
							case m := <-c:
								held += len(m.msg)
								c <- m
							default: // the request took it meanwhile
							}
						}
					}
				}
				return held >= c.held && b.waiting() >= long
			})
			if counted := b.waiting(); counted < held {
				t.Errorf("byward holds %d bytes and counts %d", held, counted)
			}
			if got := b.waiting(); got > maxRouted+2*long {
				t.Errorf("%d bytes wait for one process's client, want about %d at most", got, maxRouted)
			}
			close(call.client.reads)
			call.ended(t)
			wantStops(t, b)
		})
	}
}

// A client's long token that takes byward past its limit stops the process, and the message it would have made longer
// is dropped, not passed on with byward's own token.
func TestAClientsLongTokenPastBywardsLimitStopsItsProcess(t *testing.T) {
	const long = 1 << 20
	b, _ := writeEras[1].start(t, 0)
	b.limit(long * 3 / 2)
	body := modernBody(`1`, "burst", `"progressToken":"`+strings.Repeat("T", long)+`"`, `"n":8`)
	got := b.open(t, "alice", "", body, modernHeaders(body)...).ended(t)
	if strings.Contains(got, "byw-") {
		t.Errorf("the client got byward's own token")
	}
	wantDropsForTheStop(t, b, 1)
	wantStops(t, b, alice.Subject)
}

// The process stopped for a client's long token may be another user's: it is stopped while the message's own request
// is being handed the message, and neither waits for the other.
func TestAClientsLongTokenMayStopAnotherUsersProcess(t *testing.T) {
	const k = 1 << 10
	burst := func(t *testing.T, b *bridgeHarness, user string, n int) *openCall {
		body := modernBody(`1`, "burst", `"progressToken":"`+strings.Repeat("T", 400*k)+`"`, fmt.Sprintf(`"n":%d`, n))
		return b.open(t, user, "", body, modernHeaders(body)...)
	}
	t.Run("who holds more", func(t *testing.T) {
		b := newModernBridge(t, nil)
		b.limit(1500 * k)
		a := writeEras[1].openLarge(t, b, "alice", "", 0, 0, 1200*k)
		b.holds(t, 1200*k)
		bob := burst(t, b, "bob", 1)
		a.ended(t)
		close(bob.client.reads)
		if got := bob.ended(t); !strings.Contains(got, `"result":"done"`) {
			t.Errorf("bob got %d bytes, want the answer", len(got))
		}
		wantStops(t, b, alice.Subject)
	})
	t.Run("both at once", func(t *testing.T) {
		b := newModernBridge(t, nil)
		b.limit(1500 * k)
		for range 5 {
			before := len(b.log.with("stopping upstream process"))
			calls := []*openCall{burst(t, b, "alice", 8), burst(t, b, "bob", 8)}
			eventually(t, "a process to be stopped", func() bool { return len(b.log.with("stopping upstream process")) > before })
			for _, c := range calls {
				close(c.client.reads)
			}
			for _, c := range calls {
				c.ended(t)
			}
		}
	})
}

// Two answers to one request, and a message for a request that has ended, leave nothing counted.
func TestAMessageNoRequestTakesLeavesNothingCounted(t *testing.T) {
	b, _ := writeEras[1].start(t, 0)
	user := b.userConnOf(alice)
	q := user.register([]byte(`1`), nil, false, false)
	response := func() *parcel { return user.p.message(`{"jsonrpc":"2.0","id":` + q.proxyID + `,"result":{}}`) }
	user.route(response())
	user.route(response())
	user.discard(q)
	if got := b.waiting(); got != 0 {
		t.Errorf("%d bytes counted after two answers to one request, want 0", got)
	}
	late := user.p.message(`{"jsonrpc":"2.0","method":"n"}`)
	if user.deliver(q, late, "n") || len(q.out) != 0 {
		t.Error("a request that has ended took a message")
	}
	late.free()
}

// exitClient notes how much byward holds when the client is told that the process exited.
type exitClient struct {
	*httptest.ResponseRecorder
	b    *bridgeHarness
	held int
}

func (c *exitClient) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "upstream process exited") {
		c.held = c.b.waiting()
	}
	return c.ResponseRecorder.Write(p)
}

// What a request still holds when its session ends is freed before its last message, which its client may not read.
func TestWhatAnEndedSessionsRequestHoldsIsFreedBeforeItsLastMessage(t *testing.T) {
	b := newBridge(t, nil)
	s := b.onlySession(t, "alice")
	c := &exitClient{ResponseRecorder: httptest.NewRecorder(), b: b, held: -1}
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeEras[0].serve(t, b, c, `1`, "hold", "")
	}()
	b.saidOnStderr(t, "holding")
	s.p.mu.Lock() // why the process ended is read under it, for the last message
	s.mu.Lock()
	st := s.posts[0]
	st.end()
	time.Sleep(50 * time.Millisecond) // the request has seen the end, and waits for a lock
	m := s.p.message(`{"jsonrpc":"2.0","method":"n","params":{"x":"` + strings.Repeat("x", 9000) + `"}}`)
	m.route(false)
	st.out <- m
	s.mu.Unlock()
	s.p.mu.Unlock()
	<-done
	if c.held != 0 {
		t.Errorf("byward held %d bytes as it wrote the last message, want 0", c.held)
	}
}

// An answer counts towards the bytes that wait for its process's clients: past them another request's
// notification is dropped, and its answer is not.
func TestAnUnreadAnswerCountsTowardsTheProcessesBytes(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, 0)
			unread := era.openLarge(t, b, "alice", b.session(), 0, 0, maxRouted)
			b.holds(t, maxRouted)
			send(`2`, "echo", "") // the large answer is whole: the process wrote this one after it
			c := &startClient{ResponseRecorder: httptest.NewRecorder(), during: func() {}}
			era.serve(t, b, c, `3`, "large", `"n":1,"size":9,"answer":9`)
			if got := c.Body.String(); strings.Contains(got, `"progress":`) || !strings.Contains(got, "yyyyyyyyy") {
				t.Errorf("got %q, want the answer without its notification", got)
			}
			if recs := b.log.with("upstream notification dropped"); len(recs) != 1 || recs[0].attrs["reason"] != "bytes_full" {
				t.Errorf("drops %v, want one for bytes_full", recs)
			}
			close(unread.client.reads)
			unread.ended(t)
		})
	}
}

// Past the bytes for one process's clients, its request gets an error, which it is told at once. Answers
// count towards them too. The lines about what is dropped are rate-limited, and name no long method.
func TestPastTheProcessesBytesItsRequestGetsAnErrorAndAFloodIsNotLogged(t *testing.T) {
	b := newBridge(t, nil)
	s := b.onlySession(t, "alice")
	first, second := newStream([]byte(`1`)), newStream([]byte(`2`))
	s.addPost(first)
	s.addPost(second)
	s.route(s.p.message(`{"jsonrpc":"2.0","id":1,"result":"` + strings.Repeat("y", maxRouted) + `"}`))
	s.route(s.p.message(`{"jsonrpc":"2.0","id":"srv-x","method":"` + strings.Repeat("m", 1000) + `"}`))
	refused := b.log.with("upstream request answered with an error: no client stream")
	if len(refused) != 1 || refused[0].attrs["reason"] != "bytes_full" || refused[0].attrs["method"] != strings.Repeat("m", 128) {
		t.Fatalf("records %v, want one for bytes_full with the method cut", refused)
	}
	for range 1000 {
		s.route(s.p.message(`{"jsonrpc":"2.0","method":"n"}`))
	}
	if got := len(b.log.with("upstream notification dropped")); got < stderrBurst-1 || got > stderrBurst+stderrRate*5 {
		t.Errorf("%d drops logged, want about the burst of %d", got, stderrBurst)
	}
	s.discard(first)
	s.discard(second)
	var got string
	eventually(t, "the upstream to receive the error", func() bool {
		got = b.serveInTime("alice", b.session(), `{"jsonrpc":"2.0","id":"last","method":"last"}`).Body.String()
		return strings.Contains(got, "srv-x")
	})
	if !strings.Contains(got, "client not connected") {
		t.Errorf("the upstream got %s, want an error", got)
	}
}

// Notifications that wait for a GET stream nobody opens give way to what a client is there to read.
func TestNotificationsWaitingForAGETStreamDoNotShutOutAnOpenRequest(t *testing.T) {
	b := newBridge(t, nil)
	s := b.onlySession(t, "alice")
	for i := range 17 {
		s.route(s.p.message(fmt.Sprintf(`{"jsonrpc":"2.0","method":"n%d","params":{"x":"%s"}}`, i, strings.Repeat("x", 1<<20))))
	}
	if got := len(s.queue); got != 16 || !strings.Contains(string(s.queue[0].msg), `"n1"`) || !strings.Contains(string(s.queue[15].msg), `"n16"`) {
		t.Fatalf("%d notifications wait, want the newest 16, up to 16 MiB", got)
	}
	st := newStream([]byte(`1`))
	s.addPost(st)
	s.route(s.p.message(`{"jsonrpc":"2.0","id":"q","method":"elicitation/create"}`))
	if len(st.out) != 1 {
		t.Error("the question did not reach the open request")
	}
	for _, r := range b.log.with("upstream notification dropped") {
		if r.attrs["reason"] != "bytes_full" {
			t.Errorf("dropped with reason %v, want bytes_full", r.attrs["reason"])
		}
	}
	s.discard(st)
}

// A large answer on its way out leaves no room for a new notification, and dropping those that wait for a GET
// stream would make none: they stay.
func TestALargeAnswerOnItsWayOutCostsNoNotificationThatWaits(t *testing.T) {
	b := newBridge(t, nil)
	s := b.onlySession(t, "alice")
	for i := range 3 {
		s.route(s.p.message(fmt.Sprintf(`{"jsonrpc":"2.0","method":"n%d"}`, i)))
	}
	st := newStream([]byte(`1`))
	s.addPost(st)
	s.route(s.p.message(`{"jsonrpc":"2.0","id":1,"result":"` + strings.Repeat("y", maxRouted) + `"}`))
	s.route(s.p.message(`{"jsonrpc":"2.0","method":"late"}`))
	var got []string
	for _, m := range s.queue {
		got = append(got, string(m.msg))
	}
	if want := []string{`{"jsonrpc":"2.0","method":"n0"}`, `{"jsonrpc":"2.0","method":"n1"}`, `{"jsonrpc":"2.0","method":"n2"}`}; !slices.Equal(got, want) {
		t.Errorf("%q wait, want %q", got, want)
	}
	if recs := b.log.with("upstream notification dropped"); len(recs) != 1 || recs[0].attrs["reason"] != "bytes_full" {
		t.Errorf("drops %v, want the new one's, for bytes_full", recs)
	}
	s.discard(st)
}

// byward's answers that a process does not read count towards the limit for all.
func TestUnreadAnswersToAProcessCount(t *testing.T) {
	b, send := writeEras[0].start(t, 0)
	p := b.unread(t, send)
	before := b.waiting()
	p.answer([]byte(strings.Repeat("m", 1000)))
	if got := b.waiting() - before; got != 1000 {
		t.Errorf("counted %d bytes, want 1000", got)
	}
}

// Lines about a process's output have the rate limit of its stderr, and what is left out is counted.
func TestLinesAboutAProcessesOutputAreRateLimitedAndCounted(t *testing.T) {
	const n = 1000
	for _, c := range []struct {
		era                  writeEra
		method, params, line string
	}{
		{writeEras[0], "badlines", `"n":1000`, "upstream wrote a line that is not a JSON-RPC message"},
		{writeEras[1], "strayas", `"tag":"m","n":1000`, "upstream notification dropped"},
	} {
		t.Run(c.era.name, func(t *testing.T) {
			b, send := c.era.start(t, 0)
			send(`1`, c.method, c.params)
			b.killAll(t)
			eventually(t, "every line to be logged or counted", func() bool {
				total := len(b.log.with(c.line))
				for _, r := range b.log.with("upstream output lines suppressed") {
					total += int(r.attrs["suppressed"].(int64))
				}
				return total == n
			})
			if got := len(b.log.with(c.line)); got < stderrBurst || got > stderrBurst+stderrRate*5 {
				t.Errorf("%d lines logged, want about the burst of %d", got, stderrBurst)
			}
		})
	}
}

// A request or GET stream that outlasts its process still has what it left out of the log counted.
func TestLinesLeftOutAfterTheProcessEndedAreCounted(t *testing.T) {
	for _, c := range []struct {
		name string
		ends func(*session, *stream)
	}{
		{"request", func(s *session, st *stream) { s.discard(st) }},
		{"GET stream", func(s *session, st *stream) { s.clearListen(st, nil, "", false) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBridge(t, nil)
			s := b.onlySession(t, "alice")
			b.killAll(t)
			eventually(t, "the session to end", s.isEnded)
			for range 2 * stderrBurst {
				s.lines.warn(s.log, "a line")
			}
			c.ends(s, newStream(nil))
			total := len(b.log.with("a line"))
			for _, r := range b.log.with("upstream output lines suppressed") {
				total += int(r.attrs["suppressed"].(int64))
			}
			if total != 2*stderrBurst {
				t.Errorf("%d lines logged or counted, want %d", total, 2*stderrBurst)
			}
		})
	}
}

func TestAMethodTheUpstreamNamesIsCutInTheLog(t *testing.T) {
	for _, c := range []struct{ name, method, want string }{
		{"at the limit", strings.Repeat("m", 128), strings.Repeat("m", 128)},
		{"past it", strings.Repeat("m", 1000), strings.Repeat("m", 128)},
		{"past it inside a character", strings.Repeat("m", 127) + "é", strings.Repeat("m", 127)},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, send := writeEras[1].start(t, 0)
			send(`1`, "strayas", `"tag":"`+c.method+`"`)
			if recs := b.log.with("upstream notification dropped"); len(recs) != 1 || recs[0].attrs["method"] != c.want {
				t.Fatalf("records %v, want one with the method %q", recs, c.want)
			}
		})
	}
}
