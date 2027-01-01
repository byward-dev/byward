//go:build linux || darwin

package stdio

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/byward-dev/byward/internal/mcpmessage"
)

// waiting is one message waiting in a backlog test: whose, of which process, and its size.
type waiting struct {
	user, process string
	bytes         int
}

func TestBacklogStopsTheLargestProcessOfTheUserWhoHoldsTheMost(t *testing.T) {
	eight := func(user string, bytes int) (hs []waiting) {
		for i := range 8 {
			hs = append(hs, waiting{user, user + string(rune('0'+i)), bytes})
		}
		return hs
	}
	cases := []struct {
		name string
		held []waiting
		want []string // the processes stopped, in order
	}{
		{"at the limit", []waiting{{"a", "a0", 60}, {"b", "b0", 40}}, nil},
		{"one message over the limit alone", []waiting{{"a", "a0", 150}}, nil},
		{"two users, the larger one's", []waiting{{"a", "a0", 60}, {"b", "b0", 41}}, []string{"a0"}},
		{"many small processes of one user against one large answer", append([]waiting{{"b", "b0", 30}}, append(eight("a", 8), waiting{"a", "a3", 7})...), []string{"a3"}},
		{"two messages of one process", []waiting{{"a", "a0", 60}, {"a", "a0", 41}}, []string{"a0"}},
		{"the first victim's bytes do not cost a second", []waiting{{"a", "a0", 60}, {"b", "b0", 41}, {"b", "b0", 50}}, []string{"a0"}},
		{"a chosen process is not chosen again", []waiting{{"a", "a0", 90}, {"a", "a1", 20}, {"a", "a1", 50}, {"b", "b0", 40}}, []string{"a0", "a1"}},
		{"what is left overflows again", []waiting{{"a", "a0", 60}, {"b", "b0", 41}, {"c", "c0", 60}}, []string{"a0", "c0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newBacklog(100)
			loads := map[string]*load{}
			var stopped []string
			for _, h := range tc.held {
				l := loads[h.process]
				if l == nil {
					l = b.join(h.user, func() { stopped = append(stopped, h.process) })
					loads[h.process] = l
				}
				l.parcel().grow(h.bytes)
			}
			if !slices.Equal(stopped, tc.want) {
				t.Fatalf("stopped %v, want %v", stopped, tc.want)
			}
		})
	}
}

// What a chosen process still holds does not make another's only message one of two.
func TestBacklogSparesTheOnlyMessageLeftAfterAStop(t *testing.T) {
	b := newBacklog(100)
	var stopped []string
	a, c := b.join("a", func() { stopped = append(stopped, "a") }), b.join("c", func() { stopped = append(stopped, "c") })
	first := a.parcel()
	first.grow(90)
	p := c.parcel()
	p.grow(20)
	p.grow(100)
	if !slices.Equal(stopped, []string{"a"}) {
		t.Fatalf("stopped %v, want only a", stopped)
	}
	first.free() // left the totals when a was chosen
	if b.bytes != 120 || b.messages != 1 {
		t.Errorf("counts %d bytes in %d messages, want c's 120 in 1", b.bytes, b.messages)
	}
}

// A message counts while byward still reads its line, not only once it is whole.
func TestAMessageCountsFromItsFirstBytes(t *testing.T) {
	l := newBacklog(maxBacklog).join("a", func() {})
	r, w := io.Pipe()
	read := make(chan error, 1)
	go func() {
		_, err := readMessage(bufio.NewReaderSize(r, 64<<10), maxBacklog, l.parcel().grow)
		read <- err
	}()
	_, _ = w.Write(make([]byte, 200<<10)) // returns once all of it is read, into a buffer of 64 KiB
	eventually(t, "the unfinished line to count", func() bool { l.b.mu.Lock(); defer l.b.mu.Unlock(); return l.bytes >= 128<<10 })
	_ = w.Close()
	if err := <-read; !errors.Is(err, io.EOF) {
		t.Fatalf("readMessage: %v, want EOF", err)
	}
}

// One subject at two issuers is two users, as for the per-user process cap.
func TestAProcesssLoadIsItsUsers(t *testing.T) {
	h := newHarness(t, nil)
	other := alice
	other.Issuer = "https://idp.example/tid-2/v2.0"
	if a, o := h.get(t, "a", alice).load.user, h.get(t, "o", other).load.user; a != alice.user() || o != other.user() || a == o {
		t.Fatalf("loads of %q and %q", a, o)
	}
}

// The docs name both limits, and a measurement chose the second.
func TestTheLimitsAreTheDocumentedOnes(t *testing.T) {
	if maxRouted != 16<<20 || maxBacklog != 48<<20 {
		t.Fatalf("limits %d and %d, want 16 and 48 MiB", maxRouted, maxBacklog)
	}
	if got := NewPool(1, 1).backlog.max; got != maxBacklog {
		t.Fatalf("a pool's processes may hold %d bytes, want %d", got, maxBacklog)
	}
}

// An edit that adds more than byward may hold is not made: the process is stopped for it.
func TestAnEditCountsWhatItAddsBeforeItIsMade(t *testing.T) {
	b := newBacklog(100)
	l := b.join("a", func() {})
	l.parcel().grow(10) // one message alone is never too much
	p := l.parcel()
	p.msg = []byte(`{"id":1}`)
	p.grow(len(p.msg))
	p.route(false)
	id := func(n int) mcpmessage.Edit {
		return mcpmessage.Edit{At: &mcpmessage.Span{Start: 6, End: 7}, Val: bytes.Repeat([]byte("2"), n)}
	}
	if !p.edit(id(5)) || string(p.msg) != `{"id":22222}` || p.bytes != len(p.msg) || l.routed != len(p.msg) {
		t.Fatalf("edit made %s, with %d bytes counted, %d of them routed", p.msg, p.bytes, l.routed)
	}
	two := l.parcel() // as a listen's end, which names its id twice
	two.msg = []byte(`{"id":1,"s":1}`)
	two.grow(len(two.msg))
	if !two.edit(id(4), mcpmessage.Edit{At: &mcpmessage.Span{Start: 12, End: 13}, Val: []byte("3333")}) || string(two.msg) != `{"id":2222,"s":3333}` || two.bytes != len(two.msg) {
		t.Fatalf("edits made %s, with %d bytes counted", two.msg, two.bytes)
	}
	two.free()
	if p.edit(id(200)) || string(p.msg) != `{"id":22222}` {
		t.Fatalf("an edit past the limit was made: %d bytes", len(p.msg))
	}
	p.free()
	if l.bytes != 10 || l.routed != 0 {
		t.Fatalf("%d bytes and %d routed left, want 10 and 0", l.bytes, l.routed)
	}
}

func TestParcelTellsAStoppedProcessToReadNoMore(t *testing.T) {
	b := newBacklog(100)
	big, small := b.join("a", func() {}), b.join("b", func() {})
	p := big.parcel()
	if !p.grow(90) {
		t.Fatal("refused under the limit")
	}
	if !small.parcel().grow(20) {
		t.Fatal("the process that holds less was refused")
	}
	if p.grow(1) {
		t.Fatal("the stopped process may go on reading")
	}
}

func TestRouteRefusesPastTheProcessLimitButNeverAResponse(t *testing.T) {
	l := newBacklog(maxBacklog).join("a", func() {})
	message := func(bytes int) *parcel { p := l.parcel(); p.grow(bytes); return p }
	first := message(maxRouted + 1)
	if !first.route(false) {
		t.Fatal("a message over the limit by itself was refused with nothing waiting")
	}
	if message(1).route(false) {
		t.Fatal("a notification was taken past the limit")
	}
	response := message(1)
	if !response.route(true) {
		t.Fatal("a response was refused")
	}
	first.free()
	first.free()      // counts once
	first.route(true) // too late to count
	if got := l.routed; got != 1 {
		t.Fatalf("routed = %d after the first was freed, want the response's 1", got)
	}
	if !message(1).route(false) {
		t.Fatal("refused once there was room again")
	}
}

func TestBacklogForgetsAProcessOnceItLeftAndItsMessagesAreFreed(t *testing.T) {
	b := newBacklog(100)
	l := b.join("a", func() {})
	p := l.parcel()
	p.grow(10)
	l.leave()
	if len(b.loads) != 1 {
		t.Fatal("forgotten while byward still holds a message of it")
	}
	p.free()
	if len(b.loads) != 0 || l.bytes != 0 {
		t.Fatalf("loads = %d, bytes = %d after the last message, want none", len(b.loads), l.bytes)
	}
}
