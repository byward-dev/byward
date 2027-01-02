//go:build linux || darwin

package stdio

import (
	"sync"

	"github.com/byward-dev/byward/internal/mcpmessage"
)

// Limits on the bytes of the processes' messages that byward holds (#1324): from the first byte of a
// message's line until it is written to its client, dropped or answered.
const (
	// maxRouted is what may wait for one process's clients before its next notification or request is
	// refused. What waits is counted without that message, so one of any size fits while less waits.
	maxRouted = 16 << 20
	// maxBacklog is what byward holds for all processes together before it stops one. Don't raise it without
	// measuring: it was chosen in a container of 512 MiB, the Helm chart's limit, with 60 MiB answers and
	// clients that don't read (TestBywardStaysUpInTheChartsMemoryWithClientsThatDoNotRead). At 48 MiB the
	// container's anonymous memory peaked at 350 MiB over ten runs, at 64 at 448 over two, and at 96 byward was
	// killed (mise run test:memory). A byte counted here is for a moment in memory twice while a long line's
	// parts are joined (readMessage), and again where a client's id or token is longer than byward's (parcel.edit,
	// which counts what it adds). What is freed stays until the garbage collector runs, which may be when the heap
	// has doubled. Nothing else may copy a message: a write to a client that does not read lasts 30 s.
	maxBacklog = 48 << 20
)

// backlog adds up what byward holds of every process's messages, and past max stops a process: of the
// user who holds the most, the one that holds the most. So a user with many processes does not cost
// another theirs.
type backlog struct {
	max int

	mu    sync.Mutex
	loads map[*load]struct{}
	// What the processes not chosen hold. What a chosen one still holds is on its way out, and a second process
	// stopped for it would be stopped for nothing.
	bytes, messages int
}

// load is one process's part of a backlog.
type load struct {
	b    *backlog
	user string // Identity.user: the key of the per-user process cap
	stop func() // stops the process; called once at most, without b.mu

	// Under b.mu.
	bytes    int
	messages int
	routed   int  // of bytes, those on their way to a client
	chosen   bool // stopped for the backlog: what it still holds is on its way out
	left     bool // it has exited: forgotten once it holds nothing
}

func newBacklog(max int) *backlog { return &backlog{max: max, loads: map[*load]struct{}{}} }

// join adds a process of user's, which stop stops.
func (b *backlog) join(user string, stop func()) *load {
	l := &load{b: b, user: user, stop: stop}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loads[l] = struct{}{}
	return l
}

// leave says the process has exited. What byward still holds of it counts until it is freed, and may be
// dropped for the backlog like a running one's: a client that does not read can outlast its process.
func (l *load) leave() {
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	l.left = true
	if l.messages == 0 {
		delete(l.b.loads, l)
	}
}

// addLocked counts bytes and messages more, or fewer, for l.
func (b *backlog) addLocked(l *load, bytes, messages int) {
	l.bytes += bytes
	l.messages += messages
	if !l.chosen {
		b.bytes += bytes
		b.messages += messages
	}
}

// chooseLocked chooses the process to stop now, if any, and takes what it holds out of the totals. A single
// message is never too much, whatever its size, but only while no process has another, however small.
func (b *backlog) chooseLocked() *load {
	if b.bytes <= b.max || b.messages < 2 {
		return nil
	}
	users := map[string]int{}
	for l := range b.loads {
		if !l.chosen {
			users[l.user] += l.bytes
		}
	}
	var victim *load
	for l := range b.loads {
		if l.chosen {
			continue
		}
		if victim == nil || users[l.user] > users[victim.user] || l.user == victim.user && l.bytes > victim.bytes {
			victim = l
		}
	}
	if victim != nil {
		b.bytes -= victim.bytes
		b.messages -= victim.messages
		victim.chosen = true
	}
	return victim
}

// parcel is a message byward holds for a process, counted in its load until it is freed. One without a
// load is byward's own and not counted.
type parcel struct {
	msg []byte

	load   *load
	bytes  int // what is counted: never less than msg
	routed bool
	freed  bool
}

// parcel starts a message, of no bytes yet: it counts as one from its first byte.
func (l *load) parcel() *parcel { return &parcel{load: l} }

// grow counts n more bytes of the message, and stops a process if that is too much for byward. It
// reports whether the message's own process may go on.
func (p *parcel) grow(n int) bool {
	b := p.load.b
	b.mu.Lock()
	first := 0
	if p.bytes == 0 && n > 0 {
		first = 1
	}
	p.bytes += n
	b.addLocked(p.load, n, first)
	if p.routed {
		p.load.routed += n
	}
	victim := b.chooseLocked()
	ok := !p.load.chosen
	b.mu.Unlock()
	if victim != nil {
		victim.stop()
	}
	return ok
}

// edit makes edits to the message, and first counts the bytes they add: a client's own id or progress token,
// put back into each of its messages, may be far longer than the line the process wrote. It reports what
// grow does, and then leaves the message as it was.
func (p *parcel) edit(edits ...mcpmessage.Edit) bool {
	added := 0
	for _, e := range edits {
		if e.At != nil {
			added += len(e.Val) - (e.At.End - e.At.Start)
		}
	}
	if added > 0 && !p.grow(added) {
		return false
	}
	p.msg = mcpmessage.ReplaceOwned(p.msg, edits...)
	return true
}

// route counts the message as on its way to a client. Unless must is set, it refuses one past
// maxRouted.
func (p *parcel) route(must bool) bool {
	if p.load == nil {
		return true
	}
	p.load.b.mu.Lock()
	defer p.load.b.mu.Unlock()
	if !must && p.load.routed >= maxRouted {
		return false
	}
	if !p.routed && !p.freed {
		p.routed = true
		p.load.routed += p.bytes
	}
	return true
}

// roomWithout reports whether route would take a message if waiting, routed ones of the process's, were freed.
func (l *load) roomWithout(waiting []*parcel) bool {
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	rest := l.routed
	for _, p := range waiting {
		rest -= p.bytes
	}
	return rest < maxRouted
}

// free ends the count of the message: byward holds it no more. Only the first call does anything.
func (p *parcel) free() {
	if p == nil || p.load == nil {
		return
	}
	l := p.load
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	if p.freed {
		return
	}
	p.freed = true
	if p.bytes > 0 {
		l.b.addLocked(l, -p.bytes, -1)
	}
	if p.routed {
		l.routed -= p.bytes
	}
	if l.left && l.messages == 0 {
		delete(l.b.loads, l)
	}
}
