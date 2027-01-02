//go:build linux || darwin

package stdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

var (
	// ErrExited is returned by Send once the upstream process has exited or is stopping, or when a
	// write to it failed for a reason other than its context while that context is still live.
	// After a write that failed for a reason other than its context, Send stops the process after
	// the grace period, unless it exits first.
	ErrExited = errors.New("stdio: upstream process exited")
	// errPartlySent comes with an ErrExited of Send's when a part of the message was written, or all of it
	// but its newline: the process may have acted on it (#1403).
	errPartlySent = errors.New("stdio: a part of the message was written")
	// ErrInvalidMessage is returned by Send for an empty message or one with an embedded newline,
	// which would break newline-delimited framing.
	ErrInvalidMessage = errors.New("stdio: message is empty or contains a newline")

	errMessageTooLarge = errors.New("stdio: upstream message over the size limit")
	errBacklogFull     = errors.New("stdio: byward holds too many bytes of upstream messages")
)

var newline = []byte{'\n'}

// stopReason is why byward stopped a process: the reason its "stopping upstream process" line
// logs.
type stopReason string

// Stop reasons. The observability reference lists them, in this order, under "stdio upstream stop
// reasons"; a test keeps the two in step.
const (
	stopIdle               stopReason = "idle"
	stopEvictedUserCap     stopReason = "evicted_user_cap"
	stopEvictedResourceCap stopReason = "evicted_resource_cap"
	stopEvictedUpstreamCap stopReason = "evicted_upstream_cap"
	stopClosed             stopReason = "closed"
	stopShutdown           stopReason = "shutdown"
	stopInitializeFailed   stopReason = "initialize_failed"
	stopNotModern          stopReason = "not_modern"
	stopPartialWrite       stopReason = "partial_write"
	stopStdinClosed        stopReason = "stdin_closed"
	stopStdinUnread        stopReason = "stdin_unread"
	stopMessageTooLarge    stopReason = "message_too_large"
	stopMessagesFull       stopReason = "messages_full"
	stopStdoutClosed       stopReason = "stdout_closed"
)

// Process is one upstream process: newline-delimited JSON-RPC in on stdin and out on stdout,
// relayed as bytes. The one message it looks at is a ping, which is no traffic. Create it with Manager.Get.
type Process struct {
	pid      int
	log      *slog.Logger
	clock    Clock
	idleFor  time.Duration
	grace    time.Duration
	maxMsg   int
	stdin    *os.File
	messages chan *parcel
	abandon  chan struct{} // closed when the stdout reader must give up delivering
	done     chan struct{}
	readers  sync.WaitGroup
	turn     chan struct{} // holds a token while a message is written to stdin: a wait for it can be given up

	load *load // what byward holds of its messages
	// full ends when the process is stopped for what byward holds (backlog): its streams end and
	// nothing more of it is relayed, so that is released at once, not when the process has exited.
	full context.Context

	answers       *outbox // to the process's own requests
	cancellations *outbox // of requests whose client is gone, or that byward gave up

	mu       sync.Mutex
	idle     Timer
	held     int       // open leases; the idle timer does not run while any is held
	traffic  time.Time // the last stdin or stdout message that countsAsTraffic, or the start
	reaped   func()    // processOptions.reaped
	chosen   bool      // stopped by byward's choice (idle, a cap, a session's end, shutdown), not a fault
	timers   []Timer
	stopping bool
	exited   bool

	stdinOnce, abandonOnce sync.Once
	waitErr                error
}

// processOptions are the per-upstream settings a Process needs.
type processOptions struct {
	log     *slog.Logger // already tagged with upstream, process and user key
	clock   Clock
	idleFor time.Duration
	grace   time.Duration
	maxMsg  int
	backlog *backlog // the pool's
	user    string   // Identity.user
	// reaped, if set, runs as soon as the process has been reaped, before its pipes drain: what
	// must not outlive the process itself (its token socket) closes there.
	reaped func()
}

// startProcess takes over a started cmd and our ends of its pipes: it arms the idle timer and
// starts the stdout reader, the stderr drain and the reaper. onExit runs once the process is gone.
func startProcess(cmd *exec.Cmd, stdin, stdout, stderr *os.File, sessionDir string, o processOptions, onExit func()) *Process {
	p := &Process{
		pid: cmd.Process.Pid, log: o.log, clock: o.clock, idleFor: o.idleFor, grace: o.grace, maxMsg: o.maxMsg,
		stdin: stdin, messages: make(chan *parcel, 16), abandon: make(chan struct{}), done: make(chan struct{}), turn: make(chan struct{}, 1),
		traffic: o.clock.Now(), reaped: o.reaped,
	}
	full, overfull := context.WithCancel(context.Background())
	p.full = full
	p.load = o.backlog.join(o.user, func() {
		o.log.Warn("stdio messages over byward's memory limit: stopping the largest process of the user who holds the most", "reason", string(stopMessagesFull))
		p.stop(stopMessagesFull)
		_ = stdout.SetReadDeadline(time.Unix(1, 0)) // frees what is read of a line the process may never finish
		overfull()
	})
	p.answers = &outbox{load: p.load, max: maxAnswers, maxBytes: maxAnswerBytes, full: func() { p.stop(stopStdinUnread) }}
	dropped := logging.NewLimiter(1, time.Minute, 1, o.clock.Now) // a client can cause these at will
	p.cancellations = &outbox{max: maxCancellations, full: func() {
		if ok, suppressed := dropped.Allow(""); ok {
			o.log.Warn("cancellation not sent: the upstream process does not read its stdin", "reason", "cancellations_full", "suppressed", suppressed)
		}
	}}
	p.mu.Lock() // the timer may fire before the assignment completes; stop reads p.idle under p.mu
	p.idle = o.clock.AfterFunc(o.idleFor, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.held == 0 { // checked and stopped under one lock: a lease taken meanwhile keeps the process
			p.retireLocked(stopIdle)
		}
	})
	p.mu.Unlock()
	p.readers.Add(2)
	go p.readStdout(stdout)
	go func() {
		defer p.readers.Done()
		drainStderr(stderr, o.log, o.clock.Now)
	}()
	go p.wait(cmd, stdout, stderr, sessionDir, onExit)
	o.log.Info("upstream process started")
	return p
}

// PID is the upstream process ID, which is also the ID of the process group byward started it in.
func (p *Process) PID() int { return p.pid }

// relay hands each stdout line, without its line ending and exactly as the upstream wrote it, to
// route, which must free it or pass it on. It returns when stdout is closed, or the process is stopped
// for what byward holds: what it writes after that is dropped.
func (p *Process) relay(route func(*parcel)) {
	for {
		select {
		case m, ok := <-p.messages:
			if !ok {
				return
			}
			if p.full.Err() != nil {
				m.free()
				continue
			}
			route(m)
		case <-p.full.Done():
			go func() {
				for m := range p.messages {
					m.free()
				}
			}()
			return
		}
	}
}

// Done is closed after the process has exited, its process group is killed (unless its exit could not be
// waited for: wait), its pipes are closed and its session directory is removed.
func (p *Process) Done() <-chan struct{} { return p.done }

// Err is the exit error from the process once Done is closed.
func (p *Process) Err() error {
	<-p.done
	return p.waitErr
}

// Send writes msg and a newline to the process's stdin. ctx bounds the write and the wait for the
// messages before it, which a process that does not read holds up (#1325); a message whose write
// ctx's end cuts short breaks framing, so the process is then stopped. A write that fails for another
// reason means the process's reader is gone: it can take no more messages, so it is stopped after the
// grace period, unless it exits first, rather than hold its slot until the idle timeout (#562), and a
// crash is logged as one (#571).
func (p *Process) Send(ctx context.Context, msg []byte) error {
	err := p.send(ctx, msg)
	if err == nil {
		p.touch()
	}
	return err
}

// pipeAtomic is what POSIX has every pipe take whole or not at all (the least PIPE_BUF). A message
// shorter than it is written together with its newline, so its write is never cut partway: a client's
// cancellation cannot stop the process that way.
const pipeAtomic = 512

// rest is what becomes of a message whose context ends when a part of it is written: the remainder is
// written in the background, until a time, as a cut message would cost everyone on the process its calls.
type rest struct {
	until time.Time
	done  func() // called once the message is written whole that way; may be nil
}

// send is Send without counting the message as traffic.
func (p *Process) send(ctx context.Context, msg []byte) error { return p.sendOr(ctx, msg, rest{}) }

// sendOr is send, except that a message partly written when ctx ends is finished as r says.
func (p *Process) sendOr(ctx context.Context, msg []byte, r rest) error {
	if len(msg) == 0 || bytes.IndexByte(msg, '\n') >= 0 {
		return ErrInvalidMessage
	}
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	finishing := false
	defer func() {
		if !finishing {
			<-p.turn
		}
	}()
	if p.isStopping() {
		return ErrExited
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	line, end := msg, newline // two writes: no copy of a message up to the body limit
	if len(msg) < pipeAtomic {
		line, end = append(bytes.Clone(msg), '\n'), nil
	}
	n, err := p.writeWithin(ctx, line, end)
	if err == nil {
		return nil
	}
	ctxErr := ctx.Err() // read once: returned whenever the request ended, whether or not that cut the write
	if n > 0 && errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(r.until) {
		finishing = true
		go p.finish(context.WithoutCancel(ctx), line[n:], end, r)
		return ctxErr
	}
	p.writeFailed(n, err)
	if ctxErr != nil {
		return ctxErr
	}
	if n > 0 {
		return fmt.Errorf("%w: %w: %v", ErrExited, errPartlySent, err)
	}
	return fmt.Errorf("%w: %v", ErrExited, err)
}

// finish writes what is left of a message, holding its turn, until r.until; ctx must outlive the request.
func (p *Process) finish(ctx context.Context, line, end []byte, r rest) {
	defer func() { <-p.turn }()
	ctx, cancel := context.WithDeadline(ctx, r.until)
	defer cancel()
	if _, err := p.writeWithin(ctx, line, end); err != nil {
		p.writeFailed(1, err) // the part before it is written
		return
	}
	p.touch()
	if r.done != nil {
		r.done()
	}
}

// writeWithin writes line, then end, to stdin until ctx ends, and returns how much of line it wrote.
func (p *Process) writeWithin(ctx context.Context, line, end []byte) (n int, err error) {
	release := shutdown.CutAtEnd(ctx, func() { _ = p.stdin.SetWriteDeadline(time.Unix(1, 0)) })
	if len(line) > 0 {
		n, err = p.stdin.Write(line)
	}
	if err == nil && len(end) > 0 {
		_, err = p.stdin.Write(end)
	}
	release() // before the deadline is cleared: the end may come as the write finishes
	_ = p.stdin.SetWriteDeadline(time.Time{})
	return n, err
}

// writeFailed stops the process for a write that failed with err when n bytes of its message were written.
func (p *Process) writeFailed(n int, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) { // its time ended
		if n > 0 { // a newline that is cut breaks framing too
			p.stop(stopPartialWrite)
		}
		return
	}
	// Not cut by its time (which may have ended too): the process's reader is gone. It closed its stdin
	// or has just exited and is not reaped yet (or byward is already stopping it), so framing no longer
	// matters, whether part of the message went out or not (#571). As for a closed stdout, the stop
	// waits a grace period, which an exit cancels, so a crash is still logged as one.
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.stopping && !p.exited {
		p.timers = append(p.timers, p.clock.AfterFunc(p.grace, func() { p.stop(stopStdinClosed) }))
	}
}

func (p *Process) isStopping() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopping || p.exited
}

// touch records traffic and restarts the idle timer, unless the process is held.
func (p *Process) touch() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.traffic = p.clock.Now()
	if !p.stopping && !p.exited && p.held == 0 {
		p.idle.Reset(p.idleFor)
	}
}

// lastTraffic is when the process last read or wrote a message that counts as traffic, or started.
func (p *Process) lastTraffic() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.traffic
}

// retire stops the process by byward's choice: idle, to make room under a cap, at a session's end
// or at shutdown. Its streams end as ones the server chose to end (a subscriptions/listen gets a
// completion result), not as after a crash.
func (p *Process) retire(reason stopReason) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retireLocked(reason)
}

// retireLocked is retire for callers holding p.mu. A process already stopping or exited keeps the
// reason it had: a fault stays a fault.
func (p *Process) retireLocked(reason stopReason) {
	if !p.stopping && !p.exited {
		p.chosen = true
	}
	p.stopLocked(reason)
}

// endedByChoice reports whether retire stopped the process.
func (p *Process) endedByChoice() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chosen
}

// hold marks the process in use: an open request or stream, however quiet, keeps it from idling
// out (a subscription may see no traffic for longer than the idle timeout).
func (p *Process) hold() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held++
	if p.held == 1 && !p.stopping && !p.exited {
		p.idle.Stop()
	}
}

// unhold ends one hold; the idle timeout counts from the last one.
func (p *Process) unhold() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held--
	if p.held == 0 && !p.stopping && !p.exited {
		p.idle.Reset(p.idleFor)
	}
}

// stop shuts the process down after a fault (retire is for a stop byward chose), as the MCP stdio
// transport says: close stdin, wait, then SIGTERM and finally SIGKILL to the whole process group,
// each after the grace period, and to the process itself where it has left its group (signalProcess).
// It returns at once; Done reports the exit.
func (p *Process) stop(reason stopReason) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopLocked(reason)
}

// stopLocked is stop for callers holding p.mu. Only the first call does anything.
func (p *Process) stopLocked(reason stopReason) {
	if p.stopping || p.exited {
		return
	}
	p.stopping = true
	p.idle.Stop()
	p.log.Info("stopping upstream process", "reason", string(reason))
	p.closeStdin()
	p.timers = append(p.timers, p.clock.AfterFunc(p.grace, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.exited {
			return
		}
		p.signalLocked(syscall.SIGTERM)
		p.timers = append(p.timers, p.clock.AfterFunc(p.grace, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.signalLocked(syscall.SIGKILL)
		}))
	}))
}

// answer sends msg, byward's own answer to a request of the process's, in the background. A process
// that sends requests and reads none of the answers is stopped once too many wait (maxAnswers).
func (p *Process) answer(msg []byte) { p.answers.add(p.Send, msg) }

// cancel sends msg, a cancellation, in the background. Past maxCancellations it is dropped, never the
// process stopped: a client causes them, and the process may serve that user's other clients, or
// without authentication anyone's.
func (p *Process) cancel(msg []byte) { p.cancellations.add(p.Send, msg) }

// pong answers the upstream's ping id, as answer does. Neither the ping (readStdout) nor this
// answer is traffic: an upstream that sends keep-alives would never idle out (#1272).
func (p *Process) pong(id json.RawMessage) { p.answers.add(p.send, answer.Pong(id)) }

// isPing reports whether env is a ping of the upstream's.
func isPing(env mcpmessage.Envelope) bool {
	return env.Kind() == mcpmessage.KindRequest && env.Method == "ping"
}

// countsAsTraffic reports whether the upstream's message msg does: any but a ping, whose answer does
// when a client sends it (Send). Only a message that holds the word is parsed for it, so a ping that
// spells it with JSON escapes still counts, and keeps its process from idling out.
func countsAsTraffic(msg []byte) bool {
	if !bytes.Contains(msg, []byte(`"ping"`)) {
		return true
	}
	env, err := mcpmessage.ParseHead(msg)
	return err != nil || !isPing(env)
}

// signalLocked signals the process and its group. It does nothing once the process has exited, which
// wait records before it reaps it, so a reused PID is not signalled. It is recorded after the reap only where the
// wait for the exit fails, or something other than byward's own wait reaps it, which
// nothing does today: a stop in between can still signal a reused PID. Callers hold p.mu.
func (p *Process) signalLocked(sig syscall.Signal) {
	if !p.exited {
		signalProcess(p.pid, sig)
	}
}

// killPID is syscall.Kill; tests replace it.
var killPID = syscall.Kill

// signalProcess signals the group byward started the process pid in, and pid itself where it has left
// that group, for byward's own or another, which the group's signal misses (#1327). SIGKILL always goes
// to both, so that a move in between does not escape it; any other signal goes to pid once, as many
// servers take a second SIGTERM as an order to quit at once. pid must not have been reaped: until then
// neither it nor its group's number can be another's.
func signalProcess(pid int, sig syscall.Signal) {
	_ = killPID(-pid, sig)
	if pgid, err := syscall.Getpgid(pid); sig == syscall.SIGKILL || (err == nil && pgid != pid) {
		_ = killPID(pid, sig)
	}
}

// kill ends the process and its group at once (SIGKILL), without the stop's grace periods.
func (p *Process) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signalLocked(syscall.SIGKILL)
}

func (p *Process) closeStdin() { p.stdinOnce.Do(func() { _ = p.stdin.Close() }) }

func (p *Process) giveUp() { p.abandonOnce.Do(func() { close(p.abandon) }) }

// readStdout delivers stdout lines until EOF. A line over the size limit stops the process; the
// rest of the output is drained so the process never blocks on a full pipe. A process that closes
// stdout but has not exited a grace period later is stopped: it can answer no one. The grace keeps
// a process that is exiting anyway logged as having exited by itself.
func (p *Process) readStdout(r *os.File) {
	defer p.readers.Done()
	defer close(p.messages)
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		m := p.load.parcel()
		msg, err := readMessage(br, p.maxMsg, m.grow)
		if errors.Is(err, errBacklogFull) { // stopped already
			m.free()
			p.discardStdout(r)
			return
		}
		if errors.Is(err, errMessageTooLarge) {
			m.free()
			p.log.Warn("upstream message over the size limit", "reason", "message_too_large")
			p.stop(stopMessageTooLarge)
			p.discardStdout(r)
			return
		}
		if len(msg) > 0 {
			m.msg = msg
			if countsAsTraffic(msg) {
				p.touch()
			}
			select {
			case p.messages <- m:
			case <-p.abandon:
				m.free()
				return
			}
		} else {
			m.free()
		}
		if err != nil {
			p.mu.Lock() // before Messages closes, so whoever sees it closed sees the timer armed
			if !p.stopping && !p.exited {
				p.timers = append(p.timers, p.clock.AfterFunc(p.grace, func() { p.stop(stopStdoutClosed) }))
			}
			p.mu.Unlock()
			return
		}
	}
}

// discardStdout reads stdout to its end. The stop for what byward holds ends one read with a deadline,
// which is set before p.full is done, and only then.
func (p *Process) discardStdout(r *os.File) {
	for {
		if _, err := io.Copy(io.Discard, r); !errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
		<-p.full.Done()
		_ = r.SetReadDeadline(time.Time{})
	}
}

// readMessage returns the next line without "\n" or "\r\n"; empty lines come back empty. It asks grow
// before it keeps each part of the line.
func readMessage(br *bufio.Reader, maxLen int, grow func(int) bool) ([]byte, error) {
	var parts [][]byte // joined once: a buffer that grew with the line would leave several times its size behind
	size := 0
	for {
		b, err := br.ReadSlice('\n')
		if size += len(b); size > maxLen+2 { // +2 for "\r\n"
			return nil, errMessageTooLarge
		}
		if !grow(len(b)) { // also after a read that its stop ended: the process is chosen by then
			return nil, errBacklogFull
		}
		parts = append(parts, bytes.Clone(b))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		msg := parts[0]
		if len(parts) > 1 {
			msg = bytes.Join(parts, nil)
		}
		msg = bytes.TrimSuffix(msg, []byte("\n"))
		msg = bytes.TrimSuffix(msg, []byte("\r"))
		if len(msg) > maxLen {
			return nil, errMessageTooLarge
		}
		return msg, err
	}
}

// wait waits for the process to exit, kills what is left of its group, reaps the process, waits for
// both pipes to close and cleans up. Pipes held open by a process outside the group are closed after
// the grace period. The kill comes before the reap: from the reap on, the PID can be another process's
// and so can the group's number, if the group is empty (#1290).
func (p *Process) wait(cmd *exec.Cmd, stdout, stderr *os.File, sessionDir string, onExit func()) {
	exitErr := awaitExitUnreaped(p.pid)
	if exitErr == nil || errors.Is(exitErr, syscall.ECHILD) { // ECHILD: reaped already, by other than cmd.Wait
		p.markExited(exitErr == nil)
	}
	if exitErr != nil {
		p.log.Warn("cannot wait for the upstream process's exit before reaping it", "error", exitErr)
	}
	err := cmd.Wait()
	if p.reaped != nil {
		p.reaped()
	}
	if exitErr != nil { // reaped by now, so the group is not signalled: Shutdown's Reaper ends what is left of it on Linux, nothing on macOS
		p.markExited(false)
	}
	p.closeStdin()

	readersDone := make(chan struct{})
	go func() { p.readers.Wait(); close(readersDone) }()
	fallback := p.clock.AfterFunc(p.grace, func() {
		p.log.Warn("upstream pipes force-closed", "reason", "pipes_open_after_exit")
		p.giveUp()
		_ = stdout.Close()
		_ = stderr.Close()
	})
	<-readersDone
	fallback.Stop()
	p.load.leave()
	_ = stdout.Close()
	_ = stderr.Close()
	if sessionDir != "" {
		if rmErr := os.RemoveAll(sessionDir); rmErr != nil {
			p.log.Warn("cannot remove session directory", "error", rmErr)
		}
	}

	attrs := []any{}
	if ps := cmd.ProcessState; ps != nil {
		attrs = append(attrs, "exit_code", ps.ExitCode())
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			attrs = append(attrs, "signal", ws.Signal().String())
		}
	}
	if p.stopping { // no longer written: stopLocked does nothing once the process has exited
		p.log.Info("upstream process exited", attrs...)
	} else {
		p.log.Warn("upstream process exited unexpectedly", attrs...)
	}
	p.waitErr = err
	onExit() // first, so a key is free again once Done is closed
	close(p.done)
}

// markExited records that the process has exited: nothing signals it from here on. With killGroup it
// first kills what is left of the process's group.
func (p *Process) markExited(killGroup bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if killGroup {
		_ = killPID(-p.pid, syscall.SIGKILL)
	}
	p.exited = true
	p.idle.Stop()
	for _, t := range p.timers {
		t.Stop()
	}
}
