//go:build linux || darwin

package tokensocket

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// guard bounds every wait on the socket, so a hang fails the test instead of the run; a copy of
// the stdio upstream's tests' guard.
const guard = 10 * time.Second

// refusalMsg is the message a refused peer is logged with.
const refusalMsg = "token socket: the peer is not the upstream process or one of its descendants"

// tokens answers a socket with tok-1, tok-2, ... and counts the asks. The stdio upstream's tests
// have a Manager's version, which also records whom each token was for.
type tokens struct {
	mu    sync.Mutex
	asks  int
	err   string // when set, every answer is this error
	empty bool   // when set, every answer has neither a token nor an error
}

func (k *tokens) answer(context.Context) DownstreamToken {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asks++
	if k.err != "" {
		return DownstreamToken{Error: k.err}
	}
	if k.empty {
		return DownstreamToken{}
	}
	return DownstreamToken{AccessToken: "tok-" + strconv.Itoa(k.asks), ExpiresAt: time.Date(2026, 11, 8, 13, 0, 0, 0, time.UTC)}
}

func (k *tokens) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.asks
}

// answerOf decodes a token socket answer line; a copy of the stdio upstream's tests' answerOf.
func answerOf(t *testing.T, line string) (token, expires, code string) {
	t.Helper()
	var a struct {
		AccessToken string `json:"access_token"`
		ExpiresAt   string `json:"expires_at"`
		Error       string
	}
	if err := json.Unmarshal([]byte(line), &a); err != nil {
		t.Fatalf("not a token socket answer: %q", line)
	}
	return a.AccessToken, a.ExpiresAt, a.Error
}

// refusals returns the refused-peer records of a JSON log.
func refusals(t *testing.T, log string) []refusal {
	t.Helper()
	var out []refusal
	for _, r := range logsink.Records[refusal](t, log) {
		if r.Msg == refusalMsg {
			out = append(out, r)
		}
	}
	return out
}

// refusal is a refused-peer log record.
type refusal struct {
	Msg         string
	Reason      string
	PeerProcess int `json:"peer_process"`
	Suppressed  int
	Error       string
}

// serveFor serves a token socket in a fresh directory for root, answering with k.
func serveFor(t *testing.T, root *os.Process, k *tokens, log io.Writer) string {
	t.Helper()
	s := listen(t, k, log)
	go s.Serve(root)
	return s.Path
}

// listen opens a token socket in a fresh directory, answered by k once it is served.
func listen(t *testing.T, k *tokens, log io.Writer) *Socket {
	t.Helper()
	s, err := Listen(faketokensocket.Dir(t), slog.New(slog.NewJSONHandler(log, nil)), k.answer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// connect opens a connection to the socket at path that has sent nothing yet.
func connect(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(guard))
	return c
}

// send writes line as c's request.
func send(t *testing.T, c net.Conn, line string) {
	t.Helper()
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatalf("writing the request: %v, want it accepted", err)
	}
}

// answerTo reads c's answer line.
func answerTo(t *testing.T, c net.Conn) string {
	t.Helper()
	answer, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	return strings.TrimSuffix(answer, "\n")
}

// ask sends line to the socket at path and returns the answer.
func ask(t *testing.T, path, line string) string {
	t.Helper()
	c := connect(t, path)
	defer func() { _ = c.Close() }()
	send(t, c, line)
	return answerTo(t, c)
}

// wantRefused reads c's answer, which must be the refusal.
func wantRefused(t *testing.T, c net.Conn) {
	t.Helper()
	if line := answerTo(t, c); line != `{"error":"refused"}` {
		t.Fatalf("answer %q, want the error %s", line, TokenRefused)
	}
}

// await waits for c, which what names, at most guard.
func await(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(guard):
		t.Fatal("timed out waiting for " + what)
	}
}

func TestTheSocketGivesATokenForAJSONObjectAndRefusesAnyOtherLine(t *testing.T) {
	for _, tc := range []struct {
		name, line, wantCode string
	}{
		{name: "an empty object", line: `{}`},
		{name: "unknown fields are ignored", line: `{"scopes":"ignored"}`},
		{name: "not JSON", line: `token please`, wantCode: TokenBadRequest},
		{name: "not an object", line: `[]`, wantCode: TokenBadRequest},
		{name: "null", line: `null`, wantCode: TokenBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The test process is the root of the tree here, so the peer check passes.
			path := serveFor(t, self(t), &tokens{}, io.Discard)
			tok, _, code := answerOf(t, ask(t, path, tc.line))
			if code != tc.wantCode || (tc.wantCode == "") != (tok == "tok-1") {
				t.Fatalf("token %q, error %q; want error %q", tok, code, tc.wantCode)
			}
		})
	}
}

func TestAProcessOutsideTheUpstreamsTreeIsRefusedAndLogged(t *testing.T) {
	// The root is a process that is not this test's ancestor: the test asks as a stranger would.
	log := &logsink.Buffer{}
	k := &tokens{}
	line := ask(t, serveFor(t, stranger(t), k, log), `{}`)
	if tok, _, code := answerOf(t, line); tok != "" || code != TokenRefused {
		t.Fatalf("a stranger got %q, want only the error %s", line, TokenRefused)
	}
	if k.count() != 0 {
		t.Fatal("the token source was asked for a stranger")
	}
	recs := refusals(t, log.String())
	if len(recs) != 1 || recs[0].Reason != "token_peer_refused" || recs[0].PeerProcess != os.Getpid() {
		t.Fatalf("refusal log %+v, want one with reason token_peer_refused naming this process", recs)
	}
}

func TestAncestryReachesTheRootOrStops(t *testing.T) {
	gone := errors.New("gone")
	parents := map[int]int{60: 40, 40: 30, 30: 20, 20: 1, 1: 0, 7: 7}
	parent := func(pid int) (int, error) {
		if p, ok := parents[pid]; ok {
			return p, nil
		}
		return 0, gone
	}
	for _, tc := range []struct {
		name      string
		pid, root int
		want      error // nil: a descendant
	}{
		{name: "the root itself", pid: 20, root: 20},
		{name: "a grandchild", pid: 40, root: 20},
		{name: "a great-grandchild", pid: 60, root: 20},
		{name: "a stranger stops at init", pid: 40, root: 99, want: errNotDescendant},
		{name: "a loop stops at the bound", pid: 7, root: 99, want: errNotDescendant},
		{name: "a vanished parent is an error", pid: 50, root: 99, want: gone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := descends(tc.pid, tc.root, parent); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// An ancestor that exits during the walk frees its PID, and a process of the upstream's tree can get it:
// the walk would go on from that process and reach the root (#1176). Its child's parent changed as it
// exited, so reading the links again finds it. They are read from the root down: from the peer up, a
// second exit behind the reading would hide the first.
func TestAPeerWhoseAncestorIsReplacedDuringTheWalkIsRefused(t *testing.T) {
	const peer, near, far, root, subreaper = 40, 30, 20, 10, 25
	type change struct {
		after   int // the reads made before it
		parents map[int]int
	}
	gone := errors.New("gone")
	const exited = -1
	farReplaced := map[int]int{far: root, near: 1} // far exited, near went to init, and far's PID is a child of root
	for _, tc := range []struct {
		name    string
		changes []change
		want    error
	}{
		{name: "the peer's parent is replaced", changes: []change{{1, map[int]int{near: root, peer: 1}}}, want: errAncestryChanged},
		{name: "a further ancestor is replaced", changes: []change{{2, farReplaced}}, want: errAncestryChanged},
		{name: "a further ancestor is replaced, and its child goes to a subreaper", changes: []change{{0, map[int]int{far: subreaper}}, {2, map[int]int{far: root, near: subreaper}}}, want: errAncestryChanged},
		{name: "the root exits as the links are read again", changes: []change{{0, map[int]int{far: root}}, {3, map[int]int{far: 1}}}, want: errAncestryChanged},
		{name: "the replacement is gone when its link is read again", changes: []change{{2, farReplaced}, {3, map[int]int{far: exited}}}, want: gone},
		{name: "a further ancestor is replaced, then the peer's parent as the links are read again", changes: []change{{2, farReplaced}, {4, map[int]int{near: far, peer: 1}}}, want: errAncestryChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parents := map[int]int{peer: near, near: far, far: 1} // a stranger, until a change
			reads := 0
			parent := func(pid int) (int, error) {
				for _, c := range tc.changes {
					if c.after == reads {
						maps.Copy(parents, c.parents)
					}
				}
				reads++
				if parents[pid] == exited {
					return 0, gone
				}
				return parents[pid], nil
			}
			if err := descends(peer, root, parent); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestATokenSocketPathTooLongForTheKernelIsRefusedNamingTMPDIR(t *testing.T) {
	dir := filepath.Join(faketokensocket.Dir(t), strings.Repeat("d", 100))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(dir, slog.New(slog.DiscardHandler), nil); err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Fatalf("got %v, want a refusal naming TMPDIR", err)
	}
}

// The token socket's path limit is the platform's own: sun_path less its NUL.
func TestTheTokenSocketPathLimitIsThePlatformsOwn(t *testing.T) {
	want := map[string]int{"linux": 107, "darwin": 103}[runtime.GOOS]
	if MaxPath != want {
		t.Fatalf("MaxPath = %d on %s, want %d", MaxPath, runtime.GOOS, want)
	}
	// The limit is bind's: a socket of exactly MaxPath bytes binds and accepts a connection
	// (the limit is not above it), and one byte more is refused with EINVAL (it is not below it).
	// Go's syscall layer refuses that one, from the same sun_path size, before the kernel would.
	dir := faketokensocket.Dir(t)
	dir = filepath.Join(dir, strings.Repeat("d", MaxPath-len(dir)-len("/")-len("/"+FileName)))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	over := filepath.Join(dir, "x"+FileName)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: over, Net: "unix"})
	if err == nil {
		_ = ln.Close()
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("binding a %d-byte socket path: %v, want EINVAL: MaxPath %d is below the limit", len(over), err, MaxPath)
	}
	s, err := Listen(dir, slog.New(slog.DiscardHandler), func(context.Context) DownstreamToken { return DownstreamToken{} })
	if err != nil {
		t.Fatalf("a %d-byte socket path: %v", len(filepath.Join(dir, FileName)), err)
	}
	defer s.Close()
	if len(s.Path) != MaxPath {
		t.Fatalf("the socket path is %d bytes, want %d", len(s.Path), MaxPath)
	}
	c, err := net.Dial("unix", s.Path)
	if err != nil {
		t.Fatalf("dial the %d-byte socket path: %v", MaxPath, err)
	}
	_ = c.Close()
}

func TestAnAnswerThatTakesItsWholeTimeStillReachesThePeer(t *testing.T) {
	s, err := Listen(faketokensocket.Dir(t), slog.New(slog.DiscardHandler), func(ctx context.Context) DownstreamToken {
		<-ctx.Done() // an exchange that runs to its bound
		return DownstreamToken{Error: "unavailable"}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.timeout, s.margin = 400*time.Millisecond, 200*time.Millisecond
	go s.Serve(self(t))
	if _, _, code := answerOf(t, ask(t, s.Path, `{}`)); code != "unavailable" {
		t.Fatalf("the peer got error %q, want unavailable", code)
	}
}

// stranger is a process outside this test's ancestry, as a root that the test asks a socket for.
func stranger(t *testing.T) *os.Process {
	t.Helper()
	p, _ := sleeper(t)
	return p
}

// sleeper starts a child process that only sleeps. end kills and reaps it, at the latest when the test ends.
func sleeper(t *testing.T) (p *os.Process, end func()) {
	t.Helper()
	c := exec.Command("sleep", "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	end = func() { _ = c.Process.Kill(); _ = c.Wait() }
	t.Cleanup(end)
	return c.Process, end
}

// self is this test's process, as a root that the test asks a socket for.
func self(t *testing.T) *os.Process { t.Helper(); return find(t, os.Getpid()) }

func find(t *testing.T, pid int) *os.Process {
	t.Helper()
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The upstream process's PID can be another process's once it is reaped, and byward closes the socket only
// after that: a connection checked in between must not be answered for whatever process has the PID now
// (#1269).
func TestAPeerIsRefusedOnceTheUpstreamProcessIsReaped(t *testing.T) { refusedOnceReaped(t) }

// refusedOnceReaped asks a socket whose root is reaped at different moments. No PID is reused: the parent
// links are the test's, and say throughout that the asker, this process, is the root's child, as they
// would once a new process had the root's PID.
func refusedOnceReaped(t *testing.T) {
	const never = 0
	for _, tc := range []struct {
		name string
		reap int // the read of a parent link during which the root is reaped
		code string
	}{
		{name: "it lives", reap: never},
		{name: "it is reaped during the walk", reap: 1, code: TokenRefused},
		{name: "it is reaped as the links are read again", reap: 2, code: TokenRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, end := sleeper(t)
			log, k := &logsink.Buffer{}, &tokens{}
			s := listen(t, k, log)
			reads := 0
			s.parentOf = func(int) (int, error) {
				if reads++; reads == tc.reap {
					end()
				}
				return root.Pid, nil
			}
			go s.Serve(root)
			wantAnswer(t, s, k, log, tc.code)
		})
	}
	// The process that got the PID would be the root itself, with no parent link to read. This test's
	// process stands in for it: a reaped root must be known as such whatever now has its PID.
	t.Run("the asker has its PID", func(t *testing.T) {
		root, end := sleeper(t)
		end()
		root.Pid = os.Getpid()
		log, k := &logsink.Buffer{}, &tokens{}
		s := listen(t, k, log)
		go s.Serve(root)
		wantAnswer(t, s, k, log, TokenRefused)
	})
}

// wantAnswer asks s and wants a token, or with code the refusal of a root that has been reaped.
func wantAnswer(t *testing.T, s *Socket, k *tokens, log *logsink.Buffer, code string) {
	t.Helper()
	tok, _, got := answerOf(t, ask(t, s.Path, `{}`))
	if got != code || (tok != "") != (code == "") {
		t.Fatalf("token %q, error %q; want error %q; log %s", tok, got, code, log.String())
	}
	if code == "" {
		return
	}
	if k.count() != 0 {
		t.Fatal("the token source was asked for a refused peer")
	}
	if recs := refusals(t, log.String()); len(recs) != 1 || recs[0].PeerProcess != os.Getpid() ||
		!strings.Contains(log.String(), "the upstream process exited while the peer was checked") {
		t.Fatalf("log %s, want one refusal naming this process and saying that the upstream process exited", log.String())
	}
}

// An upstream process that changed its user cannot be signalled by byward, and lives all the same.
// Process 1 stands in for it.
func TestAnUpstreamProcessThatBywardMayNotSignalStillGetsItsAnswers(t *testing.T) {
	root := find(t, 1)
	if err := root.Signal(syscall.Signal(0)); !errors.Is(err, syscall.EPERM) {
		t.Skipf("this test may signal process 1 (%v): it runs as root or as that process's user", err)
	}
	log, k := &logsink.Buffer{}, &tokens{}
	s := listen(t, k, log)
	s.parentOf = func(int) (int, error) { return 1, nil }
	go s.Serve(root)
	wantAnswer(t, s, k, log, "")
}

// #244: a refused peer that writes its request only after byward has decided still reads the
// refusal. Without the read before the answer, its write meets a closed connection: EPIPE.
func TestARefusedPeerThatWritesLateStillReadsTheRefusal(t *testing.T) {
	refused := make(chan struct{})
	log := logsink.NewWatch(func(line []byte) bool { return bytes.Contains(line, []byte(refusalMsg)) }, func() { close(refused) })
	c := connect(t, serveFor(t, stranger(t), &tokens{}, log))
	// The refusal's log record is the one point a peer can see that comes after byward decided;
	// writing only then is what a slow peer does. byward must still be waiting for the request then: an
	// answer sent without reading would come at once.
	await(t, refused, "byward to refuse the peer")
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("before the request the peer read %d bytes, %v; want byward to wait for it", n, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(guard))
	send(t, c, `{}`)
	wantRefused(t, c)
}

// A refused peer that never sends a request is answered soon, and the connection closed, so it does
// not keep the strangers after it from having its place.
func TestARefusedPeerThatSendsNothingIsAnsweredSoonAndClosed(t *testing.T) {
	s, err := Listen(faketokensocket.Dir(t), slog.New(slog.DiscardHandler), func(context.Context) DownstreamToken {
		t.Error("a refused peer reached the token source")
		return DownstreamToken{}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	// Only a few strangers are given the wait at once, so it must stay short next to a legitimate process's
	// bound; the test then shortens it.
	if s.refusalWait != time.Second {
		t.Fatalf("a refused peer is given %v to send its request, want the documented second", s.refusalWait)
	}
	s.refusalWait = 200 * time.Millisecond
	go s.Serve(stranger(t))
	start := time.Now()
	answer, err := io.ReadAll(connect(t, s.Path)) // no request at all; until the connection is closed
	if err != nil {
		t.Fatalf("reading the answer: %v, want it and then the connection closed", err)
	}
	// A stranger must give up its place soon, not at the 40 s a legitimate process has.
	if took := time.Since(start); took >= 4*s.refusalWait {
		t.Fatalf("answered and closed after %v, want within about %v", took, s.refusalWait)
	}
	if string(answer) != `{"error":"refused"}`+"\n" {
		t.Fatalf("answer %q, want one line with the error %s", answer, TokenRefused)
	}
}

// A refused peer's request larger than the socket buffer is drained too, so its write completes
// and it reads the refusal. The buffer is shrunk to 4 KiB: Linux's default (about 208 KiB) would
// hold the whole request without byward reading it.
func TestARefusedPeerWithALargeRequestStillReadsTheRefusal(t *testing.T) {
	c := connect(t, serveFor(t, stranger(t), &tokens{}, io.Discard))
	if err := c.SetWriteBuffer(4 << 10); err != nil {
		t.Fatal(err) // without the small buffer this test proves nothing on Linux
	}
	send(t, c, `{"pad":"`+strings.Repeat("x", 48<<10)+`"}`)
	wantRefused(t, c)
}

// One of the upstream's own connections that sends nothing is closed once its time is over, or 16 of them
// would block the socket for good.
func TestASilentConnectionIsClosedOnceItsTimeIsOver(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	s.timeout = 100 * time.Millisecond
	go s.Serve(self(t))
	if _, err := io.ReadAll(connect(t, s.Path)); err != nil {
		t.Fatalf("a silent connection: %v, want it closed", err)
	}
}

// One of the upstream's own connections that sends nothing keeps its place for 40 s, and must not delay the
// next one's token (#1326). 15 may be silent; with 16, the next waits for a place, and gets it.
func TestASilentConnectionDoesNotDelayTheNextOnesToken(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	go s.Serve(self(t))
	var silent []net.Conn
	for range 15 {
		silent = append(silent, connect(t, s.Path))
	}
	if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != "tok-1" {
		t.Fatalf("with 15 silent connections: token %q, error %q; want tok-1", tok, code)
	}
	silent = append(silent, connect(t, s.Path))
	waiting := connect(t, s.Path)
	send(t, waiting, `{}`)
	_ = waiting.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := waiting.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("with 16 silent connections the next one read %d bytes, %v; want it to wait", n, err)
	}
	_ = silent[0].Close()
	_ = waiting.SetReadDeadline(time.Now().Add(guard))
	if tok, _, code := answerOf(t, answerTo(t, waiting)); tok != "tok-2" {
		t.Fatalf("after a silent connection closed: token %q, error %q; want tok-2", tok, code)
	}
}

// An answer that waits for the IdP does not delay the next one either (#1326).
func TestATokenThatWaitsForTheIdPDoesNotDelayTheNextOne(t *testing.T) {
	var asks atomic.Int32
	waits, idp := make(chan struct{}), make(chan struct{})
	s, err := Listen(faketokensocket.Dir(t), slog.New(slog.DiscardHandler), func(context.Context) DownstreamToken {
		n := asks.Add(1)
		if n == 1 {
			close(waits)
			<-idp
		}
		return DownstreamToken{AccessToken: "tok-" + strconv.Itoa(int(n))}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	go s.Serve(self(t))
	first := connect(t, s.Path)
	send(t, first, `{}`)
	await(t, waits, "the first request to reach the token source")
	if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != "tok-2" {
		t.Fatalf("beside an answer that waits: token %q, error %q; want tok-2", tok, code)
	}
	close(idp)
	if tok, _, code := answerOf(t, answerTo(t, first)); tok != "tok-1" {
		t.Fatalf("the answer that waited: token %q, error %q; want tok-1", tok, code)
	}
}

// A peer that byward has no file descriptor to check gets no token, and is told to ask again, not that it
// may not ask (#1289). Any other failed check refuses it.
func TestAPeerThatCannotBeCheckedForLackOfDescriptorsIsToldToAskAgain(t *testing.T) {
	const unchecked, refused = "token_peer_unchecked", "token_peer_refused"
	for _, tc := range []struct {
		err          error
		code, reason string
	}{
		{&os.PathError{Op: "open", Path: "/proc/1/stat", Err: syscall.EMFILE}, "unavailable", unchecked},
		{&os.PathError{Op: "open", Path: "/proc/1/stat", Err: syscall.ENFILE}, "unavailable", unchecked},
		{&os.PathError{Op: "open", Path: "/proc/1/stat", Err: syscall.EACCES}, "refused", refused},
		{&os.PathError{Op: "open", Path: "/proc/1/stat", Err: syscall.ENOENT}, "refused", refused},
		{syscall.ENOMEM, "refused", refused},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			log, k := &logsink.Buffer{}, &tokens{}
			s := listen(t, k, log)
			s.parentOf = func(int) (int, error) { return 0, tc.err }
			go s.Serve(stranger(t))
			if line := ask(t, s.Path, `{}`); line != `{"error":"`+tc.code+`"}` || k.count() != 0 {
				t.Fatalf("answer %q after %d asks of the token source; want only the error %s", line, k.count(), tc.code)
			}
			recs := logsink.Records[refusal](t, log.String())
			if len(recs) != 1 || recs[0].Reason != tc.reason || (recs[0].Msg == refusalMsg) != (tc.reason == refused) {
				t.Fatalf("log %s, want one record with reason %s", log.String(), tc.reason)
			}
		})
	}
}

// Strangers take none of the places of the upstream's own connections, however many come: with 4 given time
// to send a request, any more are refused at once, and the process still has its 16 places (#1326).
func TestStrangersDoNotDelayTheProcesssToken(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	s.refusalWait = 2 * guard // a stranger that waited for it would fail the test
	root := stranger(t)
	var own atomic.Bool
	s.parentOf = func(int) (int, error) {
		if own.Load() {
			return root.Pid, nil
		}
		return 1, nil
	}
	go s.Serve(root)
	var given []net.Conn
	for range 4 {
		given = append(given, connect(t, s.Path))
	}
	for range 20 {
		wantRefused(t, connect(t, s.Path))
	}
	for i, c := range given {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if n, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("stranger %d of the first 4 read %d bytes, %v; want it still given time", i+1, n, err)
		}
	}
	own.Store(true) // every stranger has been checked: the last one's answer has come
	for range 15 {
		connect(t, s.Path)
	}
	if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != "tok-1" {
		t.Fatalf("token %q, error %q; want tok-1", tok, code)
	}
}

// A stranger's place is free again once it is answered: after 5 that asked and left, one that writes late
// still reads the refusal (#244), though a place could be kept for twice guard.
func TestAStrangersPlaceIsFreeAgainOnceItIsAnswered(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	s.refusalWait = 2 * guard
	go s.Serve(stranger(t))
	for range 5 {
		if line := ask(t, s.Path, `{}`); line != `{"error":"refused"}` {
			t.Fatalf("answer %q, want the error %s", line, TokenRefused)
		}
	}
	// The last one's place can be freed just after its answer is read, so one of the next ones is given time.
	poll.Until(t, "a stranger to be given time to send its request", guard, 10*time.Millisecond, func() bool {
		c := connect(t, s.Path)
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			return false // refused at once
		}
		_ = c.SetReadDeadline(time.Now().Add(guard))
		send(t, c, `{}`)
		wantRefused(t, c)
		return true
	})
}

// However many strangers come, 4 refusals are logged a second; the first of the next second says how many
// were not.
func TestAFloodOfStrangersDoesNotFloodTheLog(t *testing.T) {
	log := &logsink.Buffer{}
	s := listen(t, &tokens{}, log)
	if d := time.Since(s.now()); d < 0 || d > guard {
		t.Fatalf("the refusals' clock is %v behind", d)
	}
	var ms atomic.Int64
	s.now = func() time.Time { return time.UnixMilli(ms.Load()) }
	go s.Serve(stranger(t))
	for range 23 {
		ask(t, s.Path, `{}`)
	}
	ms.Store(999)
	ask(t, s.Path, `{}`)
	ms.Store(1000)
	ask(t, s.Path, `{}`)
	var suppressed []int
	for _, r := range refusals(t, log.String()) {
		suppressed = append(suppressed, r.Suppressed)
	}
	if want := []int{0, 0, 0, 0, 20}; !slices.Equal(suppressed, want) {
		t.Fatalf("the refusals logged for 24 strangers and one a second later say %v were not, want %v", suppressed, want)
	}
}

// Peers that byward cannot check for lack of descriptors use neither the strangers' log lines nor, once the
// 4 places are taken, their answer: a stranger is still logged beside them.
func TestAShortageOfDescriptorsHidesNoStranger(t *testing.T) {
	log := &logsink.Buffer{}
	s := listen(t, &tokens{}, log)
	s.refusalWait = 2 * guard
	s.now = func() time.Time { return time.Unix(0, 0) }
	var short atomic.Bool
	short.Store(true)
	s.parentOf = func(int) (int, error) {
		if short.Load() {
			return 0, syscall.EMFILE
		}
		return 1, nil
	}
	go s.Serve(stranger(t))
	for range 4 {
		connect(t, s.Path)
	}
	if line := answerTo(t, connect(t, s.Path)); line != `{"error":"unavailable"}` {
		t.Fatalf("a fifth peer that cannot be checked got %q, want the error unavailable", line)
	}
	short.Store(false)
	wantRefused(t, connect(t, s.Path))
	recs := logsink.Records[refusal](t, log.String())
	if len(recs) != 5 || recs[4].Reason != "token_peer_refused" || recs[4].Suppressed != 0 || recs[0].Error != "too many open files" {
		t.Fatalf("log %s, want 4 records of the shortage, saying why, and then the stranger's", log.String())
	}
}

// failingAccepts makes s's accept fail as it does when byward, or on even calls the host, has no file
// descriptor left, on each call whose number, from 1, fail is true for.
func failingAccepts(s *Socket, fail func(call int) bool) {
	accept, calls := s.accept, 0
	s.accept = func() (*net.UnixConn, error) {
		if calls++; fail(calls) {
			return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", [...]error{syscall.ENFILE, syscall.EMFILE}[calls%2])}
		}
		return accept()
	}
}

// An accept that fails while the socket is open does not end it: a later request gets its token. It is
// logged once a minute, also when accepts fail and work by turns, with how many were not (#1289).
func TestAFailedAcceptDoesNotEndTheSocket(t *testing.T) {
	log := &logsink.Buffer{}
	s := listen(t, &tokens{}, log)
	var minute int64
	s.now = func() time.Time { return time.Unix(60*minute, 0) }
	failingAccepts(s, func(call int) bool {
		if call == 6 {
			minute++
		}
		return call <= 3 || call == 5 || call == 6
	})
	go s.Serve(self(t))
	for _, want := range []string{"tok-1", "tok-2"} {
		if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != want {
			t.Fatalf("token %q, error %q; want %s", tok, code, want)
		}
	}
	recs := logsink.Records[refusal](t, log.String())
	if len(recs) != 2 || recs[0].Suppressed != 0 || recs[1].Suppressed != 3 || !strings.Contains(recs[0].Error, "too many open files") {
		t.Fatalf("log %s, want a warning for the first failure, saying why, and one a minute later for 3 more", log.String())
	}
}

// The waits after failed accepts start short and stay at a second, so the socket answers again within one
// once byward has descriptors (ADR-0029 §1).
func TestTheWaitsAfterFailedAcceptsDoubleUpToASecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Socket{log: slog.New(slog.DiscardHandler), now: time.Now, closed: make(chan struct{})}
		var waits []time.Duration
		last := time.Now()
		s.accept = func() (*net.UnixConn, error) {
			waits, last = append(waits, time.Since(last)/time.Millisecond), time.Now()
			if len(waits) == 11 {
				return nil, net.ErrClosed
			}
			return nil, syscall.EMFILE
		}
		s.Serve(nil)
		if want := []time.Duration{0, 5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000}; !slices.Equal(waits, want) {
			t.Fatalf("waited %d ms, want %d", waits, want)
		}
	})
}

// Closing the socket ends Serve wherever it waits: for a connection, without a warning, as every upstream
// process's end closes it; after a failed accept; and for a place to answer, whose connection it closes.
func TestClosingTheSocketEndsAWaitingServe(t *testing.T) {
	served := func(t *testing.T, s *Socket) (ended chan struct{}) {
		ended = make(chan struct{})
		root := self(t)
		go func() { defer close(ended); s.Serve(root) }()
		return ended
	}
	t.Run("for a connection", func(t *testing.T) {
		log := &logsink.Buffer{}
		s := listen(t, &tokens{}, log)
		ended := served(t, s)
		ask(t, s.Path, `{}`)
		s.Close()
		await(t, ended, "Serve to end")
		if log.String() != "" {
			t.Fatalf("log %s, want none", log.String())
		}
	})
	t.Run("after a failed accept", func(t *testing.T) {
		s := listen(t, &tokens{}, io.Discard)
		failing := make(chan struct{})
		failingAccepts(s, func(call int) bool {
			if call == 1 {
				close(failing)
			}
			return true // also after the close: only the wait can end Serve
		})
		ended := served(t, s)
		await(t, failing, "an accept")
		s.Close()
		await(t, ended, "Serve to end")
	})
	t.Run("for a place to answer", func(t *testing.T) {
		s := listen(t, &tokens{}, io.Discard)
		accept, taken := s.accept, make(chan struct{}, 17)
		s.accept = func() (*net.UnixConn, error) { c, err := accept(); taken <- struct{}{}; return c, err }
		ended := served(t, s)
		var last net.Conn
		for range 17 {
			last = connect(t, s.Path)
			await(t, taken, "a connection to be accepted")
		}
		s.Close()
		await(t, ended, "Serve to end")
		if _, err := last.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("the connection that waited for a place: %v, want it closed", err)
		}
	})
}

// A connection admitted before the upstream process ended gets no token if it asks only then.
func TestAConnectionThatAsksAfterTheCloseGetsNoToken(t *testing.T) {
	k := &tokens{}
	s := listen(t, k, io.Discard)
	go s.Serve(self(t))
	early := connect(t, s.Path)
	ask(t, s.Path, `{}`) // answered, so the earlier connection has been admitted
	s.Close()
	send(t, early, `{}`)
	wantRefused(t, early)
	if k.count() != 1 {
		t.Fatalf("the token source was asked %d times, want only before the close", k.count())
	}
}
