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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/testutil/logsink"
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

// ask sends line to the socket at path and returns the answer.
func ask(t *testing.T, path, line string) string {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(guard))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	answer, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(answer, "\n")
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
	c, err := net.Dial("unix", serveFor(t, stranger(t), &tokens{}, log))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(guard))
	// The refusal's log record is the one point a peer can see that comes after byward decided;
	// writing only then is what a slow peer does. An answer sent without reading would already
	// have closed the connection by the time the record shows.
	select {
	case <-refused:
	case <-time.After(guard):
		t.Fatal("timed out waiting for byward to refuse the peer")
	}
	if _, err := c.Write([]byte("{}\n")); err != nil {
		t.Fatalf("writing the request after the refusal was decided: %v, want it accepted", err)
	}
	answer, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	if _, _, code := answerOf(t, strings.TrimSuffix(answer, "\n")); code != TokenRefused {
		t.Fatalf("answer %q, want the error %s", answer, TokenRefused)
	}
}

// A refused peer that never sends a request is answered soon, and the connection closed, so it does
// not keep its place for the strangers after it.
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
	if s.refusalWait != refusalWait || refusalWait > tokenAnswerTimeout/10 {
		t.Fatalf("a refused peer is given %v to send its request, want refusalWait (%v), at most a tenth of %v",
			s.refusalWait, refusalWait, tokenAnswerTimeout)
	}
	s.refusalWait = 200 * time.Millisecond
	go s.Serve(stranger(t))
	start := time.Now()
	c, err := net.Dial("unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(guard))
	r := bufio.NewReader(c)
	answer, err := r.ReadString('\n') // no request at all
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	// A stranger must give up its place soon, not at the 40 s a legitimate process has.
	if took := time.Since(start); took >= 4*s.refusalWait {
		t.Fatalf("answered after %v, want within about %v", took, s.refusalWait)
	}
	if _, _, code := answerOf(t, strings.TrimSuffix(answer, "\n")); code != TokenRefused {
		t.Fatalf("answer %q, want the error %s", answer, TokenRefused)
	}
	if _, err := r.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the answer: %v, want the connection closed", err)
	}
}

// A refused peer's request larger than the socket buffer is drained too, so its write completes
// and it reads the refusal. The buffer is shrunk to 4 KiB: Linux's default (about 208 KiB) would
// hold the whole request without byward reading it.
func TestARefusedPeerWithALargeRequestStillReadsTheRefusal(t *testing.T) {
	c, err := net.Dial("unix", serveFor(t, stranger(t), &tokens{}, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.(*net.UnixConn).SetWriteBuffer(4 << 10); err != nil {
		t.Fatal(err) // without the small buffer this test proves nothing on Linux
	}
	_ = c.SetDeadline(time.Now().Add(guard))
	if _, err := c.Write([]byte(`{"pad":"` + strings.Repeat("x", 48<<10) + `"}` + "\n")); err != nil {
		t.Fatalf("writing a 48 KiB request: %v, want it accepted", err)
	}
	answer, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	if _, _, code := answerOf(t, strings.TrimSuffix(answer, "\n")); code != TokenRefused {
		t.Fatalf("answer %q, want the error %s", answer, TokenRefused)
	}
}

// connect opens a connection to s that has sent nothing yet.
func connect(t *testing.T, s *Socket) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(guard))
	return c
}

// One of the upstream's own connections that sends nothing keeps its place for 40 s, and must not delay the
// next one's token (#1326). As many as are answered at once may be silent but one; with all of them silent,
// the next waits for a place, and gets it.
func TestASilentConnectionDoesNotDelayTheNextOnesToken(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	go s.Serve(self(t))
	var silent []net.Conn
	for range maxAnswers - 1 {
		silent = append(silent, connect(t, s))
	}
	if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != "tok-1" {
		t.Fatalf("with %d silent connections: token %q, error %q; want tok-1", len(silent), tok, code)
	}
	silent = append(silent, connect(t, s))
	waiting := connect(t, s)
	if _, err := waiting.Write([]byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	_ = waiting.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := waiting.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("with %d silent connections the next one read %d bytes, %v; want it to wait", len(silent), n, err)
	}
	_ = silent[0].Close()
	_ = waiting.SetReadDeadline(time.Now().Add(guard))
	line, err := bufio.NewReader(waiting).ReadString('\n')
	if err != nil {
		t.Fatalf("after a silent connection closed: %v", err)
	}
	if tok, _, code := answerOf(t, strings.TrimSuffix(line, "\n")); tok != "tok-2" {
		t.Fatalf("after a silent connection closed: token %q, error %q; want tok-2", tok, code)
	}
}

// Strangers take none of the places of the upstream's own connections, however many come: while as many as
// are given time to send a request are silent, one more is refused at once, and the process still gets its
// token (#1326).
func TestStrangersDoNotDelayTheProcesssToken(t *testing.T) {
	s := listen(t, &tokens{}, io.Discard)
	s.refusalWait = guard // a stranger that waited for it would fail the test
	root := stranger(t)
	var own atomic.Bool
	s.parentOf = func(int) (int, error) {
		if own.Load() {
			return root.Pid, nil
		}
		return 1, nil
	}
	go s.Serve(root)
	for range maxRefusals {
		connect(t, s)
	}
	for range maxAnswers {
		line, err := bufio.NewReader(connect(t, s)).ReadString('\n')
		if err != nil {
			t.Fatalf("one stranger more: %v, want it refused at once", err)
		}
		if _, _, code := answerOf(t, strings.TrimSuffix(line, "\n")); code != TokenRefused {
			t.Fatalf("one stranger more got %q, want the error %s", line, TokenRefused)
		}
	}
	own.Store(true) // the strangers before have been checked: the last one's answer has come
	if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != "tok-1" {
		t.Fatalf("token %q, error %q; want tok-1", tok, code)
	}
}

// failingAccepts makes s's accept fail as it does when byward has no file descriptor left, for as long as
// fail says so of the number of calls made.
func failingAccepts(s *Socket, fail func(call int) bool) {
	accept, calls := s.accept, 0
	s.accept = func() (*net.UnixConn, error) {
		if calls++; fail(calls) {
			return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
		}
		return accept()
	}
}

// An accept that fails while the socket is open does not end it: a later request gets its token. The log has
// one warning for failures in a row, and another once they start again (#1289).
func TestAFailedAcceptDoesNotEndTheSocket(t *testing.T) {
	log := &logsink.Buffer{}
	s := listen(t, &tokens{}, log)
	failingAccepts(s, func(call int) bool { return call <= 3 || call == 5 })
	go s.Serve(self(t))
	for _, want := range []string{"tok-1", "tok-2"} {
		if tok, _, code := answerOf(t, ask(t, s.Path, `{}`)); tok != want {
			t.Fatalf("token %q, error %q; want %s", tok, code, want)
		}
	}
	if n := strings.Count(log.String(), "accepting a connection failed"); n != 2 || !strings.Contains(log.String(), "too many open files") {
		t.Fatalf("log %s: %d warnings, want 2 for the two runs of failures, saying why", log.String(), n)
	}
}

// Closing the socket ends Serve while it waits: after a failed accept, and for a place to answer.
func TestClosingTheSocketEndsAWaitingServe(t *testing.T) {
	served := func(t *testing.T, s *Socket) (ended chan struct{}) {
		ended = make(chan struct{})
		root := self(t)
		go func() { defer close(ended); s.Serve(root) }()
		return ended
	}
	closes := func(t *testing.T, s *Socket, ended chan struct{}) {
		t.Helper()
		s.Close()
		select {
		case <-ended:
		case <-time.After(guard):
			t.Fatal("Serve goes on after the socket was closed")
		}
	}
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
		<-failing
		closes(t, s, ended)
	})
	t.Run("for a place to answer", func(t *testing.T) {
		s := listen(t, &tokens{}, io.Discard)
		accept, taken := s.accept, make(chan struct{}, maxAnswers+1)
		s.accept = func() (*net.UnixConn, error) { c, err := accept(); taken <- struct{}{}; return c, err }
		ended := served(t, s)
		for range maxAnswers + 1 {
			connect(t, s)
			<-taken
		}
		closes(t, s, ended)
	})
}
