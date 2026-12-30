//go:build linux || darwin

// Package tokensocket is the token socket (ADR-0017, amended for stdio): the Unix socket a stdio
// upstream process, or one of its descendants, asks for its user's downstream API token on, and the
// client `byward downstream-token` asks it with.
package tokensocket

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/logging"
)

// EnvDownstreamTokenSocket names the Unix socket an upstream process asks for its user's downstream
// API token on, when On-Behalf-Of is on (ADR-0017, amended for stdio).
const EnvDownstreamTokenSocket = "BYWARD_DOWNSTREAM_TOKEN_SOCKET"

// Errors a token socket answers with, besides the ones the answer func given to Listen returns.
const (
	// TokenRefused: the peer is neither the upstream process nor one of its descendants, or that process has ended.
	TokenRefused = "refused"
	// TokenBadRequest: the request was not one JSON object on one line.
	TokenBadRequest = "bad_request"
)

// DownstreamToken is a downstream API token for a process's user, or the error code that says why
// there is none (a refusal outcome of package downstream: ConsentRequired, InteractionRequired,
// SignInExpired, NoUser, Unavailable or Failed; as the answer AskDownstreamToken reads, also
// TokenRefused or TokenBadRequest). The token (downstream.Token) is set exactly when Error is empty.
type DownstreamToken struct {
	downstream.Token
	Error string
}

const (
	// FileName is the token socket's name in a process's session directory.
	FileName = "token.sock"
	// MaxPath is the longest socket path this platform accepts: sun_path less its NUL, 107
	// bytes on Linux and 103 on macOS.
	MaxPath = len(syscall.RawSockaddrUnix{}.Path) - 1
	// tokenAnswerTimeout bounds one connection: the On-Behalf-Of exchange takes at most 30 s
	// (downstream.ExchangeTimeout), and a peer that stalls must not keep its place for longer.
	tokenAnswerTimeout = 40 * time.Second
	// tokenWriteMargin is kept from the connection's deadline for writing the answer, so an answer
	// that takes its whole time still reaches the peer.
	tokenWriteMargin = 5 * time.Second
	maxTokenRequest  = 4 << 10
	// refusalWait is how long a refused peer is given to send its request, which is read and
	// discarded so its write does not fail with EPIPE (#244). It is short: only maxRefusals strangers are
	// given it at once.
	refusalWait = time.Second
	// maxAnswers is how many of the upstream's own connections are answered at once; the next one waits.
	// One that sends nothing or waits for the IdP so delays no other (#1326).
	maxAnswers = 16
	// maxRefusals is how many refused peers are given refusalWait at once. Any more are refused without
	// it, so strangers take no place of the upstream's own and few descriptors (#1326).
	maxRefusals = 4
	// loggedRefusals is how many refusals with one code are logged in each refusalLogWindow, so a flood of
	// strangers does not flood the log. The next line says how many were not.
	loggedRefusals   = 4
	refusalLogWindow = time.Second
	// acceptLogWindow is how often a failed accept is logged at most, with how many before it were not. In a
	// shortage of descriptors a flood of strangers makes accepts fail and work by turns.
	acceptLogWindow = time.Minute
	// firstAcceptWait and maxAcceptWait are the first and the longest wait after failed accepts in a row,
	// each twice the last, as net/http's Server.Serve has them. The gateway (gateway/backoff.go) and
	// store/postgres (notify.go) wait so too: a min and a select, so not shared.
	firstAcceptWait = 5 * time.Millisecond
	maxAcceptWait   = time.Second
	// maxRefusedRequest bounds what is read from a refused peer before answering, past the socket
	// buffer a large request would otherwise fill.
	maxRefusedRequest = 64 << 10
	// maxAncestry bounds the walk from a peer up to the upstream process.
	maxAncestry = 64
)

// tokenAnswer is the answer line of the token socket: a token with its expiry (RFC 3339, UTC), or an
// error code alone. The server writes it and AskDownstreamToken reads it.
type tokenAnswer struct {
	AccessToken string `json:"access_token,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Socket serves one upstream process's token socket in its session directory.
type Socket struct {
	ln     *net.UnixListener
	Path   string // the socket's path, given to the process in EnvDownstreamTokenSocket
	log    *slog.Logger
	answer func(context.Context) DownstreamToken
	// timeout bounds a connection and margin is kept of it for the answer's write; refusalWait
	// bounds the read of a refused peer's request: tokenAnswerTimeout, tokenWriteMargin and
	// refusalWait, shorter in tests.
	timeout, margin, refusalWait time.Duration
	parentOf                     func(int) (int, error)        // parentOf; tests replace it
	now                          func() time.Time              // the clock of the limits on log lines; tests replace it
	accept                       func() (*net.UnixConn, error) // ln's AcceptUnix; tests replace it
	closed                       chan struct{}                 // closed by Close, which ends a wait of Serve's
	closeOnce                    sync.Once
}

// Listen opens the token socket in dir, readable and writable by our uid only, inside
// a directory that is ours alone. answer is called for several requests at once.
func Listen(dir string, log *slog.Logger, answer func(context.Context) DownstreamToken) (*Socket, error) {
	path := filepath.Join(dir, FileName)
	if len(path) > MaxPath {
		return nil, fmt.Errorf("stdio: token socket path %s is longer than %d bytes; set a shorter temporary directory (TMPDIR)", path, MaxPath)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("stdio: token socket: %w", err)
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("stdio: token socket: %w", err)
	}
	return &Socket{ln: ln, Path: path, log: log, answer: answer, timeout: tokenAnswerTimeout, margin: tokenWriteMargin,
		refusalWait: refusalWait, parentOf: parentOf, now: time.Now, accept: ln.AcceptUnix, closed: make(chan struct{})}, nil
}

// Serve answers requests from root (the upstream process) and its descendants until the socket is
// closed. Each peer is checked in turn, which takes no word from it; its request is then read and answered
// beside the others'. root is the process os/exec started, and only its Wait may reap it: root then
// tells whether it has been reaped, which its PID cannot (#1269).
func (s *Socket) Serve(root *os.Process) {
	answers, refusals := make(chan struct{}, maxAnswers), make(chan struct{}, maxRefusals)
	logged := logging.NewLimiter(loggedRefusals, refusalLogWindow, 2, s.now) // by code: a shortage hides no stranger
	failed := logging.NewLimiter(1, acceptLogWindow, 1, s.now)
	for {
		c, ok := s.next(failed)
		if !ok {
			return // closed when the process has exited
		}
		if peer, ok, err := peerIsDescendant(c, root, s.parentOf); !ok {
			code := TokenRefused
			if outOfDescriptors(err) { // byward's fault, not the peer's, which may be root: it can ask again
				code = downstream.Unavailable
			}
			if ok, suppressed := logged.Allow(code); ok {
				s.logRefusal(code, peer, err, suppressed)
			}
			select {
			case refusals <- struct{}{}:
				go func() { defer func() { <-refusals }(); s.refuse(c, code, s.refusalWait) }()
			default:
				s.refuse(c, code, 0)
			}
			continue
		}
		select {
		case answers <- struct{}{}:
			go func() { defer func() { <-answers }(); s.handle(c) }()
		case <-s.closed:
			_ = c.Close()
			return
		}
	}
}

// next is the next connection, or false once the socket is closed. An accept can fail while the socket is
// open, as when byward is out of file descriptors: next then waits and accepts again, so the process gets
// its tokens once there are some again (#1289). It warns when failed allows it.
func (s *Socket) next(failed *logging.Limiter) (*net.UnixConn, bool) {
	for wait := firstAcceptWait; ; wait = min(2*wait, maxAcceptWait) {
		c, err := s.accept()
		if err == nil {
			return c, true
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, false
		}
		if ok, suppressed := failed.Allow(""); ok {
			s.log.Warn("token socket: accepting a connection failed; trying again until it works", withSuppressed([]any{"error", err}, suppressed)...)
		}
		select {
		case <-s.closed:
			return nil, false
		case <-time.After(wait):
		}
	}
}

// Close stops the socket and removes its file.
func (s *Socket) Close() {
	s.closeOnce.Do(func() { close(s.closed) })
	_ = s.ln.Close()
}

// outOfDescriptors reports whether err, the peer check's, says only that byward or the host had no file
// descriptor left to check with. The check is then not complete, so the peer gets no token either.
func outOfDescriptors(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// logRefusal logs a peer that gets no token, answered with code: why, where err says it, and how many
// with the same code before it were not logged.
func (s *Socket) logRefusal(code string, peer int, err error, suppressed int) {
	msg, reason := "token socket: the peer is not the upstream process or one of its descendants", "token_peer_refused"
	if code != TokenRefused {
		msg, reason = "token socket: too few file descriptors to check the peer; it was told to ask again", "token_peer_unchecked"
	}
	attrs := []any{"reason", reason, "peer_process", peer}
	if err != nil {
		attrs = append(attrs, "error", err)
	}
	s.log.Warn(msg, withSuppressed(attrs, suppressed)...)
}

// withSuppressed is attrs with how many lines before were left out, if any.
func withSuppressed(attrs []any, suppressed int) []any {
	if suppressed > 0 {
		return append(attrs, "suppressed", suppressed)
	}
	return attrs
}

// refuse answers a peer that gets no token with code, and closes c. Its request is read first: a peer whose write found
// the connection already closed would get EPIPE, not the refusal (#244). The read takes at most wait
// and maxRefusedRequest, so a silent or flooding stranger is soon rid of; with no wait nothing is read.
func (s *Socket) refuse(c *net.UnixConn, code string, wait time.Duration) {
	defer func() { _ = c.Close() }()
	if wait > 0 {
		_ = c.SetReadDeadline(time.Now().Add(wait))
		discardLine(c, maxRefusedRequest)
	}
	_ = c.SetWriteDeadline(time.Now().Add(s.margin)) // a new connection's buffer takes the line at once
	reply(c, tokenAnswer{Error: code})
}

// reply writes v as one line.
func reply(c *net.UnixConn, v tokenAnswer) {
	b, _ := json.Marshal(v) //nolint:gosec // G117: the answer carries the token to the peer that passed the ancestry check
	_, _ = c.Write(append(b, '\n'))
}

// handle answers one admitted connection with one JSON line: the token, or an error code. The token is
// never logged.
func (s *Socket) handle(c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(s.timeout)
	_ = c.SetDeadline(deadline)
	fail := func(code string) { reply(c, tokenAnswer{Error: code}) }
	line, err := bufio.NewReaderSize(c, maxTokenRequest).ReadSlice('\n')
	var req map[string]json.RawMessage
	if err != nil || json.Unmarshal(line, &req) != nil || req == nil {
		fail(TokenBadRequest)
		return
	}
	select {
	case <-s.closed: // the upstream process ended after c was admitted, so it is refused as a later one would be
		fail(TokenRefused)
		return
	default:
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline.Add(-s.margin))
	defer cancel()
	t := s.answer(ctx)
	if t.Error != "" || t.AccessToken == "" {
		code := t.Error
		if code == "" {
			code = downstream.Failed
		}
		fail(code)
		return
	}
	reply(c, tokenAnswer{AccessToken: t.AccessToken, ExpiresAt: t.ExpiresAt.UTC().Format(time.RFC3339)})
}

// discardLine reads from r up to the first newline, at most limit bytes, or until a read fails.
func discardLine(r io.Reader, limit int) {
	br := bufio.NewReaderSize(io.LimitReader(r, int64(limit)), maxTokenRequest)
	for {
		if _, err := br.ReadSlice('\n'); !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// errNotDescendant is reported when a peer's ancestry never reaches the upstream process.
var errNotDescendant = errors.New("not a descendant of the upstream process")

// errAncestryChanged is reported when one of the peer's ancestors exited while the ancestry was read.
var errAncestryChanged = errors.New("an ancestor of the peer exited while it was checked")

// peerIsDescendant reports whether the peer of c runs as our uid and is root or a descendant of
// root, following parent. peer is the peer's process ID, or 0 when it cannot be read.
func peerIsDescendant(c *net.UnixConn, root *os.Process, parent func(int) (int, error)) (peer int, ok bool, err error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var cred peerCred
	var credErr error
	if err := rc.Control(func(fd uintptr) { cred, credErr = readPeerCred(int(fd)) }); err != nil {
		return 0, false, err
	}
	if credErr != nil {
		return cred.pid, false, credErr
	}
	defer cred.release()
	if cred.uid != os.Getuid() {
		return cred.pid, false, fmt.Errorf("peer runs as uid %d", cred.uid)
	}
	if err := descends(cred.pid, root.Pid, parent); err != nil {
		return cred.pid, false, err
	}
	// The ancestry was read from the process table after the peer connected. Where the kernel pins
	// the peer (a pidfd), check it is still the same process, so a peer that exited and whose PID
	// was reused inside the upstream's tree is not taken for its successor.
	if err := cred.stillSame(); err != nil {
		return cred.pid, false, err
	}
	// The socket closes only after root is reaped, so a connection can be checked when root's PID is
	// already another process's, which would pass as root (#1269). On Linux the os package knows: it
	// signals through a pidfd or, without one, marks root done before it reaps it (ADR-0029). A root that
	// is not done now has held its PID through every read above. Another error, such as EPERM, does not
	// say that it is done.
	if errors.Is(root.Signal(syscall.Signal(0)), os.ErrProcessDone) { // signal 0 is never delivered
		return cred.pid, false, errors.New("the upstream process exited while the peer was checked")
	}
	return cred.pid, true, nil
}

// descends reports nil when pid is root or one of its descendants, following parent from pid. The links
// it followed are then read again (unchanged).
func descends(pid, root int, parent func(int) (int, error)) error {
	var walked []int // the processes whose parent was read, pid first
	for range maxAncestry {
		if pid == root {
			return unchanged(walked, root, parent)
		}
		if pid <= 1 {
			return errNotDescendant
		}
		next, err := parent(pid)
		if err != nil {
			return err
		}
		walked = append(walked, pid)
		pid = next
	}
	return errNotDescendant
}

// unchanged reads again the parent of each process walked, which must still be the next one, and the
// last one's root. An ancestor that exits during the walk frees its PID for another process, which the
// walk would take for it (#1176). On Linux its child gets a new parent before the PID is free, and that
// one is older than the child, so never the PID's next holder: a link that still holds shows that the
// parent it names had not exited until then. On macOS, for development only, that is not established, so
// there the second read narrows the race and is not shown to close it. The links are read from the root
// down: each then vouches for the process whose own link was read just before it. The peer's own link
// comes last, and its pidfd, where the kernel has one, is checked after it (stillSame).
func unchanged(walked []int, root int, parent func(int) (int, error)) error {
	want := root
	for _, pid := range slices.Backward(walked) {
		got, err := parent(pid)
		if err != nil {
			return err
		}
		if got != want {
			return errAncestryChanged
		}
		want = pid
	}
	return nil
}
