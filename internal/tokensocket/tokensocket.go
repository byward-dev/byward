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
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/downstream"
)

// EnvDownstreamTokenSocket names the Unix socket an upstream process asks for its user's downstream
// API token on, when On-Behalf-Of is on (ADR-0017, amended for stdio).
const EnvDownstreamTokenSocket = "BYWARD_DOWNSTREAM_TOKEN_SOCKET"

// Errors a token socket answers with, besides the ones the answer func given to Listen returns.
const (
	// TokenRefused: the peer is neither the upstream process nor one of its descendants.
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
	// (downstream.ExchangeTimeout), and a peer that stalls must not block the next one for longer.
	tokenAnswerTimeout = 40 * time.Second
	// tokenWriteMargin is kept from the connection's deadline for writing the answer, so an answer
	// that takes its whole time still reaches the peer.
	tokenWriteMargin = 5 * time.Second
	maxTokenRequest  = 4 << 10
	// refusalWait is how long a refused peer is given to send its request, which is read and
	// discarded so its write does not fail with EPIPE (#244). It is short: the socket serves one
	// connection at a time, and a stranger must not hold it for a legitimate process's bound.
	refusalWait = time.Second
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
	parentOf                     func(int) (int, error) // parentOf; tests replace it
}

// Listen opens the token socket in dir, readable and writable by our uid only, inside
// a directory that is ours alone.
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
		refusalWait: refusalWait, parentOf: parentOf}, nil
}

// Serve answers requests from root (the upstream process) and its descendants until the socket is
// closed, one at a time. root is the process os/exec started, and only its Wait may reap it: root then
// tells whether it has been reaped, which its PID cannot (#1269).
func (s *Socket) Serve(root *os.Process) {
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			return // closed when the process has exited
		}
		s.handle(c, root)
	}
}

// Close stops the socket and removes its file.
func (s *Socket) Close() { _ = s.ln.Close() }

// handle answers one connection with one JSON line: the token, or an error code. The token is
// never logged.
func (s *Socket) handle(c *net.UnixConn, root *os.Process) {
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(s.timeout)
	_ = c.SetDeadline(deadline)
	reply := func(v tokenAnswer) {
		b, _ := json.Marshal(v) //nolint:gosec // G117: the answer carries the token to the peer that passed the ancestry check
		_, _ = c.Write(append(b, '\n'))
	}
	refuse := func(code string) { reply(tokenAnswer{Error: code}) }
	peer, ok, err := peerIsDescendant(c, root, s.parentOf)
	if !ok {
		attrs := []any{"reason", "token_peer_refused", "peer_process", peer}
		if err != nil {
			attrs = append(attrs, "error", err)
		}
		s.log.Warn("token socket: the peer is not the upstream process or one of its descendants", attrs...)
		// Read its request before answering: a peer whose write found the connection already closed
		// would get EPIPE, not the refusal (#244). The read takes at most refusalWait and
		// maxRefusedRequest, so a silent or flooding stranger holds the socket only briefly.
		_ = c.SetReadDeadline(time.Now().Add(s.refusalWait))
		discardLine(c, maxRefusedRequest)
		refuse(TokenRefused)
		return
	}
	line, err := bufio.NewReaderSize(c, maxTokenRequest).ReadSlice('\n')
	var req map[string]json.RawMessage
	if err != nil || json.Unmarshal(line, &req) != nil || req == nil {
		refuse(TokenBadRequest)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline.Add(-s.margin))
	defer cancel()
	t := s.answer(ctx)
	if t.Error != "" || t.AccessToken == "" {
		code := t.Error
		if code == "" {
			code = downstream.Failed
		}
		refuse(code)
		return
	}
	reply(tokenAnswer{AccessToken: t.AccessToken, ExpiresAt: t.ExpiresAt.UTC().Format(time.RFC3339)})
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
		return 0, false, credErr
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
	if !cred.stillSame() {
		return cred.pid, false, errors.New("the peer exited while it was checked")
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
