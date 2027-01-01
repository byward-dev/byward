//go:build linux || darwin

package stdio

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// MaxStderrLine is the longest stderr line logged; the rest of a longer line is dropped
// (ADR-0021 §6).
const MaxStderrLine = 8 << 10

// Stderr rate limit per upstream process: a burst, then a steady rate. Lines over the limit are
// still read (the pipe is always drained) but only counted.
const (
	stderrBurst = 200
	stderrRate  = 20 // lines per second
)

// drainStderr reads r until EOF and logs each line as one record. It never stops reading early,
// so an upstream process cannot block on a full stderr pipe.
func drainStderr(r io.Reader, log *slog.Logger, now func() time.Time) {
	br := bufio.NewReaderSize(r, MaxStderrLine+1)
	lim := limiter{tokens: stderrBurst, last: now()}
	for {
		line, truncated, err := readLine(br)
		if len(line) > 0 {
			if lim.allow(now()) {
				lim.flush(log)
				log.Info("upstream stderr", "line", string(line), "truncated", truncated)
			} else {
				lim.suppressed++
			}
		}
		if err != nil {
			lim.flush(log)
			return
		}
	}
}

// readLine returns the next line without its line ending, cut to MaxStderrLine bytes.
func readLine(br *bufio.Reader) (line []byte, truncated bool, err error) {
	b, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		line, truncated = bytes.Clone(b[:MaxStderrLine]), true
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return line, truncated, err
	}
	return bytes.Clone(bytes.TrimRight(b, "\r\n")), false, err
}

// limiter is a token bucket, for one goroutine at a time.
type limiter struct {
	tokens     float64
	last       time.Time
	suppressed int
}

func (l *limiter) allow(t time.Time) bool {
	l.tokens = min(stderrBurst, l.tokens+t.Sub(l.last).Seconds()*stderrRate)
	l.last = t
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func (l *limiter) flush(log *slog.Logger) { l.flushAs(log, "upstream stderr lines suppressed") }

func (l *limiter) flushAs(log *slog.Logger, line string) {
	if l.suppressed > 0 {
		log.Warn(line, "suppressed", l.suppressed)
		l.suppressed = 0
	}
}

// outputLog logs lines about what one process writes to its stdout, which the process can cause at will:
// they have the rate limit of its stderr, apart from it (#1324). The zero value is ready.
type outputLog struct {
	mu  sync.Mutex
	lim limiter
}

func (o *outputLog) warn(log *slog.Logger, line string, attrs ...any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.lim.allow(time.Now()) { // the zero limiter starts with its whole burst
		o.lim.suppressed++
		return
	}
	o.lim.flushAs(log, "upstream output lines suppressed")
	log.Warn(line, attrs...)
}

func (o *outputLog) flush(log *slog.Logger) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lim.flushAs(log, "upstream output lines suppressed")
}

// maxLoggedMethod is how much of a method an upstream names is logged.
const maxLoggedMethod = 128

// shortMethod cuts method at a character's start, as internal/server's shownTool does a tool's name.
func shortMethod(method string) string {
	if len(method) <= maxLoggedMethod {
		return method
	}
	return strings.ToValidUTF8(method[:maxLoggedMethod], "")
}
