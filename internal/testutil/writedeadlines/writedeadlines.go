// Package writedeadlines records the write deadlines a handler sets on its answer, as the server's
// writers take them through http.ResponseController (#1171).
package writedeadlines

import (
	"net/http"
	"time"
)

// Recorder is an http.ResponseWriter that keeps every write deadline set on it, in order, and
// passes the rest of the answer to the writer it wraps, which Unwrap gives to http.ResponseController
// for a flush. mcpstream_test.go's failingWriter records write deadlines too, as a writer that also
// fails.
type Recorder struct {
	http.ResponseWriter
	Set []time.Time
	// Unbounded is set once a part of the answer was written or flushed while the deadline was lifted,
	// so nothing ends the write when the client stops reading.
	Unbounded bool
}

// Write writes b, noting whether a deadline bounds it.
func (d *Recorder) Write(b []byte) (int, error) {
	d.checkBound()
	return d.ResponseWriter.Write(b)
}

// FlushError flushes the answer, noting whether a deadline bounds it.
func (d *Recorder) FlushError() error {
	d.checkBound()
	return http.NewResponseController(d.ResponseWriter).Flush()
}

func (d *Recorder) checkBound() {
	if n := len(d.Set); n > 0 && IsLift(d.Set[n-1]) {
		d.Unbounded = true
	}
}

// SetWriteDeadline records at.
func (d *Recorder) SetWriteDeadline(at time.Time) error {
	d.Set = append(d.Set, at)
	return nil
}

// Unwrap is the wrapped writer.
func (d *Recorder) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// IsLift reports whether at, a write deadline, lifts it: one no answer lasts until. None is not a
// lift: a stream its client cancelled would be reset later (mcpstream.LiftWriteDeadline).
func IsLift(at time.Time) bool { return time.Until(at) > 24*time.Hour }

// Lifted reports whether a deadline set lifted it.
func (d *Recorder) Lifted() bool {
	for _, at := range d.Set {
		if IsLift(at) {
			return true
		}
	}
	return false
}
