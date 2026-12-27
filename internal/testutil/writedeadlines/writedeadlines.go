// Package writedeadlines records the write deadlines a handler sets on its answer, as the server's
// writers take them through http.ResponseController (#1171).
package writedeadlines

import (
	"net/http"
	"time"
)

// Recorder is an http.ResponseWriter that keeps every write deadline set on it, in order, and
// passes the rest of the answer to the writer it wraps, which Unwrap gives to http.ResponseController
// for a flush. mcpstream_test.go's failingWriter and the stdio bridge's brokenWriter record
// deadlines too, as writers that also fail.
type Recorder struct {
	http.ResponseWriter
	Set []time.Time
}

// SetWriteDeadline records at, the zero time for a deadline lifted.
func (d *Recorder) SetWriteDeadline(at time.Time) error {
	d.Set = append(d.Set, at)
	return nil
}

// Unwrap is the wrapped writer.
func (d *Recorder) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// Lifted reports whether a deadline set was the zero time: lifted.
func (d *Recorder) Lifted() bool {
	for _, at := range d.Set {
		if at.IsZero() {
			return true
		}
	}
	return false
}
