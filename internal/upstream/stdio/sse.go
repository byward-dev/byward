//go:build linux || darwin

package stdio

import "github.com/byward-dev/byward/internal/mcpstream"

// quiet signals once a stream has written nothing for mcpstream.KeepAliveInterval. A nil *quiet never
// signals, for a stream that needs no keep-alive.
type quiet struct {
	t Timer
	c chan struct{}
}

func newQuiet(c Clock) *quiet {
	q := &quiet{c: make(chan struct{}, 1)}
	q.t = c.AfterFunc(mcpstream.KeepAliveInterval, func() {
		select {
		case q.c <- struct{}{}:
		default:
		}
	})
	return q
}

// elapsed is ready once the stream has been quiet for mcpstream.KeepAliveInterval.
func (q *quiet) elapsed() <-chan struct{} {
	if q == nil {
		return nil
	}
	return q.c
}

// writing restarts the quiet period; call it before each write, so whoever reads the write sees
// the period already restarted. A signal already due is dropped. A write that blocks longer than
// the period, or a signal racing the restart on a real clock, costs one early comment line, which
// clients ignore; restarting again after the write would race the reader instead.
func (q *quiet) writing() {
	if q == nil {
		return
	}
	q.t.Reset(mcpstream.KeepAliveInterval)
	select {
	case <-q.c:
	default:
	}
}

func (q *quiet) stop() {
	if q != nil {
		q.t.Stop()
	}
}
