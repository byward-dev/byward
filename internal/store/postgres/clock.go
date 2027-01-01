package postgres

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// The clock check (ADR-0007, amended for #1317). The queries of Open and of each look for a restore also
// read the database's clock, so every replica, and every operator command, learns how far its own is from
// the one clock they share, at no extra round trip. It only warns: either clock may be the wrong one.

// clockRecovered is the difference at which a warned one counts as gone. It is below store.ClockLimit, so
// that one around the limit does not warn again and again.
const clockRecovered = 10 * time.Second

// clockWarnEvery is how often the warning is repeated while the difference lasts.
const clockWarnEvery = time.Hour

// clockDifference is how far the database's clock is ahead of this host's, negative when it is behind, given
// this host's time before and after the query that read db. The database read its clock somewhere in
// between, so only what lies outside counts: a slow answer is no difference.
func clockDifference(before, db, after time.Time) time.Duration {
	switch {
	case db.After(after):
		return db.Sub(after)
	case db.Before(before):
		return db.Sub(before)
	}
	return 0
}

// clockReport is what to log after a measurement.
type clockReport int

const (
	clockQuiet clockReport = iota
	clockDiffers
	clockAgrees // again, after a warning
)

// clockWatch remembers the last warning about the clock; its zero value has given none.
type clockWatch struct {
	mu     sync.Mutex
	warned time.Time // zero while the clocks agree
}

// judge decides what to log for difference d measured at now.
func (w *clockWatch) judge(d time.Duration, now time.Time) clockReport {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch d = d.Abs(); {
	case d > store.ClockLimit && (w.warned.IsZero() || now.Sub(w.warned) >= clockWarnEvery):
		w.warned = now
		return clockDiffers
	case d <= clockRecovered && !w.warned.IsZero():
		w.warned = time.Time{}
		return clockAgrees
	}
	return clockQuiet
}

// observe judges db, the database's clock as a query sent at before read it, and logs the outcome.
func (w *clockWatch) observe(ctx context.Context, log *slog.Logger, before, db time.Time) {
	after := time.Now()
	d := clockDifference(before, db, after)
	switch w.judge(d, after) {
	case clockDiffers:
		side := "behind"
		if d < 0 {
			side = "ahead of"
		}
		log.WarnContext(ctx, "this host's clock is "+d.Abs().Round(time.Second).String()+" "+side+" the database's, and either may be the wrong one. Tokens can be refused early or accepted too long, and a revocation can miss sign-ins. Synchronize the clocks of every byward host and of the database (NTP)",
			"reason", "store_clock_difference")
	case clockAgrees:
		log.InfoContext(ctx, "this host's clock and the database's agree again", "reason", "store_clock_agrees")
	}
}
