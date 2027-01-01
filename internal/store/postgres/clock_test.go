package postgres

import (
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

var clockT0 = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

// Only what lies outside the query's own duration is a difference.
func TestASlowAnswerIsNoClockDifference(t *testing.T) {
	before, after := clockT0, clockT0.Add(4*time.Second)
	for name, tc := range map[string]struct {
		db   time.Time
		want time.Duration
	}{
		"as the query was sent":     {before, 0},
		"while it ran":              {before.Add(2 * time.Second), 0},
		"as the answer came":        {after, 0},
		"the database a minute on":  {after.Add(time.Minute), time.Minute},
		"the database a minute off": {before.Add(-time.Minute), -time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			if got := clockDifference(before, tc.db, after); got != tc.want {
				t.Errorf("difference %v, want %v", got, tc.want)
			}
		})
	}
}

// The warning comes above the limit, in either direction, again after an hour while the difference lasts,
// and once more after the clocks agreed; a difference that hovers around the limit warns once.
func TestAClockDifferenceWarnsOnceAnHourUntilItIsGone(t *testing.T) {
	const limit = store.ClockLimit
	type look struct {
		at   time.Duration // since the first look
		d    time.Duration
		want clockReport
	}
	for name, looks := range map[string][]look{
		"at the limit":      {{0, limit, clockQuiet}, {0, -limit, clockQuiet}},
		"above it, ahead":   {{0, limit + time.Microsecond, clockDiffers}},
		"above it, behind":  {{0, -limit - time.Microsecond, clockDiffers}},
		"agreeing at first": {{0, 0, clockQuiet}},
		"lasting": {{0, time.Minute, clockDiffers}, {5 * time.Second, time.Minute, clockQuiet}, {time.Hour - time.Second, time.Minute, clockQuiet},
			{time.Hour, time.Minute, clockDiffers}, {time.Hour + 5*time.Second, time.Minute, clockQuiet}, {2 * time.Hour, time.Minute, clockDiffers}},
		"around the limit": {{0, limit + 1, clockDiffers}, {5 * time.Second, limit - 1, clockQuiet}, {10 * time.Second, limit + 1, clockQuiet},
			{15 * time.Second, clockRecovered + 1, clockQuiet}, {20 * time.Second, -clockRecovered, clockAgrees}, {25 * time.Second, 0, clockQuiet},
			{30 * time.Second, -limit - 1, clockDiffers}},
	} {
		t.Run(name, func(t *testing.T) {
			var w clockWatch
			for i, l := range looks {
				if got := w.judge(l.d, clockT0.Add(l.at)); got != l.want {
					t.Fatalf("look %d, %v apart: report %d, want %d", i+1, l.d, got, l.want)
				}
			}
		})
	}
}
