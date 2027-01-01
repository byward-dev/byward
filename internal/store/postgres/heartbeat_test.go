package postgres

import (
	"testing"
	"time"
)

// What a replica concludes from the heartbeat it finds, given the ones it sent and whether it learned
// that each was stored: a newer one than the last it knows of is its own, from a commit whose
// outcome it never learned, whatever the error said (a pooler answers for a server that died).
func TestAHeartbeatTellsARestoreFromALostCommitAndAFailover(t *testing.T) {
	start := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	const known, failed = true, false
	for name, tc := range map[string]struct {
		sent  []bool        // the values sent, 5 s apart: whether this replica knows each was stored
		found int           // the value the store then holds, counted from 1; 0 for no row
		after time.Duration // the look's time after the last value
		want  verdict
	}{
		"the first look":                   {nil, 0, 0, intact},
		"the last value":                   {[]bool{known, known}, 2, 0, intact},
		"the one before it":                {[]bool{known, known}, 1, 0, oneLost},
		"two back":                         {[]bool{known, known, known}, 1, 0, older},
		"no row after one value":           {[]bool{known}, 0, 0, oneLost},
		"no row after two":                 {[]bool{known, known}, 0, 0, older},
		"a failed commit that was stored":  {[]bool{known, failed}, 2, 0, intact},
		"a failed commit that was not":     {[]bool{known, failed}, 1, 0, intact},
		"the older of two failed commits":  {[]bool{known, failed, failed}, 2, 0, intact},
		"one back from the last known":     {[]bool{known, known, failed, failed}, 1, 0, oneLost},
		"no row, suspended for days":       {[]bool{known, known}, 0, heartbeatRetention, collected},
		"no row, suspended for 3.5 days":   {[]bool{known, known}, 0, heartbeatRetention / 2, collected},
		"no row, looked lately":            {[]bool{known, known}, 0, heartbeatRetention/2 - time.Minute, older},
		"an old value, suspended for days": {[]bool{known, known, known}, 1, heartbeatRetention, older},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHeartbeat()
			values, now := []int64{0}, start
			for _, known := range tc.sent {
				now = now.Add(5 * time.Second)
				v := h.next(now)
				if known {
					h.stored(v)
				}
				values = append(values, v)
			}
			if got := h.judge(values[tc.found], now.Add(tc.after)); got != tc.want {
				t.Fatalf("verdict %d, want %d", got, tc.want)
			}
			// Whatever was accepted is what the store holds from now on.
			if tc.want == oneLost || tc.want == intact {
				if got := h.judge(values[tc.found], now); got != intact {
					t.Errorf("the same value again: verdict %d, want intact", got)
				}
			}
		})
	}
}

// A heartbeat's values only grow, also when the clock goes back, a value's outcome was never learned
// or a new epoch began: a copy's value is always below the replica's next one.
func TestAHeartbeatsValuesOnlyGrow(t *testing.T) {
	h, now := newHeartbeat(), time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	first := h.next(now)
	h.stored(first)
	second := h.next(now.Add(-time.Hour))
	h.forget()
	third := h.next(now.Add(-time.Hour))
	if first >= second || second >= third {
		t.Fatalf("values %d, %d, %d; want each above the one before", first, second, third)
	}
}

// A value whose outcome was not learned at first counts, once a look has found it, as what the store
// held before the next: losing that next one is one heartbeat lost, not a restore.
func TestAHeartbeatFoundLaterIsTheOneBeforeTheNext(t *testing.T) {
	h, now := newHeartbeat(), time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	h.stored(h.next(now))
	unlearned := h.next(now)
	if got := h.judge(unlearned, now); got != intact {
		t.Fatalf("the value found: verdict %d, want intact", got)
	}
	h.stored(h.next(now))
	if got := h.judge(unlearned, now); got != oneLost {
		t.Fatalf("the next one lost: verdict %d, want oneLost", got)
	}
}

// After a new epoch the replica expects no row. Until its next heartbeat is stored, a row from before the
// epoch is a second restore's, and one sent since is its own.
func TestAHeartbeatFromBeforeANewEpochIsASecondRestore(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		found int // the value the store then holds, counted from 1; 0 for no row
		want  verdict
	}{
		"an older one":                    {1, older},
		"the last one":                    {2, older},
		"one whose outcome was not known": {3, older},
		"no row":                          {0, intact},
		"the one sent since":              {4, intact},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHeartbeat()
			values := []int64{0}
			for _, known := range []bool{true, true, false} {
				v := h.next(now)
				if known {
					h.stored(v)
				}
				values = append(values, v)
			}
			h.forget()
			values = append(values, h.next(now)) // its outcome is not known either
			if got := h.judge(values[tc.found], now); got != tc.want {
				t.Errorf("verdict %d, want %d", got, tc.want)
			}
		})
	}
}
