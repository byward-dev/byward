package memory

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

var _ store.Relay = (*Store)(nil)

// relayState is where a relayed round is: spent by its owner, answered, taken by the owner, taken
// back or given up by the waiter, given its outcome, or its outcome taken.
type relayState int

const (
	relaySpent relayState = iota
	relayAnswered
	relayTaken
	relayWithdrawn
	relayOutcome
	relayDone
)

// relayRow is one round the relay holds.
type relayRow struct {
	a       store.RelayAnswer // Sealed is the answer while answered, nil once given up or taken back
	n       int64             // the order answers were put in
	state   relayState
	outcome []byte // while relayOutcome
}

// live: the row has not expired at now.
func (r *relayRow) live(now time.Time) bool { return now.Before(r.a.Expires) }

// SpendRound implements store.Relay.
func (s *Store) SpendRound(ctx context.Context, r store.RelayRound, now, expires time.Time) error {
	if err := ctx.Err(); err != nil { // as a SQL store, which takes no connection for an ended context
		return err
	}
	a := store.RelayAnswer{RelayRound: r, Expires: expires}
	if err := r.Check(); err != nil {
		return err
	}
	if err := store.CheckSpend(now, expires); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spendLocked(&relayRow{a: a, state: relaySpent}, now)
}

// PutAnswer implements store.Relay.
func (s *Store) PutAnswer(ctx context.Context, a store.RelayAnswer, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.CheckNew(now); err != nil {
		return err
	}
	a.Sealed = slices.Clone(a.Sealed)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.spendLocked(&relayRow{a: a, state: relayAnswered}, now); err != nil {
		return err
	}
	s.wakeLocked(a.Owner)
	return nil
}

// spendLocked holds row under its round, unless a live row holds the round already.
func (s *Store) spendLocked(row *relayRow, now time.Time) error {
	if old, ok := s.relay[row.a.RelayRound]; ok && old.live(now) {
		return store.ErrConsumed
	}
	s.relayed++
	row.n = s.relayed
	s.relay[row.a.RelayRound] = row
	return nil
}

// TakeAnswers implements store.Relay.
func (s *Store) TakeAnswers(ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, store.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var held []*relayRow
	for _, row := range s.relay {
		if row.state == relayAnswered && row.a.Owner == owner && row.live(now) {
			held = append(held, row)
		}
	}
	sort.Slice(held, func(i, j int) bool { return held[i].n < held[j].n })
	var out []store.RelayAnswer
	for _, row := range held[:min(limit, len(held))] {
		out = append(out, row.a) // the row gives its answer up, so the caller's copy is the only one
		row.state = relayTaken
		if row.a.Sealed == nil {
			row.state = relayWithdrawn
		}
		row.a.Sealed = nil
	}
	return out, nil
}

// TakeBack implements store.Relay.
func (s *Store) TakeBack(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := r.Check(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.relay[r]
	if !ok || row.a.Waiter != waiter || row.state != relayAnswered || !row.live(now) {
		return false, nil
	}
	row.a.Sealed = nil // the round stays held, empty, for its owner's take
	s.wakeLocked(row.a.Owner)
	return true, nil
}

// GiveUp implements store.Relay.
func (s *Store) GiveUp(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (gaveUp, taken bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	if err := r.Check(); err != nil {
		return false, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.relay[r]
	if !ok || row.a.Waiter != waiter || row.state != relayAnswered && row.state != relayTaken || !row.live(now) {
		return false, false, nil
	}
	taken = row.state == relayTaken
	row.a.Sealed = nil // one not taken stays held, empty, for its owner's take
	if taken {
		row.state = relayWithdrawn
	}
	s.wakeLocked(row.a.Owner)
	return true, taken, nil
}

// GivenUp implements store.Relay.
func (s *Store) GivenUp(ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := store.CheckGivenUp(rounds); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.RelayRound
	for _, r := range rounds {
		if row, ok := s.relay[r]; ok && row.state == relayWithdrawn && row.a.Owner == owner && row.live(now) {
			out = append(out, r)
		}
	}
	return out, nil
}

// PutOutcome implements store.Relay.
func (s *Store) PutOutcome(ctx context.Context, r store.RelayRound, sealed []byte, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.CheckOutcome(r, sealed); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.relay[r]
	if !ok || row.state != relayTaken || !row.live(now) {
		return store.ErrNotFound
	}
	row.outcome, row.state = slices.Clone(sealed), relayOutcome
	s.wakeLocked(row.a.Waiter)
	return nil
}

// TakeOutcome implements store.Relay.
func (s *Store) TakeOutcome(ctx context.Context, r store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := r.Check(); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.relay[r]
	if !ok || row.a.Waiter != waiter || row.state != relayOutcome || !row.live(now) {
		return nil, false, nil
	}
	out := row.outcome
	row.outcome, row.state = nil, relayDone
	return out, true, nil
}

// Wakeups implements store.Relay: put answers and outcomes, take-backs and give-ups signal at once, in process.
func (s *Store) Wakeups(ctx context.Context, id string) <-chan struct{} {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		close(ch)
		return ch
	}
	if s.wakers[id] == nil {
		s.wakers[id] = map[chan struct{}]struct{}{}
	}
	s.wakers[id][ch] = struct{}{}
	context.AfterFunc(ctx, func() { // under s.mu, so no signal is sent on it once closed
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.wakers[id], ch)
		if len(s.wakers[id]) == 0 {
			delete(s.wakers, id)
		}
		close(ch)
	})
	return ch
}

// wakeLocked signals the channels of id, a replica or a waiting request, each at most once pending.
func (s *Store) wakeLocked(id string) {
	for ch := range s.wakers[id] {
		select {
		case ch <- struct{}{}:
		default: // one is pending already
		}
	}
}

// collectRelayLocked deletes the rows expired at now.
func (s *Store) collectRelayLocked(now time.Time) {
	for r, row := range s.relay {
		if !row.live(now) {
			delete(s.relay, r)
		}
	}
}
