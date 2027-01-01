package store

import (
	"context"
	"strings"
	"time"
)

// The bounds of what the relay holds (ADR-0036 §3 as amended). An answer is a client's request
// body, which the proxy reads up to 8 MiB (server.MaxMCPBody); an outcome is an upstream's answer to
// a call, which the gateway reads up to 16 MiB. A sealed row adds the box's overhead, under the
// slack each bound leaves. An ID names a park, a replica or a
// waiting request: the gateway's are 22 characters.
const (
	MaxRelayAnswer  = 8<<20 + 4096
	MaxRelayOutcome = 16<<20 + 4096
	MaxRelayID      = 128
)

// MaxGivenUp is the most rounds one GivenUp asks about.
const MaxGivenUp = 100

// RelayRound names one round of a parked call: the park's ID and the round's number, from 1.
type RelayRound struct {
	Park  string
	Round int
}

// RelayAnswer is a client's answer to one round of a parked call, given at a replica that does not
// hold the call (ADR-0036 §3 as amended, the store relay).
type RelayAnswer struct {
	RelayRound
	// Owner is the replica holding the call, which takes the answer; Waiter the request that gave it,
	// at the replica the client's answer reached, which takes the outcome. Each put has a Waiter of its
	// own, so a request sent again never ends, or takes the outcome of, the one before it.
	Owner, Waiter string
	// Sealed is the answer, sealed by the gateway: the store never reads it.
	Sealed []byte
	// Expires is when a's rows expire: its round is spent, and its answer and outcome held, until
	// then. The gateway gives its round's expiry and then the park time again, so a call answered
	// late in its round still gets its outcome back.
	Expires time.Time
}

// CheckNew is PutAnswer's ErrInvalid rule: the round, its owner and waiter, an answer within its bound and
// an expiry after now.
func (a RelayAnswer) CheckNew(now time.Time) error {
	if err := a.Check(); err != nil {
		return err
	}
	if !relayID(a.Owner) || !relayID(a.Waiter) || len(a.Sealed) == 0 || len(a.Sealed) > MaxRelayAnswer {
		return ErrInvalid
	}
	return CheckSpend(now, a.Expires)
}

// Check is the ErrInvalid rule of every Relay method that names a round: a park ID and a round from
// 1.
func (r RelayRound) Check() error {
	if !relayID(r.Park) || r.Round < 1 {
		return ErrInvalid
	}
	return nil
}

// relayID: an ID the relay holds and names in a notification: not empty, within MaxRelayID, and
// without a NUL, which PostgreSQL's text refuses.
func relayID(id string) bool {
	return id != "" && len(id) <= MaxRelayID && !strings.ContainsRune(id, 0)
}

// CheckGivenUp is GivenUp's ErrInvalid rule: at most MaxGivenUp rounds, each named as Check wants.
func CheckGivenUp(rounds []RelayRound) error {
	if len(rounds) > MaxGivenUp {
		return ErrInvalid
	}
	for _, r := range rounds {
		if err := r.Check(); err != nil {
			return err
		}
	}
	return nil
}

// CheckOutcome is PutOutcome's ErrInvalid rule: the round, and an outcome within its bound.
func CheckOutcome(r RelayRound, sealed []byte) error {
	if err := r.Check(); err != nil {
		return err
	}
	if len(sealed) == 0 || len(sealed) > MaxRelayOutcome {
		return ErrInvalid
	}
	return nil
}

// Relay carries a parked call's answers between the replicas of a gateway resource, and their
// outcomes back (ADR-0036 §3 as amended, design D). It is no part of Store: only a store several
// replicas share has it, so the PostgreSQL adapter and the in-memory one, which tests share between
// gateways. The SQLite store has one replica, which holds every parked call, so it has none, and
// the server never asks one for it.
//
// Each round is spent once, across the replicas: by the owner's own resume (SpendRound) or by an
// answer given elsewhere (PutAnswer). An answer is then taken once, by its owner, or taken back by
// its waiter when no owner took it; a taken answer gets one outcome, taken once by its waiter, unless
// the waiter gave the round up first (GiveUp). Its owner finds that with GivenUp, or with TakeAnswers when
// it had not taken the answer, as it finds a take-back. Every row stays until its expiry, after which none is returned and
// Collect deletes it. Polling is how a replica finds what is addressed to it; Wakeups only tells it
// sooner. A call under an ended context returns the context's error and changes nothing, as Store's.
type Relay interface {
	// SpendRound spends r until expires, with no answer: the owner resumed the call itself.
	// ErrConsumed when r is spent and not expired at now; ErrInvalid for a bad round or an expiry
	// not after now.
	SpendRound(ctx context.Context, r RelayRound, now, expires time.Time) error
	// PutAnswer spends a's round and holds a for a.Owner, which it wakes. ErrConsumed when the round
	// is spent and not expired at now; ErrInvalid as RelayAnswer.CheckNew.
	PutAnswer(ctx context.Context, a RelayAnswer, now time.Time) error
	// TakeAnswers returns up to limit answers held for owner and not expired at now, oldest first,
	// each to one call only: the answer is no longer held once returned. One given up or taken
	// back before it was taken has no Sealed: its owner only learns that. limit must be above 0.
	TakeAnswers(ctx context.Context, owner string, now time.Time, limit int) ([]RelayAnswer, error)
	// TakeBack withdraws waiter's answer to r when its owner has not taken it, wakes the owner, and reports
	// whether it did; the round stays spent, and its owner finds it with TakeAnswers, with no Sealed. false for
	// an answer its owner took, expired at now, never given, or another waiter's; a second take-back before
	// the owner's take is true again. Unlike GiveUp, it leaves an answer the owner has taken to it.
	TakeBack(ctx context.Context, r RelayRound, waiter string, now time.Time) (bool, error)
	// GiveUp withdraws waiter's answer to r whether or not its owner has taken it, and wakes the owner: nobody
	// waits for its outcome any more. gaveUp is whether it did, and taken whether the owner had taken
	// the answer, so may have used it. The owner finds a taken one with GivenUp, and one it had not
	// taken with TakeAnswers, with no Sealed. gaveUp is false for an answer that has its outcome (which
	// stays, for TakeOutcome), one withdrawn already, expired at now, never given, or another waiter's;
	// but one withdrawn, by a give-up or a take-back, that its owner has yet to take is true again. A
	// give-up and a PutOutcome of one round have one winner.
	GiveUp(ctx context.Context, r RelayRound, waiter string, now time.Time) (gaveUp, taken bool, err error)
	// GivenUp returns those of rounds that are owner's, withdrawn (given up, or taken back) and not expired
	// at now, in any order. One its owner has yet to take is not among them.
	// ErrInvalid as CheckGivenUp.
	GivenUp(ctx context.Context, owner string, rounds []RelayRound, now time.Time) ([]RelayRound, error)
	// PutOutcome holds the outcome of r's answer for its waiter, which it wakes. ErrNotFound unless
	// r's answer was taken, has no outcome yet, was not withdrawn and is not expired at now;
	// ErrInvalid as CheckOutcome.
	PutOutcome(ctx context.Context, r RelayRound, sealed []byte, now time.Time) error
	// TakeOutcome returns the outcome of waiter's answer to r once, and false while it has none, or once
	// it is taken or expired at now.
	TakeOutcome(ctx context.Context, r RelayRound, waiter string, now time.Time) (sealed []byte, ok bool, err error)
	// Wakeups is a channel that receives when an answer is put for id as owner, taken back or given up, or an
	// outcome for it as waiter, and once more whenever the store may have missed telling it (the PostgreSQL
	// store, after its listening connection is lost). Signals coalesce: one is pending at most, so a
	// burst never queues. It is closed when ctx ends, and given closed by a store that was closed.
	// Each call has its own channel.
	Wakeups(ctx context.Context, id string) <-chan struct{}
}
