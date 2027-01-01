//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// relayAnswer is an answer to round n of park p, held for r1 and waited for at r2, for ten minutes
// from t0.
func relayAnswer(p string, n int) store.RelayAnswer {
	return store.RelayAnswer{RelayRound: store.RelayRound{Park: p, Round: n}, Owner: "r1", Waiter: "r2",
		Sealed: []byte("sealed"), Expires: t0.Add(10 * time.Minute)}
}

// The relay's table is UNLOGGED, its order sequence too, and no relay write takes a value from
// store_writes: a parked call does not outlive a crash, and the relay never makes a restore look
// like none (ADR-0007 §9).
func theRelayIsUnloggedAndTakesNoStoreWrite(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := srv.conn(t, db)
	for _, rel := range []string{"gateway_relay", "gateway_relay_n"} { // as rate_limits' (ratelimit_integration_test.go; this is the 2nd copy)
		var persistence string
		must(t, c.QueryRow(ctx, "SELECT relpersistence FROM pg_class WHERE relname = $1", rel).Scan(&persistence))
		if persistence != "u" {
			t.Errorf("%s persistence %q; want u (UNLOGGED)", rel, persistence)
		}
	}
	writes := func() int64 { return storeWrites(t, c) }
	start := writes()
	r := store.RelayRound{Park: "p", Round: 1}
	must(t, s.PutAnswer(ctx, relayAnswer("p", 1), t0))
	must(t, s.SpendRound(ctx, store.RelayRound{Park: "q", Round: 1}, t0, t0.Add(time.Minute)))
	if _, err := s.TakeAnswers(ctx, "r1", t0, 10); err != nil {
		t.Fatal(err)
	}
	must(t, s.PutOutcome(ctx, r, []byte("done"), t0))
	if _, _, err := s.TakeOutcome(ctx, r, "r2", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeBack(ctx, r, "r2", t0); err != nil {
		t.Fatal(err)
	}
	if got := writes(); got != start {
		t.Errorf("store_writes = %d after relay writes, want %d (unchanged)", got, start)
	}
}

// A put answer notifies its owner's replica ID and an outcome its waiter's, as the whole payload:
// nothing of the answer, the park or the round. A put the relay refuses, of a spent round, notifies
// nobody.
func aRelayNotificationNamesItsAddresseeAloneAndARefusedPutNone(t *testing.T, srv *server) {
	s, db := srv.open(t)
	l := srv.conn(t, db)
	_, err := l.Exec(ctx, "LISTEN "+relayChannel)
	must(t, err)
	next := func(wait time.Duration) (string, bool) { // 5 s for one that should come, 500 ms for none
		wctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		n, err := l.WaitForNotification(wctx)
		if err != nil {
			return "", false
		}
		return n.Payload, true
	}
	must(t, s.PutAnswer(ctx, relayAnswer("park-id", 1), t0))
	if got, ok := next(5 * time.Second); !ok || got != "r1" {
		t.Fatalf("the answer's notification = %q, %v; want the owner's ID r1 alone", got, ok)
	}
	if err := s.PutAnswer(ctx, relayAnswer("park-id", 1), t0); !errors.Is(err, store.ErrConsumed) {
		t.Fatalf("a second answer: %v, want ErrConsumed", err)
	}
	must(t, s.SpendRound(ctx, store.RelayRound{Park: "own", Round: 1}, t0, t0.Add(time.Minute)))
	if got, ok := next(500 * time.Millisecond); ok {
		t.Fatalf("a refused answer or an owner's spend notified %q, want nothing", got)
	}
	if _, err := s.TakeAnswers(ctx, "r1", t0, 10); err != nil {
		t.Fatal(err)
	}
	must(t, s.PutOutcome(ctx, store.RelayRound{Park: "park-id", Round: 1}, []byte("outcome"), t0))
	if got, ok := next(5 * time.Second); !ok || got != "r2" {
		t.Fatalf("the outcome's notification = %q, %v; want the waiter's ID r2 alone", got, ok)
	}
	if err := s.PutOutcome(ctx, store.RelayRound{Park: "park-id", Round: 1}, []byte("again"), t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second outcome: %v, want ErrNotFound", err)
	}
	if got, ok := next(500 * time.Millisecond); ok {
		t.Fatalf("a refused outcome notified %q, want nothing", got)
	}
}

// Two replicas on one database: the waiter's answer wakes the owner, which takes it; the owner's
// outcome wakes the waiter, which takes it; a second answer to the round at either replica is
// refused.
func anAnswerAndItsOutcomeCrossTwoReplicas(t *testing.T, srv *server) {
	owner, db := srv.open(t)
	waiter := srv.openOn(t, db)
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ownerWake, waiterWake := owner.Wakeups(wctx, "r1"), waiter.Wakeups(wctx, "r2")
	storetest.Listening(t, owner)
	storetest.Listening(t, waiter)
	storetest.Drain(ownerWake)
	storetest.Drain(waiterWake)
	must(t, waiter.PutAnswer(ctx, relayAnswer("p", 1), t0))
	if !storetest.Signalled(ownerWake, 5*time.Second) {
		t.Fatal("the owner was not woken by the answer put at the other replica")
	}
	got, err := owner.TakeAnswers(ctx, "r1", t0, 10)
	if err != nil || len(got) != 1 || string(got[0].Sealed) != "sealed" || got[0].Waiter != "r2" {
		t.Fatalf("the owner took %+v, %v; want the answer", got, err)
	}
	for _, s := range []*Store{owner, waiter} {
		if err := s.PutAnswer(ctx, relayAnswer("p", 1), t0); !errors.Is(err, store.ErrConsumed) {
			t.Errorf("a second answer: %v, want ErrConsumed", err)
		}
	}
	must(t, owner.PutOutcome(ctx, got[0].RelayRound, []byte("result"), t0))
	if !storetest.Signalled(waiterWake, 5*time.Second) {
		t.Fatal("the waiter was not woken by the outcome put at the owner")
	}
	if out, ok, err := waiter.TakeOutcome(ctx, got[0].RelayRound, "r2", t0); err != nil || !ok || string(out) != "result" {
		t.Fatalf("the waiter's outcome = %q, %v, %v; want result", out, ok, err)
	}
}

// When the listening connection is lost (its backend terminated, as by a failover or a pooler), an
// answer put meanwhile is still there for the owner's poll, and once the store listens again it
// wakes every channel, so the owner learns of it without its notification.
func aLostListenerMissesNoAnswerAndWakesEveryoneOnceItListensAgain(t *testing.T, srv *server) {
	s, db := srv.open(t)
	other := srv.openOn(t, db)
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wake := s.Wakeups(wctx, "r1")
	storetest.Listening(t, s)
	storetest.Drain(wake)
	pid := s.listen.pid.Load()
	if pid == 0 {
		t.Fatal("the store does not listen after Wakeups")
	}
	c := srv.conn(t, db)
	var killed bool
	must(t, c.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pid).Scan(&killed))
	if !killed {
		t.Fatalf("backend %d was not terminated", pid)
	}
	poll.Until(t, "the store to see its connection lost", 5*time.Second, 10*time.Millisecond, func() bool { return s.listen.pid.Load() != pid })
	must(t, other.PutAnswer(ctx, relayAnswer("p", 1), t0)) // likely while nothing listens
	if got, err := s.TakeAnswers(ctx, "r1", t0, 10); err != nil || len(got) != 1 {
		t.Fatalf("the owner's poll took %+v, %v; want the answer put while it did not listen", got, err)
	}
	if !storetest.Signalled(wake, listenRetryFirst+5*time.Second) {
		t.Fatal("no signal once the store listens again")
	}
	if p := s.listen.pid.Load(); p == 0 || p == pid {
		t.Fatalf("listening backend %d after the reconnect, want a new one", p)
	}
	storetest.Drain(wake)
	must(t, other.PutAnswer(ctx, relayAnswer("p", 2), t0))
	if !storetest.Signalled(wake, 5*time.Second) {
		t.Fatal("an answer after the reconnect did not wake the owner")
	}
}

// The relay's own bounds hold in the database too: a row written past the store's checks, with an
// answer or an outcome above its bound, or an unknown state, is refused.
func theRelaysBoundsHoldInTheDatabase(t *testing.T, srv *server) {
	_, db := srv.open(t)
	c := srv.conn(t, db)
	for _, tc := range []struct {
		name  string
		query string
		arg   any
	}{
		{"an answer above its bound", "INSERT INTO gateway_relay VALUES ('p', 1, 1, 'r1', 'r2', 'answered', $1, NULL, now())", make([]byte, store.MaxRelayAnswer+1)},
		{"an outcome above its bound", "INSERT INTO gateway_relay VALUES ('p', 2, 2, 'r1', 'r2', 'outcome', NULL, $1, now())", make([]byte, store.MaxRelayOutcome+1)},
		{"an unknown state", "INSERT INTO gateway_relay VALUES ('p', 3, 3, 'r1', 'r2', $1, NULL, NULL, now())", "lost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Exec(ctx, tc.query, tc.arg)
			if err == nil || !strings.Contains(err.Error(), "check constraint") {
				t.Fatalf("err = %v, want a check constraint violation", err)
			}
		})
	}
	for _, tc := range []struct {
		query string
		arg   any
	}{
		{"INSERT INTO gateway_relay VALUES ('ok', 1, 1, 'r1', 'r2', 'answered', $1, NULL, now())", make([]byte, store.MaxRelayAnswer)},
		{"INSERT INTO gateway_relay VALUES ('ok', 2, 2, 'r1', 'r2', 'outcome', NULL, $1, now())", make([]byte, store.MaxRelayOutcome)},
	} {
		if _, err := c.Exec(ctx, tc.query, tc.arg); err != nil {
			t.Errorf("a row at its bound: %v", err)
		}
	}
}

// #1121: behind PgBouncer in transaction mode, the store relay's LISTEN connection receives no
// notification, and the store says so once, at WARN, naming neither the DSN nor its password. A
// direct connection and a session-mode pooler receive the store's own, and it says nothing.
func onlyBehindATransactionPoolerAReplicaWarnsThatNoNotificationArrives(t *testing.T, srv *server) {
	const wait = 300 * time.Millisecond
	db := srv.newDatabase(t)
	srv.openOn(t, db) // migrates directly: a migration's advisory lock is a session's
	for _, c := range []struct {
		name, mode string // mode: the pooler's, or none for a direct connection
		warns      int
	}{
		{"direct", "", 0},
		{"session-mode pooler", "session", 0},
		{"transaction-mode pooler", "transaction", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := srv.dsn(db)
			if c.mode != "" {
				dsn = srv.StartPooler(t, c.mode).DSN(db)
			}
			var logs logsink.Buffer
			s, err := Open(bounded(t), Options{DSN: dsn, AllowPlaintext: c.mode != "", MustExist: true, Log: logging.New(&logs, "json")})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			s.listen.wait = wait
			wctx, cancel := context.WithCancel(ctx)
			defer cancel()
			s.Wakeups(wctx, "r1")
			poll.Until(t, "the store to listen", 5*time.Second, 10*time.Millisecond, func() bool { return s.listen.pid.Load() != 0 })
			if c.warns > 0 {
				poll.Until(t, "the warning", 10*time.Second, 10*time.Millisecond, func() bool { return strings.Contains(logs.String(), noNotifications) })
			}
			time.Sleep(3 * wait) // for a warning that should not come, or a second one
			got := logs.String()
			if n := strings.Count(got, noNotifications); n != c.warns {
				t.Fatalf("%d warnings that no notification arrives, want %d; log:\n%s", n, c.warns, got)
			}
			if c.warns > 0 && (!strings.Contains(got, `"level":"WARN"`) || !strings.Contains(got, "see docs/how-to/postgres.md")) {
				t.Errorf("the warning is not at WARN or names no how-to: %s", got)
			}
			if strings.Contains(got, srv.Password) || strings.Contains(got, dsn) {
				t.Errorf("the log shows the DSN or its password: %s", got)
			}
		})
	}
}

// Close stops listening and waits for it: once Close returns, the listening connection is closed, so
// its backend soon exits (on the server's schedule), and Wakeups gives a closed channel.
func closeEndsTheListeningConnection(t *testing.T, srv *server) {
	s, db := srv.open(t)
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	open := s.Wakeups(wctx, "r1")
	poll.Until(t, "the store to listen", 5*time.Second, 10*time.Millisecond, func() bool { return s.listen.pid.Load() != 0 })
	pid := s.listen.pid.Load()
	must(t, s.Close())
	c := srv.conn(t, db)
	poll.Until(t, "the listening backend to exit after Close", 5*time.Second, 10*time.Millisecond, func() bool {
		var alive bool
		must(t, c.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)", pid).Scan(&alive))
		return !alive
	})
	if _, ok := <-s.Wakeups(ctx, "r1"); ok {
		t.Error("Wakeups after Close gave an open channel")
	}
	cancel()
	for range open { // the channel given before Close closes with its context
	}
}
