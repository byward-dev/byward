//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// dbClock gives database db a clock_timestamp of its own, which the stores opened with ownClock read in place
// of the server's: public comes before pg_catalog in their search_path
// (postgresql.org/docs/current/runtime-config-client.html). set changes what it returns, an SQL expression.
func dbClock(t *testing.T, srv *server, db string) (set func(sql string)) {
	t.Helper()
	c := srv.conn(t, db)
	set = func(sql string) {
		t.Helper()
		_, err := c.Exec(ctx, "CREATE OR REPLACE FUNCTION public.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS $$ SELECT "+sql+" $$")
		must(t, err)
	}
	set("pg_catalog.clock_timestamp()")
	return set
}

// ownClock is the DSN parameter with which a store reads dbClock's clock.
const ownClock = "search_path=public,pg_catalog"

// clockAhead is the server's clock moved ahead by d, for dbClock.
func clockAhead(d time.Duration) string {
	return fmt.Sprintf("pg_catalog.clock_timestamp() + interval '%d seconds'", int64(d/time.Second))
}

// openOnCallersTime opens a store on a new database whose clock decides nothing, so that only the times a
// test passes do: greatest and least ignore a NULL (postgresql.org/docs/current/functions-conditional.html).
// It is for tests with fixed times; a look for a restore fails on it.
func openOnCallersTime(t *testing.T, srv *server) (*Store, string) {
	t.Helper()
	db := srv.newDatabase(t)
	set := dbClock(t, srv, db)
	s := srv.openOn(t, db, ownClock)
	set("NULL::timestamptz")
	return s, db
}

// A difference above the limit warns when a store opens, as an operator command does, and while it runs,
// naming the side this host is on; once the clocks agree the log says so. It is no error.
func aClockThatDiffersFromTheDatabasesWarns(t *testing.T, srv *server) {
	const reason = `"reason":"store_clock_difference"`
	for _, tc := range []struct {
		name  string
		ahead time.Duration // the database's clock
		warns string        // a pattern, its seconds left open for two clocks that drift; "" for none
	}{
		{"within the limit", 5 * time.Second, ""},
		{"this host two hours behind", 2 * time.Hour, `(2h0m|1h59m)\d+s behind the database's`},
		{"this host two hours ahead", -2 * time.Hour, `(2h0m|1h59m)\d+s ahead of the database's`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := srv.newDatabase(t)
			setDB := dbClock(t, srv, db)
			// From this host's clock: a container's can have drifted from it, as Docker Desktop's does over a sleep.
			var container time.Time
			must(t, srv.conn(t, db).QueryRow(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&container))
			drift := time.Until(container)
			set := func(ahead time.Duration) { setDB(clockAhead(ahead - drift)) }
			set(0)
			check := func(out, when string) {
				t.Helper()
				if n := strings.Count(out, reason); tc.warns == "" && n != 0 || tc.warns != "" && (n != 1 || !regexp.MustCompile(tc.warns).MatchString(out)) {
					t.Errorf("%s: want one warning %q (none when empty), got:\n%s", when, tc.warns, out)
				}
			}
			running, runningLogs := openLogged(t, srv, db, ownClock)
			set(tc.ahead)
			_, openLogs := openLogged(t, srv, db, ownClock)
			check(openLogs.String(), "at open")
			look(t, running)
			look(t, running)
			check(runningLogs.String(), "while running")
			set(0)
			look(t, running)
			if agreed := strings.Contains(runningLogs.String(), `"reason":"store_clock_agrees"`); agreed != (tc.warns != "") {
				t.Errorf("said that the clocks agree again: %v, want it only after a warning:\n%s", agreed, runningLogs.String())
			}
		})
	}
}

// Whichever clock is fast, the collecting replica's or the database's, what is still live by the other stays.
func aFastClockDeletesNothingEarly(t *testing.T, srv *server) {
	for name, tc := range map[string]struct{ replica, database time.Duration }{
		"the replica's":  {replica: 48 * time.Hour},
		"the database's": {database: 48 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			db := srv.newDatabase(t)
			set := dbClock(t, srv, db)
			s, c := srv.openOn(t, db, ownClock), srv.conn(t, db)
			now := time.Now()
			g := grant("live", "tid:a")
			g.CreatedAt, g.ExpiresAt = now, now.Add(time.Hour)
			_, _, err := s.CreateGrant(ctx, g, 0)
			must(t, err)
			g.ID = "revoked"
			_, _, err = s.CreateGrant(ctx, g, 0)
			must(t, err)
			must(t, s.RevokeGrant(ctx, "revoked", now))
			must(t, s.RevokeAll(ctx, now.Add(-time.Minute), now))
			must(t, s.SpendLogin(ctx, sha256.Sum256([]byte("l")), now, now.Add(time.Minute)))
			must(t, s.SpendAssertion(ctx, sha256.Sum256([]byte("a")), now, now.Add(time.Minute)))

			set(clockAhead(tc.database))
			must(t, s.Collect(ctx, now.Add(tc.replica)))
			for table, want := range map[string]int{"grants": 1, "revocations": 2, "spent_logins": 1, "spent_assertions": 1} {
				if n := count(t, c, table); n != want {
					t.Errorf("%s: %d rows after the collection, want %d", table, n, want)
				}
			}
		})
	}
}

// What a host whose clock is two hours behind writes is kept as long as anyone's: a revocation for its
// whole retention, a spent record for as long as that host accepts what it spent. The cut-off itself
// stays as that host gave it.
func aSlowHostsRecordsAreKeptAsLongAsAnyones(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := srv.conn(t, db)
	var now time.Time // by the database's clock, so that the host's and the container's may drift apart
	must(t, c.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	slow := now.Add(-2 * time.Hour)
	g := grant("g", "tid:a")
	g.CreatedAt, g.ExpiresAt = slow.Add(-time.Minute), now.Add(time.Hour)
	_, _, err := s.CreateGrant(ctx, g, 0)
	must(t, err)
	must(t, s.RevokeGrant(ctx, "g", slow))
	_, err = s.RevokeSubject(ctx, "tid:b", slow, slow)
	must(t, err)
	must(t, s.RevokeAll(ctx, slow, slow))
	const life = 10 * time.Minute
	must(t, s.SpendLogin(ctx, sha256.Sum256([]byte("l")), slow, slow.Add(life)))
	must(t, s.SpendAssertion(ctx, sha256.Sum256([]byte("a")), slow, slow.Add(life)))
	_, _, err = s.AnswerFlow(ctx, sha256.Sum256([]byte("f")), true, slow, slow.Add(life))
	must(t, err)

	revs, err := s.Revocations(ctx)
	must(t, err)
	if len(revs) != 3 {
		t.Fatalf("%d revocations, want 3", len(revs))
	}
	for _, r := range revs {
		if r.At.Before(ts(now)) || !r.Before.Equal(ts(slow)) {
			t.Errorf("revocation %+v: want At by the database's clock and Before as given, %v", r, slow)
		}
	}
	rows := func(from string) (n int) {
		must(t, c.QueryRow(ctx, "SELECT count(*) FROM "+from+" AS r").Scan(&n))
		return n
	}
	// Each keep in turn, the shortest first: a collection sweeps every table.
	for _, tc := range []struct {
		keep time.Duration
		rows []string
	}{
		{life + store.ClockMargin, []string{"spent_logins", "spent_assertions", "consent_answers"}},
		{store.GrantRevocationRetention, []string{"(SELECT FROM revocations WHERE grant_id <> '')"}},
		{store.CutOffRetention, []string{"(SELECT FROM revocations WHERE subject <> '')", "(SELECT FROM revocations WHERE scope = 'all')"}},
	} {
		_, err := s.collect(ctx, now.Add(tc.keep-time.Second), collectBatch)
		must(t, err)
		for _, from := range tc.rows {
			if n := rows(from); n != 1 {
				t.Errorf("%s: %d rows a second before their keep ends, want 1", from, n)
			}
		}
		_, err = s.collect(ctx, now.Add(tc.keep+time.Minute), collectBatch)
		must(t, err)
		for _, from := range tc.rows {
			if n := rows(from); n != 0 {
				t.Errorf("%s: %d rows a minute after their keep ended, want none", from, n)
			}
		}
	}
}

// What a replica whose clock is an hour ahead spends stays spent for that replica, until the expiry it gave.
func aFastReplicasSpentRecordsKeepItsExpiry(t *testing.T, srv *server) {
	s, db := srv.open(t)
	var now time.Time
	must(t, srv.conn(t, db).QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	fast := now.Add(time.Hour)
	expires, last := fast.Add(10*time.Minute), fast.Add(10*time.Minute-time.Second)
	h := sha256.Sum256([]byte("x"))
	for name, spend := range map[string]func(context.Context, [sha256.Size]byte, time.Time, time.Time) error{"login": s.SpendLogin, "assertion": s.SpendAssertion} {
		must(t, spend(ctx, h, fast, expires))
		if err := spend(ctx, h, last, expires); !errors.Is(err, store.ErrConsumed) {
			t.Errorf("%s: a second spend before the expiry: %v, want ErrConsumed", name, err)
		}
	}
	_, _, err := s.AnswerFlow(ctx, h, true, fast, expires)
	must(t, err)
	if answer, first, err := s.AnswerFlow(ctx, h, false, last, expires); err != nil || !answer || first {
		t.Errorf("a second answer before the expiry: %v, first %v, %v; want the recorded one", answer, first, err)
	}
}

// A replica whose clock is eight days behind the database's keeps its heartbeat through the collections of
// the others, so it takes nothing for a restore.
func aReplicaEightDaysBehindKeepsItsHeartbeat(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	dbClock(t, srv, db)(clockAhead(8 * 24 * time.Hour))
	slow := srv.openOn(t, db, ownClock)
	look(t, slow)
	// A second look: it then knows two heartbeats, so a lost row reads as a restore and not as one lost.
	look(t, slow)
	must(t, srv.openOn(t, db, ownClock).Collect(ctx, time.Now().Add(8*24*time.Hour))) // a replica on the database's time
	var n int
	must(t, srv.conn(t, db).QueryRow(ctx, "SELECT count(*) FROM meta WHERE key = $1", slow.heart.key).Scan(&n))
	if n != 1 {
		t.Fatal("the collection took the slow replica's heartbeat")
	}
	look(t, slow)
}

// The heartbeat right after a new epoch carries the database's clock too.
func aNewEpochsHeartbeatCarriesTheDatabasesClock(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	dbClock(t, srv, db)(clockAhead(8 * 24 * time.Hour))
	s := srv.openOn(t, db, ownClock)
	if restored, _, err := s.StartEpoch(ctx, 1); err != nil || !restored {
		t.Fatalf("StartEpoch: restored=%v, %v", restored, err)
	}
	var v int64
	must(t, srv.conn(t, db).QueryRow(ctx, "SELECT value FROM meta WHERE key = $1", s.heart.key).Scan(&v))
	if at := time.UnixMicro(v); at.Before(time.Now().Add(7 * 24 * time.Hour)) {
		t.Fatalf("the heartbeat carries %v, want the database's time, 8 days on", at)
	}
}
