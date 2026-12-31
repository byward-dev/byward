//go:build integration

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// Two replicas in one process share a PostgreSQL store over verify-full TLS (ADR-0007, #227 D5):
// each with its own background work and the same keys. What one does, the other honours within a
// deny-list sync; a client assertion is single use across them; and a restore of the database is
// found while they run, with one new epoch between them.
func TestIntegrationTwoReplicasShareThePostgreSQLStore(t *testing.T) {
	pgtest.Require(t)
	img := pgtest.Images[len(pgtest.Images)-1] // the adapter's own suite covers each version
	srv := pgtest.Start(t, img.Image)
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	pgEnv := func(t *testing.T, db string) []string { return postgresEnv(t, srv.DSN(db), up.URL+"/mcp") }
	// pair starts two replicas on a new database and returns its name too.
	pair := func(t *testing.T) (cfg *config.Config, db string, a, b *replica) {
		t.Helper()
		db = srv.NewDatabase(t)
		cfg, _, err := config.Load(nil, pgEnv(t, db), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		a, b = startReplica(t, cfg), startReplica(t, cfg)
		// The startup log names the database and its TLS, never the DSN's password nor the SQLite paths
		// it does not use.
		for _, r := range []*replica{a, b} {
			logs := r.logs.String()
			if !strings.Contains(logs, "tls=verify-full") || strings.Contains(logs, srv.Password) ||
				strings.Contains(logs, "BYWARD_STORE_DIR") || strings.Contains(logs, "BYWARD_STORE_COUNTER_FILE") {
				t.Fatalf("startup log without the database's TLS, or with the password or a SQLite path:\n%s", logs)
			}
			// Startup warns, as check and doctor do, that the keys never live in the store.
			if n := strings.Count(logs, replicaKeys.Message); n != 1 || !strings.Contains(logs, replicaKeys.Fix) {
				t.Fatalf("startup logged the replica-keys warning %d times, want once with its fix:\n%s", n, logs)
			}
		}
		return cfg, db, a, b
	}

	t.Run("the replicas share one rate-limit budget per address", func(t *testing.T) {
		// Each replica alone would let 2 through; between them they let 2 through, not 4 (#902).
		db := srv.NewDatabase(t)
		// The longest wait for the store, so a slow runner never leaves a replica counting alone.
		cfg, _, err := config.Load(nil, append(pgEnv(t, db), "BYWARD_OAUTH_RATE_LIMITS=revoke=2", "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=2s"), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		a, b := startReplica(t, cfg), startReplica(t, cfg)
		revoke := func(r *replica) (int, string) {
			req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/revoke", strings.NewReader("token=x"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			r.s.Public.Handler.ServeHTTP(w, req)
			return w.Code, w.Header().Get("Retry-After")
		}
		for i, r := range []*replica{a, b} {
			if code, _ := revoke(r); code == http.StatusTooManyRequests {
				t.Fatalf("request %d refused; want the first two let through", i+1)
			}
		}
		for _, r := range []*replica{a, b} {
			if code, retry := revoke(r); code != http.StatusTooManyRequests || retry != "30" {
				t.Fatalf("a third request: %d, Retry-After %q; want 429 from the shared budget, Retry-After 30", code, retry)
			}
		}
		// The replicas' own sweep drops the bucket once it is full again; here it is made full at once.
		// The connection is the postgres package's server.conn, a second copy.
		conn, err := pgx.Connect(context.Background(), srv.DSN(db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		if _, err := conn.Exec(context.Background(), "UPDATE rate_limits SET full_at = now() - interval '1 second'"); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the replicas sweep the full bucket", func() bool {
			var n int
			return conn.QueryRow(context.Background(), "SELECT count(*) FROM rate_limits").Scan(&n) == nil && n == 0
		})
	})

	t.Run("a grant revoked on one replica is refused on the other", func(t *testing.T) {
		_, _, a, b := pair(t)
		rt := seedSignedInUser(t, a.wired, "g1", time.Now())
		code, body := postRefresh(t, b.s, rt) // signed in on A, refreshed on B
		access, _ := body["access_token"].(string)
		if code != http.StatusOK || access == "" {
			t.Fatalf("refresh on B: %d %v", code, body)
		}
		if code := mcpPing(a.s.Public.Handler, access).Code; code != http.StatusOK {
			t.Fatalf("A with the token B issued: %d, want 200", code)
		}
		if err := b.wired.Store.RevokeGrant(context.Background(), "g1", time.Now()); err != nil {
			t.Fatal(err)
		}
		eventually(t, "A refuses the revoked grant's token", func() bool { return mcpPing(a.s.Public.Handler, access).Code == http.StatusUnauthorized })
	})

	t.Run("a refresh the IdP refuses on one replica ends the streams on the other", func(t *testing.T) {
		every := streamTokenCheck // shortened as startStreamProxy does
		streamTokenCheck = 100 * time.Millisecond
		t.Cleanup(func() { streamTokenCheck = every })
		cfg, _, err := config.Load(nil, postgresEnv(t, srv.DSN(srv.NewDatabase(t)), pushing(t, nil).URL+"/mcp"), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		a, b := startReplica(t, cfg), startReplica(t, cfg)
		front := httptest.NewServer(a.s.Public.Handler)
		t.Cleanup(front.Close)
		p := streamProxy{running: runningProxy{s: a.s, addr: front.Listener.Addr().String()}, wired: a.wired, cfg: cfg}
		p.refusedRefreshEndsStreams(t, b.s)
	})

	t.Run("revoke-all through the operator command reaches every replica", func(t *testing.T) {
		cfg, _, a, b := pair(t)
		rt := seedSignedInUser(t, b.wired, "g2", time.Now())
		code, body := postRefresh(t, a.s, rt)
		access, _ := body["access_token"].(string)
		if code != http.StatusOK || mcpPing(b.s.Public.Handler, access).Code != http.StatusOK {
			t.Fatalf("before revoke-all: refresh %d %v", code, body)
		}
		if _, err := RevokeAll(context.Background(), cfg, discard); err != nil {
			t.Fatal(err)
		}
		eventually(t, "B refuses every token", func() bool { return mcpPing(b.s.Public.Handler, access).Code == http.StatusUnauthorized })
		// #337: each replica records the operator's revocation in its own audit stream, once.
		replicas := map[string]*replica{"A": a, "B": b}
		for name, r := range replicas {
			eventually(t, name+" records revoke-all", func() bool { return strings.Contains(r.logs.String(), `"reason":"operator revoke-all"`) })
		}
		time.Sleep(6 * time.Second) // one more deny-list sync, which must not record it again
		for name, r := range replicas {
			if n := strings.Count(r.logs.String(), `"reason":"operator revoke-all"`); n != 1 {
				t.Errorf("replica %s recorded revoke-all %d times, want once", name, n)
			}
		}
	})

	t.Run("store new-epoch refuses older refresh tokens on every replica, audited once", func(t *testing.T) {
		cfg, db, a, b := pair(t)
		rt := seedSignedInUser(t, a.wired, "g3", time.Now())
		var logs logsink.Buffer
		epoch, where, err := NewEpoch(context.Background(), cfg, logging.New(&logs, "json"))
		if err != nil || epoch != 2 || !strings.Contains(where, "dbname="+db) || strings.Contains(where, srv.Password) {
			t.Fatalf("NewEpoch = %d, %q, %v; want epoch 2 in a store named by its database, never the password", epoch, where, err)
		}
		if out := logs.String(); strings.Count(out, `"event":"store_restored"`) != 1 || !strings.Contains(out, `"reason":"operator new-epoch"`) ||
			!restoreLineNames(out, "dbname="+db) || !restoreLineNames(out, `"setting":"BYWARD_STORE_POSTGRES_DSN_FILE"`) || strings.Contains(out, srv.Password) {
			t.Fatalf("want one store_restored record with the operator's reason, a warning naming the database and its setting as given, and no password:\n%s", out)
		}
		for _, r := range []*replica{a, b} {
			if code, body := postRefresh(t, r.s, rt); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Fatalf("a refresh token from before new-epoch: %d %v, want 400 invalid_grant", code, body)
			}
		}
	})

	// L152: an operator command on a database without byward's schema (a DSN that reaches the wrong
	// database) is refused naming the setting and the database, never the password; the adapter's
	// suite shows it creates nothing there.
	t.Run("operator commands refuse a database without byward's schema", func(t *testing.T) {
		db := srv.NewDatabase(t)
		cfg, _, err := config.Load(nil, pgEnv(t, db), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, errUser := RevokeUser(context.Background(), cfg, discard, "00000000-0000-0000-0000-00000000000a:11111111-1111-1111-1111-11111111111a")
		_, errAll := RevokeAll(context.Background(), cfg, discard)
		_, _, errEpoch := NewEpoch(context.Background(), cfg, discard)
		for name, err := range map[string]error{"revoke-user": errUser, "revoke-all": errAll, "new-epoch": errEpoch} {
			if !errors.Is(err, ErrNoStore) || !strings.Contains(err.Error(), "BYWARD_STORE_POSTGRES_DSN_FILE") ||
				!strings.Contains(err.Error(), "dbname="+db) || strings.Contains(err.Error(), srv.Password) {
				t.Errorf("%s = %v; want ErrNoStore naming the setting and database %q, never the password", name, err, db)
			}
		}
	})

	t.Run("a client assertion accepted by one replica is a replay on the other", func(t *testing.T) {
		replayIsRefusedAcrossReplicas(t, pgEnv(t, srv.NewDatabase(t)))
	})

	// signInPair starts two replicas, as pair does, that sign users in at a fake Entra, each with a
	// browser at it under the one public URL. Their broker clock runs ahead of the wall clock by what
	// ahead adds, so a consent page's delay passes without a sleep.
	signInPair := func(t *testing.T) (fake *fakeidp.IdP, atA, atB *testBrowser, logs func() string, ahead func(time.Duration)) {
		t.Helper()
		app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{replicaPublic + "/callback/entra"}}
		fake = fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app))
		useFakeEntra(t, fake, app)
		var skew atomic.Int64
		captureBroker(t, func(c broker.Config) broker.Config { // each replica's startReplica wraps it in turn
			c.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
			return c
		})
		_, _, a, b := pair(t)
		at := func(r *replica) *testBrowser {
			h := httptest.NewServer(r.s.Public.Handler)
			t.Cleanup(h.Close)
			return newTestBrowser(t, h.URL, replicaPublic)
		}
		return fake, at(a), at(b), func() string { return a.logs.String() + b.logs.String() }, func(d time.Duration) { skew.Add(int64(d)) }
	}

	t.Run("a consent answer at one replica is the answer at the other", func(t *testing.T) {
		// Allow goes on to the IdP (303); Deny goes back to the client (302). A different answer at B
		// is refused (409), and the first answer sent again at B gets the first answer's response (#903).
		for _, tc := range []struct {
			first, then string
			firstStatus int
		}{
			{"allow", "deny", http.StatusSeeOther},
			{"deny", "allow", http.StatusFound},
		} {
			t.Run(tc.first+" at A, then "+tc.then+" at B", func(t *testing.T) {
				_, atA, atB, logs, ahead := signInPair(t)
				page, _, flow := atA.consent(nil)
				ahead(broker.ConsentDelay)
				for _, step := range []struct {
					on            *testBrowser
					where, action string
					want          int
				}{
					{atA, "A", tc.first, tc.firstStatus},
					{atB, "B", tc.then, http.StatusConflict},
					{atB, "B", tc.first, tc.firstStatus},
				} {
					res := step.on.answer(flow, step.action, page.Cookies())
					if body := answerbody.Read(t, res); res.StatusCode != step.want {
						t.Fatalf("%s at %s: %d, want %d: %.300s", step.action, step.where, res.StatusCode, step.want, body)
					}
				}
				// One answer, so one record of it between the replicas.
				event := map[string]string{"allow": `"event":"consent_granted"`, "deny": `"event":"consent_denied"`}[tc.first]
				if n := strings.Count(logs(), event); n != 1 {
					t.Fatalf("%s records: %d, want 1 between the replicas", event, n)
				}
			})
		}
	})

	t.Run("a sign-in finished at one replica is refused at the other", func(t *testing.T) {
		// A sign-in started at A finishes at B, so B opens A's login; the IdP's redirect back replayed at
		// A with the same login cookie is then refused, as the login is spent in the store (#150, #905).
		fake, atA, atB, logs, ahead := signInPair(t)
		page, _, flow := atA.consent(nil)
		ahead(broker.ConsentDelay)
		toIdP := atA.answer(flow, "allow", page.Cookies())
		_ = toIdP.Body.Close()
		if toIdP.StatusCode != http.StatusSeeOther {
			t.Fatalf("allow at A: %d, want 303 to the IdP", toIdP.StatusCode)
		}
		res := atB.viaIdP(fake, toIdP)
		_ = res.Body.Close()
		if loc, err := url.Parse(res.Header.Get("Location")); res.StatusCode != http.StatusFound || err != nil || loc.Query().Get("code") == "" {
			t.Fatalf("callback at B: %d to %q, want the client's code", res.StatusCode, res.Header.Get("Location"))
		}
		res = atA.send(http.MethodGet, res.Request.URL.RequestURI(), nil, toIdP.Cookies())
		if body := answerbody.Read(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "This sign-in has expired.") ||
			!strings.Contains(logs(), `"reason":"sign-in state missing, invalid or expired"`) {
			t.Fatalf("the same callback at A: %d, want 400 \"This sign-in has expired.\" and a refused login recorded: %.300s", res.StatusCode, body)
		}
	})

	t.Run("a restore is found while the replicas run, with one new epoch", func(t *testing.T) {
		_, db, a, b := pair(t)
		ua := seedSignedInUser(t, a.wired, "ua", time.Now())
		ub := seedSignedInUser(t, b.wired, "ub", time.Now())
		dump := srv.Exec(t, nil, "pg_dump", "--format=custom", "--dbname="+db)
		// Writes after the dump on both replicas, so each one's mark is past the copy.
		for _, r := range []struct {
			on *replica
			rt string
		}{{a, ua}, {b, ub}} {
			if code, body := postRefresh(t, r.on.s, r.rt); code != http.StatusOK {
				t.Fatalf("refresh after the dump: %d %v", code, body)
			}
		}
		srv.Exec(t, dump, "pg_restore", "--clean", "--if-exists", "--dbname="+db)

		restored := func() int { return strings.Count(a.logs.String()+b.logs.String(), `"event":"store_restored"`) }
		// That one replica starts the epoch and the other adopts it is the adapter's own test
		// (ARestoreStartsOneEpochAcrossReplicas); here, the wired replicas find the restore and record it.
		eventually(t, "a replica records the restore", func() bool { return restored() > 0 })
		if n := restored(); n != 1 || !restoreLineNames(a.logs.String()+b.logs.String(), "dbname="+db) {
			t.Fatalf("store_restored records: %d, want 1 between the replicas with a warning naming the database\nA: %s\nB: %s", n, a.logs, b.logs)
		}
		// The dump holds ua and ub as current tokens: only the new epoch refuses them, on both replicas.
		for _, r := range []*replica{a, b} {
			for _, rt := range []string{ua, ub} {
				if code, body := postRefresh(t, r.s, rt); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
					t.Fatalf("a refresh token from the copy: %d %v, want 400 invalid_grant", code, body)
				}
			}
		}
	})
}

// replicaPublic is the replicas' public URL, as postgresEnv sets it, without its path.
const replicaPublic = "https://mcp.example.com"

// replica is one wired server with its background work running.
type replica struct {
	s     *Servers
	wired *broker.Config
	logs  *logsink.Buffer
}

// startReplica wires a server on cfg, as one replica starts, and runs its background work until the
// test ends; its store closes after that.
func startReplica(t *testing.T, cfg *config.Config) *replica {
	t.Helper()
	r := &replica{wired: new(broker.Config), logs: new(logsink.Buffer)}
	orig := newBroker // swapped for this New only: a second replica must not record into the first's
	newBroker = func(c broker.Config) (*broker.Broker, error) {
		c.IdP = refreshingIdP{c.IdP}
		*r.wired = c
		return orig(c)
	}
	// t.Context ends before the cleanups, as Run's context ends before its shutdown closes the
	// upstreams: a gateway's background retries end with it, and Close waits for them.
	s, err := New(t.Context(), cfg, logging.New(r.logs, "json"))
	newBroker = orig
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.background(ctx) }()
	t.Cleanup(func() {
		stop()
		<-done
		if err := s.closeStore(); err != nil {
			t.Error(err)
		}
	})
	return r
}

// closeAtEnd closes r's upstreams when the test ends, as its shutdown does: before the servers started
// before this call close, whose requests they may hold.
func (r *replica) closeAtEnd(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.s.closeUpstream(ctx); err != nil {
			t.Error(err)
		}
	})
}

// accessAs is an access token of subject's, whose grant id is seeded in the replicas' store and
// refreshed at r.
func (r *replica) accessAs(t *testing.T, id, subject string) string {
	t.Helper()
	code, body := postRefresh(t, r.s, seedSignedInUserAs(t, r.wired, id, subject, time.Now()))
	access, _ := body["access_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("refresh for %s: %d %v", id, code, body)
	}
	return access
}

// restoreLineNames reports whether the restore warning in logs (`"reason":"store_restore"`) has want
// in it: the startup line names the database too, so the whole log would not tell.
func restoreLineNames(logs, want string) bool {
	for line := range strings.Lines(logs) {
		if strings.Contains(line, `"reason":"store_restore"`) && strings.Contains(line, want) {
			return true
		}
	}
	return false
}
