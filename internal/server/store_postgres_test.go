package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// check is one scripted restore check: FindRestore fails with err, or finds a restore when found,
// with seen; StartEpoch then answers restored and epoch.
type check struct {
	found, restored bool
	seen, epoch     int64
	err             error
}

// scriptedChecks answers FindRestore from a script, then with its last entry, and StartEpoch with
// the entry FindRestore last answered. started records the seen of each StartEpoch, and a
// StartEpoch after a FindRestore that found none (startedUnfound).
type scriptedChecks struct {
	script         []check
	last           check
	started        []int64
	startedUnfound bool
}

func (s *scriptedChecks) FindRestore(context.Context) (int64, bool, error) {
	s.last = s.script[0]
	if len(s.script) > 1 {
		s.script = s.script[1:]
	}
	return s.last.seen, s.last.found, s.last.err
}

func (s *scriptedChecks) StartEpoch(_ context.Context, seen int64) (bool, int64, error) {
	s.started = append(s.started, seen)
	s.startedUnfound = s.startedUnfound || !s.last.found || s.last.err != nil
	return s.last.restored, s.last.epoch, nil
}

// A restore found while running is logged and audited once, by the replica that started the epoch,
// naming the store; an epoch adopted from another replica is not; a failing check is logged once per
// run of failures, not every five seconds. StartEpoch runs only after a restore was found, with the
// epoch FindRestore saw: started without one, it would forget every consent at every check; given
// another, it could adopt the restored epoch instead of starting one. Fake time in the bubble.
func TestARestoreFoundWhileRunningIsAuditedOnceAndAFailingCheckIsLoggedOncePerRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logsink.Buffer
		log := slog.New(slog.NewJSONHandler(&logs, nil))
		down := errors.New("store down")
		// Failures, epoch 1, epoch 2 started here, epoch 3 adopted from another replica, a failure.
		rc := &scriptedChecks{script: []check{{err: down}, {err: down}, {err: down}, {}, {found: true, restored: true, seen: 1, epoch: 2}, {},
			{found: true, seen: 2, epoch: 3}, {err: down}, {}}}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchRestore(ctx, rc, log, audit.New(log, nil, time.Now), "BYWARD_STORE_POSTGRES_DSN_FILE", "host=db.example")
		}()
		synctest.Wait()
		if n := strings.Count(logs.String(), "checking the store for a restore failed"); n != 1 {
			t.Errorf("%d checks logged at the start, want the first at once: it stores the replica's first heartbeat", n)
		}
		time.Sleep(10*restoreCheckEvery + time.Second)
		stop()
		<-done
		if !slices.Equal(rc.started, []int64{1, 2}) || rc.startedUnfound {
			t.Errorf("StartEpoch with seen %v (and after a check that found none: %v), want 1 then 2, each only after a restore was found", rc.started, rc.startedUnfound)
		}
		out := logs.String()
		if n := strings.Count(out, "checking the store for a restore failed"); n != 2 {
			t.Errorf("%d failure logs for two runs of failures, want 2\n%s", n, out)
		}
		if n := strings.Count(out, `"event":"store_restored"`); n != 1 || !strings.Contains(out, `"epoch":2`) || strings.Contains(out, `"epoch":3`) ||
			!strings.Contains(out, "found while running") || strings.Count(out, `"reason":"store_restore"`) != 1 ||
			!strings.Contains(out, `"value":"host=db.example"`) {
			t.Errorf("want one warning naming the store and one store_restored record, both for epoch 2 only\n%s", out)
		}
	})
}

// check --offline with the PostgreSQL store parses the DSN as startup would, without connecting:
// less than verify-full is refused outside development mode, and a good DSN brings the replica
// reminder instead of the SQLite path checks.
func TestCheckOfflineChecksThePostgreSQLDSNWithoutConnecting(t *testing.T) {
	for _, tc := range []struct {
		name, dsn string
		dev       bool
		inErr     string
	}{
		{"verify-full passes with the replica reminder", "host=127.0.0.1 port=1 user=byward sslmode=verify-full", false, ""},
		{"require is refused outside development mode", "host=127.0.0.1 port=1 user=byward sslmode=require", false, "BYWARD_STORE_POSTGRES_DSN_FILE: postgres store: the DSN must use sslmode=verify-full"},
		{"plaintext passes in development mode", "host=127.0.0.1 port=1 user=byward sslmode=disable", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := postgresEnv(t, tc.dsn, "http://u/mcp")
			var args []string
			if tc.dev {
				args = []string{"--dev"}
			}
			cfg, _, err := config.Load(args, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			warnings, err := checkOffline(cfg)
			if tc.inErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.inErr) {
					t.Fatalf("err = %v, want %q", err, tc.inErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, w := range warnings {
				found = found || w.Setting == "BYWARD_STORE_POSTGRES_DSN_FILE" && w.Message == replicaKeys.Message && w.Fix == replicaKeys.Fix
			}
			if !found {
				t.Fatalf("warnings %+v, want the replica keys reminder", warnings)
			}
		})
	}
}

// Doctor checks the store as check --offline does: with the PostgreSQL store it applies the
// verify-full rule and gives the replica keys reminder as a configuration warning, and never
// checks the SQLite paths it does not use; with SQLite there is no reminder.
func TestDoctorChecksTheConfiguredStore(t *testing.T) {
	// A data directory under a regular file: the default SQLite state directory in it cannot be
	// created, so a doctor that checked the SQLite paths would stop there.
	regularFile := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(regularFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unusableDataDir := "BYWARD_DATA_DIR=" + filepath.Join(regularFile, "data")
	for _, tc := range []struct {
		name      string
		env       []string
		inErr     string
		reminders int
	}{
		{"a verify-full DSN brings the replica reminder", append(postgresEnv(t, "host=127.0.0.1 port=1 user=byward sslmode=verify-full", "http://u/mcp"), unusableDataDir), "", 1},
		{"a require DSN stops doctor naming the setting", append(postgresEnv(t, "host=127.0.0.1 port=1 user=byward sslmode=require", "http://u/mcp"), unusableDataDir), "BYWARD_STORE_POSTGRES_DSN_FILE: postgres store: the DSN must use sslmode=verify-full", 0},
		{"SQLite has no replica reminder", append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp"), "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := config.Load(nil, tc.env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: &http.Client{Transport: refuse{}}, Proxy: &http.Client{Transport: refuse{}}})
			if tc.inErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.inErr) || len(rep.Checks) != 0 {
					t.Fatalf("err %v, checks %v; want %q before any check", err, rep.Checks, tc.inErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			reminders := 0
			for _, c := range rep.Checks {
				if c.Name == "configuration" && c.Status == doctor.Warn && c.Message == replicaKeys.Message && c.Fix == "BYWARD_STORE_POSTGRES_DSN_FILE: "+replicaKeys.Fix {
					reminders++
				}
			}
			if reminders != tc.reminders {
				t.Fatalf("%d replica keys reminders, want %d; checks %+v", reminders, tc.reminders, rep.Checks)
			}
		})
	}
}

// The proxy applies the verify-full rule before connecting: a plaintext DSN stops startup outside
// development mode, naming the setting; in development mode it gets as far as connecting.
func TestAPlaintextPostgreSQLStoreStopsStartupOutsideDevelopmentMode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		inErr string
	}{
		{"outside development mode", nil, "sslmode=verify-full"},
		{"in development mode", []string{"--dev"}, "failed to connect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := postgresEnv(t, "host=127.0.0.1 port=1 user=byward sslmode=disable connect_timeout=2", "http://u/mcp")
			cfg, _, err := config.Load(tc.args, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			_, err = openStore(context.Background(), cfg, discard, nil)
			if err == nil || !strings.Contains(err.Error(), "BYWARD_STORE_POSTGRES_DSN_FILE") || !strings.Contains(err.Error(), tc.inErr) {
				t.Fatalf("err = %v, want one naming BYWARD_STORE_POSTGRES_DSN_FILE and %q", err, tc.inErr)
			}
		})
	}
}
