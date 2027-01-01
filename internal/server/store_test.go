package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/sqlite"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// storeEnv loads authEnv's configuration; cfg holds the store paths the server will use.
func storeEnv(t *testing.T) (env []string, cfg *config.Config) {
	t.Helper()
	env = append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp")
	cfg, _, err := config.Load(nil, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return env, cfg
}

// withStore opens the store the server would use, runs fn on it and closes it again.
func withStore(t *testing.T, cfg *config.Config, fn func(*sqlite.Store)) {
	t.Helper()
	st, err := sqlite.Open(context.Background(), sqlite.Options{Dir: cfg.StoreDir, CounterFile: cfg.StoreCounterFile})
	if err != nil {
		t.Fatal(err)
	}
	fn(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

// stop ends the background work of a and closes its store, in the order Run does.
func stop(t *testing.T, a *auth) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.background(ctx)
	if err := a.closeStore(); err != nil {
		t.Fatal(err)
	}
}

func grantFor(id string, at time.Time) store.Grant {
	return store.Grant{ID: id, ClientID: "test-app", Subject: "tid:oid-" + id, Issuer: "https://login.microsoftonline.com/x/v2.0",
		Resource: "https://mcp.example.com/mcp", CreatedAt: at, ExpiresAt: at.Add(time.Hour)}
}

// The server keeps its state in SQLite in BYWARD_STORE_DIR: a revocation written there
// before the server starts refuses that grant's tokens after the start.
func TestServerUsesTheSQLiteStoreInTheStateDirectory(t *testing.T) {
	_, cfg := storeEnv(t)
	now := time.Now()
	withStore(t, cfg, func(st *sqlite.Store) {
		for _, id := range []string{"revoked", "live"} {
			if _, _, err := st.CreateGrant(context.Background(), grantFor(id, now), 0); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.RevokeGrant(context.Background(), "revoked", now); err != nil {
			t.Fatal(err)
		}
	})
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, a) })
	if _, err := flatUnit(t, a).validator.Validate(context.Background(), sealAccess(t, cfg, "revoked")); err != resource.ErrInvalid {
		t.Fatalf("token of a grant revoked in the store before the start: %v, want refused", err)
	}
	if _, err := flatUnit(t, a).validator.Validate(context.Background(), sealAccess(t, cfg, "live")); err != nil {
		t.Fatalf("token of a live grant: %v", err)
	}
}

func TestRestoredStoreIsReportedAtStartup(t *testing.T) {
	_, cfg := storeEnv(t)
	db := filepath.Join(cfg.StoreDir, "byward.db")
	withStore(t, cfg, func(st *sqlite.Store) {
		if _, _, err := st.CreateGrant(context.Background(), grantFor("before-backup", time.Now()), 0); err != nil {
			t.Fatal(err)
		}
	})
	backup, err := os.ReadFile(db) //nolint:gosec // G304: the test's own temporary database
	if err != nil {
		t.Fatal(err)
	}
	withStore(t, cfg, func(st *sqlite.Store) {
		if _, _, err := st.CreateGrant(context.Background(), grantFor("after-backup", time.Now()), 0); err != nil {
			t.Fatal(err)
		}
	})
	for _, side := range []string{"-wal", "-shm"} {
		_ = os.Remove(db + side)
	}
	if err := os.WriteFile(db, backup, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary database; restore by file copy, counter untouched
		t.Fatal(err)
	}

	var logs, auditLog bytes.Buffer
	a, err := buildAuth(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)),
		Observability{Audit: audit.New(slog.New(slog.NewJSONHandler(&auditLog, nil)), nil, time.Now)})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, a)
	// The store by its setting, never its path (security invariant 2, #575).
	if r := onlyWarning(t, logs.String(), "store_restore", "BYWARD_STORE_DIR", cfg.StoreDir); r["epoch"] != float64(2) {
		t.Errorf("warning %v: want epoch 2", r)
	}
	// ADR-0021 §3: the restore is on the audit stream too, which operators ship off the host.
	type record struct {
		Event, Outcome, Reason string
		Epoch                  int64
	}
	var restored []record
	for _, r := range logsink.Records[record](t, auditLog.String()) {
		if r.Event == "store_restored" {
			restored = append(restored, r)
		}
	}
	want := record{Event: "store_restored", Outcome: "success", Reason: "restored from an older copy", Epoch: 2}
	if len(restored) != 1 || restored[0] != want {
		t.Fatalf("audit stream %s: want exactly %+v", auditLog.String(), want)
	}
}

func TestMissingCounterFileIsReportedAtStartup(t *testing.T) {
	_, cfg := storeEnv(t)
	withStore(t, cfg, func(st *sqlite.Store) {
		if _, _, err := st.CreateGrant(context.Background(), grantFor("g", time.Now()), 0); err != nil {
			t.Fatal(err)
		}
	})
	for _, f := range []string{cfg.StoreCounterFile, cfg.StoreCounterFile + ".next"} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	a, err := buildAuth(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)), Observability{})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, a)
	// The file by its setting, never its path (security invariant 2, #575).
	onlyWarning(t, logs.String(), "store_counter_missing", "BYWARD_STORE_COUNTER_FILE", cfg.StoreCounterFile)
}

// A write cut off by a kill is a warning at the next start, not a restore: it names revoke-all, the way
// out if the store was in fact put back from a copy one write old, and never a path.
func TestAWriteCutOffBeforeTheStartIsReportedNotTakenForARestore(t *testing.T) {
	_, cfg := storeEnv(t)
	withStore(t, cfg, func(*sqlite.Store) {})
	writes, err := os.ReadFile(cfg.StoreCounterFile)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(writes)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.StoreCounterFile+".next", []byte(strconv.Itoa(n+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	a, err := buildAuth(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)), Observability{})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, a)
	if r := onlyWarning(t, logs.String(), "store_write_interrupted", "BYWARD_STORE_DIR", filepath.Dir(cfg.StoreCounterFile)); !strings.Contains(fmt.Sprint(r["msg"]), "byward revoke-all --yes") {
		t.Errorf("warning %v: want revoke-all named", r)
	}
	if strings.Contains(logs.String(), `"reason":"store_restore"`) {
		t.Errorf("a restore reported:\n%s", logs.String())
	}
}

// A counter file that cannot be written while byward runs reaches the operator's log, by its setting.
func TestACounterFileThatCannotBeWrittenIsReported(t *testing.T) {
	_, cfg := storeEnv(t)
	var logs bytes.Buffer
	st, err := openStore(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := errors.Join(os.Remove(cfg.StoreCounterFile), os.Mkdir(cfg.StoreCounterFile, 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAll(context.Background(), time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	onlyWarning(t, logs.String(), "store_counter_unwritable", "BYWARD_STORE_COUNTER_FILE", cfg.StoreCounterFile)
}

// onlyWarning is the log's one record with reason: a warning that names the setting alone, with
// no value, and never path (security invariant 2, #575).
func onlyWarning(t *testing.T, logs, reason, setting, path string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, r := range logsink.Records[map[string]any](t, logs) {
		if r["reason"] == reason {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d records with the reason %s, want one:\n%s", len(found), reason, logs)
	}
	r := found[0]
	if _, hasValue := r["value"]; hasValue || r["level"] != "WARN" || r["setting"] != setting || strings.Contains(fmt.Sprint(r), path) {
		t.Errorf("record %v: want a warning with the setting %s, no value and no path", r, setting)
	}
	return r
}

func TestUnusableStateDirectoryStopsStartupNamingTheSetting(t *testing.T) {
	env, _ := storeEnv(t)
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(nil, append(env, "BYWARD_STORE_DIR="+notADir), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildAuth(context.Background(), cfg, discard, Observability{}); err == nil || !strings.Contains(err.Error(), "BYWARD_STORE_DIR") {
		t.Fatalf("err = %v, want one naming BYWARD_STORE_DIR", err)
	}
}

func TestRefreshGraceSettingReachesTheBroker(t *testing.T) {
	env, _ := storeEnv(t)
	cfg, _, err := config.Load(nil, append(env, "BYWARD_REFRESH_GRACE=5s"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	got := captureBroker(t, nil)
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, a)
	if got.RefreshGrace != 5*time.Second {
		t.Fatalf("broker refresh grace = %v, want the configured 5s", got.RefreshGrace)
	}
}

// Each lifetime setting reaches its own broker field (#722): three different values, so a swapped
// or dropped one shows.
func TestTheLifetimeSettingsReachTheBroker(t *testing.T) {
	env, _ := storeEnv(t)
	cfg, _, err := config.Load(nil, append(env, "BYWARD_ACCESS_TOKEN_LIFETIME=10m", "BYWARD_REFRESH_TOKEN_LIFETIME=48h", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=2h"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	got := captureBroker(t, nil)
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, a)
	if got.AccessLifetime != 10*time.Minute || got.GrantLifetime != 48*time.Hour || got.RefreshIdleLifetime != 2*time.Hour {
		t.Fatalf("broker lifetimes %v, %v, %v; want the configured 10m, 48h, 2h", got.AccessLifetime, got.GrantLifetime, got.RefreshIdleLifetime)
	}
}

// A startup that fails after the store opened closes it again. SQLite deletes the -wal file when its
// last connection closes (sqlite.org/wal.html), so a leftover -wal file means the store leaked.
func TestFailedStartupAfterTheStoreOpenedClosesIt(t *testing.T) {
	_, cfg := storeEnv(t)
	orig := newBroker
	newBroker = func(broker.Config) (*broker.Broker, error) { return nil, errors.New("broker refused") }
	t.Cleanup(func() { newBroker = orig })
	if _, err := buildAuth(context.Background(), cfg, discard, Observability{}); err == nil {
		t.Fatal("buildAuth succeeded with a failing broker")
	}
	if _, err := os.Stat(filepath.Join(cfg.StoreDir, "byward.db")); err != nil {
		t.Fatalf("the store was never opened, so this test proves nothing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.StoreDir, "byward.db-wal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the store's -wal file is still there (%v): the store was left open", err)
	}
}

// Readiness covers the store (ADR-0007 §7, ADR-0021 §10): /readyz turns 503 when the database
// stops answering, here because it was closed.
func TestReadinessFailsWhenTheStoreIsUnavailable(t *testing.T) {
	_, cfg := storeEnv(t)
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.background(ctx)
	mux := http.NewServeMux()
	health.New(discard, a.checks...).Register(mux)
	ready := func() (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return rec.Code, rec.Body.String()
	}
	if code, body := ready(); code != http.StatusOK {
		t.Fatalf("with the store open: %d %s", code, body)
	}
	if err := a.closeStore(); err != nil {
		t.Fatal(err)
	}
	if code, body := ready(); code != http.StatusServiceUnavailable || !strings.Contains(body, `"store"`) || strings.Contains(body, `"store":"ok"`) {
		t.Fatalf("with the store closed: %d %s, want 503 naming the store", code, body)
	}
}

// ADR-0007 §6: the absolute paths in use are logged at startup, defaults resolved: the assertion
// keys' only for an HTTP upstream, the one that reads them.
func TestStartupLogsTheResolvedPaths(t *testing.T) {
	_, httpCfg := storeEnv(t)
	for name, tc := range map[string]struct {
		cfg           *config.Config
		assertionKeys bool
	}{"http upstream": {httpCfg, true}, "stdio upstream": {stdioAuthConfig(t, "/bin/cat"), false}} {
		cfg := tc.cfg
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			a, err := buildAuth(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)), Observability{})
			if err != nil {
				t.Fatal(err)
			}
			stop(t, a)
			got := map[string]string{}
			for _, rec := range logsink.Records[struct{ Msg, Setting, Value string }](t, logs.String()) {
				if rec.Msg == "path" {
					got[rec.Setting] = rec.Value
				}
			}
			want := map[string]string{"BYWARD_DATA_DIR": cfg.DataDir, "BYWARD_KEYS_DIR": cfg.KeysDir,
				"BYWARD_STATIC_CLIENTS_FILE": cfg.StaticClientsFile, "BYWARD_STORE_DIR": cfg.StoreDir, "BYWARD_STORE_COUNTER_FILE": cfg.StoreCounterFile}
			if tc.assertionKeys {
				want["BYWARD_ASSERTION_KEYS_DIR"] = cfg.AssertionKeysDir
			}
			if !maps.Equal(got, want) {
				t.Fatalf("logged paths %v, want %v", got, want)
			}
		})
	}
}

// A SQLite store that cannot be opened names its settings and the guide, as check names them, also
// where only opening it finds the fault (a database file that is not one, at serve or revoke-user).
func TestAStoreThatCannotBeOpenedPointsAtTheGuide(t *testing.T) {
	_, cfg := storeEnv(t)
	if err := os.MkdirAll(cfg.StoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.StoreDir, "byward.db"), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(context.Background(), cfg, discard, nil)
	if err == nil {
		_ = st.Close()
		t.Fatal("a file that is not a database opened as the store")
	}
	if !strings.HasPrefix(err.Error(), "BYWARD_STORE_DIR / BYWARD_STORE_COUNTER_FILE: ") || !strings.HasSuffix(err.Error(), " (see docs/how-to/state.md)") {
		t.Fatalf("err = %v, want it to name the settings and docs/how-to/state.md", err)
	}
}

// The server New builds closes its store when Run returns (the -wal file goes with the last
// connection, sqlite.org/wal.html), so a stopped proxy leaves a clean database behind.
func TestServerClosesTheStoreWhenRunReturns(t *testing.T) {
	env, _ := storeEnv(t)
	cfg, _, err := config.Load(nil, append(env, "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, discard)
	if err != nil {
		t.Fatal(err)
	}
	wal := filepath.Join(cfg.StoreDir, "byward.db-wal")
	if _, err := os.Stat(wal); err != nil {
		t.Fatalf("the store is not open after New, so this test proves nothing: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, s, discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the -wal file is still there after Run returned (%v): the store was left open", err)
	}
}

// ADR-0007 §5: sealing keys never reach the store. A signed-in user refreshes through /token,
// which writes a rotated refresh token and IdP tokens sealed by the server; neither the key file's
// text nor the key in any encoding appears anywhere in the database files.
func TestSealingKeysAreNeverWrittenToTheStore(t *testing.T) {
	_, cfg := storeEnv(t)
	s, wired, _, stopServer := signedInServer(t, cfg)
	rt := seedSignedInUser(t, wired, "sealed", time.Now())
	if code, body := postRefresh(t, s, rt); code != http.StatusOK {
		t.Fatalf("refresh: %d %v, want a new token pair (the scan would cover less otherwise)", code, body)
	}
	stopServer()
	var keyForms [][]byte
	keys, err := os.ReadDir(cfg.KeysDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		t.Fatalf("no key files in %s; the scan would prove nothing", cfg.KeysDir)
	}
	for _, k := range keys {
		text, err := os.ReadFile(filepath.Join(cfg.KeysDir, k.Name())) //nolint:gosec // G304: the test's own key directory
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatalf("key file %s: %v", k.Name(), err)
		}
		keyForms = append(keyForms, bytes.TrimSpace(text), raw, []byte(base64.RawURLEncoding.EncodeToString(raw)), []byte(hex.EncodeToString(raw)))
	}
	files, err := filepath.Glob(filepath.Join(cfg.StoreDir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no database files in %s (%v)", cfg.StoreDir, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // G304: the test's own state directory
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Ext(f) == ".db" && !bytes.Contains(data, []byte("sealed")) {
			t.Fatalf("%s does not hold the grant; the scan would prove nothing", f)
		}
		for _, k := range keyForms {
			if bytes.Contains(data, k) {
				t.Errorf("%s contains sealing key material", f)
			}
		}
	}
}
