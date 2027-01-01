package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/store/sqlite"
)

// openedStore is the store the server runs on: SQLite, or PostgreSQL for several replicas.
type openedStore interface {
	store.Store
	Ping(ctx context.Context) error
	Close() error
}

// storeRelay is st's relay for parked calls (ADR-0036 §3 as amended): the PostgreSQL store, shared
// by replicas, must have one, as a capability outside store.Store; SQLite, which one replica
// holds, has none, and needs none: every answer reaches the replica holding its call.
func storeRelay(cfg *config.Config, st openedStore) (store.Relay, error) {
	if cfg.StorePostgresDSN == "" {
		return nil, nil
	}
	r, ok := st.(store.Relay)
	if !ok {
		return nil, errors.New("the PostgreSQL store has no relay for parked calls")
	}
	return r, nil
}

// restoreChecker is a store shared by replicas, which finds a restore while they run (PostgreSQL,
// ADR-0007 §9 as amended for #227); SQLite finds one at Open. restored is true on the replica that
// started the new epoch. FindRestore looks, and when it finds none may store a mark for its next look;
// StartEpoch writes the new epoch after one was found. Each has its own bound (#1180).
type restoreChecker interface {
	FindRestore(ctx context.Context) (seen int64, found bool, err error)
	StartEpoch(ctx context.Context, seen int64) (restored bool, epoch int64, err error)
}

// wireStore is openStore; tests replace it to reach the wired store.
var wireStore = openStore

// collectEvery is how often expired store rows are removed (ADR-0007 §1); store.Collector says
// which.
const collectEvery = 5 * time.Minute

// runBackground keeps the revocation list fresh, removes expired store rows and runs each job that
// is not nil (the restore watch, the shared rate limits' sweep, the retry of failed revocations), until ctx ends; it returns only
// when all have stopped, so Run closes the store after the last write.
func runBackground(ctx context.Context, st store.Collector, deny *denylist.List, log *slog.Logger, jobs ...func(context.Context)) {
	var wg sync.WaitGroup
	wg.Go(func() { collect(ctx, st, log) })
	for _, job := range jobs {
		if job != nil {
			wg.Go(func() { job(ctx) })
		}
	}
	deny.Run(ctx, log, broker.StoreCallTimeout)
	wg.Wait()
}

// restoreCheckEvery is how often a replica compares the store with its mark: as often as it syncs
// the deny list, so a restore is found as soon as revocations made after the copy could be missed.
const restoreCheckEvery = 5 * time.Second

// newEpochTimeout bounds starting a new epoch once a restore is found (#1180): far longer than
// broker.StoreCallTimeout, since it forgets every remembered consent under the restore lock, and one
// cut short is rolled back and tried again at the next check, so a bound it cannot meet would leave
// the refresh tokens from before the restore working.
const newEpochTimeout = 30 * time.Second

// repeat runs pass now and then every interval until ctx ends; a failure is logged as failed, once
// until a pass succeeds again. pass bounds its own store calls.
func repeat(ctx context.Context, every time.Duration, log *slog.Logger, failed string, pass func(context.Context) error) {
	t := time.NewTicker(every)
	defer t.Stop()
	var failing logging.Failing
	for {
		switch err := pass(ctx); {
		case err != nil && ctx.Err() == nil && failing.First():
			log.ErrorContext(ctx, failed, "error", err.Error())
		case err == nil:
			failing.Recovered()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// watchRestore runs rc.FindRestore now, which stores the replica's first heartbeat (#1318), and every
// restoreCheckEvery, bounded by broker.StoreCallTimeout, and
// after a restore it found rc.StartEpoch, bounded by newEpochTimeout (#1180), until ctx ends. The replica that starts
// the new epoch logs and audits it, as a restore found at startup is.
// setting and value name the PostgreSQL store and its database in the log.
func watchRestore(ctx context.Context, rc restoreChecker, log *slog.Logger, rec *audit.Log, setting, value string) {
	repeat(ctx, restoreCheckEvery, log, "checking the store for a restore failed", func(ctx context.Context) error {
		checkCtx, cancel := context.WithTimeout(ctx, broker.StoreCallTimeout)
		defer cancel()
		seen, found, err := rc.FindRestore(checkCtx)
		if err != nil || !found {
			return err
		}
		epochCtx, cancel := context.WithTimeout(ctx, newEpochTimeout)
		defer cancel()
		restored, epoch, err := rc.StartEpoch(epochCtx, seen)
		if err == nil && restored {
			logRestore(log, rec, epoch, setting, value, "restored from an older copy, found while running")
		}
		return err
	})
}

// logRestore reports a new epoch started for a restore: a warning for the operator, and the
// store_restored audit event. value, when not empty, names the store's database; a store named by
// its setting alone passes "".
func logRestore(log *slog.Logger, rec *audit.Log, epoch int64, setting, value, reason string) {
	attrs := []any{"reason", "store_restore", "epoch", epoch, "setting", setting}
	if value != "" {
		attrs = append(attrs, "value", value)
	}
	log.Warn("store restored from an older copy: a new epoch started, refresh tokens issued before the restore are refused and their users sign in again", attrs...)
	rec.Record(nil, audit.Event{Name: audit.StoreRestored, Outcome: audit.Success, Reason: reason, Epoch: epoch})
}

// collectTimeout bounds one collection (#1180): longer than broker.StoreCallTimeout, since a
// collection deletes every expired row of a dozen tables, yet short enough that a silent store
// connection is given up well before the next collection. The PostgreSQL store commits each batch
// of rows on its own, so a collection cut short on a backlog keeps what it deleted.
const collectTimeout = time.Minute

// collect runs store.Collect now and every collectEvery, each bounded by collectTimeout, until ctx
// ends; a failure is logged and retried at the next tick.
func collect(ctx context.Context, st store.Collector, log *slog.Logger) {
	t := time.NewTicker(collectEvery)
	defer t.Stop()
	for {
		collectCtx, cancel := context.WithTimeout(ctx, collectTimeout)
		err := st.Collect(collectCtx, time.Now())
		cancel()
		if err != nil && ctx.Err() == nil {
			log.ErrorContext(ctx, "removing expired store rows failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// openStore opens the configured store: PostgreSQL when its DSN is given (store-postgres-dsn), else
// SQLite, which reports what it found (ADR-0007 §9): a database behind its counter file was restored
// from an older copy, so the store started a new epoch and refresh tokens from before the restore no
// longer work; users sign in again.
func openStore(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log) (openedStore, error) {
	return openStoreFor(ctx, cfg, log, rec, false)
}

// openExistingStore is openStore for an operator command: the store must already be there with
// this binary's schema (L152), so a mistyped setting fails with store.ErrNoStore, naming the setting
// (and, for PostgreSQL, the database), before anything is created, instead of acting on a new empty
// store. It never migrates.
func openExistingStore(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log) (openedStore, error) {
	return openStoreFor(ctx, cfg, log, rec, true)
}

func openStoreFor(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log, mustExist bool) (openedStore, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if cfg.StorePostgresDSN != "" {
		return openPostgres(ctx, cfg, log, mustExist)
	}
	st, err := sqlite.Open(ctx, sqlite.Options{Dir: cfg.StoreDir, CounterFile: cfg.StoreCounterFile, MustExist: mustExist, Log: log})
	if err != nil {
		if fix := operatorFix(err); mustExist && fix != "" {
			return nil, fmt.Errorf("%s: %w; %s (see docs/how-to/state.md)", cfg.Values.NameAsGiven("store-dir"), err, fix)
		}
		return nil, fmt.Errorf("%s / %s: %w (see docs/how-to/state.md)", cfg.Values.NameAsGiven("store-dir"), cfg.Values.NameAsGiven("store-counter-file"), err)
	}
	s := st.Startup()
	switch {
	case s.Restored:
		// By its setting alone, never its path (security invariant 2, #575).
		logRestore(log, rec, s.Epoch, "BYWARD_STORE_DIR", "", "restored from an older copy")
	case s.CounterMissing:
		log.Warn("the store counter files are missing or older than the store: a restore of the state directory could not be detected at this start",
			"reason", "store_counter_missing", "setting", "BYWARD_STORE_COUNTER_FILE")
	case s.Interrupted:
		log.Warn("the last store write before this start was cut off, as by a crash or a kill; nobody is signed out. If you restored the state directory from a backup instead, run byward revoke-all --yes: a copy exactly one write old looks the same",
			"reason", "store_write_interrupted", "setting", "BYWARD_STORE_DIR")
	}
	// The SQLite store by its setting, never its path (security invariant 2, #575): startup's listing
	// shows the paths, and an operator command prints no listing.
	log.Info("store open", "setting", "BYWARD_STORE_DIR", "epoch", s.Epoch)
	return st, nil
}

// postgresOpen is postgres.Open; tests replace it with a store that never answers.
var postgresOpen = postgres.Open

// openPostgres opens the PostgreSQL store. Development mode accepts a connection without
// verify-full TLS, which config lists among its relaxations. The log names the database, never the
// DSN.
func openPostgres(ctx context.Context, cfg *config.Config, log *slog.Logger, mustExist bool) (*postgres.Store, error) {
	st, err := postgresOpen(ctx, postgres.Options{DSN: cfg.StorePostgresDSN, AllowPlaintext: cfg.Dev, MustExist: mustExist, Log: log})
	if err != nil {
		if fix := operatorFix(err); mustExist && fix != "" {
			return nil, fmt.Errorf("%s: %w; %s (see docs/how-to/postgres.md)", cfg.Values.NameAsGiven("store-postgres-dsn"), err, fix)
		}
		return nil, fmt.Errorf("%s: %w (see docs/how-to/postgres.md)", cfg.Values.NameAsGiven("store-postgres-dsn"), err)
	}
	log.Info("store open", "setting", cfg.Values.NameAsGiven("store-postgres-dsn"), "value", st.Describe()) // the database, never the DSN
	return st, nil
}

// operatorFix is the way out of an operator command's refused open (L152), or "" for any other
// error. Operator commands never migrate.
func operatorFix(err error) string {
	switch {
	case errors.Is(err, store.ErrNoStore):
		return "run the command with the proxy's settings"
	case errors.Is(err, store.ErrOlderSchema):
		return "an operator command never migrates: run it with the proxy's byward version, or start the upgraded proxy first, which migrates"
	case errors.Is(err, store.ErrNewerSchema):
		return "run the command with the proxy's byward version"
	}
	return ""
}

// storeName names the store an operator command acted on, for its success line: the SQLite store by
// its setting, never the state directory's path (security invariant 2), the PostgreSQL store by its
// database, never the DSN. It picks the store as openStoreFor does.
func storeName(cfg *config.Config, st openedStore) string {
	if d, ok := st.(interface{ Describe() string }); ok && cfg.StorePostgresDSN != "" {
		return cfg.Values.NameAsGiven("store-postgres-dsn") + " (" + d.Describe() + ")"
	}
	return "BYWARD_STORE_DIR"
}

// restoreWatch is watchRestore for a store that checks for restores while running and names its
// database, or nil. Only the PostgreSQL store does, so its setting, as given, names the store in the
// log.
func restoreWatch(cfg *config.Config, st openedStore, log *slog.Logger, rec *audit.Log) func(context.Context) {
	rc, ok := st.(interface {
		restoreChecker
		Describe() string
	})
	if !ok {
		return nil
	}
	return func(ctx context.Context) {
		watchRestore(ctx, rc, log, rec, cfg.Values.NameAsGiven("store-postgres-dsn"), rc.Describe())
	}
}
