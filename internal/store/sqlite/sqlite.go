// Package sqlite is the default store adapter (ADR-0007 §2): embedded SQLite through
// modernc.org/sqlite (pure Go), WAL mode, a busy timeout, files with mode 0600, and every write
// in one IMMEDIATE transaction on a single connection, so conditional updates are atomic and
// CreateGrant and RevokeSubject are serialized.
//
// Restore detection (ADR-0007 §9, counter.go): every write increments a counter in the database,
// mirrored to two files kept next to the keys, outside the backup. At Open, a database behind them was
// restored from an older copy, unless only the next-counter file is ahead, by one: that is a write cut
// off. After a restore the epoch is bumped and refresh tokens of grants from older epochs stop working,
// so users sign in again.
package sqlite

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/byward-dev/byward/internal/fspath"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
)

// DefaultDir is the state directory in the container image (ADR-0007 §6).
const DefaultDir = "/var/lib/byward"

// fileName is the database file inside the state directory; back up this file (with its -wal).
const fileName = "byward.db"

// FileNames are the files SQLite keeps the store in, in the state directory: the database, its WAL and
// its shared memory. For a database that is a symbolic link, SQLite keeps the other two beside its
// target.
func FileNames() []string { return []string{fileName, fileName + "-wal", fileName + "-shm"} }

const busyTimeoutMS = 5000

// Options configure Open.
type Options struct {
	// Dir is the state directory, an absolute path (ADR-0007 §6); empty means DefaultDir. It is
	// created with mode 0700 when missing; an unwritable directory fails Open.
	Dir string
	// CounterFile is the absolute path of the write-counter mirror. Keep it outside the backup,
	// next to the keys; if it is backed up and restored together with the database, restores go
	// undetected.
	CounterFile string
	// MustExist is an operator command's open: the database must already be in Dir with this
	// binary's schema, or Open fails before it creates the directory, the database or the counter
	// file: store.ErrNoStore when it is missing or has no schema or Dir is not a directory,
	// store.ErrOlderSchema or store.ErrNewerSchema at another version. It never migrates.
	MustExist bool
	// Log takes the warning that the counter file could not be written after a commit; nil discards it.
	Log *slog.Logger
}

// Store is the SQLite adapter.
type Store struct {
	db             *sql.DB
	counterFile    string
	restored       bool
	counterMissing bool
	interrupted    bool
	epoch          int64 // set at Open, never changed afterwards
	log            *slog.Logger
	mirroring      struct { // the counter file's writes after a commit, for the log
		sync.Mutex
		logging.Failing
	}
}

var _ store.Store = (*Store)(nil)

// validate is what Open requires of the paths before touching the file system.
func (opts Options) validate() (Options, error) {
	if opts.Dir == "" {
		opts.Dir = DefaultDir
	}
	if !filepath.IsAbs(opts.Dir) || !filepath.IsAbs(opts.CounterFile) {
		return opts, errors.New("sqlite store: the state directory and the counter file must be absolute paths")
	}
	if strings.Contains(opts.Dir, "?") {
		return opts, errors.New("sqlite store: the state directory must not contain '?'")
	}
	if fspath.Within(opts.Dir, opts.CounterFile) { // by path element: "..counter" is inside (#121)
		return opts, errors.New("sqlite store: the counter file must be outside the state directory, or a backup of the directory hides restores")
	}
	return opts, nil
}

// CheckPaths catches, without creating or writing anything, the path mistakes that would stop
// Open (for `byward check --offline`): the rules above; the state directory is a directory, or a
// path MkdirAll can create; the database files in it are regular files when present; the counter
// file's directory exists (Open does not create it, unless it is created with the state
// directory); an existing counter file is readable and not corrupt. It is not an exact prediction
// of Open: writability needs a write, and paths with ".." through symlinks are not modelled.
func CheckPaths(opts Options) error {
	opts, err := opts.validate()
	if err != nil {
		return err
	}
	switch fi, err := os.Stat(opts.Dir); {
	case err == nil && !fi.IsDir():
		return errors.New("sqlite store: the state directory is not a directory")
	case err == nil:
		for _, name := range FileNames() {
			f := filepath.Join(opts.Dir, name)
			// Open creates the database through a symlink whose target's directory exists (O_CREATE);
			// SQLite does not do that for its WAL and SHM files.
			if err := regularIfPresent(f, name == fileName); err != nil {
				return databaseFileError(name, err)
			}
		}
	case errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		if err := creatable(opts.Dir); err != nil {
			return fmt.Errorf("sqlite store: the state directory cannot be created: %w", err)
		}
	default:
		return fmt.Errorf("sqlite store: state directory: %w", logging.FileError(err))
	}
	dir := filepath.Dir(opts.CounterFile)
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist) && fspath.Within(dir, opts.Dir):
		// Open's MkdirAll of the state directory creates it first; creatable checked that above.
	case errors.Is(err, os.ErrNotExist):
		return errors.New("sqlite store: the counter file's directory does not exist; create it, the store does not")
	case err != nil:
		return fmt.Errorf("sqlite store: counter file directory: %w", logging.FileError(err))
	case !fi.IsDir():
		return errors.New("sqlite store: the counter file's directory is not a directory")
	}
	if fi, err := os.Stat(opts.CounterFile); err == nil && !fi.Mode().IsRegular() {
		return errors.New("sqlite store: the counter file is not a regular file")
	}
	for _, f := range []string{opts.CounterFile, NextCounterFile(opts.CounterFile)} {
		if _, _, err := readCounter(f); err != nil {
			return err
		}
	}
	return nil
}

// regularIfPresent refuses an entry at path that is not a regular file, or a symlink to nothing;
// with creatable, a symlink to a missing file in an existing directory passes, as O_CREATE makes it.
// Its Lstat error is returned as it is, path included: CheckPaths, its caller, strips it.
func regularIfPresent(path string, creatable bool) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case fi.Mode()&os.ModeSymlink != 0:
		if fi, err = os.Stat(path); err != nil {
			if creatable && targetDirExists(path) {
				return nil
			}
			return errors.New("it is a symlink to nothing")
		}
	}
	if !fi.Mode().IsRegular() {
		return errors.New("it is not a regular file")
	}
	return nil
}

// maxLinks bounds the symlink chain targetDirExists follows, as the kernel's own limit does.
const maxLinks = 40

// targetDirExists reports whether the final target of a symlink chain is missing but its directory
// exists, so that O_CREATE can make it; a loop or a longer chain does not count.
func targetDirExists(link string) bool {
	for range maxLinks {
		target, err := os.Readlink(link)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(link), target)
		}
		fi, err := os.Lstat(target)
		switch {
		case errors.Is(err, os.ErrNotExist):
			dir, err := os.Stat(filepath.Dir(target))
			return err == nil && dir.IsDir()
		case err != nil || fi.Mode()&os.ModeSymlink == 0:
			return false
		}
		link = target
	}
	return false
}

// creatable reports whether os.MkdirAll could create the missing path: walking up to the nearest
// entry that exists, that entry must be a directory (a symlink to one counts; a dangling symlink,
// which Stat reports as missing but MkdirAll cannot replace, does not).
func creatable(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		switch {
		case errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR): // a parent decides
			if parent := filepath.Dir(p); parent == p {
				return nil
			}
			continue
		case err != nil:
			return logging.FileError(err)
		case fi.Mode()&os.ModeSymlink != 0:
			if fi, err = os.Stat(p); err != nil {
				return errors.New("it, or a directory above it, is a symlink to nothing")
			}
		}
		if !fi.IsDir() {
			return errors.New("it, or a directory above it, is not a directory")
		}
		return nil
	}
}

// Open opens (creating if needed) the database in opts.Dir, migrates it and checks for a restore.
// With MustExist it creates no store and never migrates: a missing store, or one at another schema
// version, fails (Options.MustExist) before anything is created or written.
func Open(ctx context.Context, opts Options) (*Store, error) {
	opts, err := opts.validate()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(opts.Dir, fileName)
	if opts.MustExist {
		if err := present(ctx, path); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("sqlite store: state directory: %w", logging.FileError(err))
	}
	if err := probeWritable(opts.Dir); err != nil {
		return nil, err
	}
	if err := ensureFile(path); err != nil {
		return nil, err
	}
	// A plain path, not a "file:" URI: SQLite would percent-decode a URI and could open a file
	// other than the one ensureFile prepared.
	dsn := path + "?_txlock=immediate" +
		"&_pragma=busy_timeout(" + strconv.Itoa(busyTimeoutMS) + ")" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite store: open %q: %w", fileName, logging.FileError(err))
	}
	db.SetMaxOpenConns(1)
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Store{db: db, counterFile: opts.CounterFile, log: log}
	prepare := migrate
	if opts.MustExist {
		prepare = current
	}
	if err := prepare(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.detectRestore(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// present is MustExist's first check, before anything is created or written: the database file is
// there and holds this binary's schema (sameSchema). It reads the schema version on a plain
// connection, which sets no journal mode and changes no file mode. A read that fails (an
// unreadable file, one that is not a database, a read-only directory) is left to the open that
// follows, which reports it as a proxy start does.
func present(ctx context.Context, path string) error {
	switch _, err := os.Stat(path); {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: %s is missing", store.ErrNoStore, fileName)
	case errors.Is(err, syscall.ENOTDIR):
		return fmt.Errorf("%w: the state directory, or a directory above it, is not a directory", store.ErrNoStore)
	case err != nil:
		return databaseFileError(fileName, err)
	}
	// SQLite would create a WAL database's side files beside a file it cannot write, and could not
	// remove them; the open that follows reports such a file.
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: the configured state directory
	if err != nil {
		return nil //nolint:nilerr // the open that follows reports it
	}
	_ = f.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return fmt.Errorf("sqlite store: open %q: %w", fileName, logging.FileError(err))
	}
	defer func() { _ = db.Close() }()
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return nil //nolint:nilerr // the open that follows reports it
	}
	return sameSchema(v)
}

// Ping checks that the database answers, for the readiness probe (ADR-0021 §10). It waits for the
// one connection, so a long write delays it; give it a deadline.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return fmt.Errorf("sqlite store: ping: %w", err)
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// write is commit, for every write. An error means "not stored"; once the write is
// committed it is a success, even when the counter file cannot be written, which is logged once per
// run of failures. A restore is then still found, as the next-counter file has the write's number,
// but for a copy exactly one write old (Startup.Interrupted).
func (s *Store) write(ctx context.Context, fn func(*sql.Tx) error) error {
	unmirrored, err := s.commit(ctx, fn)
	if err != nil {
		return err
	}
	s.mirroring.Lock()
	defer s.mirroring.Unlock()
	if unmirrored == nil {
		s.mirroring.Recovered()
	} else if s.mirroring.First() {
		s.log.WarnContext(ctx, "the store counter file cannot be written after a write; the write is stored, but until the file can be written again, a restore of a copy exactly one write old is not detected",
			"reason", "store_counter_unwritable", "setting", "BYWARD_STORE_COUNTER_FILE", "error", unmirrored.Error())
	}
	return nil
}

// commit runs fn in one IMMEDIATE transaction, increments the write counter and mirrors it to the
// next-counter file before the commit and to the counter file after it. If the first mirror cannot
// be written, nothing is committed. If the process stops or the commit fails after it, that file is
// one write ahead and the counter file is not: the next Open tells that from a restore
// (detectRestore). The single connection and the IMMEDIATE lock order every write, so the mirrors
// follow commit order. synchronous(FULL) syncs the commit before it returns, so on Linux the
// counter file is not ahead of the database after a power loss either; on macOS SQLite's sync does
// not wait for the drive. unmirrored is the second mirror's failure.
//
// ctx ending is not such a failure: a client hanging up, or a shutdown, cancels writes routinely.
// database/sql rolls a transaction back when its BeginTx context ends, so the transaction runs on
// a context ctx cannot cancel. ctx still bounds the wait for the connection, fn and the counter
// update; once the first mirror is written, only a failed commit can undo the write.
func (s *Store) commit(ctx context.Context, fn func(*sql.Tx) error) (unmirrored, err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("sqlite store: begin: %w", err)
	}
	defer func() { _ = conn.Close() }()
	tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite store: begin: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	var writes int64
	if err := tx.QueryRowContext(ctx, "UPDATE meta SET value = value + 1 WHERE key = 'writes' RETURNING value").Scan(&writes); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("sqlite store: write counter: %w", err)
	}
	// The last point at which ctx can still decide: ended now, nothing is stored.
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("sqlite store: write: %w", err)
	}
	if err := writeMirror(NextCounterFile(s.counterFile), writes); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sqlite store: commit: %w", err)
	}
	return s.mirrorCommitted(context.WithoutCancel(ctx), conn), nil
}

// mirrorCommitted writes the database's committed write counter to the counter file, under SQLite's
// write lock: an operator command and the proxy write to one store, and neither may put its older
// number over the other's newer one.
func (s *Store) mirrorCommitted(ctx context.Context, conn *sql.Conn) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite store: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // it reads only
	var writes int64
	if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'writes'").Scan(&writes); err != nil {
		return fmt.Errorf("sqlite store: write counter: %w", err)
	}
	return writeMirror(s.counterFile, writes)
}

// CreateGrant implements store.Grants.
func (s *Store) CreateGrant(ctx context.Context, g store.Grant, limit int) (store.Grant, []string, error) {
	if err := g.CheckNew(); err != nil {
		return store.Grant{}, nil, err
	}
	scopes, err := json.Marshal(nonNil(g.Scopes))
	if err != nil {
		return store.Grant{}, nil, err
	}
	var evicted []string
	err = s.write(ctx, func(tx *sql.Tx) error {
		evicted = nil // a retried attempt starts afresh
		var n int
		if err := mustNotExist(ctx, tx, "SELECT count(*) FROM grants WHERE id = ?", g.ID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM revocations WHERE (subject = ? OR scope = 'all') AND before > ?",
			g.Subject, micros(g.CreatedAt)).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return store.ErrRevoked
		}
		if limit > 0 && len(g.IdPTokens) > 0 {
			ids, err := capPool(ctx, tx, g.Subject, g.ID, false, g.CreatedAt, limit)
			if err != nil {
				return err
			}
			evicted = ids
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO grants
			(id, client_id, subject, issuer, resource, scopes, idp_tokens, created_at, expires_at, epoch, redeemed)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
			g.ID, g.ClientID, g.Subject, g.Issuer, g.Resource, string(scopes), blob(g.IdPTokens),
			micros(g.CreatedAt), micros(g.ExpiresAt), s.epoch)
		return err
	})
	if err != nil {
		return store.Grant{}, nil, err
	}
	g.Epoch, g.Redeemed = s.epoch, false
	return g.Clone(), evicted, nil
}

// capPool ends subject's oldest live grants holding IdP tokens (by created_at, then id) with
// redeemed as given, other than id, as of at, while subject holds limit or more of them, and
// returns their IDs oldest first (store.Grants.CreateGrant, RedeemGrant). The user's consents stay:
// an eviction is not a security event. postgres's capPool is its twin.
func capPool(ctx context.Context, tx *sql.Tx, subject, id string, redeemed bool, at time.Time, limit int) ([]string, error) {
	const pool = "FROM grants WHERE subject = ? AND id != ? AND redeemed = ? AND expires_at > ? AND length(idp_tokens) > 0"
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) "+pool, subject, id, redeemed, micros(at)).Scan(&n); err != nil {
		return nil, err
	}
	if n < limit {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT id "+pool+" ORDER BY created_at, id LIMIT ?", subject, id, redeemed, micros(at), n-limit+1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := endGrant(ctx, tx, id, at); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// Grant implements store.Grants.
func (s *Store) Grant(ctx context.Context, id string) (store.Grant, error) {
	var g store.Grant
	var scopes string
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT id, client_id, subject, issuer, resource, scopes, idp_tokens,
		created_at, expires_at, epoch, redeemed FROM grants WHERE id = ?`, id).
		Scan(&g.ID, &g.ClientID, &g.Subject, &g.Issuer, &g.Resource, &scopes, &g.IdPTokens, &created, &expires, &g.Epoch, &g.Redeemed)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Grant{}, store.ErrNotFound
	}
	if err != nil {
		return store.Grant{}, fmt.Errorf("sqlite store: grant: %w", err)
	}
	if err := json.Unmarshal([]byte(scopes), &g.Scopes); err != nil {
		return store.Grant{}, fmt.Errorf("sqlite store: grant scopes: %w", err)
	}
	if len(g.Scopes) == 0 {
		g.Scopes = nil // as stored by the caller: nil and empty are written alike
	}
	g.CreatedAt, g.ExpiresAt = fromMicros(created), fromMicros(expires)
	return g, nil
}

// RevokeGrant implements store.Grants.
func (s *Store) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error { return revokeGrant(ctx, tx, id, at) })
}

// RedeemGrant implements store.Grants.
func (s *Store) RedeemGrant(ctx context.Context, id string, at, expiresAt time.Time, limit int) ([]string, error) {
	var evicted []string
	err := s.write(ctx, func(tx *sql.Tx) error {
		evicted = nil // a retried attempt starts afresh
		var created int64
		var subject string
		var tokens []byte
		err := tx.QueryRowContext(ctx, "SELECT created_at, subject, idp_tokens FROM grants WHERE id = ?", id).Scan(&created, &subject, &tokens)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if micros(expiresAt) <= created {
			return store.ErrInvalid
		}
		if limit > 0 && len(tokens) > 0 {
			if evicted, err = capPool(ctx, tx, subject, id, true, at, limit); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "UPDATE grants SET expires_at = ?, redeemed = 1 WHERE id = ?", micros(expiresAt), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

// SetIdPTokens implements store.Grants.
func (s *Store) SetIdPTokens(ctx context.Context, id string, held, sealed []byte) error {
	if len(held) == 0 || len(sealed) == 0 {
		return store.ErrInvalid
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE grants SET idp_tokens = ? WHERE id = ? AND idp_tokens = ?", sealed, id, held)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, store.ErrNotFound)
		}
		return nil
	})
}

// RevokeSubject implements store.Grants.
func (s *Store) RevokeSubject(ctx context.Context, subject string, before, at time.Time) (grants int, err error) {
	if subject == "" {
		return 0, store.ErrInvalid
	}
	var deleted int64
	err = s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM grants WHERE subject = ? AND created_at < ?", subject, micros(before))
		if err != nil {
			return err
		}
		if deleted, err = res.RowsAffected(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM consents WHERE subject = ? AND approved_at < ?", subject, micros(before)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO revocations (grant_id, subject, before, at) VALUES ('', ?, ?, ?)",
			subject, micros(before), micros(at))
		return err
	})
	if err != nil {
		return 0, err
	}
	return int(deleted), nil
}

// RevokeAll implements store.Grants.
func (s *Store) RevokeAll(ctx context.Context, before, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM grants WHERE created_at < ?", micros(before)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM consents WHERE approved_at < ?", micros(before)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO revocations (grant_id, subject, scope, before, at) VALUES ('', '', 'all', ?, ?)",
			micros(before), micros(at))
		return err
	})
}

// PutCode implements store.Codes.
func (s *Store) PutCode(ctx context.Context, c store.PendingCode) error {
	scopes, err := json.Marshal(nonNil(c.Scopes))
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := mustHaveGrant(ctx, tx, c.GrantID); err != nil {
			return err
		}
		if err := mustNotExist(ctx, tx, "SELECT count(*) FROM codes WHERE grant_id = ?", c.GrantID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO codes (grant_id, client_id, redirect_uri, code_challenge, scopes, expires_at)
			VALUES (?, ?, ?, ?, ?, ?)`, c.GrantID, c.ClientID, c.RedirectURI, c.CodeChallenge, string(scopes), micros(c.ExpiresAt))
		return err
	})
}

// ConsumeCode implements store.Codes.
func (s *Store) ConsumeCode(ctx context.Context, grantID string, now time.Time) (store.PendingCode, error) {
	var c store.PendingCode
	err := s.write(ctx, func(tx *sql.Tx) error {
		var scopes string
		var expires, consumed int64
		err := tx.QueryRowContext(ctx, `SELECT grant_id, client_id, redirect_uri, code_challenge, scopes, expires_at, consumed
			FROM codes WHERE grant_id = ?`, grantID).
			Scan(&c.GrantID, &c.ClientID, &c.RedirectURI, &c.CodeChallenge, &scopes, &expires, &consumed)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && expires <= micros(now)) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if consumed != 0 {
			return store.ErrConsumed
		}
		if err := json.Unmarshal([]byte(scopes), &c.Scopes); err != nil {
			return fmt.Errorf("sqlite store: code scopes: %w", err)
		}
		if len(c.Scopes) == 0 {
			c.Scopes = nil
		}
		c.ExpiresAt = fromMicros(expires)
		_, err = tx.ExecContext(ctx, "UPDATE codes SET consumed = 1 WHERE grant_id = ? AND consumed = 0", grantID)
		return err
	})
	if err != nil {
		return store.PendingCode{}, err
	}
	return c, nil
}

// PutRefreshToken implements store.RefreshTokens.
func (s *Store) PutRefreshToken(ctx context.Context, t store.RefreshToken) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := mustHaveGrant(ctx, tx, t.GrantID); err != nil {
			return err
		}
		if err := mustNotExist(ctx, tx, "SELECT count(*) FROM refresh_tokens WHERE hash = ?", t.Hash[:]); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at)
			VALUES (?, ?, ?, ?, ?)`, t.Hash[:], t.GrantID, t.ClientID, micros(t.CreatedAt), micros(t.IdleExpiresAt))
		return err
	})
}

// RefreshToken implements store.RefreshTokens. A token whose grant was created in an earlier
// epoch is ErrNotFound: the store was restored since (ADR-0007 §9).
func (s *Store) RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (store.RefreshToken, error) {
	var t store.RefreshToken
	var created, idle, epoch int64
	var rotated sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT r.grant_id, r.client_id, r.created_at, r.idle_expires_at, r.rotated_at, g.epoch
		FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.hash = ?`, hash[:]).
		Scan(&t.GrantID, &t.ClientID, &created, &idle, &rotated, &epoch)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (idle <= micros(now) || epoch < s.epoch)) {
		return store.RefreshToken{}, store.ErrNotFound
	}
	if err != nil {
		return store.RefreshToken{}, fmt.Errorf("sqlite store: refresh token: %w", err)
	}
	t.Hash, t.CreatedAt, t.IdleExpiresAt = hash, fromMicros(created), fromMicros(idle)
	if rotated.Valid {
		t.RotatedAt = fromMicros(rotated.Int64)
	}
	return t, nil
}

// RotateRefreshToken implements store.RefreshTokens: one IMMEDIATE transaction. A reuse commits
// the revocation and still reports ErrReused, as one past MaxRotated does ErrRotatedTooOften.
func (s *Store) RotateRefreshToken(ctx context.Context, r store.RotateRequest) error {
	var ended error // why the rotation revoked the grant instead
	err := s.write(ctx, func(tx *sql.Tx) error {
		var grantID string
		var idle, epoch int64
		var rotated sql.NullInt64
		var successor []byte
		err := tx.QueryRowContext(ctx, `SELECT r.grant_id, r.idle_expires_at, r.rotated_at, r.successor, g.epoch
			FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.hash = ?`, r.Old[:]).
			Scan(&grantID, &idle, &rotated, &successor, &epoch)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (idle <= micros(r.Now) || epoch < s.epoch)) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if r.Next.GrantID != grantID {
			return store.ErrInvalid
		}
		if err := mustNotExist(ctx, tx, "SELECT count(*) FROM refresh_tokens WHERE hash = ?", r.Next.Hash[:]); err != nil {
			return err
		}
		rotating := r.Old[:]
		if rotated.Valid {
			// A retry is allowed only for the immediate predecessor of the current token, within
			// Grace of its own rotation.
			var curRotated sql.NullInt64
			err := tx.QueryRowContext(ctx, "SELECT rotated_at FROM refresh_tokens WHERE hash = ?", successor).Scan(&curRotated)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && (curRotated.Valid || !store.WithinGrace(fromMicros(rotated.Int64), r.Now, r.Grace))) {
				ended = store.ErrReused
				return revokeGrant(ctx, tx, grantID, r.Now)
			}
			if err != nil {
				return err
			}
			rotating = successor
			if _, err := tx.ExecContext(ctx, "UPDATE refresh_tokens SET successor = ? WHERE hash = ?", r.Next.Hash[:], r.Old[:]); err != nil {
				return err
			}
		}
		if r.MaxRotated > 0 {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM refresh_tokens
				WHERE grant_id = ? AND rotated_at IS NOT NULL AND idle_expires_at > ? LIMIT ?)`, grantID, micros(r.Now), r.MaxRotated).Scan(&n); err != nil {
				return err
			}
			if n >= r.MaxRotated {
				ended = store.ErrRotatedTooOften
				return revokeGrant(ctx, tx, grantID, r.Now)
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE refresh_tokens SET rotated_at = ?, successor = ? WHERE hash = ?",
			micros(r.Now), r.Next.Hash[:], rotating); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at)
			VALUES (?, ?, ?, ?, ?)`, r.Next.Hash[:], grantID, r.Next.ClientID, micros(r.Next.CreatedAt), micros(r.Next.IdleExpiresAt)); err != nil {
			return err
		}
		if r.IdPTokens != nil {
			if _, err := tx.ExecContext(ctx, "UPDATE grants SET idp_tokens = ? WHERE id = ?", r.IdPTokens, grantID); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		return ended
	}
	return err
}

// Revocations implements store.Revocations.
func (s *Store) Revocations(ctx context.Context) ([]store.Revocation, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT grant_id, subject, scope, before, at FROM revocations ORDER BY at, seq")
	if err != nil {
		return nil, fmt.Errorf("sqlite store: revocations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.Revocation
	for rows.Next() {
		var r store.Revocation
		var scope string
		var before, at int64
		if err := rows.Scan(&r.GrantID, &r.Subject, &scope, &before, &at); err != nil {
			return nil, err
		}
		r.All = scope == "all"
		r.Before, r.At = fromMicros(before), fromMicros(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Collect implements store.Collector.
func (s *Store) Collect(ctx context.Context, now time.Time) error {
	n := micros(now)
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{"DELETE FROM grants WHERE expires_at <= ?", n}, // cascades to codes and refresh tokens
			{"DELETE FROM codes WHERE expires_at <= ?", n},
			{"DELETE FROM refresh_tokens WHERE idle_expires_at <= ?", n},
			{"DELETE FROM revocations WHERE at <= ? AND grant_id <> ''", micros(now.Add(-store.GrantRevocationRetention))},
			{"DELETE FROM revocations WHERE at <= ? AND grant_id = ''", micros(now.Add(-store.CutOffRetention))},
			{"DELETE FROM consents WHERE expires_at <= ?", n},
			{"DELETE FROM spent_logins WHERE expires_at <= ?", n},
			{"DELETE FROM spent_assertions WHERE expires_at <= ?", n},
			{"DELETE FROM consent_answers WHERE expires_at <= ?", n},
			{"DELETE FROM gateway_events WHERE at <= ?", micros(now.Add(-store.EventRetention))},
			{"DELETE FROM clients WHERE expires_at <= ?", n},
			{"DELETE FROM clients WHERE used_at IS NULL AND created_at <= ?", micros(now.Add(-store.UnusedClientLifetime))},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.arg); err != nil {
				return fmt.Errorf("sqlite store: collect: %w", err)
			}
		}
		return nil
	})
}

// SpendLogin implements store.Logins.
func (s *Store) SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		// One conditional statement (ADR-0007 §2), so it stays atomic under any isolation level: it
		// inserts, or replaces only an expired record; no row affected means a live one exists.
		res, err := tx.ExecContext(ctx, `INSERT INTO spent_logins (hash, expires_at) VALUES (?, ?)
			ON CONFLICT (hash) DO UPDATE SET expires_at = excluded.expires_at WHERE spent_logins.expires_at <= ?`,
			hash[:], micros(expiresAt), micros(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, store.ErrConsumed)
		}
		return nil
	})
}

// SpendAssertion implements store.ClientAssertions, as SpendLogin does for logins.
func (s *Store) SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO spent_assertions (hash, expires_at) VALUES (?, ?)
			ON CONFLICT (hash) DO UPDATE SET expires_at = excluded.expires_at WHERE spent_assertions.expires_at <= ?`,
			hash[:], micros(expiresAt), micros(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, store.ErrConsumed)
		}
		return nil
	})
}

// PriorAnswer implements store.ConsentAnswers.
func (s *Store) PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT allow FROM consent_answers WHERE hash = ? AND expires_at > ?",
		hash[:], micros(now)).Scan(&allow)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("sqlite store: read consent answer: %w", err)
	}
	return allow, true, nil
}

// AnswerFlow implements store.ConsentAnswers.
func (s *Store) AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error) {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return false, false, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		// As SpendLogin: it inserts, or replaces only an expired record; no row affected means a
		// live answer exists, which this transaction then reads.
		res, err := tx.ExecContext(ctx, `INSERT INTO consent_answers (hash, allow, expires_at) VALUES (?, ?, ?)
			ON CONFLICT (hash) DO UPDATE SET allow = excluded.allow, expires_at = excluded.expires_at
			WHERE consent_answers.expires_at <= ?`,
			hash[:], allow, micros(expiresAt), micros(now))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			answer, first = allow, true
			return nil
		}
		first = false
		return tx.QueryRowContext(ctx, "SELECT allow FROM consent_answers WHERE hash = ?", hash[:]).Scan(&answer)
	})
	if err != nil {
		return false, false, err
	}
	return answer, first, nil
}

// PublishEvent implements store.Events.
func (s *Store) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	if err := e.CheckNew(); err != nil {
		return 0, err
	}
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO gateway_events (resource, caller, upstream, kind, replica, at)
			VALUES (?, ?, ?, ?, ?, ?) RETURNING id`, e.Resource, e.Caller, e.Upstream, e.Kind, e.Replica, micros(e.At)).Scan(&id)
	})
	if err != nil {
		return 0, fmt.Errorf("sqlite store: publish event: %w", err)
	}
	return id, nil
}

// EventsSince implements store.Events.
func (s *Store) EventsSince(ctx context.Context, after int64, limit int) ([]store.Event, int64, error) {
	var newest int64
	if err := s.db.QueryRowContext(ctx, "SELECT coalesce(max(id), 0) FROM gateway_events").Scan(&newest); err != nil {
		return nil, 0, fmt.Errorf("sqlite store: read events: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, resource, caller, upstream, kind, replica, at FROM gateway_events
		WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("sqlite store: read events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var events []store.Event
	for rows.Next() {
		var e store.Event
		var at int64
		if err := rows.Scan(&e.ID, &e.Resource, &e.Caller, &e.Upstream, &e.Kind, &e.Replica, &at); err != nil {
			return nil, 0, fmt.Errorf("sqlite store: read events: %w", err)
		}
		e.At = fromMicros(at)
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("sqlite store: read events: %w", err)
	}
	return events, newest, nil
}

// RememberConsent implements store.Consents.
func (s *Store) RememberConsent(ctx context.Context, c store.Consent) error {
	if err := c.CheckNew(); err != nil {
		return err
	}
	k := c.Key
	scopes, err := json.Marshal(c.Scopes)
	if err != nil {
		return err
	}
	var marked *int64 // records_lifetime_at: see migration v8
	if c.RecordsLifetime {
		marked = new(micros(c.ApprovedAt))
	}
	var shown, shownAt *int64 // see migration v9
	if c.Lifetime != 0 {
		shown, shownAt = new(c.Lifetime.Microseconds()), new(micros(c.ApprovedAt))
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		var n int // as CreateGrant
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM revocations WHERE (subject = ? OR scope = 'all') AND before > ?",
			k.Subject, micros(c.ApprovedAt)).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return store.ErrRevoked
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at,
				shown_lifetime, shown_lifetime_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
				scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at,
				records_lifetime_at = excluded.records_lifetime_at, shown_lifetime = excluded.shown_lifetime, shown_lifetime_at = excluded.shown_lifetime_at`,
			k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource, string(scopes), micros(c.ApprovedAt), micros(c.ExpiresAt), marked, shown, shownAt)
		return err
	})
}

// Consent implements store.Consents.
func (s *Store) Consent(ctx context.Context, k store.ConsentKey) (store.Consent, error) {
	var scopes string
	var approved, expires int64
	var marked bool
	var shown sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT scopes, approved_at, expires_at, records_lifetime_at IS approved_at,
			CASE WHEN shown_lifetime_at IS approved_at THEN shown_lifetime END FROM consents
		WHERE issuer = ? AND subject = ? AND client_id = ? AND redirect = ? AND resource = ?`,
		k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource).Scan(&scopes, &approved, &expires, &marked, &shown)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Consent{}, store.ErrNotFound
	}
	if err != nil {
		return store.Consent{}, err
	}
	c := store.Consent{Key: k, ApprovedAt: fromMicros(approved), ExpiresAt: fromMicros(expires), RecordsLifetime: marked,
		Lifetime: store.LifetimeRead(time.Duration(shown.Int64) * time.Microsecond)}
	if err := json.Unmarshal([]byte(scopes), &c.Scopes); err != nil {
		return store.Consent{}, fmt.Errorf("sqlite store: consent scopes: %w", err)
	}
	return c, nil
}

// revokeGrant revokes grant id as of at, for RevokeGrant and a reused refresh token alike: its
// user's consents to its client are forgotten, the grant goes with its code and refresh tokens (ON
// DELETE CASCADE), and every token issued up to at is refused. ErrNotFound when there is no such grant.
func revokeGrant(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	if err := forgetGrant(ctx, tx, id); err != nil {
		return err
	}
	return endGrant(ctx, tx, id, at)
}

// endGrant deletes grant id with its code and refresh tokens (ON DELETE CASCADE) and refuses every
// token issued up to at; revokeGrant is endGrant after forgetting the consents, and the grant cap
// (CreateGrant) is endGrant alone. ErrNotFound when there is no such grant.
func endGrant(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM grants WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO revocations (grant_id, subject, before, at) VALUES (?, '', ?, ?)",
		id, micros(at), micros(at))
	return err
}

// forgetGrant deletes the consents of a grant's user and client, before the grant itself goes.
func forgetGrant(ctx context.Context, tx *sql.Tx, grantID string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM consents WHERE (issuer, subject, client_id) IN
		(SELECT issuer, subject, client_id FROM grants WHERE id = ?)`, grantID)
	return err
}

// mustNotExist runs a count query and returns ErrExists when it counts a row; postgres's
// mustNotExist is its EXISTS-query twin.
func mustNotExist(ctx context.Context, tx *sql.Tx, query string, arg any) error {
	var n int
	if err := tx.QueryRowContext(ctx, query, arg).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return store.ErrExists
	}
	return nil
}

func mustHaveGrant(ctx context.Context, tx *sql.Tx, id string) error {
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM grants WHERE id = ?", id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// Times are stored as UTC microseconds (store.go: adapters may keep microsecond precision);
// integers compare correctly whatever zone the caller used.
func micros(t time.Time) int64     { return t.UnixMicro() }
func fromMicros(v int64) time.Time { return time.UnixMicro(v).UTC() }
func nonNil(s []string) []string   { return append([]string{}, s...) }

// blob keeps nil as SQL NULL rather than an empty blob.
func blob(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

// removeProbe is os.Remove; tests replace it to fail the write probe's cleanup, which only an
// append-only directory does on a real file system.
var removeProbe = os.Remove

// probeWritable fails early, naming the state directory, never its path, when the proxy cannot write
// its state.
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".write-probe-*")
	if err != nil {
		return fmt.Errorf("sqlite store: the state directory is not writable: %w", logging.FileError(err))
	}
	name := f.Name()
	_ = f.Close()
	if err := removeProbe(name); err != nil {
		return fmt.Errorf("sqlite store: the state directory: %w", logging.FileError(err))
	}
	return nil
}

// databaseFileError names the database file, or one of its side files, by name and the cause, never
// its path (security invariant 2).
func databaseFileError(name string, err error) error {
	return fmt.Errorf("sqlite store: database file %q: %w", name, logging.FileError(err))
}

// chmodDatabaseFile and closeDatabaseFile are (*os.File).Chmod and Close; tests replace them to fail
// ensureFile's chmod and close, which on a file the proxy just opened only a fault does.
var (
	chmodDatabaseFile = (*os.File).Chmod
	closeDatabaseFile = (*os.File).Close
)

// ensureFile creates the database file with mode 0600, or tightens an existing one, together with
// leftover -wal and -shm files. SQLite creates new -wal and -shm files with the database file's
// mode.
func ensureFile(path string) error {
	for _, side := range []string{path + "-wal", path + "-shm"} {
		if err := os.Chmod(side, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return databaseFileError(filepath.Base(side), err)
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the operator's state directory
	if err != nil {
		return databaseFileError(filepath.Base(path), err)
	}
	if err := chmodDatabaseFile(f, 0o600); err != nil {
		_ = f.Close()
		return databaseFileError(filepath.Base(path), err)
	}
	if err := closeDatabaseFile(f); err != nil {
		return databaseFileError(filepath.Base(path), err)
	}
	return nil
}

// deleteUnusedSQL makes room for a new client. It walks clients_expires and stops at the last row
// it deletes, reading only the rows up to it, used ones included: used_at comes after metadata in a row,
// so a scan would read every client's whole metadata, up to 28 KiB each, while it holds the one writer.
// postgres's CreateClient has its twin.
const deleteUnusedSQL = `DELETE FROM clients WHERE id IN (SELECT id FROM clients INDEXED BY clients_expires
	WHERE used_at IS NULL AND expires_at > ? ORDER BY expires_at, id LIMIT ?) RETURNING id`

// evictUnused deletes the n unused clients that expire first of those live at at, or all there are when
// fewer, and returns their IDs.
func evictUnused(ctx context.Context, tx *sql.Tx, at time.Time, n int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, deleteUnusedSQL, micros(at), n)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() { // as in capPool: a second copy
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// CreateClient implements store.Clients.
func (s *Store) CreateClient(ctx context.Context, c store.Client, max int) ([]string, error) {
	if err := c.CheckNew(); err != nil {
		return nil, err
	}
	var evicted []string
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := mustNotExist(ctx, tx, "SELECT count(*) FROM clients WHERE id = ?", c.ID); err != nil {
			return err
		}
		if max > 0 {
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM clients WHERE expires_at > ?", micros(c.CreatedAt)).Scan(&n); err != nil {
				return err
			}
			if over := n - max + 1; over > 0 {
				ids, err := evictUnused(ctx, tx, c.CreatedAt, over)
				if err != nil {
					return err
				}
				if len(ids) < over {
					return store.ErrFull // rolls the deletion back
				}
				evicted = ids
			}
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO clients (id, metadata, created_at, expires_at) VALUES (?, ?, ?, ?)",
			c.ID, c.Metadata, micros(c.CreatedAt), micros(c.ExpiresAt))
		return err
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

// Client implements store.Clients.
func (s *Store) Client(ctx context.Context, id string) (store.Client, error) {
	var c store.Client
	var created, expires int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT id, metadata, created_at, used_at, expires_at FROM clients WHERE id = ?", id).
		Scan(&c.ID, &c.Metadata, &created, &used, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Client{}, store.ErrNotFound
	}
	if err != nil {
		return store.Client{}, fmt.Errorf("sqlite store: client: %w", err)
	}
	c.CreatedAt, c.ExpiresAt = fromMicros(created), fromMicros(expires)
	if used.Valid {
		c.UsedAt = fromMicros(used.Int64)
	}
	return c, nil
}

// UseClient implements store.Clients. A use that changes nothing (already used, and not extending
// by at least minExtension) does not write, so it costs no write-counter update.
func (s *Store) UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error {
	c, err := s.Client(ctx, id)
	if err != nil {
		return err
	}
	extend := !expires.Before(c.ExpiresAt.Add(minExtension))
	if !c.UsedAt.IsZero() && !extend {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE clients SET used_at = coalesce(used_at, ?),
			expires_at = CASE WHEN ? >= expires_at + ? THEN ? ELSE expires_at END WHERE id = ?`,
			micros(now), micros(expires), minExtension.Microseconds(), micros(expires), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}
