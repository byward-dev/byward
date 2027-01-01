package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
)

// Restore detection (ADR-0007 §9, amended for #1318). Every write increments meta.writes and mirrors
// it twice: to the next-counter file before the commit, as the write it is about to make, and to the
// counter file after it, as the write it made; see Store.write. A stop between the two leaves the
// next-counter file alone ahead of the database, by one: that is no restore.

const nextSuffix = ".next"

// NextCounterFile is the file beside counterFile that names the write about to be committed.
func NextCounterFile(counterFile string) string { return counterFile + nextSuffix }

// detectRestore compares the database's write counter with its two mirrors (ADR-0007 §9), then
// brings both up to date. Unlike another write, it fails when the counter file cannot be written before
// its commit. After it, what was found is accepted and must reach the caller: a failure is then logged
// only, as any write's is.
func (s *Store) detectRestore(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		// Under the write lock: no other process commits a write, or writes either file, meanwhile.
		mirror, _, err := readCounter(s.counterFile) // 0 for no file
		if err != nil {
			return err
		}
		next, _, err := readCounter(NextCounterFile(s.counterFile))
		if err != nil {
			return err
		}
		var writes int64
		if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'writes'").Scan(&writes); err != nil {
			return err
		}
		s.interrupted = next == writes+1 && mirror <= writes
		seen := max(mirror, next)
		s.counterMissing = seen < writes // the next-counter file alone finds a restore too
		s.restored = seen > writes && !s.interrupted
		if s.interrupted {
			seen = writes
		}
		// Before anything is committed: were the counter file found unwritable only afterwards, Open would
		// fail with what it found already accepted, and the next start would not report it. The value is one
		// that leads the next start to the same finding, should this one stop here. Stopped between the
		// next-counter file and the commit, it leaves a write cut off: missing files are then reported as that.
		if err := writeMirror(s.counterFile, seen); err != nil {
			return err
		}
		if s.restored {
			// Counting goes on from the highest write seen, not from the copy's: a later restore of a
			// copy newer than this one is then behind the mirrors too.
			if _, err := tx.ExecContext(ctx, "UPDATE meta SET value = ? WHERE key = 'writes'", seen); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE meta SET value = value + 1 WHERE key = 'epoch'"); err != nil {
				return err
			}
			// Revocations recorded after the backup are lost with it, and with them the consents
			// they forgot; every remembered consent goes, so users answer the page again (fail safe).
			if _, err := tx.ExecContext(ctx, "DELETE FROM consents"); err != nil {
				return err
			}
		}
		// This transaction rewrites both mirrors from the database's counter, so the restored copy is
		// accepted from now on and the next start is normal.
		return tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'epoch'").Scan(&s.epoch)
	})
}

// Startup is what Open found about the database's history; the caller logs and audits it
// (ADR-0021 §3, "store restore").
type Startup struct {
	// Restored: the database was behind its counter mirror, so it came from an older copy; the
	// epoch was bumped and older refresh tokens stopped working.
	Restored bool
	// CounterMissing: the database has writes but no counter file that knows of them. That is a start after the file
	// was lost or moved, and also how a restore together with the counter file looks.
	CounterMissing bool
	// Interrupted: a write was cut off before its commit, as by a kill. A copy exactly one write
	// old, put back after a stop between a commit and its mirror, looks the same: the files cannot
	// tell, so it is not taken for a restore, and the caller warns.
	Interrupted bool
	// Epoch is the current store epoch.
	Epoch int64
}

// Startup reports what Open found.
func (s *Store) Startup() Startup {
	return Startup{Restored: s.restored, CounterMissing: s.counterMissing, Interrupted: s.interrupted, Epoch: s.epoch}
}

// readCounter returns the mirrored write counter, or false when there is no mirror yet.
func readCounter(path string) (int64, bool, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's counter file
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, counterFileError(err)
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v < 0 {
		name := "the counter file"
		if strings.HasSuffix(path, nextSuffix) {
			name = `the next-counter file, the counter file's name with "` + nextSuffix + `",`
		}
		return 0, false, errors.New("sqlite store: " + name + " is corrupt; remove it to accept the database as it is")
	}
	return v, true, nil
}

// counterFileError names the counter file by its role and the cause, never its path
// (security invariant 2).
func counterFileError(err error) error {
	return fmt.Errorf("sqlite store: counter file: %w", logging.FileError(err))
}

// syncCounterFile and closeCounterFile are (*os.File).Sync and Close; tests replace them to fail
// writeCounter's sync and close of the temporary file, which only a fault does.
var (
	syncCounterFile  = (*os.File).Sync
	closeCounterFile = (*os.File).Close
)

// writeMirror is writeCounter; tests replace it to act inside a write, before or after its commit.
var writeMirror = writeCounter

// writeCounter replaces the mirror atomically (temporary file, then rename).
func writeCounter(path string, v int64) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".counter-*")
	if err != nil {
		return counterFileError(err)
	}
	_, werr := tmp.WriteString(strconv.FormatInt(v, 10) + "\n")
	serr := syncCounterFile(tmp) // a power loss must not leave an empty file, which Open refuses
	cerr := closeCounterFile(tmp)
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		// Each is stripped: FileError of a join keeps only its first path error's cause.
		return counterFileError(errors.Join(logging.FileError(werr), logging.FileError(serr), logging.FileError(cerr)))
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return counterFileError(err)
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the operator's counter directory
	if err != nil {
		return fmt.Errorf("sqlite store: counter directory: %w", logging.FileError(err))
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil || cerr != nil {
		return fmt.Errorf("sqlite store: counter directory: %w", errors.Join(logging.FileError(serr), logging.FileError(cerr)))
	}
	return nil
}
