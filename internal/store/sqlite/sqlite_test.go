package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
)

// bounded is the context for Open: with a single connection, a statement issued outside the open
// transaction waits forever; the deadline turns that into a quick failure.
func bounded(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func grant(id, subject string) store.Grant {
	return store.Grant{ID: id, ClientID: "c", Subject: subject, Issuer: "https://idp.example/v2.0",
		Resource: "https://mcp.example.com/mcp", Scopes: []string{"mcp"}, CreatedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}
}

func open(t *testing.T, dir, counter string) *Store {
	t.Helper()
	s, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// Two stores on one database file, as two replicas would be, rotate the same refresh token at once
// with no grace window. IMMEDIATE transactions serialize them: exactly one wins, and its reuse by
// the others revokes the grant. storetest cannot show this: one store has one connection, so the
// pool queues the calls before SQLite's locking is involved.
func TestRotateRacingAcrossProcessesHasOneWinner(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	a, b := open(t, dir, counter), open(t, dir, counter)
	if _, _, err := a.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	t1 := store.RefreshToken{Hash: sha256.Sum256([]byte("t1")), GrantID: "g1", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, a.PutRefreshToken(ctx, t1))
	const n = 10
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		s := a
		if i%2 == 1 {
			s = b
		}
		wg.Go(func() {
			<-start
			next := store.RefreshToken{Hash: sha256.Sum256(fmt.Appendf(nil, "next-%d", i)), GrantID: "g1", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
			errs[i] = s.RotateRefreshToken(ctx, store.RotateRequest{Old: t1.Hash, Next: next, Now: t0.Add(time.Minute)})
		})
	}
	close(start)
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, store.ErrReused) && !errors.Is(err, store.ErrNotFound):
			t.Fatalf("a rotation failed with %v (want ErrReused, or ErrNotFound once the grant is gone)", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d of %d concurrent rotations won, want exactly 1", wins, n)
	}
	if _, err := a.Grant(ctx, "g1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the grant survived the reuse: %v", err)
	}
}

// The lock test the conformance suite cannot replace (#50): two stores on one database file, as two
// processes would be, race CreateGrant against RevokeSubject one pair at a time. IMMEDIATE
// transactions serialize each pair, so no covered grant survives.
func TestRevokeSubjectRacingCreateGrantAcrossProcessesLeavesNoCoveredGrant(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	a, b := open(t, dir, counter), open(t, dir, counter)
	const rounds = 100
	before := t0.Add(time.Hour)
	for i := range rounds {
		subject := fmt.Sprintf("tid:u%d", i)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if _, _, err := a.CreateGrant(ctx, grant(subject, subject), 0); err != nil && !errors.Is(err, store.ErrRevoked) {
				t.Errorf("CreateGrant %s: %v", subject, err)
			}
		})
		wg.Go(func() {
			<-start
			if _, err := b.RevokeSubject(ctx, subject, before, before); err != nil {
				t.Errorf("RevokeSubject %s: %v", subject, err)
			}
		})
		close(start)
		wg.Wait() // only the two calls of this round compete, well inside the busy timeout
		if _, err := a.Grant(ctx, subject); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("grant %s survived its subject's cut-off: %v", subject, err)
		}
	}
}

// The operator's revoke-all runs as a second process beside the proxy: whatever the interleaving, a
// grant created before its cut-off never survives it.
func TestRevokeAllRacingCreateGrantAcrossProcessesLeavesNoCoveredGrant(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	proxy, operator := open(t, dir, counter), open(t, dir, counter)
	const rounds = 100
	for i := range rounds {
		id := fmt.Sprintf("tid:u%d", i)
		g := grant(id, id)
		g.CreatedAt = t0.Add(time.Duration(i) * time.Hour) // each round's cut-off covers only its own grant
		g.ExpiresAt = g.CreatedAt.Add(time.Hour)
		before := g.CreatedAt.Add(time.Minute)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if _, _, err := proxy.CreateGrant(ctx, g, 0); err != nil && !errors.Is(err, store.ErrRevoked) {
				t.Errorf("CreateGrant %s: %v", id, err)
			}
		})
		wg.Go(func() {
			<-start
			if err := operator.RevokeAll(ctx, before, before); err != nil {
				t.Errorf("RevokeAll: %v", err)
			}
		})
		close(start)
		wg.Wait()
		if _, err := proxy.Grant(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("grant %s survived revoke-all: %v", id, err)
		}
	}
}

// Operators back the database up by this file name (docs/how-to/state.md).
func TestTheDatabaseFileOperatorsBackUpIsNamedBywardDB(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := open(t, dir, filepath.Join(t.TempDir(), "writes"))
	if _, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "byward.db")); err != nil {
		t.Fatalf("want byward.db in the state directory (docs/how-to/state.md backs it up by name): %v", err)
	}
}

func TestDatabaseFilesAreOwnerOnly(t *testing.T) {
	files := []string{fileName, fileName + "-wal", fileName + "-shm"}
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"created by Open", func(*testing.T, string) {}},
		{"left behind with mode 0644", func(t *testing.T, dir string) {
			must(t, os.MkdirAll(dir, 0o700))
			for _, f := range files {
				must(t, os.WriteFile(filepath.Join(dir, f), nil, 0o644)) //nolint:gosec // G306: the loose mode under test
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			tc.setup(t, dir)
			s := open(t, dir, filepath.Join(t.TempDir(), "writes"))
			if _, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o700 {
				t.Fatalf("state directory mode %v, want 0700", fi.Mode().Perm())
			}
			for _, f := range files {
				fi, err := os.Stat(filepath.Join(dir, f))
				if err != nil {
					t.Fatalf("%s: %v", f, err)
				}
				if fi.Mode().Perm() != 0o600 {
					t.Errorf("%s has mode %v, want 0600", f, fi.Mode().Perm())
				}
			}
		})
	}
}

func TestOpenRefusesBadPaths(t *testing.T) {
	cases := []struct {
		name string
		opts func(dir, other string) Options // dir and other are distinct temporary directories
		want string
	}{
		{"relative state directory", func(_, o string) Options { return Options{Dir: "state", CounterFile: filepath.Join(o, "w")} }, "must be absolute"},
		{"relative counter file", func(d, _ string) Options { return Options{Dir: d, CounterFile: "writes"} }, "must be absolute"},
		{"? in the path", func(d, o string) Options {
			return Options{Dir: filepath.Join(d, "a?b"), CounterFile: filepath.Join(o, "w")}
		}, "must not contain"},
		{"counter file inside the state directory", func(d, _ string) Options { return Options{Dir: d, CounterFile: filepath.Join(d, "writes")} }, "outside the state directory"},
		{"counter file deeper inside", func(d, _ string) Options { return Options{Dir: d, CounterFile: filepath.Join(d, "sub", "writes")} }, "outside the state directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Open(bounded(t), tc.opts(t.TempDir(), t.TempDir()))
			if err == nil {
				must(t, s.Close())
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A '%' is an ordinary character: the database must be the file ensureFile prepared, not a
// percent-decoded other path (regression: the DSN was a file: URI).
func TestPercentInThePathOpensThatFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x%2541")
	s := open(t, dir, filepath.Join(t.TempDir(), "writes"))
	if _, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, fileName))
	if err != nil || fi.Size() == 0 {
		t.Fatalf("database not in %s: %v, %v", dir, fi, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "x%41")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a percent-decoded path was used: %v", err)
	}
}

func TestEmptyDirMeansTheDefaultStateDirectory(t *testing.T) {
	if _, err := os.Stat(DefaultDir); err == nil || os.Geteuid() == 0 {
		t.Skip("would use the real " + DefaultDir)
	}
	counter := filepath.Join(t.TempDir(), "w")
	if opts, err := (Options{CounterFile: counter}).validate(); err != nil || opts.Dir != DefaultDir {
		t.Fatalf("validate = %+v, %v; want the state directory %s", opts, err, DefaultDir)
	}
	_, err := Open(bounded(t), Options{CounterFile: counter})
	if err == nil {
		t.Fatal("Open succeeded without a writable default state directory")
	}
	// The directory is named by what it is, never by its path (security invariant 2, #575).
	if !strings.Contains(err.Error(), "sqlite store: state directory: ") || strings.Contains(err.Error(), "/") {
		t.Fatalf("err = %v, want a state-directory error without a path", err)
	}
}

// A side file Open cannot tighten, such as a symlink loop that startup's Open meets before any check,
// is named by its quoted name, never its path (security invariant 2, #575).
func TestASideFileOpenCannotTightenIsNamedWithoutItsPath(t *testing.T) {
	for _, side := range []string{fileName + "-wal", fileName + "-shm"} {
		t.Run(side, func(t *testing.T) {
			dir := t.TempDir()
			must(t, os.Symlink(side, filepath.Join(dir, side)))
			err := openErr(t, dir)
			if want := `sqlite store: database file "` + side + `": too many levels of symbolic links`; err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// A write probe that cannot be removed fails Open naming the state directory and the cause, never
// the path the remove quotes (security invariant 2, #575). probe_darwin_test.go makes the same
// failure on a real file system.
func TestAWriteProbeThatCannotBeRemovedFailsOpenWithoutItsPath(t *testing.T) {
	t.Cleanup(func() { removeProbe = os.Remove })
	removeProbe = func(name string) error { return &fs.PathError{Op: "remove", Path: name, Err: syscall.EPERM} }
	dir := t.TempDir()
	err := openErr(t, dir)
	if want := "sqlite store: the state directory: " + syscall.EPERM.Error(); err == nil || err.Error() != want || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

// openErr opens a store in dir, its counter file elsewhere, where the test expects Open to fail,
// and returns Open's error; a store that opens anyway is closed.
func openErr(t *testing.T, dir string) error {
	t.Helper()
	s, err := Open(bounded(t), Options{Dir: dir, CounterFile: filepath.Join(t.TempDir(), "w")})
	if err == nil {
		_ = s.Close()
	}
	return err
}

// A database file the proxy cannot tighten or close is named by its quoted name and the cause, never
// its path (security invariant 2, #600): only a fault fails either on a file it just opened.
func TestADatabaseFileThatCannotBeTightenedOrClosedIsNamedWithoutItsPath(t *testing.T) {
	t.Cleanup(func() { chmodDatabaseFile, closeDatabaseFile = (*os.File).Chmod, (*os.File).Close })
	for _, tc := range []struct {
		name    string
		breakIt func()
	}{
		{"tighten", func() {
			chmodDatabaseFile = func(f *os.File, _ os.FileMode) error {
				return &fs.PathError{Op: "chmod", Path: f.Name(), Err: syscall.EIO}
			}
		}},
		{"close", func() {
			closeDatabaseFile = func(f *os.File) error {
				_ = f.Close()
				return &fs.PathError{Op: "close", Path: f.Name(), Err: syscall.EIO}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chmodDatabaseFile, closeDatabaseFile = (*os.File).Chmod, (*os.File).Close
			tc.breakIt()
			err := openErr(t, t.TempDir())
			if want := `sqlite store: database file "byward.db": ` + syscall.EIO.Error(); err == nil || err.Error() != want || !errors.Is(err, syscall.EIO) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// A database file an operator command cannot stat, such as a symlink loop, is named by its quoted
// name and the cause, never its path (security invariant 2, #600). present is called directly: through
// Open, ensureFile reports the same loop, so a present that missed it would pass.
func TestADatabaseFileAnOperatorOpenCannotStatIsNamedWithoutItsPath(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Symlink(fileName, filepath.Join(dir, fileName)))
	err := present(bounded(t), filepath.Join(dir, fileName))
	if want := `sqlite store: database file "byward.db": too many levels of symbolic links`; err == nil || err.Error() != want || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("present = %v, want %q", err, want)
	}
}

func TestUnwritableStateDirectoryFailsOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a directory needs x; read-only on purpose
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: directory mode, restored for cleanup
	err := openErr(t, dir)
	if err == nil || err.Error() != "sqlite store: the state directory is not writable: permission denied" || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("err = %v, want the state directory named unwritable, by what it is, never its path", err)
	}
}

func TestStateSurvivesReopen(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	s := open(t, dir, counter)
	if _, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	must(t, s.Close())
	again := open(t, dir, counter)
	if again.Startup().Restored || again.Startup().Epoch != 1 {
		t.Fatalf("reopen: restored=%v epoch=%d, want a normal start", again.Startup().Restored, again.Startup().Epoch)
	}
	if _, err := again.Grant(ctx, "g1"); err != nil {
		t.Fatalf("grant lost across reopen: %v", err)
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	dir := t.TempDir()
	db := rawDB(t, dir)
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion()+1)); err != nil {
		t.Fatal(err)
	}
	must(t, db.Close())
	err := openErr(t, dir)
	if err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("err = %v, want the downgrade refusal", err)
	}
}

// L152: an operator command's open (MustExist) finds the store, or fails having created and written
// nothing: no state directory, no database file, no change to a file that is there, and the counter
// file neither created nor rewritten. It never migrates: another schema version is refused and
// stays as it was.
func TestAnOperatorOpenFindsTheStoreOrCreatesNothing(t *testing.T) {
	// storeAt is a store a proxy made, set to schema v, its file mode loosened so that a refused open
	// that prepared the file (Open sets 0600) shows.
	storeAt := func(v int) func(*testing.T, string) string {
		return func(t *testing.T, dir string) string {
			must(t, open(t, dir, filepath.Join(t.TempDir(), "w")).Close())
			db := rawDB(t, dir)
			_, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", v))
			must(t, err)
			must(t, db.Close())
			must(t, os.Chmod(filepath.Join(dir, fileName), 0o644)) //nolint:gosec // G302: a mode Open must not change
			return dir
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, dir string) string // the state directory to open
		is      error                                 // the sentinel the refusal wraps; nil when Open succeeds or for another error
		want    string                                // in the error; "" when Open succeeds
	}{
		{"no state directory", func(t *testing.T, dir string) string { return filepath.Join(dir, "missing") }, store.ErrNoStore, "byward.db is missing"},
		{"an empty state directory", func(t *testing.T, dir string) string { return dir }, store.ErrNoStore, "byward.db is missing"},
		{"a state directory that is a file", func(t *testing.T, dir string) string {
			f := filepath.Join(dir, "file")
			must(t, os.WriteFile(f, nil, 0o600))
			return f
		}, store.ErrNoStore, "the state directory, or a directory above it, is not a directory"},
		{"an empty database file", func(t *testing.T, dir string) string {
			must(t, os.WriteFile(filepath.Join(dir, fileName), nil, 0o600))
			return dir
		}, store.ErrNoStore, "byward.db holds no byward schema"},
		{"another program's database", func(t *testing.T, dir string) string {
			db := rawDB(t, dir)
			_, err := db.Exec("CREATE TABLE notes (body TEXT); INSERT INTO notes VALUES ('kept')")
			must(t, err)
			must(t, db.Close())
			must(t, os.Chmod(filepath.Join(dir, fileName), 0o600)) // as Open would leave it, so only a content change shows
			return dir
		}, store.ErrNoStore, "byward.db holds no byward schema"},
		{"a file that is not a database", func(t *testing.T, dir string) string {
			must(t, os.WriteFile(filepath.Join(dir, fileName), []byte(strings.Repeat("not a database ", 100)), 0o600))
			return dir
		}, nil, "sqlite store: read schema version: file is not a database"}, // the normal open's wording, as at a proxy start
		{"a store file it cannot write", func(t *testing.T, dir string) string {
			if os.Geteuid() == 0 {
				t.Skip("root writes a read-only file")
			}
			storeAt(schemaVersion())(t, dir)
			must(t, os.Chmod(filepath.Join(dir, fileName), 0o444)) //nolint:gosec // G302: a read-only store file
			return dir
		}, nil, `sqlite store: database file "byward.db": permission denied`},
		{"an older schema", storeAt(schemaVersion() - 1), store.ErrOlderSchema, fmt.Sprintf("v%d, this byward's v%d", schemaVersion()-1, schemaVersion())},
		{"a newer schema", storeAt(schemaVersion() + 1), store.ErrNewerSchema, fmt.Sprintf("v%d, this byward's v%d", schemaVersion()+1, schemaVersion())},
		{"the store", storeAt(schemaVersion()), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.prepare(t, t.TempDir())
			counter := filepath.Join(t.TempDir(), "writes")
			must(t, os.WriteFile(counter, []byte("7\n"), 0o600)) // another store's mirror, as beside a mistyped directory
			before := snapshot(t, dir)
			s, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter, MustExist: true})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Open(MustExist) on the store: %v", err)
				}
				must(t, s.Close())
				return
			}
			if err == nil {
				must(t, s.Close())
				t.Fatal("Open(MustExist) succeeded")
			}
			for _, sentinel := range []error{store.ErrNoStore, store.ErrOlderSchema, store.ErrNewerSchema} {
				if errors.Is(err, sentinel) != (sentinel == tc.is) {
					t.Errorf("Open(MustExist) = %v; errors.Is(%v) = %v, want %v", err, sentinel, errors.Is(err, sentinel), sentinel == tc.is)
				}
			}
			// Named by what it is, never by its path (security invariant 2, #575).
			if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), counter) {
				t.Errorf("Open(MustExist) = %v; want it to say %q, without any path", err, tc.want)
			}
			if after := snapshot(t, dir); after != before {
				t.Errorf("the state directory changed:\n%s\nthen\n%s", before, after)
			}
			if b, err := os.ReadFile(filepath.Clean(counter)); err != nil || string(b) != "7\n" {
				t.Errorf("the counter file was rewritten: %q (%v)", b, err)
			}
		})
	}
}

// L152, ADR-0007 §9: an operator command's open finds a restore as the proxy's start does, so its
// write cannot move the counter mirror back to the restored copy and hide the restore from the next
// start.
func TestAnOperatorOpenFindsARestore(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	s := open(t, dir, counter)
	if _, _, err := s.CreateGrant(ctx, grant("old", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	must(t, s.Close())
	backup := copyDB(t, dir)
	s = open(t, dir, counter)
	if _, _, err := s.CreateGrant(ctx, grant("after-backup", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	must(t, s.Close())
	restoreDB(t, backup, dir)

	op, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter, MustExist: true})
	if err != nil {
		t.Fatal(err)
	}
	if !op.Startup().Restored || op.Startup().Epoch != 2 {
		t.Fatalf("operator open: restored=%v epoch=%d, want the restore found and epoch 2", op.Startup().Restored, op.Startup().Epoch)
	}
	must(t, op.RevokeAll(ctx, t0, t0))
	must(t, op.Close())
	if next := open(t, dir, counter).Startup(); next.Restored || next.Epoch != 2 {
		t.Fatalf("the next start: restored=%v epoch=%d, want epoch 2 kept", next.Restored, next.Epoch)
	}
}

// snapshot describes path for a before-and-after comparison: missing, a file's size, or a
// directory's entries with their sizes, modes and contents.
func snapshot(t *testing.T, path string) string {
	t.Helper()
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case err != nil:
		t.Fatal(err)
	case !fi.IsDir():
		return fmt.Sprintf("file of %d bytes", fi.Size())
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(filepath.Join(path, e.Name())) //nolint:gosec // G304: test files
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %d %v sha256:%x\n", e.Name(), info.Size(), info.Mode(), sha256.Sum256(content))
	}
	return "directory:\n" + b.String()
}

// ADR-0007 §9: a database restored from an older copy is behind the counter mirror; Open bumps the
// epoch, refresh tokens from older epochs stop working, and grants made afterwards work.
func TestRestoredDatabaseStartsANewEpochOnce(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	s := open(t, dir, counter)
	if _, _, err := s.CreateGrant(ctx, grant("old", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	old := store.RefreshToken{Hash: sha256.Sum256([]byte("old")), GrantID: "old", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	if err := s.PutRefreshToken(ctx, old); err != nil {
		t.Fatal(err)
	}
	forgotten := store.Consent{Key: store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: "tid:a", ClientID: "c", Redirect: "http://127.0.0.1/cb",
		Resource: "https://mcp.example.com/mcp"}, Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	must(t, s.RememberConsent(ctx, forgotten))
	must(t, s.Close())
	backup := copyDB(t, dir) // the operator's backup

	s = open(t, dir, counter)
	if _, _, err := s.CreateGrant(ctx, grant("after-backup", "tid:a"), 0); err != nil {
		t.Fatal(err)
	}
	must(t, s.Close())
	restoreDB(t, backup, dir) // restore by file copy, counter file untouched

	r := open(t, dir, counter)
	if !r.Startup().Restored || r.Startup().Epoch != 2 {
		t.Fatalf("restored=%v epoch=%d, want a detected restore and epoch 2", r.Startup().Restored, r.Startup().Epoch)
	}
	rotate := store.RotateRequest{Old: old.Hash, Now: t0, Grace: 30 * time.Second,
		Next: store.RefreshToken{Hash: sha256.Sum256([]byte("old-next")), GrantID: "old", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}}
	if err := r.RotateRefreshToken(ctx, rotate); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rotating a refresh token from the old epoch: %v, want ErrNotFound", err)
	}
	if _, err := r.RefreshToken(ctx, old.Hash, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("refresh token from the old epoch: %v, want ErrNotFound", err)
	}
	if _, err := r.Consent(ctx, forgotten.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a remembered consent survived the restore: %v (a revoke-user after the backup would come undone)", err)
	}
	g, _, err := r.CreateGrant(ctx, grant("new", "tid:a"), 0)
	if err != nil || g.Epoch != 2 {
		t.Fatalf("new grant: %+v, %v; want epoch 2", g, err)
	}
	fresh := store.RefreshToken{Hash: sha256.Sum256([]byte("new")), GrantID: "new", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	if err := r.PutRefreshToken(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RefreshToken(ctx, fresh.Hash, t0); err != nil {
		t.Fatalf("refresh token of the new epoch: %v", err)
	}
	must(t, r.Close())

	// The restore is accepted once: the next start is normal.
	next := open(t, dir, counter)
	if next.Startup().Restored || next.Startup().Epoch != 2 {
		t.Fatalf("restart after the restore: restored=%v epoch=%d, want a normal start at epoch 2", next.Startup().Restored, next.Startup().Epoch)
	}
}

// The two counter files against the database's own counter: a file ahead of it is a restore, except the
// next-counter file alone and by one, which is a write cut off before its commit. Whatever Open
// found, it brings both files up to date, so the next start is normal. A store written by v0.10 has
// no next-counter file, and v0.10, started again on a newer one's store, leaves that file behind.
func TestOnlyACounterFileAheadOfTheDatabaseIsARestore(t *testing.T) {
	const missing = -1 // the file is removed; else it holds the database's counter plus the number
	for name, tc := range map[string]struct {
		counter, next int64
		want          Startup
	}{
		"both as the last write left them":                  {0, 0, Startup{Epoch: 1}},
		"stopped after the commit, before the counter file": {-2, 0, Startup{Epoch: 1}},
		"stopped before the commit":                         {0, 1, Startup{Interrupted: true, Epoch: 1}},
		"stopped before the commit, twice":                  {-2, 1, Startup{Interrupted: true, Epoch: 1}},
		"a copy one write old":                              {1, 1, Startup{Restored: true, Epoch: 2}},
		"a copy two writes old, stopped before the counter": {1, 2, Startup{Restored: true, Epoch: 2}},
		"a copy two writes old, the counter file behind":    {0, 2, Startup{Restored: true, Epoch: 2}},
		"a copy far older":                                  {1000, 1000, Startup{Restored: true, Epoch: 2}},
		"both files missing":                                {missing, missing, Startup{CounterMissing: true, Epoch: 1}},
		"the counter file missing":                          {missing, 0, Startup{Epoch: 1}},
		"the counter file missing, a write cut off":         {missing, 1, Startup{Interrupted: true, Epoch: 1}},
		"the counter file missing, an older copy":           {missing, 2, Startup{Restored: true, Epoch: 2}},
		"the counter file missing, a stale next one":        {missing, -2, Startup{CounterMissing: true, Epoch: 1}},
		"the counter file behind, no next one":              {-2, missing, Startup{CounterMissing: true, Epoch: 1}},
		"both files behind":                                 {-2, -2, Startup{CounterMissing: true, Epoch: 1}},
		"v0.10's store":                                     {0, missing, Startup{Epoch: 1}},
		"v0.10's store, an older copy":                      {1, missing, Startup{Restored: true, Epoch: 2}},
		"v0.10 wrote after a newer byward":                  {0, -2, Startup{Epoch: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
			s := open(t, dir, counter)
			if _, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0); err != nil {
				t.Fatal(err)
			}
			must(t, s.RememberConsent(ctx, consentOf("tid:a")))
			writes := writesIn(t, s)
			must(t, s.Close())
			for file, ahead := range map[string]int64{counter: tc.counter, NextCounterFile(counter): tc.next} {
				if ahead == missing {
					must(t, os.Remove(file))
				} else {
					must(t, os.WriteFile(file, []byte(strconv.FormatInt(writes+ahead, 10)+"\n"), 0o600))
				}
			}
			again := open(t, dir, counter)
			if got := again.Startup(); got != tc.want {
				t.Fatalf("start: %+v, want %+v", got, tc.want)
			}
			if kept := stored(t, again, consentOf("tid:a")); kept == tc.want.Restored {
				t.Errorf("the remembered consent is kept: %v, want it forgotten after a restore only", kept)
			}
			mirrorsHold(t, counter, writesIn(t, again))
			if seen := writes + max(tc.counter, tc.next); tc.want.Restored && writesIn(t, again) <= seen {
				t.Errorf("counting goes on at %d, want above %d, the highest write seen", writesIn(t, again), seen)
			}
			must(t, again.Close())
			if got := open(t, dir, counter).Startup(); got != (Startup{Epoch: tc.want.Epoch}) {
				t.Fatalf("next start: %+v, want a normal start at epoch %d", got, tc.want.Epoch)
			}
		})
	}
}

// writesIn is the database's write counter.
func writesIn(t *testing.T, s *Store) (n int64) {
	t.Helper()
	must(t, s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'writes'").Scan(&n))
	return n
}

// mirrorsHold fails the test unless both counter files hold want.
func mirrorsHold(t *testing.T, counter string, want int64) {
	t.Helper()
	for _, f := range []string{counter, NextCounterFile(counter)} {
		if got, have, err := readCounter(f); err != nil || !have || got != want {
			t.Errorf("%s holds %d (there: %v), %v; want %d, the database's counter", filepath.Base(f), got, have, err, want)
		}
	}
}

// A restore followed by one from a copy newer than the first: the counter goes on from the highest
// write seen, not from the older copy's, so the second restore is found too, and the epoch never goes back.
func TestASecondRestoreFromANewerCopyIsFoundToo(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	writeAndCopy := func(from, to int) string {
		s := open(t, dir, counter)
		for i := from; i < to; i++ {
			must(t, s.RememberConsent(ctx, consentOf(fmt.Sprint("tid:", i))))
		}
		must(t, s.Close())
		return copyDB(t, dir)
	}
	older := writeAndCopy(0, 3)
	newer := writeAndCopy(3, 23)
	writeAndCopy(23, 28)
	for i, backup := range []string{older, newer} {
		restoreDB(t, backup, dir)
		s := open(t, dir, counter)
		if got := s.Startup(); !got.Restored {
			t.Errorf("restore %d: %+v, want it found", i+1, got)
		}
		must(t, s.Close())
	}
}

// A write cut off at each step of its two mirrors, as a kill would: the files and the database are
// then as the step left them. Nobody is signed out, and the write is there exactly when its commit ran.
func TestAStopInsideAWriteIsNoRestore(t *testing.T) {
	stop := errors.New("stopped here")
	for name, tc := range map[string]struct {
		at          func(counter string) string // the file whose write is the last thing that ran, or did not
		written     bool
		kept        bool
		interrupted bool
	}{
		"before the next-counter file":       {NextCounterFile, false, false, false},
		"between it and the commit":          {NextCounterFile, true, false, true},
		"between the commit and the counter": {func(c string) string { return c }, false, true, false},
		"after the counter file":             {func(c string) string { return c }, true, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
			s := open(t, dir, counter)
			before, cut := consentOf("tid:before"), consentOf("tid:cut")
			must(t, s.RememberConsent(ctx, before))
			replaceMirror(t, func(path string, v int64) error {
				if path != tc.at(counter) {
					return writeCounter(path, v)
				}
				if tc.written {
					must(t, writeCounter(path, v))
				}
				return stop
			})
			// A failed mirror before the commit rolls back, which leaves what a kill there leaves.
			if err := s.RememberConsent(ctx, cut); (err == nil) != tc.kept {
				t.Errorf("the write = %v; want an error only when it is not stored", err)
			}
			writeMirror = writeCounter
			must(t, s.Close())
			again := open(t, dir, counter)
			if got := again.Startup(); got != (Startup{Interrupted: tc.interrupted, Epoch: 1}) {
				t.Errorf("start after the stop: %+v, want interrupted %v and no restore", got, tc.interrupted)
			}
			if !stored(t, again, before) || stored(t, again, cut) != tc.kept {
				t.Errorf("the earlier write stored: %v, the cut one: %v; want true, %v", stored(t, again, before), stored(t, again, cut), tc.kept)
			}
			mirrorsHold(t, counter, writesIn(t, again))
		})
	}
}

// Open fails when it cannot write a counter file before its commit, and accepts nothing then: the next
// start reports what this one found.
func TestAStartThatCannotWriteACounterFileLeavesItsFindingsToTheNext(t *testing.T) {
	for name, tc := range map[string]struct {
		files func(t *testing.T, counter string, writes int64) // what the start finds
		want  Startup
	}{
		"nothing": {func(*testing.T, string, int64) {}, Startup{Epoch: 1}},
		"a write cut off": {func(t *testing.T, counter string, writes int64) {
			must(t, writeCounter(NextCounterFile(counter), writes+1))
		}, Startup{Interrupted: true, Epoch: 1}},
		"no counter files": {func(t *testing.T, counter string, _ int64) {
			must(t, errors.Join(os.Remove(counter), os.Remove(NextCounterFile(counter))))
		}, Startup{CounterMissing: true, Epoch: 1}},
		"a restore": {func(t *testing.T, counter string, writes int64) {
			must(t, writeCounter(NextCounterFile(counter), writes+50))
		}, Startup{Restored: true, Epoch: 2}},
		"a restore only the counter file shows": {func(t *testing.T, counter string, writes int64) {
			must(t, errors.Join(writeCounter(counter, writes+1), os.Remove(NextCounterFile(counter))))
		}, Startup{Restored: true, Epoch: 2}},
	} {
		for file, path := range map[string]func(string) string{"the counter file": func(c string) string { return c }, "the next-counter file": NextCounterFile} {
			t.Run(name+", "+file+" unwritable", func(t *testing.T) {
				dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
				s := open(t, dir, counter)
				writes := writesIn(t, s)
				must(t, s.Close())
				tc.files(t, counter, writes)
				failWriting(t, path(counter), 1)
				for range 2 {
					if _, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter}); !errors.Is(err, syscall.ENOSPC) {
						t.Fatalf("Open = %v, want the counter file's error", err)
					}
				}
				writeMirror = writeCounter
				if got := open(t, dir, counter).Startup(); got != tc.want {
					t.Fatalf("next start: %+v, want %+v", got, tc.want)
				}
			})
		}
	}
}

// A start whose commit is done reports what it found and serves, also when the counter file can no longer
// be written: failing then would hide from the operator why everyone was signed out. The log says so,
// and the next start is a normal one.
func TestAStartThatCannotWriteTheCounterFileAfterItsCommitReportsWhatItFound(t *testing.T) {
	for ahead, want := range map[int64]Startup{0: {Epoch: 1}, 1: {Interrupted: true, Epoch: 1}, 50: {Restored: true, Epoch: 2}} {
		t.Run(fmt.Sprint("the next-counter file ahead by ", ahead), func(t *testing.T) {
			dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
			s := open(t, dir, counter)
			writes := writesIn(t, s)
			must(t, s.Close())
			must(t, writeCounter(NextCounterFile(counter), writes+ahead))
			failWriting(t, counter, 2)
			var logs logsink.Buffer
			s, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter, Log: slog.New(slog.NewJSONHandler(&logs, nil))})
			must(t, err)
			if got := s.Startup(); got != want {
				t.Errorf("start: %+v, want %+v", got, want)
			}
			if out := logs.String(); strings.Count(out, `"reason":"store_counter_unwritable"`) != 1 {
				t.Errorf("want one warning of the counter file:\n%s", out)
			}
			must(t, s.Close())
			writeMirror = writeCounter
			if got := open(t, dir, counter).Startup(); got != (Startup{Epoch: want.Epoch}) {
				t.Fatalf("next start: %+v, want a normal one at epoch %d", got, want.Epoch)
			}
		})
	}
}

// failWriting makes the writes of file fail from the nth on, as on a full disk, naming it as the
// system does; other files are written.
func failWriting(t *testing.T, file string, n int) {
	t.Helper()
	writes := 0
	replaceMirror(t, func(path string, v int64) error {
		if path == file {
			if writes++; writes >= n {
				return counterFileError(&fs.PathError{Op: "open", Path: path, Err: syscall.ENOSPC})
			}
		}
		return writeCounter(path, v)
	})
}

// While the counter file cannot be written, writes go on and succeed, since the next-counter file has
// each one's number, and the log says so once per run of failures. A copy two writes old is still
// found; one exactly one write old looks as after a crash, and is reported as that.
func TestARestoreIsFoundWhileTheCounterFileCannotBeWritten(t *testing.T) {
	for old, want := range map[int]Startup{1: {Interrupted: true, Epoch: 1}, 2: {Restored: true, Epoch: 2}} {
		t.Run(fmt.Sprint(old, " writes old"), func(t *testing.T) {
			dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
			var logs logsink.Buffer
			s, err := Open(bounded(t), Options{Dir: dir, CounterFile: counter, Log: slog.New(slog.NewJSONHandler(&logs, nil))})
			must(t, err)
			failWriting(t, counter, 1)
			write := func(n int) { must(t, s.RememberConsent(ctx, consentOf(fmt.Sprint("tid:", n)))) }
			warned := func(times int) {
				t.Helper()
				out := logs.String()
				if n := strings.Count(out, `"reason":"store_counter_unwritable"`); n != times || strings.Count(out, `"level":"WARN"`) != n || strings.Contains(out, counter) {
					t.Errorf("%d warnings, want %d, without the path:\n%s", n, times, out)
				}
			}
			write(1)
			write(2)
			warned(1)
			writeMirror = writeCounter
			write(3)
			failWriting(t, counter, 1)
			write(4)
			warned(2)
			for n := range 2 {
				if n == 2-old {
					_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", filepath.Join(dir, "copy.db"))
					must(t, err)
				}
				write(5 + n)
			}
			must(t, s.Close())
			writeMirror = writeCounter
			restoreDB(t, filepath.Join(dir, "copy.db"), dir)
			if got := open(t, dir, counter).Startup(); got != want {
				t.Fatalf("start on the copy: %+v, want %+v", got, want)
			}
		})
	}
}

// Both counter files are written under SQLite's write lock: no other process can commit between
// reading the database's counter and writing it, and then find its newer number overwritten.
func TestTheCounterFilesAreWrittenUnderTheWriteLock(t *testing.T) {
	dir, counter := t.TempDir(), filepath.Join(t.TempDir(), "writes")
	s := open(t, dir, counter)
	other := rawDB(t, dir)
	_, err := other.ExecContext(ctx, "PRAGMA busy_timeout = 0")
	must(t, err)
	var files []string
	replaceMirror(t, func(path string, v int64) error {
		files = append(files, filepath.Base(path))
		if _, err := other.ExecContext(ctx, "UPDATE meta SET value = value + 1 WHERE key = 'writes'"); err == nil {
			t.Errorf("another process wrote to the store while %s was written", filepath.Base(path))
		}
		return writeCounter(path, v)
	})
	must(t, s.RememberConsent(ctx, consentOf("tid:a")))
	if want := []string{"writes.next", "writes"}; !slices.Equal(files, want) {
		t.Fatalf("counter files written: %v, want %v", files, want)
	}
	// The same write succeeds once the store's own is done: what refused it was the lock.
	_, err = other.ExecContext(ctx, "UPDATE meta SET value = value + 1 WHERE key = 'writes'")
	must(t, err)
}

// A commit is synced before the counter file is written, so a power loss does not leave the file
// ahead of the database, which would read as a restore: synchronous is FULL (2) on the store's connection.
func TestTheStoreSyncsEveryCommit(t *testing.T) {
	var mode int
	must(t, openTemp(t).db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&mode))
	if mode != 2 {
		t.Fatalf("PRAGMA synchronous = %d, want 2 (FULL)", mode)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestFirstOpenIsANormalStart(t *testing.T) {
	s := openTemp(t)
	if got := s.Startup(); got != (Startup{Epoch: 1}) {
		t.Fatalf("first open: %+v, want a normal start at epoch 1", got)
	}
}

// Regression (runtime sweep): an error from a write means nothing was stored. The next-counter
// file is written before the commit, so one that cannot be written rolls the write back; the error names
// the counter file and the cause, never a path (security invariant 2, #575), though the rename's
// error quotes two. The first two breaks fail the write for root too; root lists any directory, so
// the third skips.
func TestAFailedCounterWriteStoresNothingAndIsNamedWithoutAPath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(t *testing.T, cdir, counter string)
		// named is what the error names; causes are the system errors the write may fail with, and
		// the error is the name, then that one alone.
		named  string
		causes []syscall.Errno
	}{
		{"its directory replaced by a file", func(t *testing.T, cdir, _ string) {
			must(t, os.RemoveAll(cdir))
			must(t, os.WriteFile(cdir, nil, 0o600))
		}, "counter file", []syscall.Errno{syscall.ENOTDIR}},
		// os.Rename refuses a directory as its target with EEXIST on every Unix (os/file_unix.go).
		{"the file replaced by a directory", func(t *testing.T, _, counter string) {
			must(t, os.Remove(NextCounterFile(counter)))
			must(t, os.Mkdir(NextCounterFile(counter), 0o700))
		}, "counter file", []syscall.Errno{syscall.EEXIST}},
		// The file is replaced, then its directory cannot be opened to sync the rename.
		{"its directory cannot be listed", func(t *testing.T, cdir, _ string) {
			if os.Geteuid() == 0 {
				t.Skip("root lists any directory")
			}
			must(t, os.Chmod(cdir, 0o300))                  //nolint:gosec // G302: write and search, no read, on purpose
			t.Cleanup(func() { _ = os.Chmod(cdir, 0o700) }) //nolint:gosec // G302: so TempDir can remove it
		}, "counter directory", []syscall.Errno{syscall.EACCES}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cdir := t.TempDir()
			counter := filepath.Join(cdir, "writes")
			s := open(t, t.TempDir(), counter)
			tc.breakIt(t, cdir, counter)
			_, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0)
			var cause syscall.Errno
			if !errors.As(err, &cause) || !slices.Contains(tc.causes, cause) || err.Error() != "sqlite store: "+tc.named+": "+cause.Error() || strings.Contains(err.Error(), cdir) {
				t.Fatalf("CreateGrant = %v, want the %s named and one of %v, alone", err, tc.named, tc.causes)
			}
			if _, err := s.Grant(ctx, "g1"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the failed write was stored: %v", err)
			}
		})
	}
}

// A counter write whose temporary file cannot be synced or closed stores nothing and leaves no
// temporary file, and the error names the counter file and each cause, never a path (security
// invariant 2, #600): only a fault fails either, and both failing joins two errors, each stripped of
// its path.
func TestACounterFileThatCannotBeSyncedOrClosedIsNamedWithoutItsPath(t *testing.T) {
	t.Cleanup(func() { syncCounterFile, closeCounterFile = (*os.File).Sync, (*os.File).Close })
	failSync := func() {
		syncCounterFile = func(f *os.File) error { return &fs.PathError{Op: "sync", Path: f.Name(), Err: syscall.EIO} }
	}
	failClose := func() {
		closeCounterFile = func(f *os.File) error {
			_ = f.Close()
			return &fs.PathError{Op: "close", Path: f.Name(), Err: syscall.EIO}
		}
	}
	for _, tc := range []struct {
		name    string
		breakIt []func()
		want    string
	}{
		{"sync", []func(){failSync}, "sqlite store: counter file: input/output error"},
		{"close", []func(){failClose}, "sqlite store: counter file: input/output error"},
		{"both", []func(){failSync, failClose}, "sqlite store: counter file: input/output error\ninput/output error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syncCounterFile, closeCounterFile = (*os.File).Sync, (*os.File).Close
			cdir := t.TempDir()
			s := open(t, t.TempDir(), filepath.Join(cdir, "writes"))
			for _, b := range tc.breakIt {
				b()
			}
			_, _, err := s.CreateGrant(ctx, grant("g1", "tid:a"), 0)
			if err == nil || err.Error() != tc.want || !errors.Is(err, syscall.EIO) {
				t.Fatalf("CreateGrant = %q, want %q", err, tc.want)
			}
			if _, err := s.Grant(ctx, "g1"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the failed write was stored: %v", err)
			}
			entries, err := os.ReadDir(cdir)
			must(t, err)
			if len(entries) != 2 || entries[0].Name() != "writes" || entries[1].Name() != "writes.next" {
				t.Fatalf("the counter directory holds %v, want only the two counter files", entries)
			}
		})
	}
}

func TestCorruptCounterFileFailsOpen(t *testing.T) {
	for name, content := range map[string]string{"not a number": "not a number", "negative": "-1", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			for _, file := range []string{"writes", "writes.next"} {
				cdir := t.TempDir()
				must(t, os.WriteFile(filepath.Join(cdir, file), []byte(content), 0o600))
				_, err := Open(bounded(t), Options{Dir: t.TempDir(), CounterFile: filepath.Join(cdir, "writes")})
				if err == nil || !strings.Contains(err.Error(), "corrupt") {
					t.Errorf("%s: err = %v, want the corrupt-counter refusal", file, err)
				}
			}
		})
	}
}

func TestCollectDropsExpiredSpentRecords(t *testing.T) {
	storetest.CollectDropsExpiredSpent(t, func(t *testing.T) (store.Store, func(storetest.Spent) int) {
		s := openTemp(t)
		return s, func(kind storetest.Spent) (n int) {
			must(t, s.db.QueryRow("SELECT count(*) FROM "+string(kind)).Scan(&n))
			return n
		}
	})
}

// Every table of the migrated schema is one a test shows Collect drops the old rows of, or one
// that cannot grow without bound (#933).
func TestEveryTableIsCollectedOrBounded(t *testing.T) {
	rows, err := openTemp(t).db.Query(`SELECT name FROM sqlite_schema
		WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY name`)
	must(t, err)
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var name string
		must(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	must(t, rows.Err())
	storetest.CheckCollected(t, tables, false) // no Relay: one replica
}

// Migration fixtures (ADR-0024 §11): one per released schema version, each migrated to the current
// schema and read back through the store.
func TestEverySchemaVersionHasAFixture(t *testing.T) {
	for v := 1; v <= schemaVersion(); v++ {
		if _, err := os.Stat(fixturePath(v)); err != nil {
			t.Errorf("schema v%d has no fixture %s: add one when releasing a schema version", v, fixturePath(v))
		}
	}
}

// The schema version that first holds each part of the migration fixture.
var fixtureSince = storetest.FixtureSince{RevokeAll: 3, RotatedToken: 2, Client: 4, Consent: 5, SpentLogin: 6, SpentAssertion: 7, MarkedConsents: 8, ShownLifetimes: 9, ConsentAnswer: 10, Event: 11, PendingGrant: 12}

func TestFixturesMigrateToTheCurrentSchemaKeepingTheirData(t *testing.T) {
	want := schemaOf(t, openTemp(t).db)
	for v := 1; v <= schemaVersion(); v++ {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) {
			dir := t.TempDir()
			loadFixture(t, dir, v)
			s := open(t, dir, filepath.Join(t.TempDir(), "writes"))

			if got := schemaOf(t, s.db); !reflect.DeepEqual(got, want) {
				t.Fatalf("migrated schema differs from a fresh one:\n got %q\nwant %q", got, want)
			}
			var litestream int
			must(t, s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = '_litestream_lock'").Scan(&litestream))
			if litestream != 1 {
				t.Fatal("Litestream's table was removed")
			}
			storetest.CheckFixture(t, s, v, fixtureSince)
		})
	}
}

// A migration that fails leaves the database exactly as it was: its DDL and the version bump are
// one transaction.
func TestFailedMigrationChangesNothing(t *testing.T) {
	dir := t.TempDir()
	loadFixture(t, dir, schemaVersion())
	before := schemaOf(t, rawDB(t, dir))

	saved := migrations
	migrations = append(append([]string{}, saved...), "CREATE TABLE half_done (a); UPDATE grants SET subject = 'x'; SELECT * FROM no_such_table;")
	t.Cleanup(func() { migrations = saved })

	err := openErr(t, dir)
	if err == nil {
		t.Fatal("Open succeeded although a migration fails")
	}
	if want := fmt.Sprintf("migrate to v%d", len(saved)+1); !strings.Contains(err.Error(), want) {
		t.Fatalf("Open failed before the injected migration ran: %v (want %q)", err, want)
	}
	db := rawDB(t, dir)
	var v int
	must(t, db.QueryRow("PRAGMA user_version").Scan(&v))
	if v != len(saved) {
		t.Fatalf("user_version = %d after a failed migration, want %d", v, len(saved))
	}
	if after := schemaOf(t, db); !reflect.DeepEqual(after, before) {
		t.Fatalf("schema changed by a failed migration:\n%q\n%q", before, after)
	}
	must(t, db.Close())
	migrations = saved // the old binary again: it must still open the database and read its data
	old := open(t, dir, filepath.Join(t.TempDir(), "w2"))
	if g, err := old.Grant(ctx, storetest.FixtureGrant.ID); err != nil || !reflect.DeepEqual(g, storetest.FixtureGrant) {
		t.Fatalf("data after a failed migration = %+v, %v; want %+v", g, err, storetest.FixtureGrant)
	}
}

// schemaOf lists the schema objects (type, name, SQL), without Litestream's.
func schemaOf(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query("SELECT type, name, coalesce(sql, '') FROM sqlite_master WHERE name NOT LIKE '_litestream%' ORDER BY type, name")
	must(t, err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var typ, name, text string
		must(t, rows.Scan(&typ, &name, &text))
		out = append(out, typ+" "+name+": "+strings.Join(strings.Fields(text), " "))
	}
	must(t, rows.Err())
	return out
}

func loadFixture(t *testing.T, dir string, v int) {
	t.Helper()
	script, err := os.ReadFile(fixturePath(v))
	must(t, err)
	db := rawDB(t, dir)
	if _, err := db.Exec(string(script)); err != nil {
		t.Fatalf("load fixture v%d: %v", v, err)
	}
	must(t, db.Close())
}

func fixturePath(v int) string { return filepath.Join("testdata", "schema", fmt.Sprintf("v%d.sql", v)) }

// rawDB opens the database file in dir without the store, for setting up fixtures.
func rawDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, fileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// copyDB copies the database file (the store is closed, so the WAL is checkpointed).
func copyDB(t *testing.T, dir string) string {
	t.Helper()
	backup := filepath.Join(t.TempDir(), fileName)
	copyFile(t, filepath.Join(dir, fileName), backup)
	return backup
}

func restoreDB(t *testing.T, backup, dir string) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(filepath.Join(dir, fileName+suffix))
	}
	copyFile(t, backup, filepath.Join(dir, fileName))
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	src, err := os.Open(from) //nolint:gosec // G304: test files
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G304: test files
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}

// A replica still on an older binary re-approves a consent with its own statement, which sets
// approved_at but not the columns its binary does not know. What they recorded must not survive:
// before v8, records_lifetime_at, since that binary's scopes followed the old rule (#363); before v9,
// the shown_lifetime columns, since its page may have shown less than the stored lifetime (#727).
func TestAnOlderBinarysReapprovalDropsWhatItDoesNotRecord(t *testing.T) {
	for _, tc := range []struct {
		before int    // the first schema version the older binary does not know
		upsert string // its statement, bound to the key, scopes, approved_at, expires_at and approved_at again
		want   func(store.Consent) bool
	}{
		{8, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
		ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
			scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at`,
			func(c store.Consent) bool { return !c.RecordsLifetime }},
		{9, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)
		ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
			scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at,
			records_lifetime_at = excluded.records_lifetime_at`,
			func(c store.Consent) bool { return c.RecordsLifetime && c.Lifetime == 30*24*time.Hour }},
	} {
		// Later or earlier than the stored write: a replica's clock may lag, and only equality keeps it.
		for _, skew := range []time.Duration{time.Second, -time.Second} {
			dir := t.TempDir()
			s := open(t, dir, filepath.Join(t.TempDir(), "writes"))
			k := store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: "tid:alice", ClientID: "c", Redirect: "https://app.example/cb", Resource: "https://mcp.example.com/mcp"}
			must(t, s.RememberConsent(ctx, store.Consent{Key: k, Scopes: []string{"mcp"}, ApprovedAt: storetest.FixtureCreated, ExpiresAt: storetest.FixtureExpires,
				RecordsLifetime: true, Lifetime: 89 * 24 * time.Hour}))
			reapproved := storetest.FixtureCreated.Add(skew)
			_, err := rawDB(t, dir).Exec(tc.upsert, k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource, `["mcp","offline_access"]`, micros(reapproved), micros(storetest.FixtureExpires))
			must(t, err)
			if got, err := s.Consent(ctx, k); err != nil || !tc.want(got) || !got.ApprovedAt.Equal(reapproved) {
				t.Fatalf("consent after a binary before v%d re-approved it %v off = %+v, %v", tc.before, skew, got, err)
			}
		}
	}
}

func TestPingAnswersWhileOpenAndFailsAfterClose(t *testing.T) {
	s := openTemp(t)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping on an open store: %v", err)
	}
	must(t, s.Close())
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping succeeded on a closed store")
	}
}

// Only the empty scope and "all" are scopes: the database itself refuses anything else, so no write path can
// invent a revocation that covers more than it names.
func TestTheRevocationScopeIsCheckedByTheDatabase(t *testing.T) {
	s := openTemp(t)
	insert := func(scope string) error {
		_, err := s.db.Exec("INSERT INTO revocations (grant_id, subject, scope, before, at) VALUES ('', '', ?, 1, 1)", scope)
		return err
	}
	if err := insert("all"); err != nil { // the same statement with a valid scope: proves the insert itself works
		t.Fatalf("a valid scope was refused: %v", err)
	}
	if err := insert("everyone"); err == nil || !strings.Contains(err.Error(), "CHECK constraint failed") {
		t.Fatalf("an unknown scope: %v, want the CHECK constraint to refuse it", err)
	}
	if revs, err := s.Revocations(ctx); err != nil || len(revs) != 1 || !revs[0].All {
		t.Fatalf("revocations = %+v, %v; want only the valid one", revs, err)
	}
}

// A client in daily use does not write on every refresh: a use that neither marks first use nor
// extends by minExtension leaves the store, and its write counter, untouched.
func TestARenewalTooSmallToMatterIsNotWritten(t *testing.T) {
	counter := filepath.Join(t.TempDir(), "writes")
	s := open(t, t.TempDir(), counter)
	ctx := bounded(t)
	t0 := time.Unix(1_800_000_000, 0)
	_, err := s.CreateClient(ctx, store.Client{ID: "dcr-a", Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(90 * 24 * time.Hour)}, 10)
	must(t, err)
	must(t, s.UseClient(ctx, "dcr-a", t0, t0.Add(90*24*time.Hour), 24*time.Hour)) // first use: written
	read := func() string {
		b, err := os.ReadFile(counter) //nolint:gosec // G304: the test's own temp file
		must(t, err)
		return string(b)
	}
	before := read()
	must(t, s.UseClient(ctx, "dcr-a", t0.Add(time.Hour), t0.Add(time.Hour+90*24*time.Hour), 24*time.Hour))
	if read() != before {
		t.Fatal("a use extending by less than minExtension wrote to the store")
	}
	must(t, s.UseClient(ctx, "dcr-a", t0.Add(24*time.Hour), t0.Add(24*time.Hour+90*24*time.Hour), 24*time.Hour))
	if read() == before {
		t.Fatal("a use extending by minExtension was not written")
	}
}

// A reuse whose revocation cannot be written fails the call and rolls back: the grant and its user's
// consent to its client survive, and the caller never sees ErrReused for a revocation that did not
// happen.
func TestAReuseWhoseRevocationFailsReportsTheFailureAndKeepsTheGrant(t *testing.T) {
	s := openTemp(t)
	if _, _, err := s.CreateGrant(ctx, grant("g", "tid:alice"), 0); err != nil {
		t.Fatal(err)
	}
	tok := func(n byte) store.RefreshToken {
		return store.RefreshToken{Hash: sha256.Sum256([]byte{n}), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	}
	consent := store.Consent{Key: store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: "tid:alice", ClientID: "c",
		Redirect: "http://127.0.0.1/callback", Resource: "https://mcp.example.com/mcp"},
		Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}
	must(t, s.RememberConsent(ctx, consent))
	must(t, s.PutRefreshToken(ctx, tok(1)))
	must(t, s.RotateRefreshToken(ctx, store.RotateRequest{Old: tok(1).Hash, Next: tok(2), Now: t0.Add(time.Minute)}))
	if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER refuse BEFORE INSERT ON revocations BEGIN SELECT RAISE(ABORT, 'revocation refused by the test'); END"); err != nil {
		t.Fatal(err)
	}
	err := s.RotateRefreshToken(ctx, store.RotateRequest{Old: tok(1).Hash, Next: tok(3), Now: t0.Add(2 * time.Minute)})
	if err == nil || errors.Is(err, store.ErrReused) || !strings.Contains(err.Error(), "revocation refused by the test") {
		t.Fatalf("reuse with a failing revocation = %v, want the trigger's refusal", err)
	}
	if _, err := s.Grant(ctx, "g"); err != nil {
		t.Fatalf("grant after the failed reuse: %v, want it kept", err)
	}
	if _, err := s.Consent(ctx, consent.Key); err != nil {
		t.Fatalf("consent after the failed reuse: %v, want it kept", err)
	}
}

// A registration at the cap whose deletion or insert fails reports that failure, not a full table, and
// no client as evicted: the old client stays (#1343).
func TestARegistrationThatFailsAtTheCapEvictsAndReportsNothing(t *testing.T) {
	for _, op := range []string{"DELETE", "INSERT"} {
		t.Run(op, func(t *testing.T) {
			s := openTemp(t)
			c := func(id string) store.Client {
				return store.Client{ID: id, Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
			}
			_, err := s.CreateClient(ctx, c("old"), 1)
			must(t, err)
			_, err = s.db.ExecContext(ctx, "CREATE TRIGGER refuse BEFORE "+op+" ON clients BEGIN SELECT RAISE(ABORT, 'refused by the test'); END")
			must(t, err)
			evicted, err := s.CreateClient(ctx, c("new"), 1)
			if evicted != nil || err == nil || errors.Is(err, store.ErrFull) || !strings.Contains(err.Error(), "refused by the test") {
				t.Fatalf("evicted %v, err %v; want none and the trigger's refusal", evicted, err)
			}
			if _, err := s.Client(ctx, "old"); err != nil {
				t.Fatalf("old: %v, want it kept", err)
			}
		})
	}
}

// Making room for a client at the cap reads the clients in order of expiry from their index, never
// the whole table with its metadata (#1302).
func TestMakingRoomForAClientReadsTheExpiryIndexInOrder(t *testing.T) {
	s := openTemp(t)
	rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+deleteUnusedSQL, 0, 1)
	must(t, err)
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var step string
		must(t, rows.Scan(&id, &parent, &unused, &step))
		plan = append(plan, step)
	}
	must(t, rows.Err())
	got := strings.Join(plan, "; ")
	if !strings.Contains(got, "SEARCH clients USING INDEX clients_expires (expires_at>?)") || strings.Contains(got, "SCAN clients") || strings.Contains(got, "TEMP B-TREE FOR ORDER BY") {
		t.Fatalf("query plan: %s", got)
	}
}
