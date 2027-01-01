package token

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/secretfile"
)

func randomKey(t testing.TB) string {
	t.Helper()
	b := make([]byte, KeySize)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b) + "\n"
}

// keyDir writes one file per entry (name → content) into a new directory with mode 0700.
func keyDir(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs x; the mode exactly, whatever the umask
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// noCheck is the permission check --dev uses: none.
func noCheck(string) error { return nil }

func mustRing(t testing.TB, dir string) *KeyRing {
	t.Helper()
	r, err := LoadKeyRing(dir, noCheck)
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	return r
}

func TestKeyFileThatSortsLastSeals(t *testing.T) {
	r := mustRing(t, keyDir(t, map[string]string{
		"2026-05-01": randomKey(t), "2026-11-06": randomKey(t), "2026-08-15": randomKey(t),
	}))
	if got := r.SigningKeyID(); got != "2026-11-06" {
		t.Fatalf("signing key = %q, want the last-sorting name", got)
	}
	if got := r.KeyIDs(); !slices.Equal(got, []string{"2026-05-01", "2026-08-15", "2026-11-06"}) {
		t.Fatalf("key IDs = %v", got)
	}
}

func TestKeyDirectorySkipsDotfilesAndDirectoriesAndFollowsSymlinks(t *testing.T) {
	dir := keyDir(t, map[string]string{".hidden": "not a key", "..data": "x"})
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "real-key")
	if err := os.WriteFile(target, []byte(randomKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "k1")); err != nil {
		t.Fatal(err)
	}
	if got := mustRing(t, dir).KeyIDs(); !slices.Equal(got, []string{"k1"}) {
		t.Fatalf("key IDs = %v, want only the symlinked key", got)
	}
}

func TestBadKeyFilesFailTheLoadNamingTheFile(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	same := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", KeySize)))
	cases := []struct {
		name, file, content, want string
	}{
		{"not base64", "k1", "not!base64", "not base64"},
		{"too short", "k1", short, "16 bytes, want 32"},
		{"all bytes the same", "k1", same, "every byte is the same"},
		{"all zero", "k1", base64.StdEncoding.EncodeToString(make([]byte, KeySize)), "every byte is the same"},
		{"empty", "k1", "", "0 bytes"},
		{"too large", "k1", strings.Repeat("A", maxKeyFile+1), "too large"},
		{"bad key ID", "key one", randomKey(t), "must match"},
		{"key ID over 64 characters", strings.Repeat("k", 65), randomKey(t), "must match"},
		{"a newline in the name, which cannot start a line of its own (#505)", "k2\nforged", randomKey(t), "must match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := keyDir(t, map[string]string{"good": randomKey(t), tc.file: tc.content})
			_, err := LoadKeyRing(dir, noCheck)
			// The file by its name, the key ID, never its path (security invariant 2, #575).
			if err == nil || !strings.Contains(err.Error(), "key file "+strconv.Quote(tc.file)) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), dir) {
				t.Fatalf("err = %v, want one naming %q, saying %q and without the directory", err, tc.file, tc.want)
			}
		})
	}
}

func TestWorldWritableKeysAreRejected(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"k1": randomKey(t)})
		if err := os.Chmod(filepath.Join(dir, "k1"), 0o646); err != nil { //nolint:gosec // G302: the insecure mode under test
			t.Fatal(err)
		}
		if _, err := LoadKeyRing(dir, noCheck); err == nil || !strings.Contains(err.Error(), `key file "k1" is world-writable`) || strings.Contains(err.Error(), dir) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"k1": randomKey(t)})
		if err := os.Chmod(dir, 0o707); err != nil { //nolint:gosec // G302: the insecure mode under test
			t.Fatal(err)
		}
		if _, err := LoadKeyRing(dir, noCheck); err == nil || !strings.Contains(err.Error(), "key directory is world-writable") || strings.Contains(err.Error(), dir) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("directory on a read-only mount (Kubernetes secret volume, mode 1777)", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"k1": randomKey(t)})
		if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil { //nolint:gosec // G302: the Kubernetes mode under test
			t.Fatal(err)
		}
		prev := readOnlyFS
		readOnlyFS = func(p string) bool { return p == dir }
		t.Cleanup(func() { readOnlyFS = prev })
		mustRing(t, dir)
	})
	t.Run("group- and other-readable is fine", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"k1": randomKey(t)})
		if err := os.Chmod(filepath.Join(dir, "k1"), 0o644); err != nil { //nolint:gosec // G302: the Kubernetes default under test
			t.Fatal(err)
		}
		mustRing(t, dir)
	})
}

func TestUnreadableKeyFileFailsTheLoad(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := keyDir(t, map[string]string{"k1": randomKey(t)})
	if err := os.Chmod(filepath.Join(dir, "k1"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyRing(dir, noCheck); !errors.Is(err, fs.ErrPermission) || err.Error() != `token: key file "k1": permission denied` {
		t.Fatalf("err = %v, want a permission error naming the file by its key ID alone", err)
	}
}

func TestMissingOrEmptyKeyDirectoryRefusesToStart(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := keyDir(t, nil)
	if err := os.Symlink(filepath.Join(dangling, "absent"), filepath.Join(dangling, "k1")); err != nil {
		t.Fatal(err)
	}
	missing, empty := filepath.Join(t.TempDir(), "absent"), keyDir(t, nil)
	dotfiles := keyDir(t, map[string]string{".gitkeep": ""})
	cases := []struct {
		name, dir, want string // want: the whole error
	}{
		{"not a directory", notADir, "token: key directory: not a directory"},
		{"dangling symlink", dangling, `token: key file "k1": no such file or directory`},
		{"missing", missing, "token: key directory: no such file or directory"},
		{"empty", empty, "token: key directory has no key files"},
		{"only dotfiles", dotfiles, "token: key directory has no key files"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadKeyRing(tc.dir, noCheck); err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q, without the directory", err, tc.want)
			}
		})
	}
}

// The sealing keys are secret files (L163): with the production check, a key file other users can
// read refuses the load and the error names that file and its mode, whichever file it is.
func TestAKeyFileOthersCanReadFailsTheLoadNamingIt(t *testing.T) {
	for _, loose := range []string{"k1", "k2"} { // the first and the last file read
		t.Run(loose, func(t *testing.T) {
			dir := keyDir(t, map[string]string{"k1": randomKey(t), "k2": randomKey(t)})
			path := filepath.Join(dir, loose)
			if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the mode under test
				t.Fatal(err)
			}
			if _, err := LoadKeyRing(dir, secretfile.Check); err == nil || !strings.Contains(err.Error(), "key file "+strconv.Quote(loose)+": secret file has mode 0644") || strings.Contains(err.Error(), dir) {
				t.Fatalf("err = %v, want the secret file refusal naming %q, without the directory", err, loose)
			}
		})
	}
}

// A check's error that quotes the key file's path, as an os error does, is shown without it: the
// file by its key ID and the cause (security invariant 2, #575).
func TestAKeyFileChecksErrorIsShownByItsKeyIDWithoutThePath(t *testing.T) {
	dir := keyDir(t, map[string]string{"k1": randomKey(t)})
	statDenied := func(path string) error { return &fs.PathError{Op: "stat", Path: path, Err: fs.ErrPermission} }
	if _, err := LoadKeyRing(dir, statDenied); !errors.Is(err, fs.ErrPermission) || err.Error() != `token: key file "k1": permission denied` {
		t.Fatalf("err = %v, want the key file by its ID and the cause alone", err)
	}
}

// The loader follows a symlinked key file, and so does the check: a link to a key file other users
// can read is refused, as the file itself would be.
func TestASymlinkedKeyFileOthersCanReadFailsTheLoad(t *testing.T) {
	target := filepath.Join(keyDir(t, map[string]string{"real": randomKey(t)}), "real")
	if err := os.Chmod(target, 0o644); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	dir := keyDir(t, nil)
	if err := os.Symlink(target, filepath.Join(dir, "k1")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyRing(dir, secretfile.Check); err == nil || !strings.Contains(err.Error(), "has mode 0644") {
		t.Fatalf("err = %v, want the secret file refusal through the symlink", err)
	}
}

// What the loader skips is not a key file, so it is not checked: a loose dotfile or subdirectory in a
// key directory does not stop the load.
func TestEntriesTheLoaderSkipsAreNotPermissionChecked(t *testing.T) {
	dir := keyDir(t, map[string]string{"k1": randomKey(t), ".gitkeep": ""})
	if err := os.Chmod(filepath.Join(dir, ".gitkeep"), 0o644); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "old"), 0o755); err != nil { //nolint:gosec // G301: the mode under test
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "old"), 0o755); err != nil { //nolint:gosec // G302: the mode exactly, whatever the umask
		t.Fatal(err)
	}
	if r, err := LoadKeyRing(dir, secretfile.Check); err != nil || !slices.Equal(r.KeyIDs(), []string{"k1"}) {
		t.Fatalf("LoadKeyRing = %v, want only k1 loaded", err)
	}
}

// The check runs before a key file is read, so its refusal is what the operator sees even when the
// file's content is bad too.
func TestTheChecksRefusalComesBeforeTheFileIsRead(t *testing.T) {
	dir := keyDir(t, map[string]string{"k1": "not!base64\n"})
	_, err := LoadKeyRing(dir, func(path string) error { return fmt.Errorf("secret file %s: refused by the check", path) })
	if err == nil || !strings.Contains(err.Error(), "refused by the check") || strings.Contains(err.Error(), "base64") {
		t.Fatalf("err = %v, want the check's refusal, not the content error", err)
	}
}

func TestAnEphemeralRingOpensOnlyWhatItSealed(t *testing.T) {
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	box := func(t *testing.T) *Box {
		t.Helper()
		r, err := NewEphemeralKeyRing()
		if err != nil {
			t.Fatal(err)
		}
		if got := r.KeyIDs(); !slices.Equal(got, []string{EphemeralKeyID}) {
			t.Fatalf("key IDs = %v, want one ephemeral key", got)
		}
		b, err := NewBox(r, PurposeGatewaySession, now)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	mine, other := box(t), box(t)
	sealed, err := mine.Seal([]byte(`{"v":1}`), now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := mine.Open(sealed); err != nil || string(got) != `{"v":1}` {
		t.Fatalf("own ring: Open = %q, %v", got, err)
	}
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("a second ephemeral ring opened the first ring's seal; the key must be random per ring")
	}
}
