package server

import (
	"context"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
)

// link makes a symbolic link at p to target and returns p.
func link(t *testing.T, target, p string) string {
	t.Helper()
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// planned is the error of cfg's plan with the extra path p, read-write or not.
func planned(cfg *config.Config, h isolationHost, p string, write bool) error {
	u := &cfg.Resources[0].Upstream
	u.StdioIsolationPaths = []config.IsolationPath{{Path: p, Write: write}}
	_, _, err := planIsolation(cfg, u, h)
	return err
}

// A key or store file that is a link out of its directory is byward's own where it leads (#1315): an
// extra path there is refused, read-only too, naming the directory's setting, the link and its target.
func TestAnExtraPathHoldingWhatALinkInAKeyOrStoreDirectoryLeadsToIsRefused(t *testing.T) {
	for _, c := range []struct {
		name, what, file string
		set              func(*config.Config, string)
	}{
		{"a sealing key", "the sealing keys, BYWARD_KEYS_DIR", "k1", func(c *config.Config, d string) { c.KeysDir = d }},
		{"an assertion key", "the identity assertion keys, BYWARD_ASSERTION_KEYS_DIR", "k1", func(c *config.Config, d string) { c.AssertionKeysDir = d }},
		{"the database", "the store, BYWARD_STORE_DIR", "byward.db", func(c *config.Config, d string) { c.StoreDir = d }},
		{"the database's shared memory", "the store, BYWARD_STORE_DIR", "byward.db-shm", func(c *config.Config, d string) { c.StoreDir = d }},
		{"the database's WAL", "the store, BYWARD_STORE_DIR", "byward.db-wal", func(c *config.Config, d string) { c.StoreDir = d }},
	} {
		for _, write := range []bool{false, true} {
			cfg, own, far := isolationCfg(t, "auto"), t.TempDir(), resolved(t, t.TempDir())
			target := fileIn(t, far, "target")
			given := link(t, target, filepath.Join(own, c.file))
			c.set(cfg, own)
			want := "BYWARD_STDIO_ISOLATION_PATHS: " + far + " overlaps " + target + ", where " + given + " leads (" + c.what + "), which an upstream process must not reach: remove it"
			if err := planned(cfg, testHost(t, 9), far, write); err == nil || err.Error() != want {
				t.Errorf("%s, write %t: %v,\nwant %s", c.name, write, err, want)
			}
		}
	}
}

// A database not created yet is made where its link leads, so that place is byward's own already.
func TestAnExtraPathWhereALinkedDatabaseWillBeCreatedIsRefused(t *testing.T) {
	cfg, far := isolationCfg(t, "auto"), resolved(t, t.TempDir())
	cfg.StoreDir = t.TempDir()
	link(t, filepath.Join(far, "real.db"), filepath.Join(cfg.StoreDir, "byward.db"))
	if err := planned(cfg, testHost(t, 9), far, true); err == nil || !strings.Contains(err.Error(), far+" overlaps "+far+"/real.db, where ") {
		t.Errorf("%v, want a refusal naming where the database will be", err)
	}
}

// A key file that is a link under a default path is readable by every process: on refuses, auto
// reports it. Both name the setting, the link, its target and what to move.
func TestAKeyLinkedUnderADefaultPathIsRefusedUnderOnAndReportedUnderAuto(t *testing.T) {
	cfg, target := isolationCfg(t, "on"), resolved(t, "/etc/hosts")
	etc := filepath.Dir(target)
	given := link(t, "/etc/hosts", filepath.Join(cfg.KeysDir, "k1"))
	own := target + ", where " + given + " leads (the sealing keys, BYWARD_KEYS_DIR)"
	u := &cfg.Resources[0].Upstream
	want := "BYWARD_STDIO_ISOLATION is on, but " + own + " is under " + etc + ", which every isolated upstream process can read: move what the link leads to out of " + etc
	if _, _, err := planIsolation(cfg, u, testHost(t, 9)); err == nil || err.Error() != want {
		t.Errorf("on: %v,\nwant %s", err, want)
	}
	u.StdioIsolation = "auto"
	_, findings, err := planIsolation(cfg, u, testHost(t, 9))
	if err != nil || len(findings) != 2 {
		t.Fatalf("auto: %v, %v, want the pass and one finding", findings, err)
	}
	if f := findings[1]; f.message != "every isolated upstream process can read "+own+", because it is under "+etc+", which isolation allows" ||
		!strings.HasPrefix(f.fix, "move what the link leads to out of "+etc+";") {
		t.Errorf("auto: %+v, want it to name the setting, the link, its target and the move", f)
	}
}

// A TMPDIR with a .. after a link names two places (#1315): the session directories are made at its
// cleaned form (stdio.New), and the kernel takes the path itself elsewhere. Both are byward's own.
func TestAnExtraPathAtEitherReadingOfATMPDIRWithDotDotIsRefused(t *testing.T) {
	here, there := resolved(t, t.TempDir()), resolved(t, t.TempDir())
	for _, d := range []string{filepath.Join(there, "sub"), filepath.Join(there, "tmp"), filepath.Join(here, "tmp")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link(t, filepath.Join(there, "sub"), filepath.Join(here, "link"))
	cfg, h := isolationCfg(t, "auto"), testHost(t, 9)
	h.tempDir = here + "/link/../tmp"
	for _, extra := range []string{filepath.Join(here, "tmp"), filepath.Join(there, "tmp")} {
		if err := planned(cfg, h, extra, true); err == nil || !strings.Contains(err.Error(), tempDirWhat) {
			t.Errorf("%s: %v, want a refusal naming TMPDIR", extra, err)
		}
	}
}

// The cleaned form is byward's own in full even where the path as given only passes through it: the
// session directories are in it.
func TestTheDirectoryATMPDIRWithDotDotStepsBackToIsBywardsOwn(t *testing.T) {
	here, there := resolved(t, t.TempDir()), resolved(t, t.TempDir())
	tmp, sub := filepath.Join(here, "tmp"), filepath.Join(there, "sub")
	for _, d := range []string{tmp, sub} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link(t, sub, filepath.Join(tmp, "link"))
	cfg, h := isolationCfg(t, "on"), testHost(t, 9)
	h.tempDir = tmp + "/link/.."
	if err := planned(cfg, h, tmp, false); err == nil || !strings.Contains(err.Error(), tmp+" ("+tempDirWhat+"), which an upstream process must not reach") {
		t.Errorf("as a read-only extra path: %v, want a refusal naming TMPDIR", err)
	}
	h.resolve = resolvingTo(map[string]string{"/opt": tmp})
	cfg.Resources[0].Upstream.StdioIsolationPaths = nil
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.Contains(err.Error(), tempDirWhat) {
		t.Errorf("under a default path: %v, want a refusal naming TMPDIR", err)
	}
}

// A start refuses a :rw path that holds the running program, which only the host's plan knows.
func TestAStartRefusesAReadWritePathHoldingTheRunningProgram(t *testing.T) {
	withABI(t, func() (int, error) { return 9, nil })
	tmp := t.TempDir()
	editHost(t, func(h *isolationHost) { h.tempDir = tmp }) // go test builds the program in TMPDIR
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := stdioAuthConfig(t, "/bin/sh")
	cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Dir(program), Write: true}}
	if _, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "byward's own program") {
		t.Errorf("New = %v, want a refusal naming byward's program", err)
	}
}

// secretVolume is a Kubernetes Secret or ConfigMap volume with keys: each is a link to ..data/<key>, and
// ..data one to a directory beside it, as internal/servingcert's kubeletVolume lays one out.
func secretVolume(t *testing.T, keys ...string) string {
	t.Helper()
	d := resolved(t, t.TempDir())
	const real = "..2026_12_31_00_00_00.1"
	if err := os.Mkdir(filepath.Join(d, real), 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, real, filepath.Join(d, "..data"))
	for _, k := range keys {
		fileIn(t, filepath.Join(d, real), k)
		link(t, "..data/"+k, filepath.Join(d, k))
	}
	return d
}

// A Secret volume under a default path is reported once, not again for each key's link inside it, nor
// for one that leaves the volume and leads back. A file whose path no message may show is reported by what it is, with no word of a link.
func TestASecretVolumeUnderADefaultPathIsReportedOnce(t *testing.T) {
	cfg, h, keys, secret := isolationCfg(t, "auto"), testHost(t, 9), secretVolume(t, "k1", "k2"), secretVolume(t, "pasted-S3CRET")
	h.resolve = resolvingTo(map[string]string{"/opt": keys, "/usr": secret})
	cfg.KeysDir = keys
	link(t, link(t, filepath.Join(keys, "k1"), filepath.Join(t.TempDir(), "hop")), filepath.Join(keys, "k3"))
	cfg.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"`+secret+`/pasted-S3CRET"}]}`, 0o600)
	_, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
	if err != nil {
		t.Fatal(err)
	}
	got, n := map[string]string{}, 0
	for _, f := range findings[1:] {
		if strings.HasPrefix(f.message, "every isolated upstream process can read ") {
			got[f.message], _, _ = strings.Cut(f.fix, ";")
			n++
		}
	}
	want := map[string]string{
		"every isolated upstream process can read " + keys + " (the sealing keys, BYWARD_KEYS_DIR), because it is under " + keys + ", which isolation allows":                     "move it out of " + keys,
		"every isolated upstream process can read static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE, because it is under " + secret + ", which isolation allows": "move it out of " + secret,
	}
	if n != len(want) || !maps.Equal(got, want) {
		t.Errorf("%d findings, %v,\nwant %v", n, got, want)
	}
}

// A Kubernetes Secret or ConfigMap volume holds each key as a link to ..data/<key>, and ..data is a
// link to a directory beside it. Mounted outside /etc, /opt and /usr, as the Helm chart mounts secrets,
// byward's files start under on with no finding, beside a :rw data volume.
func TestKubernetesSecretVolumesStartUnderOnWithNoFinding(t *testing.T) {
	volume := func(keys ...string) string { return secretVolume(t, keys...) }
	cfg, tls := isolationCfg(t, "on"), volume("tls.crt", "tls.key")
	cfg.KeysDir, cfg.AssertionKeysDir = volume("k1", "k2"), volume("a1")
	cfg.TLSCertFile, cfg.TLSKeyFile = filepath.Join(tls, "tls.crt"), filepath.Join(tls, "tls.key")
	cfg.EntraFederatedTokenFile = filepath.Join(volume("token"), "token")
	u := &cfg.Resources[0].Upstream
	u.TLSCAFile = filepath.Join(volume("ca.pem"), "ca.pem")
	u.StdioIsolationPaths = []config.IsolationPath{{Path: t.TempDir(), Write: true}}
	if _, findings, err := planIsolation(cfg, u, testHost(t, 9)); err != nil || len(findings) != 1 {
		t.Errorf("%v, %v, want only the pass", findings, err)
	}
	// The volumes are still byward's own.
	if err := planned(cfg, testHost(t, 9), cfg.KeysDir, false); err == nil || !strings.Contains(err.Error(), "BYWARD_KEYS_DIR") {
		t.Errorf("the keys' volume as an extra path: %v, want a refusal", err)
	}
}

// byward's program, its certificates and the links it follows to its own files are no secret: a
// read-only extra path may hold them, and a default path does on every image. A read-write one is
// refused, as a process could replace them (#1315).
func TestOnlyAReadWritePathIsRefusedForHoldingAFileBywardTrusts(t *testing.T) {
	env := func(h *isolationHost, k, v string) {
		host := h.lookup
		h.lookup = func(name string) (string, bool) {
			if name == k {
				return v, true
			}
			return host(name)
		}
	}
	for _, c := range []struct {
		name string
		want string // what the refusal calls it, after " overlaps "; %d is the extra path
		own  func(t *testing.T, d string, cfg *config.Config, h *isolationHost)
	}{
		{"byward's program", "%d/x (byward's own program)", func(t *testing.T, d string, _ *config.Config, h *isolationHost) { h.program = fileIn(t, d, "x") }},
		{"the TLS certificate", "%d/x (the TLS certificate, BYWARD_TLS_CERT_FILE)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) { c.TLSCertFile = fileIn(t, d, "x") }},
		{"an upstream's CA", "%d/x (the upstream's CA certificates, BYWARD_UPSTREAM_TLS_CA_FILE)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			c.Resources = append(c.Resources, config.Resource{Upstream: config.Upstream{TLSCAFile: fileIn(t, d, "x")}})
		}},
		{"SSL_CERT_FILE", "the trusted CA certificates, SSL_CERT_FILE", func(t *testing.T, d string, _ *config.Config, h *isolationHost) {
			env(h, "SSL_CERT_FILE", fileIn(t, d, "x"))
		}},
		{"the second of SSL_CERT_DIR", "the trusted CA certificates, SSL_CERT_DIR", func(_ *testing.T, d string, _ *config.Config, h *isolationHost) {
			env(h, "SSL_CERT_DIR", "/etc/ssl/certs:"+d)
		}},
		{"a certificate SSL_CERT_DIR links to", "the trusted CA certificates, SSL_CERT_DIR", func(t *testing.T, d string, _ *config.Config, h *isolationHost) {
			certs := t.TempDir()
			link(t, fileIn(t, d, "x"), filepath.Join(certs, ".ca.pem")) // Go reads a dotfile there too
			env(h, "SSL_CERT_DIR", certs)
		}},
		{"a directory inside the one SSL_CERT_DIR names", "the trusted CA certificates, SSL_CERT_DIR", func(t *testing.T, d string, _ *config.Config, h *isolationHost) {
			env(h, "SSL_CERT_DIR", filepath.Dir(d)) // d, the extra path, is inside it
		}},
		{"the temporary directory's link", "%d/x (a symbolic link byward follows to " + tempDirWhat + ")", func(t *testing.T, d string, _ *config.Config, h *isolationHost) {
			h.tempDir = link(t, h.tempDir, filepath.Join(d, "x"))
		}},
		{"the second link of a chain to a key", "%d/x (a symbolic link byward follows to the sealing keys, BYWARD_KEYS_DIR)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			link(t, link(t, fileIn(t, t.TempDir(), "k1"), filepath.Join(d, "x")), filepath.Join(c.KeysDir, "k1"))
		}},
		{"a directory the TLS key's path steps out of again", "%d/x (a directory byward passes through to the TLS key, BYWARD_TLS_KEY_FILE)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			if err := os.Mkdir(filepath.Join(d, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			c.TLSKeyFile = d + "/x/../../" + filepath.Base(fileIn(t, filepath.Dir(d), "tls.key"))
		}},
		{"a link to a file no message may name", "a symbolic link byward follows to static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			secret := link(t, fileIn(t, t.TempDir(), "real"), filepath.Join(d, "pasted-S3CRET"))
			c.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"`+secret+`"}]}`, 0o600)
		}},
		{"a directory on the way to a file no message may name", "a directory byward passes through to static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			if err := os.Mkdir(filepath.Join(d, "pasted-S3CRET"), 0o700); err != nil {
				t.Fatal(err)
			}
			secret := d + "/pasted-S3CRET/../../" + filepath.Base(fileIn(t, filepath.Dir(d), "real"))
			c.StaticClientsFile = fileOf(t, `{"clients":[{"client_id":"app","client_secret_file":"`+secret+`"}]}`, 0o600)
		}},
		{"a link from a key that leads back to the keys", "%d/x (a symbolic link byward follows to the sealing keys, BYWARD_KEYS_DIR)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			link(t, link(t, fileIn(t, c.KeysDir, ".real"), filepath.Join(d, "x")), filepath.Join(c.KeysDir, "k1"))
		}},
		{"a link from the database that leads back to the store", "%d/x (a symbolic link byward follows to the store, BYWARD_STORE_DIR)", func(t *testing.T, d string, c *config.Config, _ *isolationHost) {
			c.StoreDir = t.TempDir()
			link(t, link(t, fileIn(t, c.StoreDir, "real.db"), filepath.Join(d, "x")), filepath.Join(c.StoreDir, "byward.db"))
		}},
		{"a link from a certificate that leads back to SSL_CERT_DIR", "a symbolic link byward follows to the trusted CA certificates, SSL_CERT_DIR", func(t *testing.T, d string, _ *config.Config, h *isolationHost) {
			certs := t.TempDir()
			link(t, link(t, fileIn(t, certs, "real"), filepath.Join(d, "x")), filepath.Join(certs, "ca.pem"))
			env(h, "SSL_CERT_DIR", certs)
		}},
	} {
		cfg, h, d := isolationCfg(t, "on"), testHost(t, 9), resolved(t, t.TempDir())
		c.own(t, d, cfg, &h)
		if err := planned(cfg, h, d, false); err != nil {
			t.Errorf("%s, read-only: %v, want it planned", c.name, err)
		}
		want := d + " overlaps " + strings.ReplaceAll(c.want, "%d", d) + ", which an upstream process must not change: remove it, or list it without :rw"
		if err := planned(cfg, h, d, true); err == nil || !strings.HasSuffix(err.Error(), want) || strings.Contains(err.Error(), "S3CRET") {
			t.Errorf("%s, read-write: %v,\nwant it to end %s", c.name, err, want)
		}
	}
}

// A path that holds a file processes may read and one they may not is refused as one they must not
// reach: without :rw it would be refused too, so the message must not advise that.
func TestAReadWritePathHoldingASecretBesideAFileBywardTrustsIsToldToGo(t *testing.T) {
	for name, own := range map[string]func(t *testing.T, d string, c *config.Config){
		"a certificate file that holds its private key too": func(t *testing.T, d string, c *config.Config) {
			c.TLSCertFile = fileIn(t, d, "both.pem")
			c.TLSKeyFile = c.TLSCertFile
		},
		"a link to the keys beside the TLS key": func(t *testing.T, d string, c *config.Config) {
			c.KeysDir, c.TLSKeyFile = link(t, c.KeysDir, filepath.Join(d, "x")), fileIn(t, d, "tls.key")
		},
	} {
		cfg, d := isolationCfg(t, "auto"), resolved(t, t.TempDir())
		own(t, d, cfg)
		for _, write := range []bool{false, true} {
			want := " (the TLS key, BYWARD_TLS_KEY_FILE), which an upstream process must not reach: remove it"
			if err := planned(cfg, testHost(t, 9), d, write); err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("%s, write %t: %v, want a refusal ending %q", name, write, err, want)
			}
		}
	}
}

// A directory a path steps out of again is byward's only as an entry: a process that can write in that
// directory, or in one inside it, can't change where the path leads.
func TestAReadWritePathThatAnOwnPathStepsOutOfIsPlanned(t *testing.T) {
	cfg, d := isolationCfg(t, "on"), resolved(t, t.TempDir())
	inner := filepath.Join(d, "shared", "inner")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	fileIn(t, d, "tls.key")
	cfg.TLSKeyFile = d + "/shared/../tls.key"
	for _, p := range []string{filepath.Join(d, "shared"), inner} {
		if err := planned(cfg, testHost(t, 9), p, true); err != nil {
			t.Errorf("%s: %v, want it planned", p, err)
		}
	}
}

// A key whose link leads under a default path is reported though it is in the keys directory too,
// when that directory is not under the default path itself: here the default path is inside it.
func TestAKeyUnderADefaultPathIsRefusedUnderOnWhenItsDirectoryIsNot(t *testing.T) {
	cfg, h := isolationCfg(t, "on"), testHost(t, 9)
	hop := filepath.Join(cfg.KeysDir, "opt")
	if err := os.Mkdir(hop, 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, fileIn(t, hop, "real"), filepath.Join(cfg.KeysDir, "k1"))
	h.resolve = resolvingTo(map[string]string{"/opt": resolved(t, hop)})
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.Contains(err.Error(), "BYWARD_KEYS_DIR) is under "+resolved(t, hop)) {
		t.Errorf("%v, want a refusal naming the key", err)
	}
}

// Every image keeps byward's program under a default path, which each process can read: no finding.
func TestBywardsProgramUnderADefaultPathIsNotReported(t *testing.T) {
	cfg, h := isolationCfg(t, "on"), testHost(t, 9)
	h.program = "/usr/bin/true"
	if _, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err != nil || len(findings) != 1 {
		t.Errorf("%v, %v, want only the pass", findings, err)
	}
}

// A command may sit beside byward's program, as in an image with both in one directory: processes
// read that directory but can't change it.
func TestACommandBesideBywardsProgramIsPlanned(t *testing.T) {
	cfg, h, cmd := isolationCfg(t, "auto"), testHost(t, 9), executable(t, "server")
	h.program = fileIn(t, filepath.Dir(cmd), "byward")
	cfg.Resources[0].Upstream.Command = []string{cmd}
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err != nil {
		t.Errorf("%v, want it planned", err)
	}
}

// Two names of one file are one (#1315): here a second hard link, as a mount of that file alone would
// be. A process must not reach it, read-only or not, a file of the keys or the store included.
func TestAnExtraPathThatIsAHardLinkToAnOwnFileIsRefused(t *testing.T) {
	cfg := isolationCfg(t, "auto")
	cfg.StoreDir = t.TempDir()
	cfg.TLSKeyFile = fileIn(t, t.TempDir(), "tls.key")
	for file, setting := range map[string]string{
		cfg.TLSKeyFile:                       "BYWARD_TLS_KEY_FILE",
		fileIn(t, cfg.KeysDir, "k1"):         "BYWARD_KEYS_DIR",
		fileIn(t, cfg.StoreDir, "byward.db"): "BYWARD_STORE_DIR",
	} {
		other := filepath.Join(resolved(t, t.TempDir()), "other")
		if err := os.Link(file, other); err != nil {
			t.Fatal(err)
		}
		for _, write := range []bool{false, true} {
			want := setting + "), which an upstream process must not reach: remove it"
			if err := planned(cfg, testHost(t, 9), other, write); err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("a hard link to a file of %s, write %t: %v, want a refusal ending %q", setting, write, err, want)
			}
		}
	}
}

// On a file system that ignores case, another spelling of a directory above the own path is that
// directory (#1315).
func TestAnExtraPathInAnotherCaseIsTheDirectoryItNames(t *testing.T) {
	cfg, parent := isolationCfg(t, "auto"), resolved(t, t.TempDir())
	dir, spelled := filepath.Join(parent, "data"), filepath.Join(parent, "DATA")
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(spelled); err != nil {
		t.Skip("this file system tells case apart")
	}
	cfg.KeysDir = filepath.Join(dir, "keys")
	if err := planned(cfg, testHost(t, 9), spelled, false); err == nil || !strings.Contains(err.Error(), "BYWARD_KEYS_DIR") {
		t.Errorf("another spelling of the keys' parent: %v, want a refusal", err)
	}
}

// Opening the store replaces a counter file that is a link with a file of its own, so startup refuses
// a link into an extra path before that (#1315): the store is never opened, and the link stays.
func TestALinkedCounterFileInAnExtraPathIsRefusedBeforeTheStoreOpens(t *testing.T) {
	withABI(t, func() (int, error) { return 9, nil })
	orig := wireStore
	t.Cleanup(func() { wireStore = orig })
	opened := false
	wireStore = func(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log) (openedStore, error) {
		opened = true
		return orig(ctx, cfg, log, rec)
	}
	cfg, shared := stdioAuthConfig(t, "/bin/sh"), resolved(t, t.TempDir())
	tmp := t.TempDir()
	editHost(t, func(h *isolationHost) { h.tempDir = tmp }) // the test's other directories are inside the real one
	cfg.StoreCounterFile = link(t, filepath.Join(shared, "counter"), filepath.Join(t.TempDir(), "store-writes"))
	cfg.Resources[0].Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: shared, Write: true}}
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if s != nil {
		_ = s.closeStore()
	}
	if err == nil || !strings.Contains(err.Error(), "the store's counter, BYWARD_STORE_COUNTER_FILE") {
		t.Errorf("New = %v, want a refusal naming the counter file", err)
	}
	if opened {
		t.Error("the store was opened before the refusal")
	}
	if _, err := os.Readlink(cfg.StoreCounterFile); err != nil {
		t.Errorf("the counter file is no longer the link: %v", err)
	}
}

// The check made before the store opens covers every stdio upstream, whatever upstreams come before it.
func TestTheStartsIsolationCheckReachesAStdioUpstreamAfterOthers(t *testing.T) {
	withABI(t, func() (int, error) { return 9, nil })
	tmp := t.TempDir()
	editHost(t, func(h *isolationHost) { h.tempDir = tmp })
	cfg := isolationCfg(t, "auto")
	sh := cfg.Resources[0]
	bad := sh
	bad.Upstream.StdioIsolationPaths = []config.IsolationPath{{Path: cfg.KeysDir}}
	cfg.Resources = []config.Resource{sh, {}, bad} // {} has an HTTP upstream: no command
	if err := refusedIsolation(cfg); err == nil || !strings.HasPrefix(err.Error(), "stdio upstream: ") || !strings.Contains(err.Error(), "BYWARD_KEYS_DIR") {
		t.Errorf("%v, want the last upstream's refusal", err)
	}
}

// A default path that is a second name of an own file, as a second mount of it is, is refused under on.
func TestADefaultPathThatIsAnOwnFilesSecondNameIsRefusedUnderOn(t *testing.T) {
	cfg, h, second := isolationCfg(t, "on"), testHost(t, 9), filepath.Join(resolved(t, t.TempDir()), "second")
	cfg.TLSKeyFile = fileIn(t, t.TempDir(), "tls.key")
	if err := os.Link(cfg.TLSKeyFile, second); err != nil {
		t.Fatal(err)
	}
	h.resolve = resolvingTo(map[string]string{"/opt": second})
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.Contains(err.Error(), "BYWARD_TLS_KEY_FILE) is under "+second) {
		t.Errorf("%v, want a refusal naming the TLS key", err)
	}
}

// A directory of keys under a default path is reported once, however its setting spells it: through
// links, or with a .. in it.
func TestAKeysDirectoryUnderADefaultPathIsReportedOnceHoweverItIsSpelled(t *testing.T) {
	keys := secretVolume(t, "k1", "k2")
	chain := linkTo(t, linkTo(t, keys))
	for spelled, named := range map[string]string{chain: keys + ", where " + chain + " leads (", keys + "/../" + filepath.Base(keys): keys + " ("} {
		cfg, h := isolationCfg(t, "auto"), testHost(t, 9)
		cfg.KeysDir = spelled
		h.resolve = resolvingTo(map[string]string{"/opt": keys})
		_, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
		if err != nil || len(findings) != 2 {
			t.Fatalf("%s: %v, %v, want the pass and one finding", spelled, findings, err)
		}
		if !strings.Contains(findings[1].message, "can read "+named) {
			t.Errorf("%s, want it to name %s", findings[1].message, named)
		}
	}
}

// A link on the way to an own path doesn't make what else is in the link's target byward's own: a :rw
// directory beside the own path is planned.
func TestAReadWritePathBesideAnOwnPathReachedThroughALinkIsPlanned(t *testing.T) {
	cfg, d := isolationCfg(t, "on"), resolved(t, t.TempDir())
	for _, n := range []string{"keys", "data"} {
		if err := os.Mkdir(filepath.Join(d, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg.KeysDir = filepath.Join(linkTo(t, d), "keys")
	if err := planned(cfg, testHost(t, 9), filepath.Join(d, "data"), true); err != nil {
		t.Errorf("%v, want it planned", err)
	}
	if err := planned(cfg, testHost(t, 9), filepath.Join(d, "keys"), true); err == nil {
		t.Error("the keys' directory itself is planned, want a refusal")
	}
}

// An upstream's CA file from the resources file is named by its own setting there.
func TestAResourcesCAFileIsNamedByItsSetting(t *testing.T) {
	dir := t.TempDir()
	ca := fileAt(t, filepath.Join(dir, "ca.pem"), "x", 0o644)
	file := fileAt(t, filepath.Join(dir, "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"https://u/mcp","upstream-tls-ca-file":"`+ca+`"}]}`, 0o644)
	own, err := ownPaths(loadResourcesFile(t, authEnv(t), file), testHost(t, 9))
	if err != nil {
		t.Fatal(err)
	}
	want := "the upstream's CA certificates, BYWARD_RESOURCES_FILE: resource a: upstream-tls-ca-file"
	for _, o := range own {
		if o.path == resolved(t, ca) && o.what == want {
			return
		}
	}
	t.Errorf("%q is not among %v", want, own)
}
