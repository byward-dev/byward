package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/isolation"
)

// mountedKeys is an isolation config whose keys are at <d>/keys, the mount of /vol/keys, with <d>/data
// beside them, and a host that has the further mounts, each "<root in the volume> <path below d>".
func mountedKeys(t *testing.T, mode string, more ...string) (d string, cfg *config.Config, h isolationHost) {
	t.Helper()
	d = resolved(t, t.TempDir())
	for _, n := range []string{"keys", "data"} {
		if err := os.Mkdir(filepath.Join(d, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg, h = isolationCfg(t, mode), testHost(t, 9)
	cfg.KeysDir = filepath.Join(d, "keys")
	lines := []string{rootMount, "2 1 8:2 /vol/keys " + inTable(d) + "/keys rw - ext4 /dev/sdb1 rw"}
	for i, m := range more {
		root, at, _ := strings.Cut(m, " ")
		lines = append(lines, string(rune('3'+i))+" 1 8:2 "+root+" "+inTable(d)+"/"+at+" rw - ext4 /dev/sdb1 rw")
	}
	h.mounts = mountTable(lines...)
	return d, cfg, h
}

// inTable is p as the mount table writes it.
func inTable(p string) string { return strings.ReplaceAll(p, " ", `\040`) }

// An extra path that reaches byward's own files through a second mount is refused, naming the mount (#1381).
func TestAnExtraPathOverlappingASecondMountOfAnOwnPathIsRefusedInEveryMode(t *testing.T) {
	for _, c := range []struct{ name, mount, path, want string }{
		{"below the path", "/vol/keys data/keys", "data", "; also mounted at D/data/keys)"},
		{"of a directory above", "/vol data", "data", "; also at D/data/keys, through the mount at D/data)"},
		{"of a part", "/vol/keys/..data data", "data", "; part of it, D/keys/..data, is also mounted at D/data)"},
		{"around the path", "/vol/keys data", "data/sub", "; also mounted at D/data)"},
	} {
		for _, mode := range []string{"auto", "on"} {
			t.Run(c.name+", "+mode, func(t *testing.T) {
				d, cfg, h := mountedKeys(t, mode, c.mount)
				if err := os.Mkdir(filepath.Join(d, "data", "sub"), 0o700); err != nil {
					t.Fatal(err)
				}
				err := planned(cfg, h, filepath.Join(d, c.path), false)
				want := "BYWARD_STDIO_ISOLATION_PATHS: " + d + "/" + c.path + " overlaps " + d + "/keys (the sealing keys, BYWARD_KEYS_DIR" + strings.ReplaceAll(c.want, "D/", d+"/")
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%v, want a refusal containing %q", err, want)
				}
			})
		}
	}
}

func TestAnExtraPathOnAnotherDirectoryOfTheKeysVolumeIsPlanned(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/data data")
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err != nil {
		t.Errorf("refused: %v, want it planned: the two directories share only the volume", err)
	}
}

// A file byward trusts is refused under its second name for a :rw path only, as under its first.
func TestASecondMountOfATrustedFileIsRefusedForAReadWritePathOnly(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/tls tls", "/vol/tls data/tls")
	cfg.TLSCertFile = filepath.Join(d, "tls", "cert.pem")
	if err := planned(cfg, h, filepath.Join(d, "data"), false); err != nil {
		t.Errorf("read-only: %v, want it planned", err)
	}
	want := "; also at " + d + "/data/tls/cert.pem, through the mount at " + d + "/data/tls), which an upstream process must not change"
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf(":rw: %v, want a refusal containing %q", err, want)
	}
}

// A directory an own path leaves again with .. could be replaced with a link under its second name too.
func TestASecondMountShowingTheEntryAnOwnPathStepsOutOfIsRefusedForAReadWritePath(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/work work", "/vol/work data")
	cfg.StoreDir = d + "/work/step/../../state"
	if err := planned(cfg, h, filepath.Join(d, "data"), false); err != nil {
		t.Errorf("read-only: %v, want it planned", err)
	}
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err == nil || !strings.Contains(err.Error(), "a directory byward passes through to the store") {
		t.Errorf(":rw: %v, want a refusal naming the directory the store's path passes through", err)
	}
}

// A directory above an own path that is a mount of its own could be replaced, with the mount in it, where a :rw path
// shows that directory too. The mount point itself can't be.
func TestASecondMountShowingADirectoryAboveAMountedOwnPathIsRefusedForAReadWritePath(t *testing.T) {
	for _, c := range []struct {
		name, mount, keys string
		write, ok         bool
	}{
		{"in an ordinary directory", "app/mid/keys", "app/mid/keys", true, false},
		{"in an ordinary directory, read-only", "app/mid/keys", "app/mid/keys", false, true},
		{"inside a volume in an ordinary directory", "app/mid/vol", "app/mid/vol/keys", true, false},
		{"directly in the shared directory", "app/keys", "app/keys", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, cfg, h := mountedKeys(t, "on")
			h.mounts = mountTable(rootMount, "2 1 8:2 /vol/work/app "+inTable(d)+"/app rw - ext4 /dev/sdb1 rw", "3 1 8:2 /vol/work "+inTable(d)+"/data rw - ext4 /dev/sdb1 rw",
				"4 2 8:3 / "+inTable(d)+"/"+c.mount+" rw - ext4 /dev/sdc1 rw")
			cfg.KeysDir = filepath.Join(d, c.keys)
			if err := os.MkdirAll(cfg.KeysDir, 0o700); err != nil {
				t.Fatal(err)
			}
			err := planned(cfg, h, filepath.Join(d, "data"), c.write)
			want := d + "/app/mid (a directory byward passes through to the sealing keys, BYWARD_KEYS_DIR; also at " + d + "/data/app/mid, through the mount at " + d + "/data), which an upstream process must not change"
			if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%v, want it planned %v, or a refusal containing %q", err, c.ok, want)
			}
		})
	}
}

// byward makes its session directories directly in the temporary directory, so what is mounted deeper in it,
// before byward starts, holds none of them.
func TestASecondMountOfAVolumeInsideTheTemporaryDirectoryIsPlanned(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/cache tmp/cache", "/vol/cache data")
	h.tempDir = filepath.Join(d, "tmp")
	if err := os.MkdirAll(filepath.Join(h.tempDir, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err != nil {
		t.Errorf("%v, want it planned", err)
	}
}

// A path no setting's shape vouches for stays out of the message: only the mount is named.
func TestASecondMountOfAHiddenOwnPathIsNamedByTheMountOnly(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/otlp otlp", "/vol/otlp data/otlp")
	setEnv(&h, map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_CLIENT_KEY": filepath.Join(d, "otlp", "pasted-secret")})
	err := planned(cfg, h, filepath.Join(d, "data"), false)
	want := "the OTLP client key, OTEL_EXPORTER_OTLP_CLIENT_KEY (through the mount at " + d + "/data/otlp)"
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "pasted-secret") {
		t.Errorf("%v, want a refusal containing %q and not the key's path", err, want)
	}
}

// A second mount under a default path refuses the start under on, and is a doctor failure under auto.
func TestASecondMountUnderADefaultPathIsReportedOnceWithTheMountToRemove(t *testing.T) {
	const fix = "remove the mount at "
	d, cfg, h := mountedKeys(t, "on", "/vol/keys data/keys")
	if err := os.WriteFile(filepath.Join(d, "keys", "2027-01-01.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.resolve = resolvingTo(map[string]string{"/opt": filepath.Join(d, "data")})
	u := &cfg.Resources[0].Upstream
	if _, _, err := planIsolation(cfg, u, h); err == nil || !strings.HasSuffix(err.Error(), fix+d+"/data/keys") {
		t.Errorf("on: %v, want a refusal ending in %q", err, fix+d+"/data/keys")
	}
	u.StdioIsolation = "auto"
	_, findings, err := planIsolation(cfg, u, h)
	if err != nil {
		t.Fatal(err)
	}
	var failed []isolationFinding
	for _, f := range findings {
		if f.status == doctor.Fail {
			failed = append(failed, f)
		}
	}
	if len(failed) != 1 || !strings.Contains(failed[0].message, "; also mounted at "+d+"/data/keys)") || !strings.HasPrefix(failed[0].fix, fix+d+"/data/keys;") {
		t.Errorf("auto: failures %+v, want one naming the mount, with the fix to remove it", failed)
	}
}

// Two names of one file stand for two mounts of one directory: the second name to report is the one in the
// directory asked about, not an earlier one that is the same on disk, which counts when there is no other.
func TestTheSecondNameInTheDirectoryItselfIsReportedBeforeOneThatIsTheSameOnDisk(t *testing.T) {
	d := t.TempDir()
	first := fileIn(t, d, "first")
	at := filepath.Join(d, "at")
	if err := os.Link(first, at); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		second []isolation.SecondName
		want   string
	}{
		{[]isolation.SecondName{{Path: first, Mount: first}, {Path: at, Mount: at}}, at},
		{[]isolation.SecondName{{Path: first, Mount: first}}, first},
	} {
		o, held := ownPath{path: filepath.Join(d, "own"), second: c.second}.heldBy(at)
		if !held || o.by == nil || o.by.Path != c.want {
			t.Errorf("second names %v: held %v, by %+v, want it held by %s", c.second, held, o.by, c.want)
		}
	}
}

// The mount that shows an own path under a default path may be one above the default path, which is not to go.
func TestAnOwnPathThatTheRootMountShowsUnderADefaultPathIsToBeMoved(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on")
	h.mounts = mountTable(rootMount, "2 1 8:1 "+inTable(d)+"/data/keys "+inTable(d)+"/keys rw - ext4 /dev/sda1 rw")
	h.resolve = resolvingTo(map[string]string{"/opt": filepath.Join(d, "data")})
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.HasSuffix(err.Error(), "through the mount at /) is under "+d+"/data, which every isolated upstream process can read: move it out of "+d+"/data") {
		t.Errorf("%v, want a refusal that says to move the keys", err)
	}
}

func TestAMountTableThatCannotBeReadIsAWarningInEveryMode(t *testing.T) {
	for _, mode := range []string{"auto", "on"} {
		_, cfg, h := mountedKeys(t, mode)
		h.mounts = func() (isolation.Mounts, error) { return isolation.Mounts{}, errors.New("no such file") }
		iso, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
		if err != nil || iso == nil || len(findings) != 2 || findings[1].status != doctor.Warn || findings[1].setting != "BYWARD_STDIO_ISOLATION" ||
			!strings.Contains(findings[1].message, "cannot tell whether its own files are mounted a second time") || !strings.HasSuffix(findings[1].message, ": no such file") {
			t.Errorf("%s: iso %v, findings %+v, err %v; want isolation with one warning naming the cause", mode, iso, findings, err)
		}
	}
}

// A command directory under auto is an allowed path too: it is refused like an extra one.
func TestACommandBesideASecondMountOfAnOwnPathIsRefused(t *testing.T) {
	d, cfg, h := mountedKeys(t, "auto", "/vol/keys data/keys")
	cfg.Resources[0].Upstream.Command = []string{executableIn(t, filepath.Join(d, "data"), "server")}
	_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
	if err == nil || !strings.Contains(err.Error(), "the command runs from "+d+"/data, which overlaps "+d+"/keys (the sealing keys, BYWARD_KEYS_DIR; also mounted at "+d+"/data/keys)") {
		t.Errorf("%v, want a refusal naming the second mount", err)
	}
}

// Code that a :rw path holds through another mount can be rewritten there (#1198), whatever the mode of
// the upstream that runs it.
func TestCodeThatAReadWritePathHoldsThroughAnotherMountIsRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		mounts []string
		held   bool
	}{
		{"its directory", []string{"/vol/work data", "/vol/work/app app"}, true},
		{"the file alone", []string{"/vol/work data", "/vol/work/server.js app/server.js"}, true},
		{"only something beside it", []string{"/vol/work/logs data", "/vol/work app"}, false},
		{"its directory, under a mount of its own", []string{"/vol/work data", "/vol/work/app x", "/vol/other app"}, false},
	} {
		for _, mode := range []string{"auto", "off"} {
			t.Run(c.name+", "+mode, func(t *testing.T) {
				d, cfg, h := mountedKeys(t, mode, c.mounts...)
				if err := os.Mkdir(filepath.Join(d, "app"), 0o700); err != nil {
					t.Fatal(err)
				}
				runs := &cfg.Resources[0].Upstream
				runs.Command = []string{"/bin/sh", fileIn(t, filepath.Join(d, "app"), "server.js")}
				for _, write := range []bool{false, true} {
					lists := config.Resource{Upstream: config.Upstream{Command: []string{"/bin/sh"}, StdioIsolation: "on",
						StdioIsolationPaths: []config.IsolationPath{{Path: filepath.Join(d, "data"), Write: write}}}}
					cfg.Resources = []config.Resource{{Upstream: *runs}, lists}
					_, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
					want := "is named as a script (.js), which is inside " + d + "/data through another mount, which "
					if refused := write && c.held; refused != (err != nil) || refused && !strings.Contains(err.Error(), want) {
						t.Errorf(":rw %v: %v, want refused %v, with %q", write, err, refused, want)
					}
				}
			})
		}
	}
}

// A link to the code that a :rw path holds through another mount could be pointed elsewhere.
func TestCodeReachedThroughALinkInAnotherMountOfAReadWritePathIsRefused(t *testing.T) {
	d, cfg, h := mountedKeys(t, "auto", "/vol/work data", "/vol/work/app app")
	if err := os.Mkdir(filepath.Join(d, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Resources[0].Upstream.Command = []string{"/bin/sh", link(t, fileIn(t, t.TempDir(), "server.js"), filepath.Join(d, "app", "server.js"))}
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err == nil || !strings.Contains(err.Error(), d+"/data through another mount") {
		t.Errorf("%v, want a refusal naming the other mount", err)
	}
}

// A volume mounted inside a directory that a :rw path also shows is not in that path, and its mount
// point cannot be replaced there.
func TestAVolumeMountedInsideADirectoryAReadWritePathAlsoShowsIsPlanned(t *testing.T) {
	for _, c := range []struct{ at, parent string }{{"app/own", "3"}, {"data/app/own", "2"}} { // the directory's two names
		d, cfg, h := mountedKeys(t, "on")
		in := inTable(d)
		h.mounts = mountTable(rootMount, "2 1 8:2 /vol/work "+in+"/data rw - ext4 /dev/sdb1 rw", "3 1 8:2 /vol/work/app "+in+"/app rw - ext4 /dev/sdb1 rw",
			"4 "+c.parent+" 8:3 / "+in+"/"+c.at+" rw - ext4 /dev/sdc1 rw")
		own := filepath.Join(d, "app", "own")
		if err := os.MkdirAll(own, 0o700); err != nil {
			t.Fatal(err)
		}
		u := &cfg.Resources[0].Upstream
		u.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Join(d, "data"), Write: true}, {Path: own}}
		u.Command = []string{"/bin/sh", fileIn(t, own, "m.js")}
		if _, _, err := planIsolation(cfg, u, h); err != nil {
			t.Errorf("mounted at %s: %v, want it planned", c.at, err)
		}
	}
}

// An entry a :rw path holds through another mount can be replaced with a link (#1165); a mount
// itself can't be.
func TestAnExtraPathThatAReadWriteOneHoldsThroughAnotherMountIsRefused(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/work data", "/vol/work/models models")
	sub := filepath.Join(d, "models", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := link(t, t.TempDir(), filepath.Join(d, "models", "link"))
	u := &cfg.Resources[0].Upstream
	for _, c := range []struct{ path, want string }{
		{filepath.Join(d, "models"), ""},
		{sub, sub + " is inside " + d + "/data through another mount, which is read-write"},
		{outside, outside + " is reached through an entry that is inside " + d + "/data through another mount, which is read-write"},
	} {
		u.StdioIsolationPaths = []config.IsolationPath{{Path: filepath.Join(d, "data"), Write: true}, {Path: c.path}}
		_, _, err := planIsolation(cfg, u, h)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.path, err, c.want)
		}
	}
}

// With TMPDIR mounted again under a default path, moving TMPDIR would not help: the mount is to go.
func TestASecondMountOfTMPDIRUnderADefaultPathSaysToRemoveTheMount(t *testing.T) {
	d, cfg, h := mountedKeys(t, "auto", "/vol/tmp tmp", "/vol/tmp data/tmp")
	h.tempDir = filepath.Join(d, "tmp")
	h.resolve = resolvingTo(map[string]string{"/opt": filepath.Join(d, "data")})
	_, findings, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h)
	if err != nil || len(findings) != 2 || !strings.Contains(findings[1].message, "each upstream process can read the others' files") || !strings.HasPrefix(findings[1].fix, "remove the mount at "+d+"/data/tmp;") {
		t.Errorf("findings %+v, err %v; want one on TMPDIR with the fix to remove the mount", findings, err)
	}
}

// Only a second mount of the directory the entry is in shows the entry: not one of the directory
// stepped out of, nor one of something beside it.
func TestAMountNotShowingTheEntryAnOwnPathStepsOutOfDoesNotRefuseAReadWritePath(t *testing.T) {
	for _, mount := range []string{"/vol/work/step data/x", "/vol/work/other data"} {
		d, cfg, h := mountedKeys(t, "on", "/vol/work work", mount)
		cfg.StoreDir = d + "/work/step/../../state"
		if err := planned(cfg, h, filepath.Join(d, "data"), true); err != nil {
			t.Errorf("%s: %v, want it planned", mount, err)
		}
	}
}

func TestASecondMountOfALinkedOwnPathIsNamedWithTheLink(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/keys data/keys")
	cfg.KeysDir = link(t, filepath.Join(d, "keys"), filepath.Join(d, "l"))
	want := d + "/keys, where " + d + "/l leads (the sealing keys, BYWARD_KEYS_DIR; also mounted at " + d + "/data/keys)"
	if err := planned(cfg, h, filepath.Join(d, "data"), false); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%v, want a refusal containing %q", err, want)
	}
}
