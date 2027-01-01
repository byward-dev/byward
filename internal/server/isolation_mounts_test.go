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

const rootMount = "1 0 8:1 / / rw - ext4 /dev/sda1 rw"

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
	lines := []string{rootMount, "2 1 8:2 /vol/keys " + d + "/keys rw - ext4 /dev/sdb1 rw"}
	for i, m := range more {
		root, at, _ := strings.Cut(m, " ")
		lines = append(lines, string(rune('3'+i))+" 1 8:2 "+root+" "+d+"/"+at+" rw - ext4 /dev/sdb1 rw")
	}
	h.mounts = mountTable(lines...)
	return d, cfg, h
}

// An extra path that reaches byward's own files through a second mount is refused, naming the mount (#1381).
func TestAnExtraPathHoldingASecondMountOfAnOwnPathIsRefusedInEveryMode(t *testing.T) {
	for _, c := range []struct{ name, mount, path, want string }{
		{"below the path", "/vol/keys data/keys", "data", "; also mounted at D/data/keys)"},
		{"of a directory above", "/vol data", "data", "; also at D/data/keys, through the mount at D/data)"},
		{"of a part", "/vol/keys/..data data", "data", "; part of it is also mounted at D/data)"},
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
func TestASecondMountOfADirectoryAnOwnPathStepsOutOfIsRefusedForAReadWritePath(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/work work", "/vol/work data")
	cfg.StoreDir = d + "/work/step/../../state"
	if err := planned(cfg, h, filepath.Join(d, "data"), false); err != nil {
		t.Errorf("read-only: %v, want it planned", err)
	}
	if err := planned(cfg, h, filepath.Join(d, "data"), true); err == nil || !strings.Contains(err.Error(), "a directory byward passes through to the store") {
		t.Errorf(":rw: %v, want a refusal naming the directory the store's path passes through", err)
	}
}

// A path no setting's shape vouches for stays out of the message: only the mount is named.
func TestASecondMountOfAHiddenOwnPathIsNamedByTheMountOnly(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on", "/vol/otlp otlp", "/vol/otlp data/otlp")
	env := map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_CLIENT_KEY": filepath.Join(d, "otlp", "pasted-secret")}
	lookup := h.lookup
	h.lookup = func(k string) (string, bool) {
		if v, ok := env[k]; ok {
			return v, true
		}
		return lookup(k)
	}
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

// The mount that shows an own path under a default path may be one above the default path, which is not to go.
func TestAnOwnPathThatTheRootMountShowsUnderADefaultPathIsToBeMoved(t *testing.T) {
	d, cfg, h := mountedKeys(t, "on")
	h.mounts = mountTable(rootMount, "2 1 8:1 "+d+"/data/keys "+d+"/keys rw - ext4 /dev/sda1 rw")
	h.resolve = resolvingTo(map[string]string{"/opt": filepath.Join(d, "data")})
	if _, _, err := planIsolation(cfg, &cfg.Resources[0].Upstream, h); err == nil || !strings.HasSuffix(err.Error(), "through the mount at /) is under "+d+"/data, which every isolated upstream process can read: move it out of "+d+"/data") {
		t.Errorf("%v, want a refusal that says to move the keys", err)
	}
}

func TestAMountTableThatCannotBeReadIsAWarningAtEveryStart(t *testing.T) {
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
