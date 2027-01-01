//go:build integration

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/sealingkey"
)

// #1381 with real mounts: byward in a container whose volumes show its keys twice. The image is the
// binary alone, so nothing is pulled. The host's kernel needs Landlock, as GitHub's runners and
// Docker Desktop have.
func TestIntegrationCheckFindsASecondMountOfBywardsKeys(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available on this CI runner: %v", err)
		}
		t.Skip("needs Docker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	d := t.TempDir()
	for _, n := range []string{"image", "vol/keys/part", "vol/models", "vol/app/mid/own", "linked", "secret"} {
		if err := os.MkdirAll(filepath.Join(d, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, content := range map[string]string{
		"secret/oidc":      "s3cret",
		"image/Dockerfile": "FROM scratch\nCOPY byward /usr/bin/byward\n",
	} {
		if err := os.WriteFile(filepath.Join(d, p), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sealingkey.Write(t, filepath.Join(d, "vol", "keys"), "2027-01-01")
	// A key whose link leads to a second mount of the keys directory itself.
	sealingkey.Write(t, filepath.Join(d, "linked"), "real")
	if err := os.Symlink("/app/mid/own/real", filepath.Join(d, "linked", "2027-01-01")); err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(d, "image", "byward"), "../../cmd/byward") //nolint:gosec // G204: fixed go command
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	image := containerName(t, "byward-mounts-")
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", image).Run() })                                                              //nolint:gosec // G204: our own image
	if out, err := exec.CommandContext(ctx, "docker", "build", "-q", "-t", image, filepath.Join(d, "image")).CombinedOutput(); err != nil { //nolint:gosec // G204: our own image
		t.Fatalf("docker build: %v\n%s", err, out)
	}

	const onDefault = "BYWARD_STDIO_ISOLATION is on, but /keys (the sealing keys, BYWARD_KEYS_DIR; "
	const extra = "BYWARD_STDIO_ISOLATION_PATHS: /data overlaps /keys (the sealing keys, BYWARD_KEYS_DIR; "
	for _, c := range []struct {
		name, mounts, mode, paths string
		want                      string // in the output
		ok                        bool   // the configuration is accepted
	}{
		{"below an extra path", "vol/keys:/data/keys", "auto", "/data", extra + "also mounted at /data/keys)", false},
		{"above byward's own", "vol:/data", "on", "/data", extra + "also at /data/keys, through the mount at /data)", false},
		{"below a default path, on", "vol/keys:/opt/keys", "on", "", onDefault + "also mounted at /opt/keys)", false},
		{"below a default path, auto", "vol/keys:/opt/keys", "auto", "", "every isolated upstream process can read /keys (the sealing keys, BYWARD_KEYS_DIR; also mounted at /opt/keys)", true},
		{"a part of the keys at a default path", "vol/keys/part:/opt", "on", "", onDefault + "part of it, /keys/part, is also mounted at /opt)", false},
		{"another volume inside them", "vol/models:/keys/part vol/models:/data", "on", "/data", extra + "part of it, /keys/part, is also mounted at /data)", false},
		{"at a default path itself", "vol/keys:/opt", "on", "", "remove the mount at /opt", false},
		{"at a default path, and at another path first", "vol:/a vol:/opt", "on", "", onDefault + "also at /opt/keys, through the mount at /opt) is under /opt, which every isolated upstream process can read: remove the mount at /opt", false},
		{"a directory above the mount a key's link leads to", "linked:/linked vol:/data vol/app:/app linked:/app/mid/own", "on", "/data:rw",
			"/app/mid (a directory byward passes through to the sealing keys, BYWARD_KEYS_DIR; also at /data/app/mid, through the mount at /data), which an upstream process must not change", false},
		{"another directory of the volume", "vol/models:/models", "on", "/models:rw", "configuration OK", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			mounts := []string{d + "/vol/keys:/keys", d + "/secret:/secret"}
			for _, m := range strings.Fields(c.mounts) {
				mounts = append(mounts, d+"/"+m)
			}
			env := []string{"PATH=/usr/bin", "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_IDP=oidc", "BYWARD_OIDC_ISSUER=https://idp.example.com",
				"BYWARD_OIDC_CLIENT_ID=app", "BYWARD_OIDC_CLIENT_SECRET_FILE=/secret/oidc", "BYWARD_GATE_ALLOW_EMPTY=true", "BYWARD_KEYS_DIR=/keys", "BYWARD_STORE_DIR=/state",
				"BYWARD_STDIO_ISOLATION=" + c.mode, "BYWARD_STDIO_ISOLATION_PATHS=" + c.paths}
			if strings.HasPrefix(c.mounts, "linked:") {
				env = append(env, "BYWARD_KEYS_DIR=/linked")
			}
			out, err := docker(ctx, t, t.TempDir(), image, "none", env, []string{"byward", "check", "--offline", "--", "byward"}, mounts...).CombinedOutput()
			if (err == nil) != c.ok || !strings.Contains(string(out), c.want) {
				t.Errorf("check: %v, want accepted %v with %q in:\n%s", err, c.ok, c.want, out)
			}
		})
	}
}
