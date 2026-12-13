package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/isolation"
)

// SPIKE (#907): ADR-0036 §14, invariant 24 per upstream.

// isolatedGateway is a gateway at a over two stdio upstreams, files and notes, each the fake stdio
// upstream with its probe tools and an environment file of its own, which sets SECRET_FILES or
// SECRET_NOTES.
func isolatedGateway(t *testing.T) (*severalEnv, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	envFiles := map[string]string{}
	var ups []map[string]any
	for _, name := range []string{"files", "notes"} {
		f := filepath.Join(dir, name+".env")
		if err := os.WriteFile(f, []byte("SECRET_"+strings.ToUpper(name)+"="+stdioSecret(name)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		envFiles[name] = f
		ups = append(ups, map[string]any{"name": name, "upstream-command": []string{"$STDIO", "-mcp", "-probetools"}, "upstream-env-file": f})
	}
	return severalServerWith(t, severalOptions{gateway: modernWeather, gatewayUpstreams: ups}), envFiles
}

// call is the text of tool's result in s.
func (s gatewaySession) call(tool string, args any) string {
	s.e.t.Helper()
	return text(s.e.t, s.rpc("tools/call", map[string]any{"name": tool, "arguments": args}).Result)
}

// Invariant 24, one level finer (ADR-0036 §14): a stdio process of one upstream of a gateway
// resource has only its own upstream's environment. With Landlock (Linux, as on CI), it can open
// neither the other upstream's environment file nor the other upstream's session directory, which
// that upstream's own process can.
func TestAGatewayStdioProcessReachesOnlyItsOwnUpstreamsSecrets(t *testing.T) {
	e, envFiles := isolatedGateway(t)
	s := e.openGateway()
	environ := func(up string) map[string]string {
		var list []string
		if err := json.Unmarshal([]byte(s.call(up+"_env", struct{}{})), &list); err != nil {
			t.Fatalf("%s's environment: %v", up, err)
		}
		env := map[string]string{}
		for _, kv := range list {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = v
		}
		return env
	}
	files, notes := environ("files"), environ("notes")
	if files["SECRET_FILES"] != stdioSecret("files") || notes["SECRET_NOTES"] != stdioSecret("notes") {
		t.Fatalf("files has SECRET_FILES %q, notes SECRET_NOTES %q: each wants its own file's", files["SECRET_FILES"], notes["SECRET_NOTES"])
	}
	if _, ok := files["SECRET_NOTES"]; ok {
		t.Error("files' process has notes' secret")
	}
	if _, ok := notes["SECRET_FILES"]; ok {
		t.Error("notes' process has files' secret")
	}
	if runtime.GOOS != "linux" {
		return // the files below are Landlock's, Linux only
	}
	if _, err := isolation.ABI(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("Landlock is unavailable on this CI runner (%v); invariant 24 needs it", err)
		}
		t.Skipf("Landlock is unavailable here: %v", err)
	}
	dirFiles, dirNotes := filepath.Dir(files["HOME"]), filepath.Dir(notes["HOME"]) // isolation sets HOME inside the session directory
	if dirFiles == dirNotes {
		t.Fatalf("both upstreams' processes share the session directory %s", dirFiles)
	}
	open := func(up, path string) string { return s.call(up+"_open", map[string]string{"path": path}) }
	if got := open("notes", dirNotes); got != "ok" { // controls: each probe works on its own
		t.Fatalf("notes' process could not open its own session directory: %q", got)
	}
	if got := open("files", dirFiles); got != "ok" {
		t.Fatalf("files' process could not open its own session directory: %q", got)
	}
	for _, theirs := range []string{envFiles["notes"], dirNotes} {
		if got := open("files", theirs); !strings.HasPrefix(got, "error ") {
			t.Errorf("files' process opened notes' %s: %q", theirs, got)
		}
	}
}
