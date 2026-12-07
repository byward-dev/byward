package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With a resources file (ADR-0035 slice 1), --print-config lists each resource's path and keys named
// by the file, the resource and the key, and none of the flat per-resource settings; check --offline
// judges each resource's upstream; the proxy and doctor refuse to start, as the resources are not
// served yet.
func TestAResourcesFileIsReadByPrintConfigAndCheckButNotServed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "resources.json")
	if err := os.WriteFile(file, []byte(`{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp","scope":"files"},
		{"name":"b","path":"/b/mcp","upstream-url":"http://127.0.0.1:9/b"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example", "BYWARD_LISTEN=192.0.2.1:8080", "BYWARD_INTERNAL_LISTEN=", "BYWARD_RESOURCES_FILE="+file)

	code, stdout, stderr := runDone([]string{"--print-config"}, env...)
	if code != exitOK {
		t.Fatalf("--print-config: exit %d: %s", code, stderr)
	}
	for _, line := range []string{"BYWARD_RESOURCES_FILE=" + file + " (env)", "BYWARD_RESOURCES_FILE: resource a: path=/a (resources-file)",
		"BYWARD_RESOURCES_FILE: resource a: scope=files (resources-file)", "BYWARD_RESOURCES_FILE: resource b: scope=mcp (default)",
		"BYWARD_RESOURCES_FILE: resource b: upstream-url=http://127.0.0.1:9/b (resources-file)", "BYWARD_KEYS_DIR="} {
		if !strings.Contains(stdout, line) {
			t.Errorf("--print-config lacks %q:\n%s", line, stdout)
		}
	}
	if strings.Contains(stdout, "\nBYWARD_SCOPE=") || strings.Contains(stdout, "\nBYWARD_UPSTREAM_URL=") {
		t.Errorf("--print-config lists a flat per-resource setting beside the file:\n%s", stdout)
	}

	if code, _, stderr := runDone([]string{"check", "--offline"}, env...); code != exitOK {
		t.Errorf("check --offline: exit %d: %s", code, stderr)
	}
	for _, args := range [][]string{nil, {"doctor"}} {
		code, _, stderr := runDone(args, env...)
		if want := "BYWARD_RESOURCES_FILE: several resources are not served yet"; code != exitConfig || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit %d, want %d with %q: %s", args, code, exitConfig, want, stderr)
		}
	}
}

// check --offline judges each resource as it judges the flat settings, naming the resource's key and
// never a flat variable the file replaced: a plain-http upstream by a public address, and the
// consent page's generic wording of a resource that sets no scope-description.
func TestCheckOfflineJudgesEachResourcesUpstream(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "resources.json")
	if err := os.WriteFile(file, []byte(`{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp"},
		{"name":"b","path":"/b","upstream-url":"http://203.0.113.7:9/mcp"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example", "BYWARD_RESOURCES_FILE="+file)
	code, stdout, stderr := runDone([]string{"check", "--offline"}, env...)
	got := stdout + stderr
	if code != exitOK {
		t.Fatalf("check --offline: exit %d:\n%s", code, got)
	}
	for _, want := range []string{"public address 203.0.113.7 (203.0.113.7), so these travel in clear: the identity assertion (BYWARD_RESOURCES_FILE: resource b: upstream-url: ",
		"consent page uses generic wording (BYWARD_RESOURCES_FILE: resource a: scope-description: ", "consent page uses generic wording (BYWARD_RESOURCES_FILE: resource b: scope-description: "} {
		if !strings.Contains(got, want) {
			t.Errorf("check --offline lacks %q:\n%s", want, got)
		}
	}
	for _, flat := range []string{"BYWARD_UPSTREAM_URL", "BYWARD_SCOPE_DESCRIPTION", "127.0.0.1 (127.0.0.1)"} {
		if strings.Contains(got, flat) {
			t.Errorf("check --offline names %s:\n%s", flat, got)
		}
	}
}
