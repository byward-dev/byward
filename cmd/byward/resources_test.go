package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// originServe is where a proxy with a resources file serves in these tests: the public URL as the
// origin only (ADR-0035 §3), and a listen address startup cannot bind, so it serves nothing.
var originServe = []string{"BYWARD_PUBLIC_URL=https://m.example", "BYWARD_LISTEN=192.0.2.1:8080", "BYWARD_INTERNAL_LISTEN="}

// With a resources file (ADR-0035), --print-config lists each resource's path and keys named by the
// file, the resource and the key, and none of the flat per-resource settings; check --offline judges
// each resource's upstream; the proxy wires every resource and gets as far as its listener, while
// doctor refuses, as it does not check several resources yet (#864).
func TestAResourcesFileIsReadByPrintConfigAndCheckAndStartsTheProxyButNotDoctor(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp","scope":"files"},
		{"name":"b","path":"/b/mcp","upstream-url":"http://127.0.0.1:9/b"}]}`, 0o600)
	env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)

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
	if code, _, stderr := runDone(nil, env...); code != exitRuntime || !strings.Contains(stderr, "192.0.2.1:8080") {
		t.Errorf("the proxy: exit %d, want %d at its listener: %s", code, exitRuntime, stderr)
	}
	code, _, stderr = runDone([]string{"doctor"}, env...)
	if want := "BYWARD_RESOURCES_FILE: doctor does not check several resources yet (ADR-0035, #864)"; code != exitConfig || !strings.Contains(stderr, want) {
		t.Errorf("doctor: exit %d, want %d with %q: %s", code, exitConfig, want, stderr)
	}
}

// What a later slice of ADR-0035 serves is refused in a resources file until then, naming the
// resource and the issue, while check --offline still reads it: a stdio upstream (#863) and
// On-Behalf-Of or the token exchange (#861).
func TestAResourcesFileRefusesWhatIsNotServedYet(t *testing.T) {
	for _, tc := range []struct{ name, resource, want string }{
		{"a stdio upstream", `{"name":"s","path":"/s","upstream-command":["/bin/cat"]}`,
			"BYWARD_RESOURCES_FILE: resource s: a stdio upstream (BYWARD_RESOURCES_FILE: resource s: upstream-command) is not served yet (ADR-0035, #863)"},
		{"On-Behalf-Of", `{"name":"o","path":"/o","upstream-url":"http://127.0.0.1:9/mcp","obo-scopes":["api://downstream/.default"]}`,
			"BYWARD_RESOURCES_FILE: resource o: On-Behalf-Of and the token exchange (obo-scopes, obo-audience) are not served yet (ADR-0035, #861)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp"},`+tc.resource+`]}`, 0o600)
			env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)
			if code, stdout, stderr := runDone([]string{"check", "--offline"}, env...); code != exitOK {
				t.Errorf("check --offline: exit %d, want %d: %s%s", code, exitOK, stdout, stderr)
			}
			if code, _, stderr := runDone(nil, env...); code != exitConfig || !strings.Contains(stderr, tc.want) {
				t.Errorf("the proxy: exit %d, want %d with %q: %s", code, exitConfig, tc.want, stderr)
			}
		})
	}
}

// check --offline judges each resource as it judges the flat settings, naming the resource's key and
// never a flat variable the file replaced: a plain-http upstream by a public address, and the
// consent page's generic wording of a resource that sets no scope-description.
func TestCheckOfflineJudgesEachResourcesUpstream(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp"},
		{"name":"b","path":"/b","upstream-url":"http://203.0.113.7:9/mcp"}]}`, 0o600)
	env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)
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

// A stdio upstream gets no identity assertion (ADR-0016 §6), so a resources file of stdio resources
// alone needs no assertion keys, as the flat stdio settings need none: check --offline passes
// without them.
func TestAResourcesFileOfStdioResourcesNeedsNoAssertionKeys(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-command":["/bin/sh"],"stdio-isolation":"off"}]}`, 0o600)
	env := append(append(stdioAuthEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)
	if code, stdout, stderr := runDone([]string{"check", "--offline"}, env...); code != exitOK {
		t.Errorf("check --offline: exit %d:\n%s%s", code, stdout, stderr)
	}
}
