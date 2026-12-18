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
// each resource's upstream; the proxy wires every resource and gets as far as its listener. doctor's
// checks of each resource run against a running proxy (internal/server, doctor_several_test.go).
func TestAResourcesFileIsReadByPrintConfigAndCheckAndStartsTheProxy(t *testing.T) {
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
}

// A resources file with stdio resources beside an HTTP one (ADR-0035 §7, #863) is read by check
// --offline, and the proxy wires every resource and gets as far as its listener.
func TestAResourcesFileWithStdioResourcesStartsTheProxy(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp"},
		{"name":"s","path":"/s","upstream-command":["/bin/cat"],"stdio-max-processes-per-resource":"2"},{"name":"t","path":"/t","upstream-command":["/bin/cat"]}]}`, 0o600)
	env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)
	if code, stdout, stderr := runDone([]string{"check", "--offline"}, env...); code != exitOK {
		t.Errorf("check --offline: exit %d, want %d: %s%s", code, exitOK, stdout, stderr)
	}
	if code, _, stderr := runDone(nil, env...); code != exitRuntime || !strings.Contains(stderr, "192.0.2.1:8080") {
		t.Errorf("the proxy: exit %d, want %d at its listener: %s", code, exitRuntime, stderr)
	}
}

// A gateway resource with stdio upstreams beside an HTTP one (ADR-0036 §14) is read by check
// --offline, which prints the sizing of stdio-max-processes over every stdio upstream, a direct
// resource's too; and the proxy wires it and gets as far as its listener. Without a gateway
// resource's stdio upstream there is no sizing line.
func TestAGatewayResourceWithStdioUpstreamsStartsAndCheckPrintsItsSizing(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"g","path":"/g","stdio-max-processes-per-resource":"2","upstreams":[
		{"name":"web","upstream-url":"http://127.0.0.1:9/mcp"},{"name":"files","upstream-command":["/bin/cat"]},{"name":"notes","upstream-command":["/bin/cat"]}]},
		{"name":"s","path":"/s","upstream-command":["/bin/cat"]}]}`, 0o600)
	env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file, "BYWARD_STDIO_MAX_PROCESSES=10")
	code, stdout, stderr := runDone([]string{"check", "--offline"}, env...)
	const sizing = "info  3 stdio upstreams: BYWARD_STDIO_MAX_PROCESSES (10) serves about 3 users at once, each with a process of every one (ADR-0036 §14)\n" +
		"info  a user can hold a process of each legacy-era stdio upstream per elicitation variant their clients declare (none, form, form+url), so fewer users fit\n"
	if code != exitOK || !strings.Contains(stdout, sizing) {
		t.Errorf("check --offline: exit %d, want %d and the sizing lines:\n%s%s", code, exitOK, stdout, stderr)
	}
	if code, _, stderr := runDone(nil, env...); code != exitRuntime || !strings.Contains(stderr, "192.0.2.1:8080") {
		t.Errorf("the proxy: exit %d, want %d at its listener: %s", code, exitRuntime, stderr)
	}
	direct := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp"},{"name":"s","path":"/s","upstream-command":["/bin/cat"]}]}`, 0o600)
	if code, stdout, _ := runDone([]string{"check", "--offline"}, append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+direct)...); code != exitOK || strings.Contains(stdout, "stdio upstreams:") {
		t.Errorf("check --offline of direct resources alone: exit %d, want %d and no sizing line:\n%s", code, exitOK, stdout)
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

// check --offline prints, as an info line, each upstream a gateway resource's app-only callers never
// reach: one that needs On-Behalf-Of (ADR-0036 §7); an upstream that serves them gets no line.
func TestCheckOfflinePrintsTheUpstreamsAppOnlyCallersNeverReach(t *testing.T) {
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"callers":{"ci":{"app-roles":["Builder"]}},
		"resources":[{"name":"g","path":"/g","gate-app-callers":["ci"],"upstreams":[
		{"name":"files","upstream-url":"http://127.0.0.1:9/mcp"},
		{"name":"graph","upstream-url":"http://127.0.0.1:10/mcp","obo-scopes":["api://graph/.default"]}]}]}`, 0o600)
	env := append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file, "BYWARD_APP_TOKENS=entra")
	code, stdout, stderr := runDone([]string{"check", "--offline"}, env...)
	if code != exitOK {
		t.Fatalf("check --offline: exit %d:\n%s%s", code, stdout, stderr)
	}
	const want = "info  resource g: app-only callers (ci) never reach upstream graph, which needs On-Behalf-Of, which acts for a user (ADR-0036 §7)\n"
	if !strings.Contains(stdout, want) || strings.Contains(stdout, "upstream files,") {
		t.Errorf("check --offline: want the line %q, and none for files:\n%s", want, stdout)
	}
}
