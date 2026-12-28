//go:build integration

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// pythonImage is pinned by digest. The node image is read from the conformance lane's pin
// (nodeImage), so the two lanes cannot drift apart and scripts/test-pins-check.sh, which flags
// newer releases of that pin, covers both. Dependabot watches the clients' lockfiles.
const pythonImage = "python:3.13.16-slim@sha256:cf50a4f6ac4f026458b08d5222023d700ac806410dff5e9ca8728fa44f2b850f"

// nodeImage returns the `image=` pin of scripts/conformance/run.sh.
func nodeImage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "conformance", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if img, ok := strings.CutPrefix(line, "image="); ok && strings.Contains(img, "@sha256:") {
			return img
		}
	}
	t.Fatal("scripts/conformance/run.sh has no digest-pinned image= line")
	return ""
}

// Image names in containerClients; "node" is resolved by nodeImage.
const nodeImageRef = "node"

var npmCI = []string{"npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--fetch-retries=5", "--fetch-retry-mintimeout=2000"}

// containerClient is a real open-source MCP client run in a pinned container: its dependencies are
// installed from the committed lockfile, then it runs on the host network, so it reaches byward
// on 127.0.0.1 and the harness reaches its loopback callback.
type containerClient struct {
	dir     string   // under testdata/realclients
	image   string   //
	install []string // in the client's directory, with network
	// run is the command signing in as the static client with the ID given; credentials is the
	// client's credentials file in the container, "" for a public client.
	run func(mcpURL, clientID, credentials string, port int, text string) []string
	env []string
	// sends is the client auth method the client sends at /token for a static client registered
	// with each method; a method it lacks is in skips, with the reason.
	sends map[string]string
	skips map[string]string
	// refreshes is true when the client refreshes its access token once before the tool call.
	refreshes bool
	// gaps are rows byward fails today, each skipped with its issue until fixed.
	gaps map[string]string
	// assertionAud is the aud form of the private_key_jwt row's assertions: "token_endpoint", which
	// the row's credentials file asks for, or "issuer", the client's own choice.
	assertionAud string
	// defaultAud runs private_key_jwt once more with the client's own default assertion aud, not
	// byward's token endpoint (#997).
	defaultAud bool
}

var containerClients = map[string]containerClient{
	// @modelcontextprotocol/sdk 1.32.2 (package-lock.json). With a secret it picks
	// client_secret_basic, then client_secret_post, from byward's metadata, whatever the client
	// registered (selectClientAuthMethod); private_key_jwt through its createPrivateKeyJwtAuth.
	"TypeScriptSDK": {dir: "ts", image: nodeImageRef, install: npmCI,
		run: func(u, id, credentials string, port int, text string) []string {
			return append([]string{"node", "client.mjs", u, id, strconv.Itoa(port), text}, nonEmpty(credentials)...)
		},
		sends: map[string]string{"none": "none", "client_secret_basic": "client_secret_basic", "client_secret_post": "client_secret_basic",
			"private_key_jwt": "private_key_jwt"},
		refreshes: true,
		// Its private_key_jwt row sets aud to byward's token endpoint; private_key_jwt_default_aud
		// leaves the helper's default, the issuer, which RFC 10070 §4 makes the only value allowed
		// and byward accepts too (#997).
		// It sends HTTP Basic unencoded, not as RFC 6749 §2.3.1 asks; byward compares the secret as
		// sent too (#1001), and every row's secret has + and %.
		assertionAud: "token_endpoint", defaultAud: true},
	// mcp 2.4.1 (requirements.txt, hashes, wheels only), through mcp.client.oauth, which replaces
	// the deprecated OAuthClientProvider (mcp 2.4.0, python-sdk#4136). A pre-registered
	// RegisteredClient with a secret sends the method it names, and without one sends none
	// (src/mcp/client/oauth/_token_endpoint.py L117-128). With an assertion_provider it sends
	// private_key_jwt on the code exchange and on each refresh, the SDK calling the provider with the
	// authorization server's issuer as the audience (L112-115): the aud is the issuer alone, the only
	// value RFC 10070 §4 allows (#997, #1062). Before 2.4.0 the SDK signed an assertion only for
	// client_credentials (python-sdk#4145).
	"PythonSDK": {dir: "python", image: pythonImage,
		install: []string{"pip", "install", "--quiet", "--no-cache-dir", "--disable-pip-version-check", "--require-hashes", "--no-deps",
			"--only-binary", ":all:", "--target", "/w/site", "-r", "requirements.txt"},
		run: func(u, id, credentials string, port int, text string) []string {
			return append([]string{"python", "client.py", u, id, strconv.Itoa(port), text}, nonEmpty(credentials)...)
		},
		env: []string{"PYTHONPATH=/w/site"},
		sends: map[string]string{"none": "none", "client_secret_basic": "client_secret_basic", "client_secret_post": "client_secret_post",
			"private_key_jwt": "private_key_jwt"},
		refreshes:    true,
		assertionAud: "issuer"},
	// @modelcontextprotocol/inspector 2.12.0 (package-lock.json), its CLI's own OAuth sign-in. Its
	// OAuth runs on the v2 SDK (@modelcontextprotocol/client 2.3.1), a second client code path.
	"InspectorCLI": {dir: "inspector", image: nodeImageRef, install: npmCI,
		run: func(u, id, _ string, port int, text string) []string {
			return []string{"node", "node_modules/@modelcontextprotocol/inspector/clients/launcher/build/index.js", "--cli", u,
				"--method", "tools/call", "--tool-name", echoTool, "--tool-arg", "text=" + text,
				"--client-id", id, "--callback-url", fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port), "--format", "json"}
		},
		// Headless sign-in: no TTY, so the CLI needs this to start interactive OAuth at all.
		env:   []string{"MCP_AUTO_OPEN_ENABLED=true", "MCP_STORAGE_DIR=/tmp/inspector"},
		sends: map[string]string{"none": "none"},
		skips: map[string]string{
			"client_secret_basic": inspectorOneRun, "client_secret_post": inspectorOneRun,
			"private_key_jwt": "inspector 2.12.0's CLI takes no client key"}},
}

// inspectorOneRun is why the inspector CLI has no secret rows: one CLI run signs in and calls the
// tool, with no way to make it refresh, so a row could not check the refresh's method.
const inspectorOneRun = "one inspector 2.12.0 CLI run cannot be made to refresh; the TypeScript SDK rows cover the method choice"

// nonEmpty is s alone, or nothing when s is empty.
func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// ADR-0024 §3: each real open-source client signs in through byward (static registration, PKCE,
// the consent page and the fake IdP), refreshes its access token where it can be made to, calls
// the upstream's tool, and no token reaches the upstream. A row per token endpoint method a
// static client registers: the client chooses its method from byward's metadata and its own client
// record, as in production, and the row checks the method it sent at /token (#990). Docker and the
// network are needed, so the tests run only with BYWARD_REAL_CLIENTS=1 (the integration-go CI job
// sets it).
func TestIntegrationRealClientsSignInAndCallATool(t *testing.T) {
	requireRealClients(t)
	for name, c := range containerClients {
		t.Run(name, func(t *testing.T) {
			image := c.image
			if image == nodeImageRef {
				image = nodeImage(t)
			}
			work := t.TempDir()
			if err := os.CopyFS(work, os.DirFS(filepath.Join("testdata", "realclients", c.dir))); err != nil {
				t.Fatal(err)
			}
			installCtx, cancelInstall := context.WithTimeout(context.Background(), installBudget)
			defer cancelInstall()
			if out, err := docker(installCtx, t, work, image, "bridge", nil, c.install).CombinedOutput(); err != nil {
				t.Fatalf("installing %s from its lockfile: %v%s\n%s", name, err, budgetNote(installCtx, installBudget), out)
			}
			for _, method := range tokenAuthMethods {
				t.Run(method, func(t *testing.T) {
					sends, ok := c.sends[method]
					if !ok {
						why, named := c.skips[method]
						if !named {
							t.Fatalf("%s has neither a method it sends nor a skip reason for %s", name, method)
						}
						t.Skip(why)
					}
					containerClientSignsIn(t, c, image, work, staticClientFor(t, method), sends, false)
				})
			}
			if c.defaultAud {
				t.Run("private_key_jwt_default_aud", func(t *testing.T) {
					containerClientSignsIn(t, c, image, work, staticClientFor(t, "private_key_jwt"), c.sends["private_key_jwt"], true)
				})
			}
			for row, why := range c.gaps {
				t.Run(row, func(t *testing.T) { t.Skip(why) })
			}
		})
	}
}

// containerClientSignsIn runs c, installed in work, signing in as client and calling the tool. With
// defaultAud, a private_key_jwt client's assertion has its own default aud, not the token endpoint.
func containerClientSignsIn(t *testing.T, c containerClient, image, work string, client staticClient, sends string, defaultAud bool) {
	t.Helper()
	env := newRealClientEnvAs(t, client)
	aud := c.assertionAud
	if defaultAud {
		aud = "issuer"
	}
	credentials := ""
	if client.Method != "none" {
		credentials = "/w/credentials.json"
		file := map[string]any{"method": client.Method, "secret": client.Secret}
		if client.Key != nil {
			file = map[string]any{"jwk": client.jwk(true)}
			if aud == "token_endpoint" {
				file["audience"] = env.public + "/token"
			}
		}
		b, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "credentials.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runCtx, cancelRun := context.WithTimeout(context.Background(), runBudget)
	defer cancelRun()
	cmd := docker(runCtx, t, work, image, "host", c.env, c.run(env.MCPURL, client.ID, credentials, freePort(t), realClientText))
	stdout, output := runSigningIn(t, runCtx, cancelRun, env.browse, env.public+"/authorize?", cmd)
	if !strings.Contains(stdout, realClientText) {
		t.Fatalf("stdout lacks the tool's answer %q; output:\n%s", realClientText, output)
	}
	env.requireOneToolCallWithOnlyTheAssertion(t)
	want := signInAndRefresh(sends)
	if !c.refreshes {
		want = want[:1]
	}
	env.requireTokenRequests(t, want...)
	var auds []string
	if client.Key != nil {
		auds = slices.Repeat([]string{aud}, len(want)) // the code exchange's and the refresh's
	}
	env.requireAssertionAuds(t, auds...)
}

func requireRealClients(t *testing.T) {
	t.Helper()
	if os.Getenv("BYWARD_REAL_CLIENTS") != "1" {
		t.Skip("set BYWARD_REAL_CLIENTS=1 to run the real clients (needs Docker, the network and a Linux host network)")
	}
	if runtime.GOOS != "linux" {
		// Docker Desktop's --network host is its VM's network: the client would not reach byward.
		t.Skip("the containerised clients need a Linux host network (--network host)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("BYWARD_REAL_CLIENTS=1 but docker is not available: %v", err)
	}
}

// docker runs args in image with the client's directory mounted at /w, as the calling user, plus
// any read-only mounts ("host path:container path"). The container is named and removed when the
// test ends: cancelling kills only the docker CLI.
func docker(ctx context.Context, t *testing.T, work, image, network string, env, args []string, readOnly ...string) *exec.Cmd {
	t.Helper()
	name := containerName(t, "byward-real-client-")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec // G204: our own container name
	a := []string{"run", "--rm", "--name", name, "--network", network, "-u", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-e", "HOME=/tmp", "-e", "npm_config_cache=/tmp/npm", "-v", work + ":/w", "-w", "/w"}
	for _, e := range env {
		a = append(a, "-e", e)
	}
	for _, m := range readOnly {
		a = append(a, "-v", m+":ro")
	}
	a = append(append(a, image), args...)
	return exec.CommandContext(ctx, "docker", a...) //nolint:gosec // G204: fixed images and the test's own arguments
}

// containerName is prefix and random hex: a container name no other run uses.
func containerName(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b)
}

func freePort(t *testing.T) int {
	t.Helper()
	return freePorts(t, 1)[0]
}

// freePorts returns n distinct free loopback ports: each listener stays open until all are chosen,
// so the kernel cannot hand one out twice.
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	ports := make([]int, n)
	for i := range ports {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		ports[i] = ln.Addr().(*net.TCPAddr).Port
	}
	return ports
}
