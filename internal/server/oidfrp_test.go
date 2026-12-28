//go:build integration

package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/clientsim"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// The public URL byward serves in the conformance runs; the browser reaches it on loopback, as
// behind a proxy that ends TLS, so byward runs without --dev.
const oidfPublic = "https://mcp.example.com"

// The secret is over 256 bits, so the suite can sign with it (HS256).
const oidfClientID, oidfSecret = "byward-rp", "byward-oidf-rp-throwaway-secret-0123456789"

// oidfPlans are the relying-party plans that fit byward (#268): code flow, a static client, and the
// two client authentication methods it has.
var oidfPlans = []struct{ name, auth string }{
	{"oidcc-client-config-certification-test-plan", "client_secret_post"},
	{"oidcc-client-config-certification-test-plan", "private_key_jwt"},
	{"oidcc-client-test-plan", "client_secret_post"},
	{"oidcc-client-test-plan", "private_key_jwt"},
	{"oidcc-client-refreshtoken-test-plan", "client_secret_post"},
	{"oidcc-client-refreshtoken-test-plan", "private_key_jwt"},
}

// oidfResult is one module's row: the suite's own status and result, the conditions its log marks
// FAILURE or WARNING, what byward's user got, and why byward refused.
type oidfResult struct {
	Plan     string   `json:"plan"`
	Auth     string   `json:"client_auth_type"`
	Module   string   `json:"module"`
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Result   string   `json:"result"`
	Failures []string `json:"failures,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Requests []string `json:"requests,omitempty"`
	Byward   []string `json:"byward"`
	Reasons  []string `json:"reasons,omitempty"`
}

// TestIntegrationOIDFRelyingParty records byward's results in the OpenID Foundation conformance
// suite's relying-party plans. scripts/oidf-rp/run.sh starts the suite and runs it. It fails when a
// module could not be run, not on the module's result: docs/security/oidf-rp-conformance.md reads
// the results.
func TestIntegrationOIDFRelyingParty(t *testing.T) {
	if os.Getenv("BYWARD_OIDF_RP") != "1" {
		t.Skip("run scripts/oidf-rp/run.sh, which starts the conformance suite")
	}
	s := &oidfSuite{t: t, base: os.Getenv("OIDF_SUITE"),
		c: &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	s.waitReady()
	out := os.Getenv("OIDF_RESULTS")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	perPlan := make([][]oidfResult, len(oidfPlans))
	t.Run("plans", func(t *testing.T) {
		for i, p := range oidfPlans {
			t.Run(p.name+" "+p.auth, func(t *testing.T) {
				t.Parallel() // each plan has its own alias, so its own issuer at the suite
				perPlan[i] = oidfRunPlan(t, &oidfSuite{t: t, base: s.base, c: s.c, alias: fmt.Sprintf("byward-%d", i)}, p.name, p.auth, key, out)
			})
		}
	})
	if t.Failed() {
		return // a plan stopped early: no table to compare
	}
	results := slices.Concat(perPlan...)
	// The table has nothing that differs between runs, so run.sh compares it with the committed one.
	table := "plan\tclient_auth_type\tmodule\tstatus\tresult\tbyward\treason\n"
	for _, r := range results {
		table += strings.Join([]string{r.Plan, r.Auth, r.Module, r.Status, cmp.Or(r.Result, "-"), strings.Join(r.Byward, ", "), cmp.Or(strings.Join(r.Reasons, "; "), "-")}, "\t") + "\n"
	}
	if err := os.WriteFile(filepath.Join(out, "results.tsv"), []byte(table), 0o600); err != nil { //nolint:gosec // G703: the results directory run.sh names
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(results, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "results.json"), b, 0o600); err != nil { //nolint:gosec // G703: the results directory run.sh names
		t.Fatal(err)
	}
}

// oidfRunPlan creates the plan at the suite, drives each of its modules and saves the plan's logs.
func oidfRunPlan(t *testing.T, s *oidfSuite, name, auth string, key *ecdsa.PrivateKey, out string) (results []oidfResult) {
	t.Helper()
	client := map[string]any{"client_id": oidfClientID, "redirect_uri": oidfPublic + "/callback/oidc", "scope": "openid profile email offline_access"}
	if auth == "private_key_jwt" {
		client["jwks"] = map[string]any{"keys": []any{jose.JSONWebKey{Key: &key.PublicKey, KeyID: "byward-1", Use: "sig", Algorithm: "ES256"}}}
	} else {
		client["client_secret"] = oidfSecret
	}
	variant := map[string]string{"client_auth_type": auth, "response_type": "code", "response_mode": "default",
		"client_registration": "static_client", "request_type": "plain_http_request"}
	if name == "oidcc-client-config-certification-test-plan" {
		delete(variant, "response_type") // the plan fixes it to code
	}
	plan := s.createPlan(name, variant, map[string]any{"alias": s.alias, "description": "byward as a relying party, " + auth, "client": client})
	for _, m := range plan.Modules {
		r := oidfResult{Plan: name, Auth: auth, Module: m.TestModule}
		r.ID = s.startModule(plan.ID, m.TestModule, m.Variant)
		r.Byward, r.Reasons = oidfDrive(t, s, auth, m.TestModule, r.ID, key)
		s.finish(&r)
		results = append(results, r)
		t.Logf("%s: %s %s; byward: %s; failures %q warnings %q", r.Module, r.Status, r.Result, strings.Join(r.Byward, ", "), r.Failures, r.Warnings)
	}
	s.export(plan.ID, filepath.Join(out, name+"-"+auth+".zip"))
	return results
}

// oidfDrive runs a fresh byward against the suite's issuer and plays a user and an MCP client: a
// sign-in, a second one for the key-rotation module, and a refresh for the refresh-token ones. It
// returns what each step answered and why byward refused (oidfReasons).
func oidfDrive(t *testing.T, s *oidfSuite, auth, module, id string, key *ecdsa.PrivateKey) (steps, reasons []string) {
	t.Helper()
	env := append(oidcEnv(t, "oidc", s.base+"/test/a/"+s.alias+"/", oidfClientID, oidfSecret), "BYWARD_PUBLIC_URL="+oidfPublic+"/mcp", "BYWARD_UPSTREAM_URL=http://127.0.0.1:1/mcp")
	if auth == "private_key_jwt" {
		env = slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "BYWARD_OIDC_CLIENT_SECRET_FILE=") })
		env = append(env, "BYWARD_OIDC_CLIENT_KEY_FILE="+fileOf(t, string(fakeidp.PrivateKeyPEM(t, key)), 0o600), "BYWARD_OIDC_CLIENT_KEY_ID=byward-1")
	}
	cfg, _, err := config.Load(nil, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	var logs logsink.Buffer
	srv, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(srv.Public.Handler)
	defer func() {
		h.Close()
		if srv.closeStore != nil {
			_ = srv.closeStore()
		}
	}()
	b := newTestBrowser(t, h.URL, oidfPublic)
	code, step := s.signIn(b, module, id)
	steps = append(steps, step)
	if module == "oidcc-client-test-signing-key-rotation" {
		// byward refetches the keys for an unknown kid at most once a minute (ADR-0011 §7).
		time.Sleep(idp.MinJWKSRefresh + time.Second)
		code, step = s.signIn(b, module, id)
		steps = append(steps, "second "+step)
	}
	if code != "" {
		status, tok := oidfToken(b, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"test-app"},
			"redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}})
		steps = append(steps, fmt.Sprintf("token %d", status))
		if refresh, _ := tok["refresh_token"].(string); refresh != "" && strings.Contains(module, "refresh-token") {
			status, tok = oidfToken(b, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {"test-app"}})
			reason, _ := tok["error"].(string)
			steps = append(steps, strings.TrimSpace(fmt.Sprintf("refresh %d %s", status, reason)))
		}
	}
	return steps, oidfReasons(t, logs.String())
}

// oidfQuoted is a value a log line quotes: an issuer with the plan's alias, or a random key ID.
var oidfQuoted = regexp.MustCompile(`"[^"]+"`)

// oidfReasons is why byward refused, from its log, without the values that differ between runs. An
// IdP byward classed as unavailable fails the test: byward answers it as it answers a token it
// refuses, and the suite passes both, though nothing was checked.
func oidfReasons(t *testing.T, log string) (reasons []string) {
	t.Helper()
	for _, l := range logsink.Records[struct {
		Msg, Error string
		Type       string `json:"log.type"`
	}](t, log) {
		if strings.Contains(l.Error, "idp: unavailable") {
			t.Fatalf("byward classed the IdP as unavailable, so the module was not run: %s: %s", l.Msg, l.Error)
		}
		if l.Type != "audit" && (l.Error != "" || strings.Contains(l.Msg, "revoked")) {
			reasons = append(reasons, oidfQuoted.ReplaceAllString(strings.TrimSuffix(l.Msg+": "+l.Error, ": "), `"…"`))
		}
	}
	return reasons
}

func oidfToken(b *testBrowser, form url.Values) (int, map[string]any) {
	b.t.Helper()
	res := b.send(http.MethodPost, "/token", form, nil)
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	_ = res.Body.Close()
	return res.StatusCode, body
}

// signIn plays one sign-in and returns byward's code, if any, and the step it ended at. Unlike
// testBrowser's, it takes a refusal at any step as an outcome.
func (s *oidfSuite) signIn(b *testBrowser, module, id string) (code, step string) {
	s.t.Helper()
	page := b.send(http.MethodGet, "/authorize?"+authorizeQuery(url.Values{"scope": {"mcp offline_access"}}).Encode(), nil, nil)
	body := answerbody.Read(s.t, page)
	flow := consentFlow.FindStringSubmatch(body)
	if flow == nil {
		return "", fmt.Sprintf("sign-in refused at /authorize %d", page.StatusCode)
	}
	var status int
	allowed, err := clientsim.AnswerAllow(broker.ConsentDelay, func() (*http.Response, error) {
		res := b.answer(html.UnescapeString(flow[1]), "allow", page.Cookies())
		status = res.StatusCode
		return res, nil
	})
	if err != nil {
		return "", fmt.Sprintf("sign-in refused before the IdP, at the consent answer %d", status)
	}
	_ = allowed.Body.Close()
	to := allowed.Header.Get("Location")
	if !strings.HasPrefix(to, s.base) {
		return "", "sign-in refused before the IdP"
	}
	if module == "oidcc-client-test-discovery-openid-config" {
		// It ends at the discovery request, a moment after answering it, and then takes any further
		// request as an error: the user's browser stops here.
		poll.Until(s.t, module+" to end at byward's discovery request", 10*time.Second, 50*time.Millisecond, func() bool { return s.info(id).Status == "FINISHED" })
		return "", "stopped before the IdP: the module had finished"
	}
	atIdP, err := s.c.Get(to)
	if err != nil {
		s.t.Fatal(err)
	}
	idpBody := answerbody.Read(s.t, atIdP)
	back, err := url.Parse(atIdP.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(atIdP.Header.Get("Location"), oidfPublic+"/callback/oidc?") {
		return "", fmt.Sprintf("the suite's authorization endpoint answered %d: %.200s", atIdP.StatusCode, idpBody)
	}
	answer := b.send(http.MethodGet, back.Path+"?"+back.RawQuery, nil, allowed.Cookies())
	_ = answer.Body.Close()
	loc, _ := url.Parse(answer.Header.Get("Location"))
	if answer.StatusCode == http.StatusFound && loc.Query().Get("code") != "" {
		return loc.Query().Get("code"), "sign-in accepted"
	}
	return "", strings.TrimSpace(fmt.Sprintf("sign-in refused at the callback %d %s", answer.StatusCode, loc.Query().Get("error")))
}

// oidfSuite is the conformance suite's API, for one plan's run.
type oidfSuite struct {
	t    *testing.T
	base string
	c    *http.Client
	// alias is the plan's part of the suite's issuer, <base>/test/a/<alias>/.
	alias string
}

type oidfPlan struct {
	ID      string `json:"id"`
	Modules []struct {
		TestModule string            `json:"testModule"`
		Variant    map[string]string `json:"variant"`
	} `json:"modules"`
}

// call sends one API request and decodes its JSON answer into v.
func (s *oidfSuite) call(method, path string, q url.Values, body, v any) {
	s.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.base+path+"?"+q.Encode(), r)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.c.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	text := answerbody.Read(s.t, res)
	if res.StatusCode/100 != 2 {
		s.t.Fatalf("suite %s %s: %d %.500s", method, path, res.StatusCode, text)
	}
	if v != nil {
		if err := json.Unmarshal([]byte(text), v); err != nil {
			s.t.Fatalf("suite %s %s: %v in %.200s", method, path, err, text)
		}
	}
}

func (s *oidfSuite) waitReady() {
	s.t.Helper()
	var last string
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		res, err := s.c.Get(s.base + "/api/runner/available")
		if err != nil {
			last = err.Error()
			continue
		}
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK {
			return
		}
		last = res.Status
	}
	s.t.Fatalf("the suite did not start: %s", last)
}

func (s *oidfSuite) createPlan(name string, variant map[string]string, cfg map[string]any) oidfPlan {
	s.t.Helper()
	v, _ := json.Marshal(variant)
	var p oidfPlan
	s.call(http.MethodPost, "/api/plan", url.Values{"planName": {name}, "variant": {string(v)}}, cfg, &p)
	if len(p.Modules) == 0 {
		s.t.Fatalf("plan %s has no modules", name)
	}
	return p
}

type oidfInfo struct{ Status, Result string }

func (s *oidfSuite) info(id string) (i oidfInfo) {
	s.t.Helper()
	s.call(http.MethodGet, "/api/info/"+id, nil, nil, &i)
	return i
}

// startModule creates a module's test and waits until it expects the client.
func (s *oidfSuite) startModule(plan, module string, variant map[string]string) string {
	s.t.Helper()
	q := url.Values{"test": {module}, "plan": {plan}}
	if len(variant) > 0 {
		v, _ := json.Marshal(variant)
		q.Set("variant", string(v))
	}
	var created struct {
		ID string `json:"id"`
	}
	s.call(http.MethodPost, "/api/runner", q, nil, &created)
	var i oidfInfo
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if i = s.info(created.ID); i.Status == "WAITING" {
			return created.ID
		}
	}
	s.t.Fatalf("%s is %+v, want it waiting for the client", module, i)
	return ""
}

// finish waits for the module to end, past the suite's 5 s timeout for "the client stops here", and
// records its state before it stops one that is still waiting (which the suite calls INTERRUPTED).
func (s *oidfSuite) finish(r *oidfResult) {
	s.t.Helper()
	var i oidfInfo
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if i = s.info(r.ID); i.Status == "FINISHED" || i.Status == "INTERRUPTED" {
			break
		}
	}
	r.Status, r.Result = i.Status, i.Result
	var entries []map[string]any
	s.call(http.MethodGet, "/api/log/"+r.ID, nil, nil, &entries)
	for _, e := range entries {
		line := fmt.Sprintf("%v: %v", e["src"], e["msg"])
		switch e["result"] {
		case "FAILURE":
			r.Failures = append(r.Failures, line)
		case "WARNING":
			r.Warnings = append(r.Warnings, line)
		}
		if e["http"] == "incoming" {
			r.Requests = append(r.Requests, fmt.Sprint(e["msg"]))
		}
	}
	if i.Status == "WAITING" {
		s.call(http.MethodDelete, "/api/runner/"+r.ID, nil, nil, nil)
	}
}

// export saves the plan's log package, the suite's own HTML and JSON.
func (s *oidfSuite) export(plan, file string) {
	s.t.Helper()
	res, err := s.c.Get(s.base + "/api/plan/exporthtml/" + plan)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		s.t.Fatalf("export: %d %v", res.StatusCode, err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil { //nolint:gosec // G703: the results directory run.sh names
		s.t.Fatal(err)
	}
}
