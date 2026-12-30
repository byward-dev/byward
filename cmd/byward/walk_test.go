package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/origin"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/golden"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/tracing"
)

// walkKinds are the forms in secretForms that are a kind of the catalogue of secrets (#657):
// what config refuses in a setting that is not secret, and logs hide. The opaque Bearer credential is
// redact-only, a Known gap (docs/security-posture.md), so its "shown" cells are pinned in walk.shown.
var walkKinds = []string{"userinfo", "DSN key=value", "GitHub token", "Slack token", "JWT",
	"GitHub token after a line break", "GitHub token percent-escaped", "opaque Bearer credential",
	"DSN in a JSON line", "password key after a vertical tab", "password key after an escaped backslash in a JSON line",
	"byward access token", "byward authorization code", "byward refresh token"}

// walkOnlyForms are forms the walk pins but the other leak tests do not take: a DSN with
// JSON-escaped slashes outside a JSON document, which no kind matches, so it is shown, as on main (a
// Known residual, #657); a fix shows up as a changed walk.golden line.
var walkOnlyForms = []struct{ name, value string }{
	{"DSN with JSON-escaped slashes, outside JSON", `postgres:\/\/app:` + "LK7CANARY" + "@db.example/x"},
	// Allowed by decision (#657), and pinned here so a reviewer sees each in the golden: a JSON line
	// naming an origin and then an email, and a credential cut across JSON structure, which finding
	// would refuse that line too.
	{"JSON line naming an origin, then an email", `{"endpoint":"https://api.example.com","user":"` + "LK7CANARY" + `@example.com"}`},
	{"password cut across JSON before the :", `{"postgres://u":"` + "LK7CANARY" + `@h"}`},
	{"password cut across JSON at the :", `["postgres://u:","` + "LK7CANARY" + `@h"]`},
	{"password cut across JSON after an all-digit part", `["postgres://u:123","4` + "LK7CANARY" + `@h"]`},
	{"password cut across JSON, text before the scheme", `["dsn=postgres://app:` + "LK7CANARY" + `","x@db"]`},
	{"password cut across JSON, a percent-encoded @", `["postgres://app:` + "LK7CANARY" + `","x%40db"]`},
	{"password cut across JSON, a password trimmed away", `["postgres://app:\"","` + "LK7CANARY" + `@db"]`},
}

// walkInvisibleForms are values holding a default-ignorable rune that strconv.IsPrint accepts, which a
// terminal shows as nothing (#739): a surface must show such a value escaped, refuse it or keep it
// out, never show it raw, where "ad\u034fmin" reads as "admin".
var walkInvisibleForms = []struct {
	name, value string
	r           rune
}{
	{"U+034F combining grapheme joiner", "ad\u034fmin", 0x034f},
	{"U+FE0F variation selector-16", "admin\ufe0f", 0xfe0f},
	{"U+3164 Hangul filler", "\u3164admin", 0x3164},
}

// invisibleOutcome is what a surface did with a value holding r: shown raw (r is in its output),
// escaped (its \u escape is, or its percent-encoding in a URL), refused (exit 2, neither), or kept out
// (accepted, and printed without it).
func invisibleOutcome(code int, out string, r rune) string {
	switch {
	case strings.ContainsRune(out, r):
		return "shown raw"
	case strings.Contains(out, fmt.Sprintf(`\u%04x`, r)), strings.Contains(out, url.QueryEscape(string(r))):
		return "escaped"
	case code == exitConfig:
		return "refused"
	}
	return "kept out"
}

// walkSurface is one place byward prints a value it was given: run gives it v and returns the exit
// code and everything printed. command and flag name what it covers, for walkGaps.
type walkSurface struct {
	name, command, flag string
	run                 func(v string) (int, string)
}

// walkSurfaces lists every surface that prints a value it was given, literally, so a reader sees them
// all. Each command in the commands map has one here or is in walkNoValue; each of init's flags has one.
func walkSurfaces(t *testing.T) []walkSurface {
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contexts := leakContexts(t, program)
	entra := contexts["entra"]
	proxy := func(args []string, setting string) func(string) (int, string) {
		return func(v string) (int, string) {
			code, stdout, stderr := runDone(args, append(withFormat(slices.Clone(entra), "json"), setting+"="+v)...)
			return code, stdout + stderr
		}
	}
	// printConfig is --print-config with v in setting, after prefix.
	printConfig := func(setting, prefix string) func(string) (int, string) {
		return func(v string) (int, string) { return proxy([]string{"--print-config"}, setting)(prefix + v) }
	}
	// resourcesKey is args with v in a resource's key of a resources file, after prefix: the file is
	// written as JSON, so any value reaches the key's own check (ADR-0035 §2).
	originEnv := contexts["entra, an origin"]
	resourcesKey := func(args []string, key, prefix string) func(string) (int, string) {
		return func(v string) (int, string) {
			file, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "a", "path": "/a", "upstream-url": "http://127.0.0.1:9/mcp", key: prefix + v}}}) // strings always marshal
			path := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), string(file), 0o600)
			code, stdout, stderr := runDone(args, append(withFormat(slices.Clone(originEnv), "json"), "BYWARD_RESOURCES_FILE="+path)...)
			return code, stdout + stderr
		}
	}
	cli := func(args func(v string) []string, env ...string) func(string) (int, string) {
		return func(v string) (int, string) {
			code, stdout, stderr := runWith(args(v), env...)
			return code, stdout + stderr
		}
	}
	initWith := func(flags ...string) func(v string) []string {
		return func(v string) []string {
			args := []string{"init", "entra", "--tenant", tenant, "--public-url", "https://m.example/mcp"}
			for _, f := range flags {
				args = append(args, strings.ReplaceAll(f, "@v@", v))
			}
			return args
		}
	}
	// mcpName is an MCP request's Mcp-Name header in the Base64 form, its decoded value prefix+v, as
	// the mcp_request_handled record shows it for method (#773).
	mcpName := func(method, prefix string) func(string) (int, string) {
		return func(v string) (int, string) {
			var b bytes.Buffer
			header := mcpheader.Encode(prefix + v)
			audit.New(logging.New(&b, "json"), nil, time.Now).Record(httptest.NewRequest(http.MethodPost, "/mcp", nil),
				audit.Event{Name: audit.MCPRequestHandled, Outcome: audit.Success, MCPMethod: method, MCPName: audit.MCPName(method, header), Status: http.StatusOK})
			return exitOK, b.String()
		}
	}
	attribute := func(format, msg, key string) func(string) (int, string) {
		return func(v string) (int, string) {
			var b bytes.Buffer
			logging.New(&b, format).Info(msg, key, v)
			return exitOK, b.String()
		}
	}
	// served is what the audit stream and the request log write for a request that set shapes, with v
	// where a client puts it, through the handlers that log it (#828).
	served := func(handler func(*audit.Log, *slog.Logger) http.Handler, set func(r *http.Request, v string)) func(string) (int, string) {
		return func(v string) (int, string) {
			var b bytes.Buffer
			log := logging.New(&b, "json")
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			r.Host = "mcp.example.com"
			set(r, v)
			handler(audit.New(log, nil, time.Now), log).ServeHTTP(httptest.NewRecorder(), r)
			return exitOK, b.String()
		}
	}
	allowed := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	originCheck := func(rec *audit.Log, _ *slog.Logger) http.Handler {
		return origin.Origins(rec, []string{"https://app.example"}, allowed)
	}
	hostCheck := func(rec *audit.Log, _ *slog.Logger) http.Handler {
		return origin.Hosts(rec, []string{"mcp.example.com"}, allowed)
	}
	requestLog := func(_ *audit.Log, log *slog.Logger) http.Handler { return logging.Middleware(log, allowed) }
	// clientID is an audit record naming the client by the ID it gave.
	clientID := func(v string) (int, string) {
		var b bytes.Buffer
		audit.New(logging.New(&b, "json"), nil, time.Now).Record(httptest.NewRequest(http.MethodPost, "/token", nil),
			audit.Event{Name: audit.TokenRejected, Outcome: audit.Failure, Reason: "unknown client", ClientID: v})
		return exitOK, b.String()
	}
	// traceSpan is what the trace exporter receives for a request that set changed with v: the span's
	// name, its attributes and the trace state it carries on (#828). The propagator is the one
	// tracing.Setup installs (internal/tracing/tracing.go).
	traceSpan := func(set func(r *http.Request, v string)) func(string) (int, string) {
		return func(v string) (int, string) {
			exp := tracetest.NewInMemoryExporter()
			previous, previousPropagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
			otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
			otel.SetTextMapPropagator(propagation.TraceContext{})
			defer func() { otel.SetTracerProvider(previous); otel.SetTextMapPropagator(previousPropagator) }()
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			set(r, v)
			tracing.Middleware(func(*http.Request) string { return "/mcp" }, allowed).ServeHTTP(httptest.NewRecorder(), r)
			if n := len(exp.GetSpans()); n != 1 {
				t.Fatalf("the trace span surface exported %d spans, want 1", n) // none would read as kept out
			}
			span := exp.GetSpans()[0]
			var b strings.Builder
			b.WriteString(span.Name + "\n")
			for _, kv := range span.Attributes {
				b.WriteString(string(kv.Key) + "=" + kv.Value.String() + "\n")
			}
			b.WriteString("tracestate=" + span.SpanContext.TraceState().String() + "\n")
			return exitOK, b.String()
		}
	}
	// droppedRedirect is the log line for a registration whose redirect URI, holding v in its path,
	// the redirect policy dropped: Register drops it as logs may show it, and the broker logs it as
	// internal/broker/register.go does.
	droppedRedirect := func(v string) (int, string) {
		body, _ := json.Marshal(map[string]any{"client_name": "App", "redirect_uris": []string{"cursor://cb/" + v, "https://app.example/cb"}})
		reg, err := registration.NewDCRRegistry(registration.DCRConfig{Store: memory.New(), Now: time.Now}).Register(context.Background(), body)
		if err != nil {
			return exitOK, err.Error()
		}
		var b bytes.Buffer
		logging.New(&b, "json").Info("client registration dropped redirect URIs", "client_id", reg.ClientID,
			"reason", "fail the redirect policy (ADR-0009): "+strings.Join(reg.Dropped, ", "))
		return exitOK, b.String()
	}
	// revoke-user under an oidc IdP keyed on sub, with a store, takes any printable key, so each kind
	// reaches the line that names a revoked key (LooksSecret); Entra would refuse every kind first.
	revokeEnv, _, _ := operatorEnv(t, proxysStore)
	revokeEnv = keycloakOperatorEnv(revokeEnv)
	stdio := without(contexts["stdio"], "BYWARD_UPSTREAM_COMMAND") // the program comes after --
	surfaces := []walkSurface{
		{"startup log, a free-text setting", "", "", proxy(nil, "BYWARD_OPERATOR_NAME")},
		{"--print-config, a free-text setting", "", "", proxy([]string{"--print-config"}, "BYWARD_OPERATOR_NAME")},
		{"--print-config, a URL setting's path", "", "", printConfig("BYWARD_RESOURCE_DOCUMENTATION", "https://docs.example/")},
		{"--print-config, a list setting's entry", "", "", printConfig("BYWARD_ALLOWED_HOSTS", "a.example,")},
		{"--print-config, a URL list setting's entry", "", "", printConfig("BYWARD_CLIENT_DENYLIST", "https://a.example/")},
		{"--print-config, a path setting", "", "", printConfig("BYWARD_STORE_COUNTER_FILE", "/tmp/")},
		{"--print-config, a resources file's free-text key", "", "", resourcesKey([]string{"--print-config"}, "resource-name", "")},
		{"--print-config, a resources file's URL key's path", "", "", resourcesKey([]string{"--print-config"}, "resource-documentation", "https://docs.example/")},
		{"check --offline, a resources file's free-text key", "", "", resourcesKey([]string{"check", "--offline"}, "resource-name", "")},
		{"startup log, a resources file's free-text key", "", "", resourcesKey(nil, "resource-name", "")},
		{"--print-config, the stdio upstream's program", "", "", func(v string) (int, string) {
			code, stdout, stderr := runDone([]string{"--print-config", "--", v, "arg"}, withFormat(slices.Clone(stdio), "json")...)
			return code, stdout + stderr
		}},
		{"check --offline, a free-text setting", "check", "", proxy([]string{"check", "--offline"}, "BYWARD_OPERATOR_NAME")},
		{"doctor, a free-text setting", "doctor", "", proxy([]string{"doctor"}, "BYWARD_OPERATOR_NAME")},
		{"init entra --tenant", "init", "tenant", cli(func(v string) []string {
			return []string{"init", "entra", "--public-url", "https://m.example/mcp", "--tenant", v}
		})},
		{"init entra --public-url, in its path", "init", "public-url", cli(func(v string) []string {
			return []string{"init", "entra", "--tenant", tenant, "--public-url", "https://m.example/" + v}
		})},
		{"init entra --upstream-url, in its path parameters", "init", "upstream-url", cli(initWith("--upstream-url=https://up.example/mcp;k=@v@"))},
		{"init entra --secret-years", "init", "secret-years", cli(initWith("--secret-years=@v@"))},
		{"init entra --credential", "init", "credential", cli(initWith("--credential=@v@"))},
		{"revoke-user under oidc, the user key", "revoke-user", "", cli(func(v string) []string { return []string{"revoke-user", v} }, revokeEnv...)},
		{"a log attribute, JSON", "", "", attribute("json", "refused", "reason")},
		{"a log attribute, text", "", "", attribute("text", "refused", "reason")},
		{"a stdio upstream's stderr line, as stdio logs it", "", "", attribute("json", "upstream stderr", "line")},
		{"an MCP request's tool name, as the audit stream shows it", "", "", mcpName("tools/call", "")},
		{"an MCP request's resource URI, in its path, as the audit stream shows it", "", "", mcpName("resources/read", "https://files.example/")},
		{"origin_rejected, the Origin header", "", "", served(originCheck, func(r *http.Request, v string) { r.Header.Set("Origin", v) })},
		{"host_rejected, the Host header", "", "", served(hostCheck, func(r *http.Request, v string) { r.Host = v })},
		{"the request log, the path", "", "", served(requestLog, func(r *http.Request, v string) { r.URL.Path = "/" + v })},
		{"the request log, the method", "", "", served(requestLog, func(r *http.Request, v string) { r.Method = v })},
		{"the request log, the Mcp-Method header", "", "", served(requestLog, func(r *http.Request, v string) { r.Header.Set("Mcp-Method", v) })},
		{"an audit record, the client_id a client gave", "", "", clientID},
		{"a trace span, the method", "", "", traceSpan(func(r *http.Request, v string) { r.Method = v })},
		{"a trace span, the tracestate a client sent", "", "", traceSpan(func(r *http.Request, v string) {
			r.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
			r.Header.Set("Tracestate", "k="+v)
		})},
		{"a registration's dropped redirect URI, in its path, as the broker logs it", "", "", droppedRedirect},
	}
	for _, u := range upstreamTexts(t) { // through the whole program (#1304)
		surfaces = append(surfaces, walkSurface{"the log, " + u.name, "", "", func(v string) (int, string) { return exitOK, u.log(t, v) }})
	}
	return surfaces
}

// walkNoValue are the commands that print no value they are given, each with the test that shows it.
var walkNoValue = map[string]string{
	"revoke-all":       "takes only --yes, and a stdio upstream's command after --, read as the proxy reads it (the program surface): TestOperatorCommandsShowNoArgumentTheyAreGiven",
	"store":            "takes only new-epoch --yes, and a stdio upstream's command after --, read as the proxy reads it (the program surface): TestOperatorCommandsShowNoArgumentTheyAreGiven",
	"jwks":             "takes only --ml-dsa: TestOperatorCommandsShowNoArgumentTheyAreGiven",
	"downstream-token": "takes only --json; reads only its socket: TestOperatorCommandsShowNoArgumentTheyAreGiven",
}

// walkGaps names each command with no surface and no entry in noValue, and each of init's flags with
// no surface, so a new command or flag that can print a value fails the walk by name (withoutCell,
// the rule the operator-command and init tests keep too).
func walkGaps(surfaces []walkSurface, cmds map[string]command, noValue map[string]string, initFlags *flag.FlagSet) []string {
	var gaps []string
	for _, name := range withoutCell(slices.Collect(maps.Keys(cmds)), func(n string) bool {
		return noValue[n] != "" || slices.ContainsFunc(surfaces, func(s walkSurface) bool { return s.command == n })
	}) {
		gaps = append(gaps, "command "+name)
	}
	for _, name := range withoutCell(flagNames(initFlags), func(n string) bool {
		return slices.ContainsFunc(surfaces, func(s walkSurface) bool { return s.command == "init" && s.flag == n })
	}) {
		gaps = append(gaps, "init flag --"+name)
	}
	return gaps
}

// walkOutcome is what a surface did with a value of a kind: shown (the canary is in its output),
// refused (exit 2, the canary nowhere), redacted ([REDACTED] in its place), or kept out (accepted, and
// printed without it).
func walkOutcome(code int, out string) string {
	switch {
	case shows(out):
		return "shown"
	case code == exitConfig:
		return "refused"
	case strings.Contains(out, "[REDACTED]"):
		return "redacted"
	}
	return "kept out"
}

// Every surface that prints a value it was given decides every kind of the catalogue as
// testdata/walk.golden records (#657, the decision golden of AGENTS.md's Pinned tier). The cells a
// surface shows are listed again in testdata/walk.shown, so a cell newly shown is a reviewed diff of
// that file: the opaque Bearer credential in each --print-config surface that shows the value it was
// given (a Known gap, docs/security-posture.md) and walkOnlyForms' cells (a Known residual, or
// allowed by decision, #657). walkInvisibleForms' cells record how each surface shows a value
// holding a rune that shows as nothing (#739); a single-URL setting refuses one (#743).
// Regenerate with BYWARD_UPDATE_GOLDEN=1 and review both diffs.
func TestEveryPrintingSurfaceDecidesEveryKindAsPinned(t *testing.T) {
	t.Setenv("PGSSLMODE", "verify-full")
	pgtest.ClearEnv(t)
	resolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("a cell resolved a name through DNS")
		return nil, errors.New("the walk resolves no names")
	}}
	t.Cleanup(func() { net.DefaultResolver = resolver })
	processStderr := redirectStderr(t)
	surfaces := walkSurfaces(t)
	fs, _ := newInitFlags(nil)
	if gaps := walkGaps(surfaces, commands, walkNoValue, fs); len(gaps) > 0 {
		t.Errorf("no surface in walkSurfaces for: %s; add one, or a command that prints no value to walkNoValue", strings.Join(gaps, ", "))
	}
	var all, shown strings.Builder
	all.WriteString("# Generated: BYWARD_UPDATE_GOLDEN=1 rewrites it. surface | kind | outcome (#657)\n")
	shown.WriteString("# Generated: the cells of walk.golden that show a value; each is a Known gap (docs/security-posture.md), a Known residual or allowed by decision (#657)\n")
	shown.WriteString("# a connection string with a password, cut across two JSON strings, that the list rule does not find (text before the scheme, a percent-encoded @, or a password trimmed away), is allowed by decision (#657)\n")
	// Each cell is a form and how its outcome is read: a kind of the catalogue by its canary, a
	// value holding an invisible rune by that rune. An outcome that shows the value ("shown", "shown
	// raw") is listed in walk.shown too.
	type walkCell struct {
		name, value string
		outcome     func(code int, out string) string
	}
	var cells []walkCell
	for _, form := range append(slices.Clone(secretForms), walkOnlyForms...) {
		if slices.Contains(walkKinds, form.name) || slices.Contains(walkOnlyForms, form) {
			cells = append(cells, walkCell{form.name, form.value, walkOutcome})
		}
	}
	for _, form := range walkInvisibleForms {
		cells = append(cells, walkCell{form.name, form.value, func(code int, out string) string { return invisibleOutcome(code, out, form.r) }})
	}
	for _, s := range surfaces {
		for _, c := range cells {
			code, out := s.run(c.value)
			outcome := c.outcome(code, out)
			line := s.name + " | " + c.name + " | " + outcome + "\n"
			all.WriteString(line)
			if strings.HasPrefix(outcome, "shown") {
				shown.WriteString(line)
			}
		}
	}
	if got := processStderr(t); got != "" {
		t.Errorf("the walk wrote %q to os.Stderr or the log package, want nothing", got)
	}
	golden.Check(t, "testdata/walk.golden", all.String(), "each line is one surface's decision for one kind (#657); a changed line is a changed decision, which walk.shown must show if it now shows a value")
	golden.Check(t, "testdata/walk.shown", shown.String(), "a cell that newly shows a value is a new leak unless it is a Known gap in docs/security-posture.md, a Known residual or allowed by decision")
}

// The walk fails, by name, on a command or a flag of init that has no surface, and calls a surface
// that prints its value "shown": a probe command that echoes its argument is caught both ways.
func TestTheWalkNamesASurfaceItDoesNotCover(t *testing.T) {
	echo := command{run: func(_ context.Context, args, _ []string, stdout, _ io.Writer) int {
		_, _ = io.WriteString(stdout, strings.Join(args, " "))
		return exitOK
	}}
	probe := map[string]command{"probe": echo, "another-probe": echo} // named in order, whatever the map's

	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.String("probe-flag", "", "")
	// A surface of another command, or of another init flag, covers neither (each half of the match).
	others := []walkSurface{{command: "init", flag: "other"}, {command: "probe-other", flag: "probe-flag"}}
	if got, want := walkGaps(others, probe, nil, fs), []string{"command another-probe", "command probe", "init flag --probe-flag"}; !slices.Equal(got, want) {
		t.Errorf("walkGaps = %q, want %q", got, want)
	}
	var out bytes.Buffer
	code := probe["probe"].run(context.Background(), []string{"x-" + canary}, nil, &out, &out)
	if got := walkOutcome(code, out.String()); got != "shown" {
		t.Errorf("a probe that echoes its value is %q, want shown", got)
	}
	for _, tc := range []struct {
		code int
		out  string
		want string
	}{
		{exitConfig, "BYWARD_X: want …; got a value (9 characters, not shown)", "refused"},
		{exitConfig, "BYWARD_X: want …; got x-" + canary, "shown"}, // a refusal that shows the value is shown
		{exitConfig, `{"reason":"[REDACTED]"}`, "refused"},
		{exitOK, `{"reason":"[REDACTED]"}`, "redacted"},
		{exitOK, "BYWARD_X=a", "kept out"},
	} {
		if got := walkOutcome(tc.code, tc.out); got != tc.want {
			t.Errorf("walkOutcome(%d, %q) = %q, want %q", tc.code, tc.out, got, tc.want)
		}
	}
}
