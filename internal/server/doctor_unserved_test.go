package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// unservedOptions put rules on upstream a for caller set readers: tools x and gone, prompt summary,
// and two resources, one whose URI holds a password; b has no rules.
func unservedOptions() severalOptions {
	return severalOptions{gateway: true, env: []string{internalListen},
		idp: []fakeidp.Option{fakeidp.WithUser(ada(readers))},
		top: map[string]any{"callers": map[string]any{"readers": map[string]any{"groups": []string{strings.ToLower(readers)}}}},
		keys: map[string]map[string]any{"a": {
			"tools":     []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"x", "gone"}}},
			"prompts":   []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"summary"}}},
			"resources": []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"file:///r", "https://alice:hunter3@host/x"}}},
		}},
	}
}

// #1042, ADR-0036 §24 point 6 as amended: doctor warns of each name a rule allows exactly that no
// list of its upstream has held on the running proxy, as the log shows it, with its resource and
// upstream; an upstream and kind of which no list was seen yet is a skip, never a warning per name.
// A list marks only its own upstream's names of its own kind. What the internal listener serves holds
// only the configuration's names, never one an upstream sent.
func TestDoctorWarnsOfEachAllowedNameNoListHeld(t *testing.T) {
	o := unservedOptions()
	o.keys["b"] = map[string]any{"tools": []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"x"}}}} // a serves x; b does not
	e := severalServerWith(t, o)
	e.ups[resourceA].Handler = catalogUpstream(e.down[resourceA], []string{"x", "z-not-allowed"}, []string{"summary"}, []string{"file:///other"})
	e.ups[resourceB].Handler = catalogUpstream(e.down[resourceB], []string{"y"}, nil, nil)
	run := func() (doctor.Report, string) {
		rep, err := Doctor(context.Background(), e.cfg, DoctorOptions{IdP: e.fake.HTTPClient(), Proxy: &http.Client{Transport: viaHandler{e.public}},
			Internal: &http.Client{Transport: viaHandler{e.internal}}})
		if err != nil {
			t.Fatal(err)
		}
		var text strings.Builder
		rep.WriteText(&text)
		return rep, text.String()
	}
	rep, text := run()
	rows := checkRows(rep.Checks, doctor.CheckUnservedNames.Name())
	for _, r := range rows {
		if r.Status != doctor.Skip {
			t.Errorf("before any list: %+v, want a skip", r)
		}
	}
	if len(rows) != 4 || !strings.Contains(text, "no list of upstream a's tools is seen yet, so whether it serves the 2 names its rules allow is not known") ||
		!strings.Contains(text, "no list of upstream a's prompts is seen yet, so whether it serves the 1 name its rules allow is not known") ||
		!strings.Contains(text, "no list of upstream b's tools is seen yet, so whether it serves the 1 name its rules allow is not known") {
		t.Fatalf("before any list: %+v, want a skip for each of a's kinds and b's tools:\n%s", rows, text)
	}
	access, _ := e.tokenFor(gatewayResource)
	e.modern(access, "tools/list", "")
	if _, text = run(); !strings.Contains(text, "no list of upstream a's prompts is seen yet") || !strings.Contains(text, `upstream b): tool "x" is allowed by a rule, but no list of upstream b has held it`) {
		t.Fatalf("after tools/list alone, want a's prompts still a skip, and b's x unserved though a serves an x:\n%s", text)
	}
	for _, method := range []string{"prompts/list", "resources/list"} {
		e.modern(access, method, "")
	}
	rep, text = run()
	want := []string{
		`unserved names (resource g, upstream a): tool "gone" is allowed by a rule, but no list of upstream a has held it`,
		`unserved names (resource g, upstream a): resource "file:///r" is allowed by a rule, but no list of upstream a has held it`,
		`unserved names (resource g, upstream a): resource "` + logging.Hidden + `" is allowed by a rule, but no list of upstream a has held it`,
		`unserved names (resource g, upstream b): tool "x" is allowed by a rule, but no list of upstream b has held it`,
	}
	rows = checkRows(rep.Checks, doctor.CheckUnservedNames.Name())
	if len(rows) != len(want) {
		t.Fatalf("%d unserved names results, want %d:\n%s", len(rows), len(want), text)
	}
	for _, r := range rows {
		if r.Status != doctor.Warn || r.Fix == "" || !strings.HasSuffix(r.Message, unservedNamesScope) {
			t.Errorf("%+v: want a warning with a fix, stating the scope", r)
		}
	}
	for _, line := range want {
		if !strings.Contains(text, line) {
			t.Errorf("no line %q in:\n%s", line, text)
		}
	}
	served := httptest.NewRecorder()
	e.internal.ServeHTTP(served, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/doctor/unserved-names", nil))
	for _, s := range []string{"hunter3", "z-not-allowed", "file:///other"} {
		if strings.Contains(text, s) || strings.Contains(served.Body.String(), s) {
			t.Errorf("%s, a password or a name only the upstream sent, reached doctor's report or what the internal listener serves: %s", s, served.Body.String())
		}
	}
}

// Doctor's unserved names check runs only where a rule allows a name exactly; when it cannot read or
// use the running proxy's answer it says so as a skip, never as a pass; and where the running proxy's
// allowed names for an upstream and kind differ from this configuration's, either way, it says so once
// instead of warning per name (#1042).
func TestDoctorTellsWhatItCannotSayOfTheAllowedNames(t *testing.T) {
	ruled := func(t *testing.T, env ...string) *config.Config {
		o := unservedOptions()
		if len(env) > 0 {
			o.env = env
		}
		return severalServerWith(t, o).cfg
	}
	answer := func(body string) *http.Client {
		return &http.Client{Transport: viaHandler{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })}}
	}
	doc := func(edit func([]allowedEntry) []allowedEntry) string {
		entries := []allowedEntry{
			{Resource: "g", Upstream: "a", Kind: "tool", Listed: true, Allowed: []string{"gone", "x"}, Unserved: []string{"gone"}},
			{Resource: "g", Upstream: "a", Kind: "prompt", Listed: true, Allowed: []string{"summary"}, Unserved: []string{}},
			{Resource: "g", Upstream: "a", Kind: "resource", Listed: true, Allowed: []string{logging.Hidden, "file:///r"}, Unserved: []string{}},
		}
		b, _ := json.Marshal(unservedNamesDoc{Upstreams: edit(entries)})
		return string(b)
	}
	for name, tc := range map[string]struct {
		cfg    func(*testing.T) *config.Config
		client *http.Client
		status doctor.Status
		want   []string // the results' messages hold these, in order; none is no result at all
	}{
		"no rule":               {func(t *testing.T) *config.Config { return severalServerWith(t, severalOptions{gateway: true}).cfg }, nil, "", nil},
		"internal listener off": {func(t *testing.T) *config.Config { return ruled(t, "BYWARD_INTERNAL_LISTEN=") }, nil, doctor.Skip, []string{"the internal listener is off (BYWARD_INTERNAL_LISTEN)"}},
		"not the document":      {func(t *testing.T) *config.Config { return ruled(t) }, answer("null"), doctor.Skip, []string{"its answer is not the unserved names document"}},
		"no unserved field":     {func(t *testing.T) *config.Config { return ruled(t) }, answer(`{"upstreams":[{"resource":"g","upstream":"a","kind":"tool","listed":true,"allowed":["x"]}]}`), doctor.Skip, []string{"its answer is not the unserved names document"}},
		"an unknown upstream": {func(t *testing.T) *config.Config { return ruled(t) }, answer(doc(func(es []allowedEntry) []allowedEntry { es[0].Upstream = "c\x1b[2J"; return es })),
			doctor.Skip, []string{"its answer names a kind, resource or upstream this configuration has not"}},
		"an unknown kind": {func(t *testing.T) *config.Config { return ruled(t) }, answer(doc(func(es []allowedEntry) []allowedEntry { es[0].Kind = "w\x1b[2J"; return es })),
			doctor.Skip, []string{"its answer names a kind, resource or upstream this configuration has not"}},
		"an unserved name it does not allow": {func(t *testing.T) *config.Config { return ruled(t) }, answer(doc(func(es []allowedEntry) []allowedEntry { es[0].Unserved = []string{"SECRET"}; return es })),
			doctor.Skip, []string{"its answer names an unserved name it does not allow"}},
		"as configured": {func(t *testing.T) *config.Config { return ruled(t) }, answer(`{"upstreams":[` +
			`{"resource":"g","upstream":"a","kind":"tool","listed":true,"allowed":["gone","x"],"unserved":["gone"]},` +
			`{"resource":"g","upstream":"a","kind":"prompt","listed":true,"allowed":["summary"],"unserved":[]},` +
			`{"resource":"g","upstream":"a","kind":"resource","listed":true,"allowed":["file:///r","` + logging.Hidden + `"],"unserved":[]}]}`),
			doctor.Warn, []string{`tool "gone" is allowed by a rule, but no list of upstream a has held it`}},
		"the proxy allows a name this configuration does not": {func(t *testing.T) *config.Config { return ruled(t) },
			answer(doc(func(es []allowedEntry) []allowedEntry { es[0].Allowed = []string{"extra", "gone", "x"}; return es })), doctor.Warn,
			[]string{"the running proxy's rules for upstream a's tools differ from this configuration"}},
		"the proxy allows as many names, but others": {func(t *testing.T) *config.Config { return ruled(t) },
			answer(doc(func(es []allowedEntry) []allowedEntry {
				es[0].Allowed, es[0].Unserved = []string{"other", "x"}, []string{"other"}
				return es
			})), doctor.Warn,
			[]string{"the running proxy's rules for upstream a's tools differ from this configuration"}},
		"this configuration allows a name the proxy does not": {func(t *testing.T) *config.Config { return ruled(t) },
			answer(doc(func(es []allowedEntry) []allowedEntry {
				es[0].Allowed, es[0].Unserved = []string{"gone"}, []string{"gone"}
				return es
			})), doctor.Warn,
			[]string{"the running proxy's rules for upstream a's tools differ from this configuration"}},
		"the proxy has no rule of a kind this configuration has": {func(t *testing.T) *config.Config { return ruled(t) },
			answer(doc(func(es []allowedEntry) []allowedEntry { return es[1:] })), doctor.Warn,
			[]string{"the running proxy's rules for upstream a's tools differ from this configuration"}},
		"the proxy has rules for an upstream this configuration has none for": {func(t *testing.T) *config.Config { return ruled(t) },
			answer(doc(func(es []allowedEntry) []allowedEntry {
				return append(es, allowedEntry{Resource: "g", Upstream: "b", Kind: "tool", Listed: true, Allowed: []string{"y"}, Unserved: []string{}})
			})), doctor.Warn,
			[]string{`tool "gone" is allowed by a rule`, "the running proxy's rules for upstream b's tools differ from this configuration"}},
		"every name held": {func(t *testing.T) *config.Config { return ruled(t) }, answer(doc(func(es []allowedEntry) []allowedEntry { es[0].Unserved = []string{}; return es })),
			doctor.Pass, []string{"every name a rule allows exactly is held by a list of its upstream; doctor sees only the lists some caller made on the replica it reaches, since that replica started"}},
	} {
		t.Run(name, func(t *testing.T) {
			rows := unservedNamesResults(context.Background(), tc.cfg(t), tc.client)
			if len(rows) != len(tc.want) {
				t.Fatalf("%+v, want %d results", rows, len(tc.want))
			}
			for i, r := range rows {
				if r.Status != tc.status || !strings.Contains(r.Message, tc.want[i]) || r.Fix == "" && r.Status != doctor.Pass || strings.Contains(r.Message, "SECRET") {
					t.Errorf("result %d: %+v, want a %s saying %q", i, r, tc.status, tc.want[i])
				}
			}
		})
	}
}
