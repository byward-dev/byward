package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/reftable"
)

// reasonSet is a closed set of reason values: the string constants of the const block that declares
// first in the package at dir, which a metric counts by and an audit event records (#1102).
type reasonSet struct {
	dir, first string
	metric     string   // its metric, whose Help and observability.md row name every value; "" for none
	byEvent    bool     // the metric's row names the event's reasons rather than each value but notEvent
	event      string   // its audit event, whose observability.md row names every value but notEvent
	notEvent   []string // values only the metric counts (successes, outcomes the event never records)
	skip       []string // values of the block that are no reason
}

// reasonSets are the reason sets walked. A new reason-labelled metric or a reason event with a closed
// set joins here; any other event that records a reason is in reasonExempt.
var reasonSets = []reasonSet{
	{dir: "internal/gateway", first: "OmittedTimeout", metric: "byward_gateway_upstream_omitted_total", event: "upstream_omitted"},
	{dir: "internal/gateway", first: "AskNotDeclared", metric: "byward_gateway_upstream_request_refused_total", event: "upstream_request_refused"},
	{dir: "internal/idp", first: "AlertCredentialUnusable", metric: "byward_idp_alerts_total"},
	{dir: "internal/apptoken", first: "Accepted", metric: "byward_app_tokens_total", byEvent: true, event: "app_token_rejected", notEvent: []string{"accepted"},
		skip: []string{"denied_"}}, // the prefix of the gate's refusals, denied_<rule>
	{dir: "internal/downstream", first: "Cached", metric: "byward_downstream_tokens_total", event: "downstream_token_refused",
		notEvent: []string{"cached", "issued", "no_user", "sign_in_expired"}},
	{dir: "internal/broker", first: "RegistrationOK", metric: "byward_dcr_registrations_total", event: "client_registered", notEvent: []string{"registered"}},
	{dir: "internal/broker", first: "refusedUnknownClient", event: "authorization_refused"},
	{dir: "internal/broker", first: "hintUserMismatch", event: "consent_remembered"},
	{dir: "internal/gate", first: "RuleTenant", event: "access_denied"},
}

// reasonExempt are the events that record a reason the walk does not check against its row, and what
// that reason holds.
var reasonExempt = map[string]string{
	"login":                 "prose: why the sign-in failed, with the IdP's error class",
	"token_rejected":        "an OAuth error code (RFC 6749 §5.2), which the OAuth layer chooses",
	"grant_revoked":         "prose, each listed in its own table (grant_revoked reasons)",
	"consent_denied":        "prose, one fixed sentence",
	"consent_silent":        "an OAuth error code sent to the client (OIDC Core §3.1.2.6)",
	"rate_limited":          "the endpoint's name",
	"rate_limit_degraded":   "two literals, timeout or unavailable, at its one call site",
	"store_restored":        "prose: how the restore was found",
	"session_rejected":      "prose, one sentence per check",
	"process_evicted":       "literals at the stdio eviction site (user_cap, resource_cap, upstream_cap)",
	"key_loaded":            "the key's use, signing or verification, at its one call site",
	"access_token_rejected": "literals, invalid or expired, at its one call site",
	"mcp_request_handled":   "refused_ or unknown_ and the routed kind's noun (tool, prompt, resource), set in handled.fill",
}

// reasonUnnamed is the event whose Reason code under a path sets on an audit.Event with no Name
// beside it: there the event is named where it is recorded, not where its Reason is set.
var reasonUnnamed = map[string]string{
	"internal/broker/":            "authorization_refused", // refuseAuthorization names it (refused.go)
	"internal/server/mcpaudit.go": "mcp_request_handled",   // handled.fill, on auditRequests' event
}

// root is the repository root, from this package's directory.
const root = "../.."

// observability is the reference page the reasons are listed in.
const observability = root + "/docs/reference/observability.md"

// stringConsts is the name and value of each constant gd declares; one that is not a plain string
// literal fails t.
func stringConsts(t *testing.T, gd *ast.GenDecl) [][2]string {
	t.Helper()
	var out [][2]string
	for _, s := range gd.Specs {
		vs := s.(*ast.ValueSpec)
		for i, n := range vs.Names {
			var lit ast.Expr
			if i < len(vs.Values) {
				lit = vs.Values[i]
			}
			b, ok := lit.(*ast.BasicLit)
			v, err := "", strconv.ErrSyntax
			if ok && b.Kind == token.STRING {
				v, err = strconv.Unquote(b.Value)
			}
			if err != nil {
				t.Fatalf("constant %s is not a plain string literal", n.Name)
			}
			out = append(out, [2]string{n.Name, v})
		}
	}
	return out
}

// constBlock is the string values of the constants declared in the const block that declares first,
// in the package at dir.
func constBlock(t *testing.T, dir, first string) []string {
	t.Helper()
	var values []string
	for _, p := range gosource.Package(t, filepath.Join(root, dir)) {
		for _, d := range parse(t, p).Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.CONST && declares(gd, first) {
				for _, c := range stringConsts(t, gd) {
					values = append(values, c[1])
				}
			}
		}
	}
	if len(values) == 0 {
		t.Fatalf("no const block declaring %s with string values in %s", first, dir)
	}
	return values
}

func declares(gd *ast.GenDecl, name string) bool {
	for _, s := range gd.Specs {
		if slices.ContainsFunc(s.(*ast.ValueSpec).Names, func(n *ast.Ident) bool { return n.Name == name }) {
			return true
		}
	}
	return false
}

func parse(t *testing.T, path string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// metricHelp is the Help of each metric the metrics package declares, by name: each composite literal
// with a string literal Name and Help (declaredMetrics in internal/metrics/reference_test.go reads
// the names of metrics.go's prometheus Opts the same way).
func metricHelp(t *testing.T) map[string]string {
	t.Helper()
	help := map[string]string{}
	for _, p := range gosource.Package(t, filepath.Join(root, "internal/metrics")) {
		ast.Inspect(parse(t, p), func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			fields := map[string]string{}
			for _, e := range lit.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				k, _ := kv.Key.(*ast.Ident)
				if k == nil {
					continue
				}
				if v, ok := kv.Value.(*ast.BasicLit); ok && v.Kind == token.STRING {
					fields[k.Name], _ = strconv.Unquote(v.Value)
				}
			}
			if fields["Name"] != "" && fields["Help"] != "" {
				help[fields["Name"]] = fields["Help"]
			}
			return true
		})
	}
	return help
}

// referenceRow is the row of the table under heading in the observability reference whose key is
// name, its cells joined.
func referenceRow(t *testing.T, heading, name string) string {
	t.Helper()
	row := reftable.Table{Path: observability, Heading: heading}.Row(t, name)
	if row == nil {
		t.Fatalf("observability.md has no row for %s under %q", name, heading)
	}
	return strings.Join(row, " | ")
}

// Every value of a walked reason set is named where an operator reads it: in its metric's Help and
// the metric's row of the observability reference, and in its audit event's row, so a reason added
// to the set in code cannot go unlisted (#1102).
func TestEachReasonIsListedWhereItIsCounted(t *testing.T) {
	help := metricHelp(t)
	for _, s := range reasonSets {
		values := slices.DeleteFunc(constBlock(t, s.dir, s.first), func(v string) bool { return slices.Contains(s.skip, v) })
		if s.metric != "" {
			h, ok := help[s.metric]
			if !ok {
				t.Errorf("metrics.go declares no %s", s.metric)
			}
			row := referenceRow(t, "## Metrics", s.metric)
			for _, v := range values {
				if !regexp.MustCompile(`(^|[^a-z0-9_])` + regexp.QuoteMeta(v) + `($|[^a-z0-9_])`).MatchString(h) {
					t.Errorf("%s's Help does not name %q (%s.%s's set)", s.metric, v, s.dir, s.first)
				}
				if (!s.byEvent || slices.Contains(s.notEvent, v)) && !strings.Contains(row, "`"+v+"`") {
					t.Errorf("observability.md's %s row does not name `%s` (%s.%s's set)", s.metric, v, s.dir, s.first)
				}
			}
		}
		if s.event != "" {
			row := referenceRow(t, "### Events and OCSF mapping", s.event)
			for _, v := range values {
				if !slices.Contains(s.notEvent, v) && !strings.Contains(row, "`"+v+"`") {
					t.Errorf("observability.md's %s row does not name `%s` (%s.%s's set)", s.event, v, s.dir, s.first)
				}
			}
		}
	}
}

// reasonEvents is each event production code records with a Reason: every audit.Event literal with
// a Reason field, by its Name, and every assignment that sets an event's Reason, by the Name it sets
// beside it. A Reason with no Name beside it is reasonUnnamed's event for its file; anywhere else,
// and for a Name this walk cannot read, the test fails.
func reasonEvents(t *testing.T) map[string]bool {
	t.Helper()
	names, out := map[string]string{}, map[string]bool{}
	for _, c := range eventConsts(t) {
		names[c[0]] = c[1]
	}
	for _, dir := range []string{"internal", "cmd"} {
		for _, rel := range gosource.Tree(t, filepath.Join(root, dir)) {
			path := dir + "/" + rel
			record := func(named bool, sel ast.Expr) {
				if named {
					s, _ := sel.(*ast.SelectorExpr)
					if s == nil || names[s.Sel.Name] == "" {
						t.Errorf("%s: an audit.Event's Reason beside a Name this walk cannot read", path)
						return
					}
					out[names[s.Sel.Name]] = true
					return
				}
				for prefix, event := range reasonUnnamed {
					if strings.HasPrefix(path, prefix) {
						out[event] = true
						return
					}
				}
				t.Errorf("%s: an audit.Event's Reason with no Name beside it, and the file is not in reasonUnnamed", path)
			}
			ast.Inspect(parse(t, filepath.Join(root, path)), func(n ast.Node) bool {
				var name ast.Expr
				named, reason := false, false
				switch n := n.(type) {
				case *ast.AssignStmt: // ev.Name, ev.Reason = audit.X, ...
					for i, l := range n.Lhs {
						sel, ok := l.(*ast.SelectorExpr)
						if !ok || i >= len(n.Rhs) {
							continue
						}
						switch sel.Sel.Name {
						case "Reason":
							reason = true
						case "Name":
							named, name = true, n.Rhs[i]
						}
					}
				case *ast.CompositeLit:
					typ, _ := n.Type.(*ast.SelectorExpr)
					if typ == nil || typ.Sel.Name != "Event" {
						return true
					}
					if pkg, _ := typ.X.(*ast.Ident); pkg == nil || pkg.Name != "audit" {
						return true
					}
					for _, e := range n.Elts {
						kv, _ := e.(*ast.KeyValueExpr)
						if kv == nil {
							continue
						}
						switch k, _ := kv.Key.(*ast.Ident); {
						case k == nil:
						case k.Name == "Reason":
							reason = true
						case k.Name == "Name":
							named, name = true, kv.Value
						}
					}
				}
				if reason {
					record(named, name)
				}
				return true
			})
		}
	}
	return out
}

// Every event production code records with a reason is walked (reasonSets) or exempt with what its
// reason holds (reasonExempt), so none is left out unseen; neither list names an event that records
// no reason (#1102).
func TestEachReasonEventIsWalkedOrExempt(t *testing.T) {
	recorded := reasonEvents(t)
	if len(recorded) < 15 {
		t.Fatalf("the scan found %d events recorded with a reason; has the way code records an audit.Event changed?", len(recorded))
	}
	walked := map[string]bool{}
	for _, s := range reasonSets {
		if s.event != "" {
			walked[s.event] = true
		}
	}
	for e := range recorded {
		if !walked[e] && reasonExempt[e] == "" {
			t.Errorf("%s is recorded with a reason but is neither in reasonSets nor in reasonExempt", e)
		}
	}
	for e := range reasonExempt {
		if walked[e] || !recorded[e] {
			t.Errorf("reasonExempt names %s, which is walked or recorded with no reason", e)
		}
	}
	for e := range walked {
		if !recorded[e] {
			t.Errorf("reasonSets names %s, which is recorded with no reason", e)
		}
	}
}
