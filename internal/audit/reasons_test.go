package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// reasonSet is a closed set of reason values: the string constants of the const block that declares
// first in the package at dir, which a metric counts by and an audit event records (#1102).
type reasonSet struct {
	dir, first string
	metric     string   // its metric, whose Help and observability.md row name every value; "" for none
	byEvent    bool     // the metric's row names the event's reasons rather than each value
	event      string   // its audit event, whose observability.md row names every value but notEvent
	notEvent   []string // values only the metric counts (successes, outcomes the event never records)
	skip       []string // constants of the block that are no reason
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

// reasonExempt are the events that record a reason with no closed set of constants to walk, and what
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
}

// root is the repository root, from this package's directory.
const root = "../.."

// constBlock is the string values of the constants declared in the const block that declares first,
// in the package at dir.
func constBlock(t *testing.T, dir, first string) []string {
	t.Helper()
	var values []string
	found := false
	eachFile(t, filepath.Join(root, dir), false, func(f *ast.File) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST || !declares(gd, first) {
				continue
			}
			found = true
			for _, s := range gd.Specs {
				for _, v := range s.(*ast.ValueSpec).Values {
					if lit, ok := v.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						s, _ := strconv.Unquote(lit.Value)
						values = append(values, s)
					}
				}
			}
		}
	})
	if !found || len(values) == 0 {
		t.Fatalf("no const block declaring %s with string values in %s", first, dir)
	}
	return values
}

func declares(gd *ast.GenDecl, name string) bool {
	for _, s := range gd.Specs {
		for _, n := range s.(*ast.ValueSpec).Names {
			if n.Name == name {
				return true
			}
		}
	}
	return false
}

// eachFile parses each Go file of the package at dir, or of every package under it when deep,
// test files left out.
func eachFile(t *testing.T, dir string, deep bool, do func(*ast.File)) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && (!deep || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		do(f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// metricHelp is the Help of each metric metrics.go declares, by name.
func metricHelp(t *testing.T) map[string]string {
	t.Helper()
	help := map[string]string{}
	eachFile(t, filepath.Join(root, "internal/metrics"), false, func(f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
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
	})
	return help
}

// referenceRow is the row of docs/reference/observability.md whose first cell is `name`.
func referenceRow(t *testing.T, doc, name string) string {
	t.Helper()
	for line := range strings.SplitSeq(doc, "\n") {
		if strings.HasPrefix(line, "| `"+name+"` |") {
			return line
		}
	}
	t.Fatalf("observability.md has no row for %s", name)
	return ""
}

// Every value of a walked reason set is named where an operator reads it: in its metric's Help and
// the metric's row of the observability reference, and in its audit event's row, so a reason added
// to the set in code cannot go unlisted (#1102).
func TestEachReasonIsListedWhereItIsCounted(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "docs/reference/observability.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc, help := string(b), metricHelp(t)
	for _, s := range reasonSets {
		values := slices.DeleteFunc(constBlock(t, s.dir, s.first), func(v string) bool { return slices.Contains(s.skip, v) })
		if s.metric != "" {
			h, ok := help[s.metric]
			if !ok {
				t.Errorf("metrics.go declares no %s", s.metric)
			}
			row := referenceRow(t, doc, s.metric)
			for _, v := range values {
				if !regexp.MustCompile(`(^|[^a-z0-9_])` + regexp.QuoteMeta(v) + `($|[^a-z0-9_])`).MatchString(h) {
					t.Errorf("%s's Help does not name %q (%s.%s's set)", s.metric, v, s.dir, s.first)
				}
				if !s.byEvent && !strings.Contains(row, "`"+v+"`") {
					t.Errorf("observability.md's %s row does not name `%s` (%s.%s's set)", s.metric, v, s.dir, s.first)
				}
			}
		}
		if s.event != "" {
			row := referenceRow(t, doc, s.event)
			for _, v := range values {
				if !slices.Contains(s.notEvent, v) && !strings.Contains(row, "`"+v+"`") {
					t.Errorf("observability.md's %s row does not name `%s` (%s.%s's set)", s.event, v, s.dir, s.first)
				}
			}
		}
	}
}

// eventValues maps each audit event constant audit.go declares to its name.
func eventValues(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	eachFile(t, ".", false, func(f *ast.File) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							out[n.Name], _ = strconv.Unquote(lit.Value)
						}
					}
				}
			}
		}
	})
	return out
}

// reasonEvents is each event production code records with a Reason: every audit.Event literal with
// a Reason field, by its Name, and every assignment that sets an event's Name and Reason together. A
// literal without a Name in the broker is refuseAuthorization's, which names it
// authorization_refused (refused.go).
func reasonEvents(t *testing.T) map[string]bool {
	t.Helper()
	names, out := eventValues(t), map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		eachFile(t, filepath.Join(root, dir), true, func(f *ast.File) {
			ast.Inspect(f, func(n ast.Node) bool {
				if as, ok := n.(*ast.AssignStmt); ok { // ev.Name, ev.Reason = audit.X, ...
					name, reason := "", false
					for i, l := range as.Lhs {
						sel, ok := l.(*ast.SelectorExpr)
						if !ok || i >= len(as.Rhs) {
							continue
						}
						switch sel.Sel.Name {
						case "Reason":
							reason = true
						case "Name":
							if v, ok := as.Rhs[i].(*ast.SelectorExpr); ok {
								name = names[v.Sel.Name]
							}
						}
					}
					if reason && name != "" {
						out[name] = true
					}
					return true
				}
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				typ, ok := lit.Type.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, _ := typ.X.(*ast.Ident); pkg == nil || pkg.Name != "audit" || typ.Sel.Name != "Event" {
					return true
				}
				name, reason := "", false
				for _, e := range lit.Elts {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					switch k, _ := kv.Key.(*ast.Ident); {
					case k == nil:
					case k.Name == "Reason":
						reason = true
					case k.Name == "Name":
						if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
							name = names[sel.Sel.Name]
						}
					}
				}
				switch {
				case !reason:
				case name != "":
					out[name] = true
				case f.Name.Name == "broker":
					out["authorization_refused"] = true
				default:
					t.Errorf("%s: an audit.Event with a Reason and no Name this walk can read", f.Name.Name)
				}
				return true
			})
		})
	}
	return out
}

// Every event production code records with a reason is walked (reasonSets) or exempt with what its
// reason holds (reasonExempt), so none is left out unseen; neither list names an event that records
// no reason (#1102).
func TestEachReasonEventIsWalkedOrExempt(t *testing.T) {
	recorded := reasonEvents(t)
	if len(recorded) < 15 {
		t.Fatalf("found %d events recorded with a reason, want every one", len(recorded))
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
