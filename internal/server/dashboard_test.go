package server

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/testutil/reftable"
)

// dashboardPath is the Grafana dashboard shipped for operators (#868).
const dashboardPath = "../../docs/examples/grafana/byward.json"

// observability is the reference the dashboard's names are checked against.
const observability = "../../docs/reference/observability.md"

// auditRecordFields are the fields every audit record carries besides the documented field table,
// as the reference's Audit stream section lists them; log_type is log.type as Loki's json parser
// names it.
var auditRecordFields = []string{"time", "level", "msg", "event", "outcome", "log_type", "schema_version"}

var (
	// targetLabel is a matcher on a label Prometheus adds to every series it scrapes, set from a
	// dashboard variable: not one of byward's labels, so not checked against the reference.
	targetLabel = regexp.MustCompile(`(job|instance)\s*=~?\s*"\$\{?[a-z_]+\}?"\s*,?\s*`)
	// resourceVar is the dashboard's resource variable as a matcher: its values are the operator's
	// resource names, and it may filter only a metric the reference says carries resource (ADR-0035).
	// Only the $resource form: selector stops at the brace of ${resource}, so that form is left for
	// ruleLabels to refuse.
	resourceVar = regexp.MustCompile(`\bresource\s*=~\s*"\$resource"\s*,?\s*`)
	// The LogQL scan strips the string literals (logString) first, so nothing inside one is taken
	// for a field; then a field is any name compared (logCompare), listed (logList, logKeep) or
	// unwrapped (logUnwrap), and any .name inside a template action of a literal (logAction, logDot).
	logString  = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`")
	logCompare = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|==|>=|<=|=|>|<)`)
	logList    = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
	logKeep    = regexp.MustCompile(`\|\s*(?:keep|drop)\s+([a-zA-Z0-9_,\s]+)`)
	logUnwrap  = regexp.MustCompile(`\|\s*unwrap\s+(?:[a-z_]+\()?([a-zA-Z_][a-zA-Z0-9_]*)`)
	logAction  = regexp.MustCompile(`\{\{(.*?)\}\}`)
	logDot     = regexp.MustCompile(`\.([a-zA-Z_][a-zA-Z0-9_]*)`)
	// logValue is an audit event or outcome a query selects, and logLine a line filter's literal.
	logValue = regexp.MustCompile(`\b(event|outcome)\s*(?:=|!=)\s*("(?:[^"\\]|\\.)*")`)
	logLine  = regexp.MustCompile(`\|=\s*("(?:[^"\\]|\\.)*")`)
)

// dashboardQueries is every query in the dashboard JSON raw, by its data source type
// (prometheus, loki), from every panel's targets, collapsed rows' panels included.
func dashboardQueries(raw []byte) (map[string][]string, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if expr, ok := v["expr"].(string); ok {
				ds, _ := v["datasource"].(map[string]any)
				kind, _ := ds["type"].(string)
				out[kind] = append(out[kind], expr)
			}
			for _, c := range v {
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(root)
	return out, nil
}

// dashboardErrors is one error for each name the dashboard raw queries that the observability
// reference does not document: a metric, a label or a label value on it, an audit event, or an
// audit field outside the record's allowlist. It also fails on a query of an unknown data
// source, and on a dashboard with no metric or no audit query, so a scan that finds nothing fails.
func dashboardErrors(t *testing.T, raw []byte) []string {
	t.Helper()
	queries, err := dashboardQueries(raw)
	if err != nil {
		return []string{err.Error()}
	}
	var errs []string
	for kind := range queries {
		if kind != "prometheus" && kind != "loki" {
			errs = append(errs, fmt.Sprintf("a query on data source type %q; only prometheus and loki are checked", kind))
		}
	}
	if len(queries["prometheus"]) == 0 || len(queries["loki"]) == 0 {
		errs = append(errs, fmt.Sprintf("found %d Prometheus and %d Loki queries; the scan must find both", len(queries["prometheus"]), len(queries["loki"])))
	}
	ref := readDoc(t, "reference/observability.md")
	metrics := reftable.Table{Path: observability, Heading: "## Metrics"}.Keys(t)
	known := knownLabels(t)
	labelled := resourceLabelled(ref)

	var code strings.Builder
	for _, expr := range queries["prometheus"] {
		names := metricName.FindAllString(expr, -1)
		if len(names) == 0 {
			errs = append(errs, fmt.Sprintf("the query %q has no byward_ metric", expr))
		}
		for _, name := range names {
			if !slices.Contains(metrics, histogramBase(name)) {
				errs = append(errs, fmt.Sprintf("the query %q uses %s, which the metrics reference does not list", expr, name))
			}
		}
		// The target labels go first: selector stops at the brace of a ${job} before resource.
		targeted := targetLabel.ReplaceAllString(expr, "")
		read := 0
		for _, s := range selector.FindAllStringSubmatch(targeted, -1) {
			n := len(resourceVar.FindAllString(s[2], -1))
			read += n
			if n > 0 && !slices.Contains(labelled, histogramBase(s[1])) {
				errs = append(errs, fmt.Sprintf("the query %q filters %s by resource, which the metrics reference does not say it carries", expr, s[1]))
			}
		}
		// The strip below removes every resource matcher, so one outside a selector this scan read
		// (a space before the brace, __name__) would otherwise pass unchecked.
		if len(resourceVar.FindAllString(targeted, -1)) > read {
			errs = append(errs, fmt.Sprintf("the query %q has a resource matcher outside a metric{...} selector the check can read", expr))
		}
		stripped := strings.ReplaceAll(resourceVar.ReplaceAllString(targeted, ""), "{}", "")
		code.WriteString("`" + stripped + "`\n")
	}
	labels, lerrs := ruleLabels("byward.json query", code.String())
	errs = append(errs, lerrs...)
	var checked []ruleLabel
	for _, l := range labels {
		if _, ok := known[histogramBase(l.metric)]; ok {
			checked = append(checked, l)
			continue
		}
		errs = append(errs, undocumentedLabel(ref, l)...)
	}
	errs = append(errs, badLabels(checked, known)...)

	events := reftable.Table{Path: observability, Heading: "### Events and OCSF mapping"}.Keys(t)
	fields := slices.Clone(auditRecordFields)
	for _, cell := range (reftable.Table{Path: observability, Heading: "## Audit stream"}).Keys(t) {
		for _, f := range strings.Split(cell, ",") {
			fields = append(fields, strings.Trim(strings.TrimSpace(f), "`"))
		}
	}
	golden, err := os.ReadFile("../audit/testdata/events.golden.jsonl") // one record per event, pinned to the code
	if err != nil {
		t.Fatal(err)
	}
	for _, expr := range queries["loki"] {
		errs = append(errs, auditQueryErrors(expr, events, fields, string(golden))...)
	}
	return errs
}

// auditQueryErrors checks one LogQL query over the audit stream: it parses the record with | json,
// every line filter's literal is in a record the code writes (golden), every event and outcome it
// selects is a documented one, and every field it compares, groups by, keeps, unwraps or formats
// is one the record carries (fields). A label_format's new name counts as a field too.
func auditQueryErrors(expr string, events, fields []string, golden string) []string {
	var errs []string
	if !strings.Contains(expr, "| json") {
		errs = append(errs, fmt.Sprintf("the audit query %q does not parse the record with | json", expr))
	}
	for _, m := range logLine.FindAllStringSubmatch(expr, -1) {
		if lit, err := strconv.Unquote(m[1]); err != nil || !strings.Contains(golden, lit) {
			errs = append(errs, fmt.Sprintf("the audit query %q keeps lines with %s, which no audit record holds", expr, m[1]))
		}
	}
	for _, m := range logValue.FindAllStringSubmatch(expr, -1) {
		v, err := strconv.Unquote(m[2])
		switch {
		case err != nil:
			errs = append(errs, fmt.Sprintf("the audit query %q: cannot read the %s %s", expr, m[1], m[2]))
		case m[1] == "event" && !slices.Contains(events, v):
			errs = append(errs, fmt.Sprintf("the audit query %q selects the event %q, which the events reference does not list", expr, v))
		case m[1] == "outcome" && v != audit.Success && v != audit.Failure:
			errs = append(errs, fmt.Sprintf("the audit query %q selects the outcome %q; a record's is %s or %s", expr, v, audit.Success, audit.Failure))
		}
	}
	var used []string
	bare := logString.ReplaceAllString(expr, `""`)
	for _, m := range logCompare.FindAllStringSubmatch(bare, -1) {
		used = append(used, m[1])
	}
	for _, re := range []*regexp.Regexp{logList, logKeep} {
		for _, m := range re.FindAllStringSubmatch(bare, -1) {
			for _, f := range strings.Split(m[1], ",") {
				if f = strings.TrimSpace(f); f != "" {
					used = append(used, f)
				}
			}
		}
	}
	for _, m := range logUnwrap.FindAllStringSubmatch(bare, -1) {
		used = append(used, m[1])
	}
	for _, lit := range logString.FindAllString(expr, -1) {
		for _, a := range logAction.FindAllStringSubmatch(lit, -1) {
			for _, m := range logDot.FindAllStringSubmatch(a[1], -1) {
				used = append(used, m[1])
			}
		}
	}
	for _, f := range used {
		if !slices.Contains(fields, f) {
			errs = append(errs, fmt.Sprintf("the audit query %q uses the field %q, which no audit record carries", expr, f))
		}
	}
	return errs
}

// resourceLabelled is every metric the reference's paragraph on the resource label names: with a
// resources file, these carry resource.
func resourceLabelled(ref string) []string {
	var out []string
	for _, para := range strings.Split(ref, "\n\n") {
		if strings.Contains(para, "also carry `resource`") {
			for _, m := range regexp.MustCompile("`(byward_[a-z0-9_]+)`").FindAllStringSubmatch(para, -1) {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// histogramBase is name without a histogram series' _bucket, _sum or _count suffix.
func histogramBase(name string) string {
	for _, suffix := range []string{"_bucket", "_sum", "_count"} {
		name = strings.TrimSuffix(name, suffix)
	}
	return name
}

// undocumentedLabel checks l, on a metric knownLabels has no set for, against the metric's row in
// the reference: the label and every value it filters must be named there in backticks.
func undocumentedLabel(ref string, l ruleLabel) []string {
	if l.label == "le" && strings.HasSuffix(l.metric, "_bucket") {
		return nil
	}
	base := histogramBase(l.metric)
	row := regexp.MustCompile("(?m)^\\| `" + regexp.QuoteMeta(base) + "` \\|.*$").FindString(ref)
	if row == "" {
		return []string{fmt.Sprintf("%s: %s has no row in the metrics reference", l.at, base)}
	}
	var errs []string
	for _, name := range append([]string{l.label}, l.values...) {
		if !strings.Contains(row, "`"+name+"`") {
			errs = append(errs, fmt.Sprintf("%s: %s{%s}: the metrics reference does not name %q on it", l.at, l.metric, l.label, name))
		}
	}
	return errs
}

// #868: every metric, label, label value, audit event and audit field the Grafana dashboard
// queries is one the observability reference documents (which other tests tie to the code), so a
// rename fails here instead of leaving an empty panel, and no panel reads a field outside the audit
// record's allowlist.
func TestTheGrafanaDashboardQueriesOnlyDocumentedNames(t *testing.T) {
	raw, err := os.ReadFile(dashboardPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range dashboardErrors(t, raw) {
		t.Error(e)
	}
}

// #868: the dashboard check catches each kind of rename and stray field, in a collapsed row too.
func TestADashboardQueryOfAnUndocumentedNameIsReported(t *testing.T) {
	panel := func(prom, loki string) []byte {
		return []byte(`{"panels":[{"type":"row","collapsed":true,"panels":[{"targets":[` +
			`{"datasource":{"type":"prometheus"},"expr":` + quote(prom) + `},` +
			`{"datasource":{"type":"loki"},"expr":` + quote(loki) + `}]}]}]}`)
	}
	const okProm = `sum by (outcome) (rate(byward_consent_total{job=~"$job"}[5m]))`
	const okLoki = `sum by (reason) (count_over_time($audit | json | event="access_denied" [5m]))`
	for _, c := range []struct {
		name, prom, loki string
		want             string // in the one error; "" for none
	}{
		{"documented names", okProm, okLoki, ""},
		{"a histogram's bucket and its le", `histogram_quantile(0.9, sum by (le, route) (rate(byward_http_request_duration_seconds_bucket[5m])))`, okLoki, ""},
		{"a documented value on a metric without a known set", `byward_consent_total{outcome="granted"}`, okLoki, ""},
		{"a renamed metric", `rate(byward_consents_total[5m])`, okLoki, "does not list"},
		{"a label the reference does not name", `sum by (outcom) (rate(byward_consent_total[5m]))`, okLoki, `does not name "outcom"`},
		{"a value the reference does not name", `byward_consent_total{outcome="granted_twice"}`, okLoki, `does not name "granted_twice"`},
		{"a value the proxy never exports on a metric with a known set", `byward_upstream_refusals_total{status="404"}`, okLoki, `never exports status "404"`},
		{"a query with no byward_ metric", `rate(up[5m])`, okLoki, "has no byward_ metric"},
		{"a renamed event", okProm, `count_over_time($audit | json | event="access_refused" [5m])`, `event "access_refused"`},
		{"a renamed event excluded", okProm, `count_over_time($audit | json | event!="access_refused" [5m])`, `event "access_refused"`},
		{"the resource variable on a metric that carries resource", `byward_upstream_busy_total{job=~"$job", resource=~"$resource"}`, `count_over_time($audit | json | resource=~"$resource" [5m])`, ""},
		{"the resource variable on a metric without resource", `byward_consent_total{resource=~"$resource"}`, okLoki, "does not say it carries"},
		{"the resource variable on a histogram series that carries resource", `byward_http_request_duration_seconds_bucket{resource=~"$resource"}`, okLoki, ""},
		{"the resource variable in braces", `byward_consent_total{resource=~"${resource}"}`, okLoki, "cannot read"},
		{"the resource variable on a selector spaced from its metric", `byward_consent_total {resource=~"$resource"}`, okLoki, "outside a metric{...} selector"},
		{"the resource variable on a __name__ selector", `{__name__="byward_consent_total", resource=~"$resource"}`, okLoki, "outside a metric{...} selector"},
		{"the resource variable after a braced target label", `byward_consent_total{job=~"${job}", resource=~"$resource"}`, okLoki, "does not say it carries"},
		{"the resource variable after a braced target label on a metric that carries resource", `byward_upstream_busy_total{instance=~"${instance}", resource=~"$resource"}`, okLoki, ""},
		{"a field outside the allowlist in a filter", okProm, `count_over_time($audit | json | token="x" [5m])`, `field "token"`},
		{"a field outside the allowlist grouped by with another", okProm, `sum by (reason, secret) (count_over_time($audit | json [5m]))`, `field "secret"`},
		{"a field outside the allowlist grouped without", okProm, `sum without (secret) (count_over_time($audit | json [5m]))`, `field "secret"`},
		{"a misspelled field after and", okProm, `count_over_time($audit | json | event="login" and outcom="success" [5m])`, `field "outcom"`},
		{"a field outside the allowlist after a comma", okProm, `count_over_time($audit | json | event="login", token="x" [5m])`, `field "token"`},
		{"a field outside the allowlist compared as a number", okProm, `count_over_time($audit | json | expires > 0 [5m])`, `field "expires"`},
		{"a misspelled field unwrapped", okProm, `sum_over_time($audit | json | unwrap duration_msx [5m])`, `field "duration_msx"`},
		{"a field outside the allowlist kept", okProm, `$audit | json | keep reason, secret`, `field "secret"`},
		{"a field outside the allowlist in a piped template", okProm, `$audit | json | line_format "{{.access_token | upper}}"`, `field "access_token"`},
		{"a documented field in a piped template", okProm, `$audit | json | line_format "{{.reason | upper}} {{printf \"%s\" .event}}"`, ""},
		{"the second field in a template action", okProm, `$audit | json | line_format "{{printf \"%s %s\" .event .access_token}}"`, `field "access_token"`},
		{"a name= inside a literal is not a field", okProm, `$audit | json | line_format "who={{.reason}}"`, ""},
		{"a misspelled line filter", okProm, `count_over_time($audit |= "\"log.typ\":\"audit\"" | json [5m])`, "no audit record holds"},
		{"the audit line filter", okProm, `count_over_time($audit |= "\"log.type\":\"audit\"" | json [5m])`, ""},
		{"an outcome no record has", okProm, `count_over_time($audit | json | outcome="ok" [5m])`, `outcome "ok"`},
		{"a label regex that cannot be checked", `byward_consent_total{outcome=~"gr.*"}`, okLoki, "not a plain"},
		{"a byward label set from a variable", `byward_consent_total{outcom=~"$x"}`, okLoki, "not a plain"},
		{"an audit query that does not parse the record", okProm, `count_over_time($audit |= "login" [5m])`, "does not parse the record"},
	} {
		t.Run(c.name, func(t *testing.T) {
			errs := dashboardErrors(t, panel(c.prom, c.loki))
			switch {
			case c.want == "" && len(errs) > 0:
				t.Fatalf("errors %q, want none", errs)
			case c.want != "" && (len(errs) != 1 || !strings.Contains(errs[0], c.want)):
				t.Fatalf("errors %q, want one containing %q", errs, c.want)
			}
		})
	}
	if errs := dashboardErrors(t, []byte(`{"panels":[]}`)); len(errs) != 1 || !strings.Contains(errs[0], "must find both") {
		t.Errorf("an empty dashboard: %q, want the scan to fail", errs)
	}
	if errs := dashboardErrors(t, []byte(`{"targets":[{"datasource":{"type":"elasticsearch"},"expr":"x"}]}`)); len(errs) == 0 || !strings.Contains(errs[0], `data source type "elasticsearch"`) {
		t.Errorf("a query of another data source: %q, want it refused", errs)
	}
}

// quote is s as a JSON string.
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
