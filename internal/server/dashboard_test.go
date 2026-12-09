package server

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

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
	logEvent    = regexp.MustCompile(`\bevent\s*(?:=|!=|=~|!~)\s*"([^"]*)"`)
	logFilter   = regexp.MustCompile(`\|\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~|>|<)`)
	logBy       = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
	logTemplate = regexp.MustCompile(`\{\{\s*\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}`)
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
		stripped := strings.ReplaceAll(targetLabel.ReplaceAllString(expr, ""), "{}", "")
		code.WriteString("`" + stripped + "`\n")
	}
	labels, lerrs := ruleLabels("byward.json", code.String())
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
	for _, expr := range queries["loki"] {
		if !strings.Contains(expr, "| json") {
			errs = append(errs, fmt.Sprintf("the audit query %q does not parse the record with | json", expr))
		}
		for _, m := range logEvent.FindAllStringSubmatch(expr, -1) {
			if !slices.Contains(events, m[1]) {
				errs = append(errs, fmt.Sprintf("the audit query %q selects the event %q, which the events reference does not list", expr, m[1]))
			}
		}
		var used []string
		for _, m := range logFilter.FindAllStringSubmatch(expr, -1) {
			if m[1] != "json" && m[1] != "line_format" {
				used = append(used, m[1])
			}
		}
		for _, m := range logBy.FindAllStringSubmatch(expr, -1) {
			for _, f := range strings.Split(m[1], ",") {
				used = append(used, strings.TrimSpace(f))
			}
		}
		for _, m := range logTemplate.FindAllStringSubmatch(expr, -1) {
			used = append(used, m[1])
		}
		for _, f := range used {
			if !slices.Contains(fields, f) {
				errs = append(errs, fmt.Sprintf("the audit query %q uses the field %q, which no audit record carries", expr, f))
			}
		}
	}
	return errs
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
		{"a field outside the allowlist in a filter", okProm, `count_over_time($audit | json | token="x" [5m])`, `field "token"`},
		{"a field outside the allowlist grouped by", okProm, `sum by (secret) (count_over_time($audit | json [5m]))`, `field "secret"`},
		{"a field outside the allowlist in a line format", okProm, `$audit | json | line_format "{{.access_token}}"`, `field "access_token"`},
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
