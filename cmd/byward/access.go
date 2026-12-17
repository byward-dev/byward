package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/permission"
)

// exitNewAccess is `check --offline --diff <baseline> --no-new-access` finding access the baseline
// does not give (ADR-0036 §24 point 6), apart from a configuration error (exitConfig).
const exitNewAccess = 1

// checkUsage is check's usage line.
const checkUsage = "byward: usage: byward check --offline [--json] [--explain] [--as roles=<a,b>] [--as groups=<a,b>] [--diff <baseline.json> [--no-new-access]] [-- stdio-upstream-command [args...]] (for the network checks, run byward doctor)"

// checkFlags are check's own flags: --offline, then how to show the effective access.
type checkFlags struct {
	json, explain, noNewAccess bool
	as                         map[string][]string // claim kind → values, for --as
	diff                       string              // the baseline report's path, for --diff
}

// parseCheckFlags reads check's flags. --offline is required, so a future online check never changes
// what an existing script does; --no-new-access needs --diff, and --diff takes neither --json nor
// --as, whose output it does not compare.
func parseCheckFlags(args []string) (checkFlags, bool) {
	f := checkFlags{}
	offline := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--offline":
			offline = true
		case "--json":
			f.json = true
		case "--explain":
			f.explain = true
		case "--no-new-access":
			f.noNewAccess = true
		case "--as", "--diff":
			if i+1 == len(args) {
				return f, false
			}
			i++
			if a == "--diff" {
				if f.diff != "" {
					return f, false
				}
				f.diff = args[i]
				continue
			}
			kind, values, ok := strings.Cut(args[i], "=")
			// printed back as the claims the decision read, so a pasted secret is refused, never shown
			if !ok || (kind != permission.CondRoles && kind != permission.CondGroups) || values == "" || logging.ShownSecretKind(values) != "" {
				return f, false
			}
			if f.as == nil {
				f.as = map[string][]string{}
			}
			f.as[kind] = append(f.as[kind], strings.Split(values, ",")...)
		default:
			return f, false
		}
	}
	if !offline || (f.noNewAccess && f.diff == "") || (f.diff != "" && (f.json || f.as != nil)) {
		return f, false
	}
	return f, true
}

// writeAccess prints cfg's effective access as f asks: the report as JSON, the access of the claims
// --as gives, or the change since a baseline report (--diff). Lines for the operator go to human,
// which is stderr under --json. It returns check's exit code.
func writeAccess(cfg *config.Config, f checkFlags, stdout, human, stderr io.Writer) int {
	grants := cfg.Access()
	if f.as != nil {
		grants = claimsAccess(cfg.IdP == "entra", grants, f.as, human)
	}
	if f.diff != "" {
		return diffAccess(f, grants, stdout, stderr)
	}
	if f.json {
		out, err := json.MarshalIndent(permission.Report{Version: permission.ReportVersion, Access: nonNil(grants)}, "", "  ")
		if err != nil {
			return reportConfigError(stderr, err)
		}
		_, _ = fmt.Fprintf(stdout, "%s\n", out)
		return exitOK
	}
	writeGrants(stdout, "access", grants, f.explain)
	return exitOK
}

// claimsAccess are the grants a user with the claims as gives reaches (Grant.MetBy). It says on w
// which claims the decision read: --as is a claim set, not a user, and the IdP's and the gate's
// other conditions are taken as met.
func claimsAccess(entra bool, grants []permission.Grant, as map[string][]string, w io.Writer) []permission.Grant {
	read := func(kind string) string {
		vs := make([]string, len(as[kind]))
		for i, v := range as[kind] {
			vs[i] = permission.Fold(kind, v, entra)
		}
		return strings.Join(vs, ",")
	}
	_, _ = fmt.Fprintf(w, "info  --as: the decision read roles=%s and groups=%s: a claim set, not a user; the IdP and the gate's other lists (tenants, email and hosted domains) are taken as met\n",
		read(permission.CondRoles), read(permission.CondGroups))
	var out []permission.Grant
	for _, g := range grants {
		if g.MetBy(as[permission.CondRoles], as[permission.CondGroups], entra) {
			out = append(out, g)
		}
	}
	return out
}

// diffAccess prints the grants added and removed since the baseline report f.diff names. With
// --no-new-access, an added grant exits exitNewAccess.
func diffAccess(f checkFlags, grants []permission.Grant, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(f.diff) //nolint:gosec // G304: the operator names the baseline on the command line
	if err != nil {
		return reportConfigError(stderr, fmt.Errorf("--diff: want a readable baseline report; got a path that cannot be read"))
	}
	base, err := permission.ReadReport(data)
	if err != nil {
		return reportConfigError(stderr, fmt.Errorf("--diff: %w", err))
	}
	added, removed := permission.Added(base.Access, grants), permission.Removed(base.Access, grants)
	writeGrants(stdout, "added", added, true)
	writeGrants(stdout, "removed", removed, true)
	_, _ = fmt.Fprintf(stdout, "info  access since the baseline: %d added, %d removed\n", len(added), len(removed))
	older := ""
	if slices.ContainsFunc(base.Access, func(g permission.Grant) bool { return g.Target == "" }) {
		older = "; the baseline is from an older byward check, without upstream targets, so every grant counts as new: re-save the baseline"
		_, _ = fmt.Fprintf(stdout, "info  the baseline has no upstream targets: it is from an older byward check, so every grant counts as new; re-save the baseline\n")
	}
	if f.noNewAccess && len(added) > 0 {
		_, _ = fmt.Fprintf(stderr, "byward: --no-new-access: %d new access since the baseline (the added lines above)%s\n", len(added), older)
		return exitNewAccess
	}
	return exitOK
}

// writeGrants prints grants as lines labelled label: one per resource, upstream, kind, caller and
// rule, its names together; with explain, what its upstream is sent about each caller, and its
// conditions, too.
func writeGrants(w io.Writer, label string, grants []permission.Grant, explain bool) {
	for i := 0; i < len(grants); {
		j := i + 1
		for j < len(grants) && sameLine(grants[i], grants[j]) {
			j++
		}
		g := grants[i]
		place := g.Resource
		if g.Upstream != "" {
			place += ", upstream " + g.Upstream
		}
		if g.Target != "" {
			place = strings.TrimSpace(place + " at " + g.Target)
		}
		_, _ = fmt.Fprintf(w, "%-6s resource %s, %s: %s ← %s\n", label, place, g.Kind, names(grants[i:j]), who(g))
		if explain {
			if g.Sends != "" {
				_, _ = fmt.Fprintf(w, "         sends %s\n", g.Sends)
			}
			for _, c := range g.Conditions {
				_, _ = fmt.Fprintf(w, "         if %s in %s (%s)\n", c.Kind, strings.Join(c.Values, ", "), c.From)
			}
		}
		i = j
	}
}

func sameLine(a, b permission.Grant) bool {
	return a.Resource == b.Resource && a.Upstream == b.Upstream && a.Kind == b.Kind && a.Principal == b.Principal &&
		a.CallerSet == b.CallerSet && a.Rule == b.Rule && slices.EqualFunc(a.Conditions, b.Conditions, func(x, y permission.Condition) bool {
		return x.Kind == y.Kind && x.From == y.From && slices.Equal(x.Values, y.Values)
	})
}

// names are gs' names, each with the toolset it came from; Wildcard is "every one".
func names(gs []permission.Grant) string {
	var ns []string
	for _, g := range gs {
		switch {
		case g.Name == permission.Wildcard:
			ns = append(ns, "every one")
		case g.Toolset != "":
			ns = append(ns, g.Name+" (toolset "+g.Toolset+")")
		default:
			ns = append(ns, g.Name)
		}
	}
	return strings.Join(ns, ", ")
}

// who is the caller g gives its names to.
func who(g permission.Grant) string {
	switch {
	case g.Principal == permission.PrincipalAnyone:
		return "anyone (authentication is off)"
	case g.Principal == permission.PrincipalApp && g.Rule != "":
		return "app-only callers in caller set " + g.CallerSet + gateSet(g) + " (rule " + g.Rule + ")"
	case g.Principal == permission.PrincipalApp && g.CallerSet != "":
		return "app-only callers in caller set " + g.CallerSet + ", which the gate names (no rules here)"
	case g.Principal == permission.PrincipalApp:
		return "every app-only caller the app gate admits (no rules here)"
	case g.CallerSet == "":
		return "every user the gate admits (no rules here)"
	}
	return "users in caller set " + g.CallerSet + " (rule " + g.Rule + ")"
}

// gateSet names the caller set an app-only grant of a rule passes the gate by, when it is another
// set than the rule's: a rule's app set gives one grant per set the gate names, which would
// otherwise print as the same line.
func gateSet(g permission.Grant) string {
	for _, c := range g.Conditions {
		if set, ok := strings.CutPrefix(c.From, "caller set "); ok && set != g.CallerSet {
			return ", through the gate by caller set " + set
		}
	}
	return ""
}

// nonNil is gs, or an empty list, so the report says "access": [] rather than null.
func nonNil(gs []permission.Grant) []permission.Grant {
	if gs == nil {
		return []permission.Grant{}
	}
	return gs
}
