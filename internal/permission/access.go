package permission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/idp"
)

// Who a Grant is for. An app-only caller (ADR-0022) never matches a caller set until #975, so it
// reaches only an upstream without rules. Anyone is every request while authentication is off
// (ADR-0027), when no rule may exist.
const (
	PrincipalUser   = "user"
	PrincipalApp    = "app"
	PrincipalAnyone = "anyone"
)

// The kinds of Condition: the IdP a caller signs in at, and the lists the gate and a caller set
// match a caller's claims against.
const (
	CondIdP           = "idp"
	CondTenants       = "tenants"
	CondRoles         = "roles"
	CondGroups        = "groups"
	CondEmailDomains  = "email-domains"
	CondHostedDomains = "hosted-domains"
	CondAppRoles      = "app-roles"
	CondAppClientIDs  = "app-client-ids"
)

// Condition is one list a caller must match: some value of the caller's of kind Kind is one of
// Values. From names where it comes from, for --explain; it never changes what a Condition means.
type Condition struct {
	Kind   string   `json:"kind"`
	Values []string `json:"values"`
	From   string   `json:"from"`
}

// NewCondition is a Condition whose values are compared as the gate and Decide compare them:
// tenants, client IDs and domains in lower case, groups in lower case with Entra's object IDs
// (entra), and roles and the IdP exactly. Its values are sorted, each once.
func NewCondition(kind, from string, values []string, entra bool) Condition {
	c := Condition{Kind: kind, From: from}
	for _, v := range values {
		c.Values = append(c.Values, Fold(kind, v, entra))
	}
	slices.Sort(c.Values)
	c.Values = slices.Compact(c.Values)
	return c
}

// Fold is v of kind as compared: the fold Decide uses for groups (Rules.group), the gate's for its
// lists, and the one a condition's value and a claim given to --as are folded with.
func Fold(kind, v string, entra bool) string {
	switch kind {
	case CondTenants, CondAppClientIDs, CondEmailDomains, CondHostedDomains:
		return strings.ToLower(v)
	case CondGroups:
		if entra {
			return strings.ToLower(v)
		}
	}
	return v
}

// Grant is one access the configuration gives: a caller who is Principal and meets every Condition
// may see and use Name, of Kind, at Upstream of Resource. Name is Wildcard for every name of the kind.
// Upstream is "" for a resource in direct mode. Target is the server that upstream reaches, as
// --print-config shows it (a URL's path parameters, query and fragment hidden; a stdio command is its program and
// how many arguments), so a name repointed at another server is new access; a report written before
// it has none, so all of its grants are. CallerSet, Rule and Toolset say which caller set,
// rule ("<upstream>.<kind>[<i>]", as Decide and the audit name it) and toolset give it; all three
// are "" where the upstream has no rules.
type Grant struct {
	Resource   string      `json:"resource"`
	Upstream   string      `json:"upstream,omitempty"`
	Target     string      `json:"target"`
	Kind       Kind        `json:"kind"`
	Name       string      `json:"name"`
	Principal  string      `json:"principal"`
	Conditions []Condition `json:"conditions"`
	CallerSet  string      `json:"caller_set,omitempty"`
	Rule       string      `json:"rule,omitempty"`
	Toolset    string      `json:"toolset,omitempty"`
}

// Callers are who reaches a resource before any rule: the conditions a user, and an app-only caller,
// must meet (the IdP and the gate's lists). Users and Apps say whether each is admitted at all;
// Anyone is authentication off.
type Callers struct {
	Anyone      bool
	Users, Apps bool
	User, App   []Condition
}

// Resource is one resource's access, as Access reads it: its name, its gateway upstreams in order
// (nil in direct mode), each one's target by name ("" in direct mode; Grant.Target), its compiled
// rules (nil without any), and who reaches it.
type Resource struct {
	Name      string
	Upstreams []string
	Targets   map[string]string
	Rules     *Rules
	Callers   Callers
}

// Access is every grant of rs, in order: resource, upstream, kind, rule, caller set, name. It is
// what Decide and the gate allow, and nothing more: an upstream without rules gives every name of
// each kind to every admitted caller, and one with rules gives exactly what its rules allow to the
// users their caller sets name.
func Access(rs []Resource) []Grant {
	var out []Grant
	for _, r := range rs {
		if r.Upstreams == nil {
			out = append(out, open(r, "")...)
			continue
		}
		for _, u := range r.Upstreams {
			kinds, governed := r.Rules.governed(u)
			if !governed {
				out = append(out, open(r, u)...)
				continue
			}
			if !r.Callers.Users || r.Callers.Anyone { // only a user matches a set; config refuses rules without authentication
				continue
			}
			for _, k := range Kinds {
				for i, cr := range kinds[k] {
					out = append(out, r.ruleGrants(u, k, i, cr)...)
				}
			}
		}
	}
	return out
}

// governed is upstream's rule lists by kind, and whether it has any (Decide's test).
func (r *Rules) governed(upstream string) (map[Kind][]compiled, bool) {
	if r.Empty() {
		return nil, false
	}
	kinds, ok := r.ups[upstream]
	return kinds, ok
}

// open is every name of every kind at upstream u of r, for each caller r admits.
func open(r Resource, u string) []Grant {
	var out []Grant
	for _, p := range r.Callers.principals() {
		for _, k := range Kinds {
			out = append(out, Grant{Resource: r.Name, Upstream: u, Target: r.Targets[u], Kind: k, Name: Wildcard, Principal: p.who, Conditions: p.conds})
		}
	}
	return out
}

type principal struct {
	who   string
	conds []Condition
}

func (c Callers) principals() []principal {
	if c.Anyone {
		return []principal{{who: PrincipalAnyone}}
	}
	var ps []principal
	if c.Users {
		ps = append(ps, principal{PrincipalUser, c.User})
	}
	if c.Apps {
		ps = append(ps, principal{PrincipalApp, c.App})
	}
	return ps
}

// ruleGrants are the grants of rule i of kind k at upstream u: each name it allows, for each user
// caller set it names. A set of app kinds, or one mixing them in, matches nobody (Decide's matches).
func (r Resource) ruleGrants(u string, k Kind, i int, cr compiled) []Grant {
	names := make([]string, 0, len(cr.names))
	for n := range cr.names {
		names = append(names, n)
	}
	slices.Sort(names)
	var out []Grant
	for j, s := range cr.sets {
		if !s.User() || s.App() {
			continue
		}
		for _, n := range names {
			from := "caller set " + cr.setNames[j]
			conds := slices.Clone(r.Callers.User)
			if len(s.Roles) > 0 {
				conds = append(conds, NewCondition(CondRoles, from, s.Roles, r.Rules.groupGUIDs))
			}
			if len(s.Groups) > 0 {
				conds = append(conds, NewCondition(CondGroups, from, s.Groups, r.Rules.groupGUIDs))
			}
			out = append(out, Grant{Resource: r.Name, Upstream: u, Target: r.Targets[u], Kind: k, Name: n, Principal: PrincipalUser, Conditions: conds,
				CallerSet: cr.setNames[j], Rule: fmt.Sprintf("%s.%s[%d]", u, k, i), Toolset: cr.toolsetOf[n]})
		}
	}
	return out
}

// Covers reports whether b gives every caller N gives the same name, so that n is no new access:
// the same resource, upstream, target and kind (a baseline grant without a target, from a report
// written before targets, covers nothing); b's name is n's or Wildcard; b's principal is n's or Anyone;
// and each condition of b is met by every caller n admits, as some condition of n of the same kind
// whose values are all b's. It never covers a grant b does not cover alone, so two grants that
// together cover n still leave n new: --no-new-access fails closed.
func Covers(b, n Grant) bool {
	if b.Resource != n.Resource || b.Upstream != n.Upstream || b.Target == "" || b.Target != n.Target || b.Kind != n.Kind {
		return false
	}
	if b.Name != Wildcard && b.Name != n.Name {
		return false
	}
	if b.Principal != n.Principal && b.Principal != PrincipalAnyone {
		return false
	}
	for _, cb := range b.Conditions {
		if !slices.ContainsFunc(n.Conditions, func(cn Condition) bool {
			return cn.Kind == cb.Kind && len(cn.Values) > 0 && !slices.ContainsFunc(cn.Values, func(v string) bool { return !slices.Contains(cb.Values, v) })
		}) {
			return false
		}
	}
	return true
}

// MetBy reports whether a user with these roles and groups, and only these, meets g: g is to users
// or to anyone, and each of its roles and groups conditions holds one of them, folded as Decide folds
// them (entra). The IdP's and the gate's other conditions are taken as met: it is --as's claim set,
// which the decision reads from the proxy token (ADR-0036 §11).
func (g Grant) MetBy(roles, groups []string, entra bool) bool {
	if g.Principal != PrincipalUser && g.Principal != PrincipalAnyone {
		return false
	}
	have := map[string][]string{CondRoles: roles, CondGroups: groups}
	for _, c := range g.Conditions {
		claims, ok := have[c.Kind]
		if ok && !slices.ContainsFunc(claims, func(v string) bool { return slices.Contains(c.Values, Fold(c.Kind, v, entra)) }) {
			return false
		}
	}
	return true
}

// Added are the grants of current that no grant of baseline covers: the new access.
func Added(baseline, current []Grant) []Grant {
	return uncovered(current, baseline)
}

// Removed are the grants of baseline that no grant of current covers: access taken away, or
// narrowed.
func Removed(baseline, current []Grant) []Grant {
	return uncovered(baseline, current)
}

func uncovered(gs, by []Grant) []Grant {
	var out []Grant
	for _, g := range gs {
		if !slices.ContainsFunc(by, func(b Grant) bool { return Covers(b, g) }) {
			out = append(out, g)
		}
	}
	return out
}

// ReportVersion is the version of Report's shape. A report of another version is refused, never
// read as this one.
const ReportVersion = 1

// Report is `byward check --offline --json`'s access, the baseline `--diff` reads.
type Report struct {
	Version int     `json:"version"`
	Access  []Grant `json:"access"`
}

// ReadReport reads a Report, refusing another version, an unknown key and anything after it, so a
// baseline is never read as more open than it is.
func ReadReport(data []byte) (Report, error) {
	var r Report
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Report{}, fmt.Errorf("want a report of byward check --offline --json; got one that does not parse as one (%s)", decodeProblem(err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Report{}, fmt.Errorf("want one report; got more after it")
	}
	if r.Version != ReportVersion {
		return Report{}, fmt.Errorf("want a report of version %d; got version %d", ReportVersion, r.Version)
	}
	return r, nil
}

// decodeProblem is what kind of problem err is, never its text, which can quote the file:
// idp.JSONError, and the key DisallowUnknownFields refuses, which it names only as unknown.
func decodeProblem(err error) string {
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return "a key it does not have"
	}
	return idp.JSONError(err).Error()
}
