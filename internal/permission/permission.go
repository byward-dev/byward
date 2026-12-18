// Package permission is gateway mode's tool permissions (CONTEXT.md "Tool permission", ADR-0036 §4,
// §11, §24): rules per upstream that name caller sets, decided on every MCP request from the roles and
// groups in the proxy token. What a rule refuses is hidden: the gateway leaves it out of the caller's
// visible catalogue, and a call to it answers as a missing name does.
package permission

import (
	"fmt"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/resource"
)

// Kind is what a rule governs: an upstream's tools, prompts or resources, as the resources file names
// the rule lists.
type Kind string

// The three kinds, one rule list each (§24 point 1).
const (
	Tools     Kind = "tools"
	Prompts   Kind = "prompts"
	Resources Kind = "resources"
)

// Kinds are the three kinds, in the resources file's order.
var Kinds = []Kind{Tools, Prompts, Resources}

// Wildcard in a rule's allow list is every name of its kind (§4).
const Wildcard = "*"

// Denied is the permission rule a refused name is audited with (§15: a call to a hidden tool is
// audited as refused).
const Denied = "denied"

// CallerSet is a named set of callers (CONTEXT.md "Caller set"), one list per kind of caller (§24
// point 1): within a kind any one value is enough, and every kind the set gives must match (point 2).
// A set gives user kinds (roles, groups) or app kinds (app roles, client IDs), never both (point 4 as
// amended).
type CallerSet struct {
	Roles, Groups, AppRoles, AppClientIDs []string
}

// User reports whether s names users: by roles or groups.
func (s CallerSet) User() bool { return len(s.Roles) > 0 || len(s.Groups) > 0 }

// App reports whether s names app-only callers: by app roles or client IDs (ADR-0036 §7).
func (s CallerSet) App() bool { return len(s.AppRoles) > 0 || len(s.AppClientIDs) > 0 }

// Rule is one rule of an upstream's rule list of a kind: the caller sets it names, and the names it
// allows them, exactly or as Wildcard, and, in a tools rule only, the toolsets it allows (§24 point 5).
type Rule struct {
	Callers, Allow, Toolsets []string
}

// Upstream is one upstream's tool permissions: its toolsets, and its rule lists by kind. An upstream
// with no rule list exposes everything to every caller the gate admits; one with any denies every
// tool, prompt and resource no rule allows (§4: one default for all three kinds).
type Upstream struct {
	Toolsets map[string][]string
	Rules    map[Kind][]Rule
}

// Config is what Rules are compiled from: the resources file's caller sets, and each upstream's tool
// permissions by the upstream's name. GroupGUIDs compares group values case-insensitively: Entra's
// group object IDs, as the access gate compares them (internal/gate's lower).
type Config struct {
	Callers    map[string]CallerSet
	Upstreams  map[string]Upstream
	GroupGUIDs bool
}

// Rules are one gateway resource's compiled tool permissions.
type Rules struct {
	ups        map[string]map[Kind][]compiled
	groupGUIDs bool
	// roles and groups are the values of every caller set a rule of the resource names: what the
	// broker seals into the resource's proxy tokens (§11), as compared.
	roles, groups map[string]bool
}

// compiled is one rule: the sets it names and the names it allows, its toolsets expanded. setNames
// are the sets' names, in sets' order, and toolsetOf names the toolset a name came from, for Access.
type compiled struct {
	sets      []CallerSet
	setNames  []string
	names     map[string]bool
	toolsetOf map[string]string
}

// New compiles c. A rule that names a caller set or a toolset c does not define is an error, as is a
// toolset in a prompts or resources rule: the resources file's reader refuses those first, with the
// rule's place, so New only refuses to compile what it could not decide on (never fail open).
func New(c Config) (*Rules, error) {
	r := &Rules{ups: map[string]map[Kind][]compiled{}, groupGUIDs: c.GroupGUIDs, roles: map[string]bool{}, groups: map[string]bool{}}
	for name, u := range c.Upstreams {
		if len(u.Rules) == 0 {
			continue
		}
		kinds := map[Kind][]compiled{}
		for k, rules := range u.Rules {
			if !slices.Contains(Kinds, k) {
				return nil, fmt.Errorf("permission: upstream %s: unknown kind %q", name, k)
			}
			for i, rule := range rules {
				cr := compiled{names: map[string]bool{}, toolsetOf: map[string]string{}}
				for _, n := range rule.Callers {
					s, ok := c.Callers[n]
					if !ok {
						return nil, fmt.Errorf("permission: upstream %s: %s rule %d: no caller set %s", name, k, i+1, n)
					}
					cr.sets = append(cr.sets, s)
					cr.setNames = append(cr.setNames, n)
					for _, v := range s.Roles {
						r.roles[v] = true
					}
					for _, v := range s.Groups {
						r.groups[r.group(v)] = true
					}
				}
				for _, n := range rule.Allow {
					cr.names[n] = true
				}
				for _, t := range rule.Toolsets {
					names, ok := u.Toolsets[t]
					if !ok || k != Tools {
						return nil, fmt.Errorf("permission: upstream %s: %s rule %d: no toolset %s here", name, k, i+1, t)
					}
					for _, n := range names {
						if !cr.names[n] {
							cr.toolsetOf[n] = t
						}
						cr.names[n] = true
					}
				}
				kinds[k] = append(kinds[k], cr)
			}
		}
		r.ups[name] = kinds
	}
	return r, nil
}

// group is v as compared: lower case for Entra's group object IDs.
func (r *Rules) group(v string) string {
	return Fold(CondGroups, v, r.groupGUIDs)
}

// Empty reports whether no upstream has a rule: everything is exposed, and nothing is sealed for it.
func (r *Rules) Empty() bool { return r == nil || len(r.ups) == 0 }

// Exact is the names upstream's rules of kind k allow exactly, never Wildcard, its tools' toolsets
// expanded, sorted: what doctor warns of when no list has held one (§24 point 6 as amended
// 2026-12-17). None for an upstream without rules, or without a rule of k.
func (r *Rules) Exact(upstream string, k Kind) []string {
	kinds, _ := r.governed(upstream)
	var out []string
	for _, cr := range kinds[k] {
		for n := range cr.names {
			if n != Wildcard && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Decide decides whether the caller id may see and use name, an item of kind k of upstream, as the
// upstream names it (never prefixed). It returns the rule that allows it, as
// "<upstream>.<kind>[<i>]", or "" when the upstream has no rules; or Denied and false. An upstream
// with any rule denies what none allows, of every kind. Without an identity (have false) a rule can
// match nobody, so an upstream with rules denies.
func (r *Rules) Decide(id resource.Identity, have bool, upstream string, k Kind, name string) (rule string, ok bool) {
	if r.Empty() {
		return "", true
	}
	kinds, governed := r.ups[upstream]
	if !governed {
		return "", true
	}
	for i, cr := range kinds[k] {
		if !cr.names[Wildcard] && !cr.names[name] {
			continue
		}
		if have && slices.ContainsFunc(cr.sets, func(s CallerSet) bool { return r.matches(s, id) }) {
			return fmt.Sprintf("%s.%s[%d]", upstream, k, i), true
		}
	}
	return Denied, false
}

// Reaches reports whether the caller id may see anything of upstream: it has no rules, or some rule
// of any kind gives one of id's caller sets at least one name. It decides from the rules alone,
// never from a list, so every replica answers alike before any list (ADR-0036 §23 as amended: which
// upstreams a resource's instructions name).
func (r *Rules) Reaches(id resource.Identity, have bool, upstream string) bool {
	kinds, governed := r.governed(upstream) // an upstream without rules exposes all
	if !governed {
		return true
	}
	for _, k := range Kinds {
		for _, cr := range kinds[k] {
			if len(cr.names) > 0 && have && slices.ContainsFunc(cr.sets, func(s CallerSet) bool { return r.matches(s, id) }) {
				return true
			}
		}
	}
	return false
}

// matches reports whether s names id, every kind s gives matched by one value at least. The
// principal type is checked first, so roles never match an app, nor app-roles a user (§24 point 4 as
// amended). A set mixing app kinds into user kinds, which config refuses, matches nobody: either
// branch would read only its own kinds, so such a set would match wider than written.
func (r *Rules) matches(s CallerSet, id resource.Identity) bool {
	switch {
	case s.User() == s.App():
		return false
	case s.App():
		return id.PrincipalType == resource.PrincipalClient && matchesApp(s, id)
	case id.PrincipalType != resource.PrincipalUser:
		return false
	}
	if len(s.Roles) > 0 && !slices.ContainsFunc(id.Roles, func(v string) bool { return slices.Contains(s.Roles, v) }) {
		return false
	}
	if len(s.Groups) > 0 && !slices.ContainsFunc(id.Groups, func(v string) bool {
		return slices.ContainsFunc(s.Groups, func(w string) bool { return r.group(w) == r.group(v) })
	}) {
		return false
	}
	return true
}

// matchesApp reports whether the app-only caller id holds one of s's app roles, and its client ID
// is one of s's when s gives any (ADR-0036 §7): app-roles are the app roles of the token's roles
// claim, compared exactly, as the app gate compares them (gate.AppGate); client IDs are GUIDs.
func matchesApp(s CallerSet, id resource.Identity) bool {
	if len(s.AppRoles) > 0 && !slices.ContainsFunc(id.Roles, func(v string) bool { return slices.Contains(s.AppRoles, v) }) {
		return false
	}
	return len(s.AppClientIDs) == 0 || slices.ContainsFunc(s.AppClientIDs, func(c string) bool { return strings.EqualFold(c, id.ClientID) })
}

// Keep is c's roles and groups that some caller set a rule names gives, in c's order: what the broker
// seals into the resource's proxy tokens beside the claims its upstreams' assertions opt in to (§11:
// the intersection, so a token stays small and leaks no other group). Its other claims are left out.
func (r *Rules) Keep(c resource.Claims) resource.Claims {
	var k resource.Claims
	if r.Empty() {
		return k
	}
	for _, v := range c.Roles {
		if r.roles[v] {
			k.Roles = append(k.Roles, v)
		}
	}
	for _, v := range c.Groups {
		if r.groups[r.group(v)] {
			k.Groups = append(k.Groups, v)
		}
	}
	return k
}
