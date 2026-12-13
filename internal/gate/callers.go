package gate

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// SPIKE (#907): caller sets and tool permissions (ADR-0036 §§4, 7, 24; #917 G3).

// CallerRules is one caller set as the resources file gives it (ADR-0036 §24 point 1): one list per
// kind of caller. The user kinds (Roles, Groups) and the app kinds (AppRoles, AppClientIDs) never
// mix in one set.
type CallerRules struct {
	Roles, Groups, AppRoles, AppClientIDs []string
}

// Caller is who makes one MCP request, as the proxy token or the app-only token says (§11).
type Caller struct {
	// App is an app-only caller (ADR-0022): only the app kinds can match it.
	App bool
	// Roles are a user's roles, or an app's app roles; Groups a user's groups.
	Roles, Groups []string
	// ClientID is an app-only caller's application (client) ID.
	ClientID string
}

// Fields naming the caller-set kinds in configuration errors (ADR-0036 §24 point 1).
const (
	KindRoles        = "roles"
	KindGroups       = "groups"
	KindAppRoles     = "app-roles"
	KindAppClientIDs = "app-client-ids"
)

// CallerSets are the resources file's named caller sets, compiled.
type CallerSets struct {
	sets map[string]*callerSet
	used map[string]bool
}

type callerSet struct {
	app                    bool
	roles, groups, clients map[string]bool
	groupGUIDs             bool
}

// NewCallerSets validates sets for the IdP of o. A set that is empty, has an empty kind, or mixes
// user kinds with app kinds is refused, so the proxy does not start (§24 points 3 and 4).
func NewCallerSets(sets map[string]CallerRules, o Options) (*CallerSets, error) {
	cs := &CallerSets{sets: map[string]*callerSet{}, used: map[string]bool{}}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		s, err := newCallerSet(sets[name], o)
		if err != nil {
			errs = append(errs, fmt.Errorf("caller set %s: %w", name, err))
			continue
		}
		cs.sets[name] = s
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cs, nil
}

func newCallerSet(r CallerRules, o Options) (*callerSet, error) {
	user := r.Roles != nil || r.Groups != nil
	app := r.AppRoles != nil || r.AppClientIDs != nil
	switch {
	case user && app:
		return nil, errors.New("it mixes user kinds (roles, groups) with app kinds (app-roles, app-client-ids); split it into two caller sets, since rules combine sets as a union")
	case !user && !app:
		return nil, errors.New("it names no caller: give at least one of roles, groups, app-roles, app-client-ids")
	}
	for kind, l := range map[string][]string{KindRoles: r.Roles, KindGroups: r.Groups, KindAppRoles: r.AppRoles, KindAppClientIDs: r.AppClientIDs} {
		if l != nil && len(l) == 0 {
			return nil, fieldErr(kind, "an empty list matches nobody; give at least one entry, or leave the key out")
		}
	}
	s := &callerSet{app: app, groupGUIDs: o.IdP == Entra}
	var err error
	var errs []error
	if app {
		if s.roles, err = names(KindAppRoles, r.AppRoles); err != nil {
			errs = append(errs, err)
		}
		if s.clients, err = guids(KindAppClientIDs, r.AppClientIDs); err != nil {
			errs = append(errs, err)
		}
	} else {
		if s.roles, err = names(KindRoles, r.Roles); err != nil {
			errs = append(errs, err)
		}
		if s.groupGUIDs {
			s.groups, err = guids(KindGroups, r.Groups)
		} else {
			s.groups, err = names(KindGroups, r.Groups)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return s, errors.Join(errs...)
}

// match is the access gate's rule (ADR-0036 §24 point 2): the principal type first, then every kind
// that is set (AND), any entry of a kind (OR). Entra's group overage leaves no groups, so a set by
// group denies, as the gate does.
func (s *callerSet) match(c Caller) bool {
	if s.app != c.App {
		return false
	}
	if len(s.roles) > 0 && !anyIn(s.roles, c.Roles) {
		return false
	}
	if len(s.groups) > 0 && !anyIn(s.groups, lower(c.Groups, s.groupGUIDs)) {
		return false
	}
	if len(s.clients) > 0 && !s.clients[strings.ToLower(c.ClientID)] {
		return false
	}
	return true
}

// Kind is what a rule list governs (ADR-0036 §4).
type Kind int

// The kinds an upstream's rules govern.
const (
	Tools Kind = iota
	Prompts
	Resources
)

// Rule is one rule of an upstream (§24 point 1): the caller sets it names, and the names it allows,
// exactly or "*", or through the upstream's toolsets (tools only).
type Rule struct {
	Callers, Allow, Toolsets []string
}

// UpstreamRules are one upstream's rules, by kind, and its toolsets (§24 point 5).
type UpstreamRules struct {
	Tools, Prompts, Resources []Rule
	Toolsets                  map[string][]string
}

// Permissions are one upstream's compiled rules; nil allows everything, as an upstream with no rules
// does (§4).
type Permissions struct {
	byKind [3][]compiledRule
}

type compiledRule struct {
	sets  []*callerSet
	names map[string]bool
}

// Permissions compiles upstream's rules against cs. A rule naming a caller set or a toolset that is
// not defined is refused (§24 point 4). With no rule at all it returns nil: everything is allowed.
func (cs *CallerSets) Permissions(upstream string, r UpstreamRules) (*Permissions, error) {
	if len(r.Tools)+len(r.Prompts)+len(r.Resources) == 0 {
		if len(r.Toolsets) > 0 {
			return nil, fmt.Errorf("upstream %s: toolsets are given but no rule uses them", upstream)
		}
		return nil, nil
	}
	p := &Permissions{}
	var errs []error
	for name, l := range r.Toolsets {
		if len(l) == 0 {
			errs = append(errs, fmt.Errorf("upstream %s: toolset %s: an empty toolset allows nothing; give at least one tool name", upstream, name))
		}
	}
	for kind, rules := range [3][]Rule{r.Tools, r.Prompts, r.Resources} {
		for i, rule := range rules {
			c, err := cs.compile(Kind(kind), rule, r.Toolsets)
			if err != nil {
				errs = append(errs, fmt.Errorf("upstream %s: %s rule %d: %w", upstream, Kind(kind), i+1, err))
				continue
			}
			p.byKind[kind] = append(p.byKind[kind], c)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return p, nil
}

func (cs *CallerSets) compile(kind Kind, r Rule, toolsets map[string][]string) (compiledRule, error) {
	c := compiledRule{names: map[string]bool{}}
	if len(r.Callers) == 0 {
		return c, errors.New("callers: name at least one caller set")
	}
	if len(r.Allow) == 0 && len(r.Toolsets) == 0 {
		return c, errors.New("give allow or toolsets: a rule that allows nothing is a mistake")
	}
	var errs []error
	for _, name := range r.Callers {
		s, ok := cs.sets[name]
		if !ok {
			errs = append(errs, fmt.Errorf("callers: %s is not a caller set in callers", name))
			continue
		}
		cs.used[name] = true
		c.sets = append(c.sets, s)
	}
	for _, n := range r.Allow {
		c.names[n] = true
	}
	if len(r.Toolsets) > 0 && kind != Tools {
		errs = append(errs, errors.New("toolsets: only a tools rule may use toolsets"))
	}
	for _, t := range r.Toolsets {
		l, ok := toolsets[t]
		if !ok {
			errs = append(errs, fmt.Errorf("toolsets: %s is not a toolset of this upstream", t))
			continue
		}
		for _, n := range l {
			c.names[n] = true
		}
	}
	return c, errors.Join(errs...)
}

// Unused names the caller sets no compiled rule uses, for a startup warning (§4).
func (cs *CallerSets) Unused() []string {
	var out []string
	for name := range cs.sets {
		if !cs.used[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Allows reports whether c may use the upstream's name of kind (§4): with no rules, yes; otherwise
// only when a rule of that kind names a set c matches and allows the name, or "*". A name no rule
// allows is denied, whatever its kind (deny by default once rules exist).
func (p *Permissions) Allows(kind Kind, c Caller, name string) bool {
	if p == nil {
		return true
	}
	for _, r := range p.byKind[kind] {
		if (r.names[name] || r.names["*"]) && slices.ContainsFunc(r.sets, func(s *callerSet) bool { return s.match(c) }) {
			return true
		}
	}
	return false
}

func (k Kind) String() string {
	return [...]string{"tools", "prompts", "resources"}[k]
}
