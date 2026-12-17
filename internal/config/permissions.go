package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/permission"
)

// callerKinds are a caller set's keys, one per kind of caller (ADR-0036 §24 point 1): the one list
// callerSet reads a set by, so a kind added here is read, never accepted and dropped.
var callerKinds = map[string]bool{"roles": true, "groups": true, "app-roles": true, "app-client-ids": true}

// anyValue takes every value: a toolset's tools and a rule's allow, the upstream's own names, which it
// may change.
var anyValue = entryCheck{"values", func(string) string { return "" }}

// ruleKeys are a tool-permission rule's keys: the caller sets it names, and what it allows them.
var ruleKeys = map[string]bool{"callers": true, "allow": true, "toolsets": true}

// permissionKeys are a gateway upstream's tool-permission keys (ADR-0036 §4, §24), beside its
// settings: its toolsets and a rule list per kind.
var permissionKeys = func() map[string]bool {
	keys := map[string]bool{"toolsets": true}
	for _, k := range permission.Kinds { // upstreamPermissions reads exactly these: never a key accepted and unread
		keys[string(k)] = true
	}
	return keys
}()

// callerSets reads the resources file's callers (ADR-0036 §4): an object of caller sets by name, each
// an object of one or more kinds, each a non-empty list of values. A set mixes no user kinds with app
// kinds (§24 point 4 as amended): rules combine sets as a union, so a mixed set would admit either.
// Without authentication no request carries claims, so callers are refused (T3).
func (c *Config) callerSets(v *Values, fileName string, raw json.RawMessage) (map[string]permission.CallerSet, []error) {
	at := fileName + ": callers"
	if c.NoAuth {
		return nil, []error{errorf("%s: tool permissions need authentication: with %s no request carries the claims a caller set names, so every rule would match nobody; remove callers and every upstream's rules, or turn authentication on (ADR-0036 §4)",
			at, v.NameAsGiven("insecure-no-auth"))}
	}
	order, entry, reason := jsonObject(raw)
	if reason != "" {
		return nil, []error{errorf("%s: want an object of caller sets by name; got %s", at, reason)}
	}
	if len(order) == 0 {
		return nil, []error{errorf("%s: want at least one caller set; got an empty object", at)}
	}
	sets := map[string]permission.CallerSet{}
	var errs []error
	for _, name := range order {
		if err := gatewayName(at+": a caller set's name", name, "admins"); err != nil {
			errs = append(errs, err)
			continue
		}
		set, err := callerSet(at+": "+name, entry[name], c.IdP == "entra")
		if err != nil {
			errs = append(errs, err...)
			continue
		}
		sets[name] = set
	}
	return sets, errs
}

// callerSet reads one caller set, at label, each value checked as the access gate checks the same
// claim for the IdP (gateLists, #495): with Entra, groups are object IDs and roles app role values, so
// a group's display name is refused, never a set that matches nobody. App kinds are checked as
// app-roles and app-client-ids are.
func callerSet(label string, raw json.RawMessage, entra bool) (permission.CallerSet, []error) {
	order, entry, reason := jsonObject(raw)
	if reason != "" {
		return permission.CallerSet{}, []error{errorf("%s: want an object with roles, groups, app-roles or app-client-ids; got %s", label, reason)}
	}
	if len(order) == 0 {
		return permission.CallerSet{}, []error{errorf("%s: want roles, groups, app-roles or app-client-ids; got an empty set, which would match nobody", label)}
	}
	var s permission.CallerSet
	roles, groups := names("role names"), names("group names")
	if entra {
		roles, groups = appRoleValues, guidsOf("group object IDs")
	}
	kinds := map[string]struct {
		dst   *[]string
		check entryCheck
	}{
		"roles": {&s.Roles, roles}, "groups": {&s.Groups, groups},
		"app-roles": {&s.AppRoles, appRoleValues}, "app-client-ids": {&s.AppClientIDs, guidsOf("application (client) IDs")},
	}
	var errs []error
	for _, k := range order {
		if !callerKinds[k] {
			// An unknown kind is refused, never ignored: kinds are ANDed, so ignoring one would widen the set (§24 point 3).
			errs = append(errs, unknownKey(label, k, callerKinds, nil))
			continue
		}
		kind, ok := kinds[k]
		if !ok { // a kind callerKinds lists and this table lacks: refused, never dropped (TestEveryCallerKindIsRead)
			errs = append(errs, errorf("%s: %s: not read yet", label, k))
			continue
		}
		vals, err := valueList(label+": "+k, entry[k], kind.check)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		*kind.dst = vals
	}
	switch {
	case len(errs) > 0:
	case s.User() && s.App():
		errs = append(errs, errorf("%s: want user kinds (roles, groups) or app kinds (app-roles, app-client-ids); got both: rules combine caller sets as a union, so split it into two sets, one for users and one for apps (ADR-0036 §24)", label))
	case s.App() && len(s.AppRoles) == 0:
		// An app-only token says only that a service principal of the tenant got it; a client ID
		// alone names an app no admin assigned a role (ADR-0022 §4, invariant 19).
		errs = append(errs, errorf("%s: want app-roles in a set of app-only callers; got only app-client-ids, which narrow a set and never make one: add the app role an admin assigns (ADR-0022 §4, invariant 19)", label))
	}
	return s, errs
}

// valueList reads a non-empty JSON array of non-empty strings at label, each of which check takes. Its
// values are not shown in a refusal, only their place and length.
func valueList(label string, raw json.RawMessage, check entryCheck) ([]string, error) {
	var vals []string
	switch err := json.Unmarshal(raw, &vals); {
	case err != nil || vals == nil:
		return nil, errorf("%s: want an array of strings; got %s", label, jsonKind(raw))
	case len(vals) == 0:
		return nil, errorf("%s: want at least one value; got an empty array, which would match nothing", label)
	case slices.Contains(vals, ""):
		return nil, errorf("%s: want values that are not empty; got an empty string", label)
	}
	for i, v := range vals {
		if reason := check.reason(v); reason != "" {
			return nil, refusedFormAs(label, Setting{shape: asGivenShape}, entry{i, len(vals)}, v, check.want, reason)
		}
	}
	return vals, nil
}

// upstreamPermissions reads a gateway upstream's toolsets and rule lists, at label, from entry; the
// caller sets they name are checked once the file's callers are read (resolvePermissions).
func upstreamPermissions(label string, entry map[string]json.RawMessage) (permission.Upstream, []error) {
	var u permission.Upstream
	var errs []error
	if raw, ok := entry["toolsets"]; ok {
		u.Toolsets, errs = toolsets(label+": toolsets", raw)
	}
	for _, k := range permission.Kinds {
		raw, ok := entry[string(k)]
		if !ok {
			continue
		}
		rules, rErrs := ruleList(label+": "+string(k), k, raw)
		errs = append(errs, rErrs...)
		if u.Rules == nil {
			u.Rules = map[permission.Kind][]permission.Rule{}
		}
		u.Rules[k] = rules
	}
	return u, errs
}

// toolsets reads an upstream's toolsets (ADR-0036 §24 point 5): names of lists of its tools' exact
// names.
func toolsets(label string, raw json.RawMessage) (map[string][]string, []error) {
	order, entry, reason := jsonObject(raw)
	if reason != "" {
		return nil, []error{errorf("%s: want an object of toolsets by name, each a list of tool names; got %s", label, reason)}
	}
	if len(order) == 0 {
		return nil, []error{errorf("%s: want at least one toolset; got an empty object", label)}
	}
	sets := map[string][]string{}
	var errs []error
	for _, name := range order {
		if err := gatewayName(label+": a toolset's name", name, "read-only"); err != nil {
			errs = append(errs, err)
			continue
		}
		names, err := valueList(label+": "+name, entry[name], anyValue)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if slices.Contains(names, permission.Wildcard) {
			errs = append(errs, errorf("%s: %s: want exact tool names; got *, which only a rule's allow takes", label, name))
			continue
		}
		sets[name] = names
	}
	return sets, errs
}

// ruleList reads an upstream's rule list of kind k at label: a non-empty array of rules, each naming
// one or more caller sets and allowing one or more names, or "*" for every one, or toolsets in a
// tools rule.
func ruleList(label string, k permission.Kind, raw json.RawMessage) ([]permission.Rule, []error) {
	var raws []json.RawMessage
	switch err := json.Unmarshal(raw, &raws); {
	case err != nil || raws == nil:
		return nil, []error{errorf("%s: want an array of rules; got %s", label, jsonKind(raw))}
	case len(raws) == 0:
		return nil, []error{errorf("%s: want at least one rule; got an empty array", label)}
	}
	var rules []permission.Rule
	var errs []error
	for i, r := range raws {
		at := fmt.Sprintf("%s: rule %d of %d", label, i+1, len(raws))
		order, entry, reason := jsonObject(r)
		if reason != "" {
			errs = append(errs, errorf("%s: want an object with callers and allow; got %s", at, reason))
			continue
		}
		var rule permission.Rule
		// Each key's field and the check its values take, as callerSet reads a set's kinds: callers and
		// toolsets name a caller set or a toolset, so each is a gateway name, which a refusal may show
		// once it is checked against the file (resolvePermissions); allow takes the upstream's own names.
		fields := map[string]struct {
			dst   *[]string
			check entryCheck
		}{
			"callers": {&rule.Callers, entryCheck{gatewayNameWant("admins"), gatewayNameReason}}, "allow": {&rule.Allow, anyValue},
			"toolsets": {&rule.Toolsets, entryCheck{gatewayNameWant("read-only"), gatewayNameReason}},
		}
		bad := false
		for _, key := range order {
			if !ruleKeys[key] {
				errs, bad = append(errs, unknownKey(at, key, ruleKeys, nil)), true
				continue
			}
			field, ok := fields[key]
			if !ok { // a key ruleKeys lists and this table lacks: refused, never accepted and dropped (TestEveryRuleKeyIsRead)
				errs, bad = append(errs, errorf("%s: %s: not read yet", at, key)), true
				continue
			}
			vals, err := valueList(at+": "+key, entry[key], field.check)
			if err != nil {
				errs, bad = append(errs, err), true
				continue
			}
			*field.dst = vals
		}
		switch {
		case bad:
		case len(rule.Callers) == 0:
			errs = append(errs, errorf("%s: want callers, the caller sets it allows; got none", at))
		case len(rule.Toolsets) > 0 && k != permission.Tools:
			errs = append(errs, errorf("%s: toolsets: want them only in a tools rule; a toolset lists tools, so a %s rule names its %s in allow (ADR-0036 §24)", at, k, k))
		case len(rule.Allow) == 0 && len(rule.Toolsets) == 0:
			errs = append(errs, errorf("%s: want allow, the names it allows or *; got none", at))
		default:
			rules = append(rules, rule)
		}
	}
	return rules, errs
}

// resolvePermissions checks every gateway upstream's rules against the file's caller sets and the
// upstream's toolsets, then compiles each gateway resource's (Resource.Permissions). A rule that
// names a set or a toolset that is not defined refuses startup.
func (c *Config) resolvePermissions(v *Values, fileName string) []error {
	var errs []error
	for i := range c.Resources {
		r := &c.Resources[i]
		ups := map[string]permission.Upstream{}
		for j := range r.Gateway {
			u := &r.Gateway[j]
			if len(u.Permissions.Rules) == 0 {
				if len(u.Permissions.Toolsets) > 0 {
					errs = append(errs, errorf("%s: upstream %s: toolsets: want them used by a tools rule; got toolsets and no rules, which would expose every tool", resourceLabel(fileName, r.Name), u.Name))
				}
				continue
			}
			if c.NoAuth {
				errs = append(errs, errorf("%s: upstream %s: tool permissions need authentication: with %s no request carries claims, so the rules would expose every tool to everyone; remove them, or turn authentication on (ADR-0036 §4)",
					resourceLabel(fileName, r.Name), u.Name, v.NameAsGiven("insecure-no-auth")))
				continue
			}
			for _, k := range permission.Kinds {
				for n, rule := range u.Permissions.Rules[k] {
					at := fmt.Sprintf("%s: upstream %s: %s: rule %d of %d", resourceLabel(fileName, r.Name), u.Name, k, n+1, len(u.Permissions.Rules[k]))
					for _, s := range rule.Callers {
						if _, ok := c.Callers[s]; !ok {
							errs = append(errs, errorf("%s: callers: want caller sets defined in %s: callers; got %s, which is not", at, fileName, s))
						}
					}
					for _, t := range rule.Toolsets {
						if _, ok := u.Permissions.Toolsets[t]; !ok {
							errs = append(errs, errorf("%s: toolsets: want toolsets of upstream %s; got %s, which is not one", at, u.Name, t))
						}
					}
				}
			}
			ups[u.Name] = u.Permissions
		}
		if len(ups) == 0 || len(errs) > 0 {
			continue
		}
		rules, err := permission.New(permission.Config{Callers: c.Callers, Upstreams: ups, GroupGUIDs: c.IdP == "entra"})
		if err != nil { // the checks above refuse what New would; never start without a resource's rules
			errs = append(errs, errorf("%s: %s", resourceLabel(fileName, r.Name), strings.TrimPrefix(err.Error(), "permission: ")))
			continue
		}
		r.Permissions = rules
	}
	return errs
}

// UnusedCallerSets are the file's caller sets that no rule and no gate-app-callers names, sorted: a
// warning, not a refusal (ADR-0036 §4).
func (c *Config) UnusedCallerSets() []string {
	used := map[string]bool{}
	for i := range c.Resources {
		for _, s := range c.Resources[i].AppCallers {
			used[s] = true
		}
		for _, u := range c.Resources[i].Gateway {
			for _, rules := range u.Permissions.Rules {
				for _, rule := range rules {
					for _, s := range rule.Callers {
						used[s] = true
					}
				}
			}
		}
	}
	var unused []string
	for s := range c.Callers {
		if !used[s] {
			unused = append(unused, s)
		}
	}
	slices.Sort(unused)
	return unused
}
