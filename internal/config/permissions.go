package config

import (
	"encoding/json"
	"fmt"
	"regexp"
)

// SPIKE (#907): the tool-permission shape of ADR-0036 §24, read from the resources file. The shape and
// each entry's form are checked here, never shown (#495); what the sets mean, and whether a rule's
// references resolve, is the access gate's (gate.NewCallerSets, CallerSets.Permissions), as for the
// gate's own rule lists.

// CallerSet is one named caller set of the resources file's callers object (ADR-0036 §24 point 1): a
// list per kind, nil for a kind not given.
type CallerSet struct {
	Roles, Groups, AppRoles, AppClientIDs []string
}

// Permissions are one upstream's rules, by kind, and its toolsets (§§4, 24). All empty: no rules.
type Permissions struct {
	Tools, Prompts, Resources []PermissionRule
	Toolsets                  map[string][]string
}

// PermissionRule is one rule: the caller sets it names, and what it allows (§24 point 1).
type PermissionRule struct {
	Callers, Allow, Toolsets []string
}

// permissionKeys are an upstream's rule keys in a gateway resource, read here and never as settings.
var permissionKeys = map[string]bool{"tools": true, "prompts": true, "resources": true, "toolsets": true}

var (
	// setName is a caller set's or a toolset's name: the group-name rule of §23.
	setName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// exactToolName is a tool's or prompt's own name, as the spec advises it (§6).
	exactToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

const maxSetName = 64

// callers reads the resources file's callers object, raw, into c.Callers.
func (c *Config) callers(fileName string, raw json.RawMessage) []error {
	label := fileName + ": callers"
	order, sets, reason := jsonObject(raw)
	if reason != "" {
		return []error{errorf("%s: want a JSON object of caller sets; got %s", label, reason)}
	}
	entra := c.IdP == "entra"
	roles, groups := names("role names"), names("group names")
	if entra {
		roles, groups = appRoleValues, guidsOf("group object IDs")
	}
	kinds := []struct {
		key   string
		check entryCheck
		dst   func(*CallerSet) *[]string
	}{
		{"roles", roles, func(s *CallerSet) *[]string { return &s.Roles }},
		{"groups", groups, func(s *CallerSet) *[]string { return &s.Groups }},
		{"app-roles", appRoleValues, func(s *CallerSet) *[]string { return &s.AppRoles }},
		{"app-client-ids", guidsOf("application (client) IDs"), func(s *CallerSet) *[]string { return &s.AppClientIDs }},
	}
	known := map[string]bool{}
	for _, k := range kinds {
		known[k.key] = true
	}
	var errs []error
	c.Callers = map[string]CallerSet{}
	for _, name := range order {
		if !setName.MatchString(name) || len(name) > maxSetName {
			errs = append(errs, errorf("%s: want caller set names of 1 to %d lowercase letters, digits and single hyphens; got %s", label, maxSetName, notShown(name)))
			continue
		}
		at := label + ": " + name
		korder, kv, reason := jsonObject(sets[name])
		if reason != "" {
			errs = append(errs, errorf("%s: want a JSON object of caller kinds; got %s", at, reason))
			continue
		}
		var set CallerSet
		for _, k := range korder {
			if !known[k] { // §24 point 3: an unknown kind would widen access if ignored
				errs = append(errs, unknownKey(at, k, known, nil))
			}
		}
		for _, k := range kinds {
			if v, ok := kv[k.key]; ok {
				l, lErrs := stringList(at+": "+k.key, v, k.check)
				errs = append(errs, lErrs...)
				*k.dst(&set) = l
			}
		}
		c.Callers[name] = set
	}
	return errs
}

// permissions reads an upstream's rule keys from entry, at label, and removes them from it.
func permissions(label string, entry map[string]json.RawMessage) (Permissions, []error) {
	var p Permissions
	var errs []error
	if raw, ok := entry["toolsets"]; ok {
		order, sets, reason := jsonObject(raw)
		if reason != "" {
			errs = append(errs, errorf("%s: toolsets: want a JSON object of toolsets; got %s", label, reason))
		}
		p.Toolsets = map[string][]string{}
		for _, name := range order {
			if !setName.MatchString(name) || len(name) > maxSetName {
				errs = append(errs, errorf("%s: toolsets: want toolset names of 1 to %d lowercase letters, digits and single hyphens; got %s", label, maxSetName, notShown(name)))
				continue
			}
			l, lErrs := stringList(label+": toolsets: "+name, sets[name], toolNames)
			errs = append(errs, lErrs...)
			p.Toolsets[name] = l
		}
	}
	for key, dst := range map[string]*[]PermissionRule{"tools": &p.Tools, "prompts": &p.Prompts, "resources": &p.Resources} {
		raw, ok := entry[key]
		if !ok {
			continue
		}
		allowed := allowedToolNames
		if key == "resources" {
			allowed = allowedURIs
		}
		rules, rErrs := permissionRules(label+": "+key, raw, allowed)
		errs = append(errs, rErrs...)
		*dst = rules
	}
	for k := range permissionKeys {
		delete(entry, k)
	}
	return p, errs
}

var ruleKeys = map[string]bool{"callers": true, "allow": true, "toolsets": true}

func permissionRules(label string, raw json.RawMessage, allowed entryCheck) ([]PermissionRule, []error) {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || list == nil {
		return nil, []error{errorf("%s: want an array of rules; got %s", label, jsonKind(raw))}
	}
	var rules []PermissionRule
	var errs []error
	for i, r := range list {
		at := fmt.Sprintf("%s: rule %d", label, i+1)
		order, kv, reason := jsonObject(r)
		if reason != "" {
			errs = append(errs, errorf("%s: want a JSON object; got %s", at, reason))
			continue
		}
		for _, k := range order {
			if !ruleKeys[k] {
				errs = append(errs, unknownKey(at, k, ruleKeys, nil))
			}
		}
		var rule PermissionRule
		for key, dst := range map[string]struct {
			l     *[]string
			check entryCheck
		}{"callers": {&rule.Callers, setNames}, "allow": {&rule.Allow, allowed}, "toolsets": {&rule.Toolsets, setNames}} {
			if v, ok := kv[key]; ok {
				l, lErrs := stringList(at+": "+key, v, dst.check)
				errs = append(errs, lErrs...)
				*dst.l = l
			}
		}
		rules = append(rules, rule)
	}
	return rules, errs
}

var (
	setNames = entryCheck{"caller set or toolset names", func(s string) string {
		return reasonUnless(setName.MatchString(s) && len(s) <= maxSetName, "it is not a set's name")
	}}
	toolNames        = entryCheck{"tool names, each 1 to 128 of A-Z a-z 0-9 _ . -", func(s string) string { return reasonUnless(exactToolName.MatchString(s), "it is not a tool name") }}
	allowedToolNames = entryCheck{"exact names, each 1 to 128 of A-Z a-z 0-9 _ . -, or *", func(s string) string {
		return reasonUnless(s == "*" || exactToolName.MatchString(s), "it is neither * nor a name")
	}}
	allowedURIs = entryCheck{"exact resource URIs, or *", names("resource URIs").reason}
)

func reasonUnless(ok bool, reason string) string {
	if ok {
		return ""
	}
	return reason
}

// stringList reads raw, at label, as an array of strings each check takes; an entry is refused by its
// place, never shown. An empty array is returned as one (not nil), so the gate can refuse it by name.
func stringList(label string, raw json.RawMessage, check entryCheck) ([]string, []error) {
	var l []string
	if json.Unmarshal(raw, &l) != nil || l == nil {
		return nil, []error{errorf("%s: want an array of %s; got %s", label, check.want, jsonKind(raw))}
	}
	var errs []error
	for i, s := range l {
		if reason := check.reason(s); reason != "" {
			errs = append(errs, errorf("%s: entry %d: want %s; got one where %s", label, i+1, check.want, reason))
		}
	}
	return l, errs
}

func (p Permissions) empty() bool {
	return len(p.Tools)+len(p.Prompts)+len(p.Resources)+len(p.Toolsets) == 0
}
