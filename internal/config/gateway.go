package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
)

// Limits of a gateway resource (ADR-0036; security invariant 14).
const (
	// MaxGatewayUpstreams bounds a gateway resource's upstreams. WarnGatewayUpstreams is where the
	// startup warning begins: about 16 legacy upstream sessions sealed into one client session ID
	// approach the 8 KB header budget common in front of byward (ADR-0036 §10, §17's P5-4).
	MaxGatewayUpstreams  = 32
	WarnGatewayUpstreams = 16
	// maxUpstreamName is the draft group-name rule's length (ADR-0036 §23).
	maxUpstreamName = 64
)

// gatewayOwnKeys are a gateway resource's keys that are not settings, beside name and path: its
// upstreams, its tools view, the app caller sets its gate admits and its merged view's add-ons
// (ADR-0036 §§1, 7, 18, 22).
var gatewayOwnKeys = map[string]bool{"upstreams": true, "tools-view": true, appCallersKey: true, "merged-addons": true}

// appCallersKey names the caller sets of app-only callers a gateway resource's gate admits (ADR-0036
// §7 as amended): with none, every app-only token gets 403 there.
const appCallersKey = "gate-app-callers"

// AddOnGroups is the merged-view add-on that serves tool groups (ADR-0036 §23), the one add-on built.
const AddOnGroups = "groups"

// gatewayResource reads a resource in gateway mode (ADR-0036 §1): entry, at label, holds the resource's
// own keys (levelResource) and upstreams, an array of 1 to MaxGatewayUpstreams upstreams, each an
// object with a name and its own keys (levelUpstream). A key given at the other level is refused, so
// a resource's setting is never read as an upstream's, nor the reverse (#955's levels). errs are the
// name's and path's refusals so far.
func (c *Config) gatewayResource(v *Values, path, label, name, mount string, order []string, entry map[string]json.RawMessage, readFile readFileFunc, errs []error) (*Resource, []error) {
	settings := resourceSettings()
	for _, k := range order {
		s, isSetting := settingOrEnvKey(settings, k)
		switch {
		case resourceOwnKeys[k] || gatewayOwnKeys[k]:
		case permissionKeys[k]:
			errs = append(errs, errorf("%s: %s is an upstream's key: tool permissions are per upstream, in upstreams (ADR-0036 §4)", label, k))
		case isSetting && s.level() == levelResource:
		case isSetting:
			errs = append(errs, errorf("%s: %s is an upstream's key: in a gateway resource each upstream gives its own, in upstreams (ADR-0036 §1)", label, k))
		case slices.ContainsFunc(registry, func(s Setting) bool { return s.Name == k && s.Group == GroupGate }): // as resource() refuses it
			errs = append(errs, errorf("%s: %s is the proxy's own setting, not a resource's: a resource narrows the gate only with its rule lists (ADR-0035 §6), and one that gives none adds no rules; set %s instead", label, k, v.NameAsGiven(k)))
		default:
			errs = append(errs, unknownKey(label, k, gatewayKnown(settings, levelResource), settings))
		}
	}
	errs = append(errs, toolsView(label, entry)...)
	appCallers, acErrs := c.appCallers(v, label, entry)
	errs = append(errs, acErrs...)
	addOns, addOnErrs := mergedAddOns(label, entry)
	errs = append(errs, addOnErrs...)
	ups, upErrs := upstreamEntries(label, entry["upstreams"])
	errs = append(errs, upErrs...)
	if len(errs) > 0 {
		return nil, errs
	}
	rv := &Values{order: v.order, byKey: map[string]Value{}, resource: name, environ: v.environ} // as resource() builds a direct resource's
	for key, val := range v.byKey {
		if val.Setting.resourceKey() { // a gate rule list too: the resource's are its own, never the proxy's
			val = Value{Setting: val.Setting, Given: NewOpaque(val.Setting.Default), Source: SourceDefault, From: label + ": " + val.Setting.ResourceKey()}
		}
		rv.byKey[key] = val
	}
	if errs = readKeys(rv, label, path, order, entry, settings, readFile); len(errs) > 0 {
		return &Resource{Name: name, Path: mount}, errs
	}
	if errs = parseSecretKinds(rv); len(errs) > 0 {
		return &Resource{Name: name, Path: mount}, errs
	}
	r := &Resource{Name: name, Path: mount, values: rv, settings: rv.resourceKeys(levelResource.is), AppCallers: appCallers, AddOns: addOns}
	errs = append(c.resourceOwnSettings(r, rv), c.refusedWithoutAuth(rv, nil)...)
	seen := map[string]bool{}
	for j, up := range ups {
		u, uErrs := c.gatewayUpstream(rv, settings, path, label, j, len(ups), up, readFile)
		errs = append(errs, uErrs...)
		if u == nil {
			continue
		}
		if seen[u.Name] {
			errs = append(errs, errorf("%s: upstream %s: name: want a name no other upstream of the resource has; got %s again", label, u.Name, u.Name))
		}
		seen[u.Name] = true
		r.settings = append(r.settings, u.values.resourceKeys(levelUpstream.is)...) // --print-config and the startup lines show each upstream's own
		r.Gateway = append(r.Gateway, *u)
	}
	return r, append(errs, c.gatewayStdio(r, rv, label)...)
}

// gatewayStdio checks the stdio upstreams of gateway resource r, at label, once they are read
// (ADR-0036 §14): r's process cap, rv's stdio-max-processes-per-resource, caps them all together and
// needs one of them; and a user's list holds a process of each at once, so they may outnumber
// neither stdio-max-processes-per-user nor the resource's cap, or one user's list would always leave
// some of them out.
func (c *Config) gatewayStdio(r *Resource, rv *Values, label string) []error {
	stdio := 0
	for _, u := range r.Gateway {
		if u.Command != nil {
			stdio++
		}
	}
	switch {
	case stdio == 0 && !rv.empty("stdio-max-processes-per-resource"):
		return []error{errorf("%s is set, but no upstream of the resource is stdio: it caps only stdio upstreams' processes; remove it", rv.NameAsGiven("stdio-max-processes-per-resource"))}
	case stdio > c.StdioMaxPerUser && c.StdioMaxPerUser > 0:
		return []error{gatewayStdioOutnumbers(label, stdio, rv.NameAsGiven("stdio-max-processes-per-user"), c.StdioMaxPerUser)}
	}
	if errs := c.resourceProcessCap(r, rv); errs != nil {
		return errs
	}
	if max := r.StdioMaxProcessesPerResource; max > 0 && stdio > max { // named by its key alone: label names the resource
		return []error{gatewayStdioOutnumbers(label, stdio, lookup("stdio-max-processes-per-resource").ResourceKey(), max)}
	}
	return nil
}

// gatewayStdioOutnumbers is the refusal of a gateway resource, at label, whose stdio upstreams
// outnumber the process cap named capName, of max.
func gatewayStdioOutnumbers(label string, stdio int, capName string, max int) error {
	return errorf("%s: %d stdio upstreams, more than %s (%d): a user's list starts a process of each at once, so it would always leave some out; raise %s, or serve some of the upstreams from a resource of their own (ADR-0036 §14)",
		label, stdio, capName, max, capName)
}

// gatewayKnown are the keys a gateway resource's object at lvl takes, for an unknown key's hint: per
// level, as resource() builds its known keys for a direct resource.
func gatewayKnown(settings map[string]Setting, lvl level) map[string]bool {
	known := map[string]bool{"name": true}
	if lvl == levelResource {
		for k := range resourceOwnKeys {
			known[k] = true
		}
		for k := range gatewayOwnKeys {
			known[k] = true
		}
	}
	for k, s := range settings {
		if s.level() == lvl {
			known[k] = true
		}
	}
	for k, s := range resourceEnvSettings() {
		if s.level() == lvl {
			known[k] = true
		}
	}
	return known
}

// settingOrEnvKey is the setting key k of a resources file object gives: a setting's own key, or the
// key naming the environment variable that holds a secret one (ADR-0036 §2), which is the setting's
// at the same level.
func settingOrEnvKey(settings map[string]Setting, k string) (Setting, bool) {
	if s, ok := settings[k]; ok {
		return s, true
	}
	s, ok := resourceEnvSettings()[k]
	return s, ok
}

// appCallers reads a gateway resource's gate-app-callers, at label: the names of caller sets defined
// in callers, each of app-only callers (ADR-0036 §7 as amended). app-tokens must be on, as the flat
// app settings need it (ADR-0022 §4). Every app set holds app-roles (callerSet), so a set named here
// always requires an app role (invariant 19).
func (c *Config) appCallers(v *Values, label string, entry map[string]json.RawMessage) ([]string, []error) {
	raw, ok := entry[appCallersKey]
	if !ok {
		return nil, nil
	}
	at := label + ": " + appCallersKey
	sets, err := valueList(at, raw, names("caller set names"))
	if err != nil {
		return nil, []error{err}
	}
	var errs []error
	if c.AppTokens != "entra" {
		errs = append(errs, errorf("%s: app-only callers are off: set %s=entra, or remove %s (ADR-0022)", at, v.NameAsGiven("app-tokens"), appCallersKey))
	}
	for _, n := range sets {
		switch set, ok := c.Callers[n]; {
		case !ok:
			errs = append(errs, errorf("%s: want caller sets defined in callers; got %s, which is not", at, n))
		case !set.App():
			errs = append(errs, errorf("%s: want sets of app-only callers (app-roles, app-client-ids); got %s, a set of users: a resource admits users with its gate-roles and gate-groups (ADR-0035 §6)", at, n))
		}
	}
	return sets, errs
}

// toolsView checks a gateway resource's tools-view (ADR-0036 §18): merged, the default, is the one
// view built.
func toolsView(label string, entry map[string]json.RawMessage) []error {
	raw, ok := entry["tools-view"]
	if !ok {
		return nil
	}
	var view string
	switch _ = json.Unmarshal(raw, &view); view {
	case "merged":
		return nil
	case "search":
		return []error{errorf("%s: tools-view: the search view is not built yet (ADR-0036 §18); use merged, the default", label)}
	}
	return []error{errorf("%s: tools-view: want merged or search; got %s", label, jsonKind(raw))}
}

// mergedAddOns reads a gateway resource's merged-addons (ADR-0036 §22): the merged view's add-ons, in
// order, each named once. groups is the one built; none is the default.
func mergedAddOns(label string, entry map[string]json.RawMessage) ([]string, []error) {
	raw, ok := entry["merged-addons"]
	if !ok {
		return nil, nil
	}
	var names []string
	if json.Unmarshal(raw, &names) != nil || names == nil {
		return nil, []error{errorf("%s: merged-addons: want an array of add-on names, such as [%q]; got %s", label, AddOnGroups, jsonKind(raw))}
	}
	var errs []error
	seen := map[string]bool{}
	for _, n := range names {
		switch {
		case n != AddOnGroups:
			errs = append(errs, errorf("%s: merged-addons: want %q, the one add-on built (ADR-0036 §23); got %s", label, AddOnGroups, notShown(n)))
		case seen[n]:
			errs = append(errs, errorf("%s: merged-addons: want each add-on once; got %s again", label, n))
		}
		seen[n] = true
	}
	return names, errs
}

// upstreamEntries reads a gateway resource's upstreams, raw: an array of 1 to MaxGatewayUpstreams
// JSON objects.
func upstreamEntries(label string, raw json.RawMessage) ([]json.RawMessage, []error) {
	var ups []json.RawMessage
	switch {
	case json.Unmarshal(raw, &ups) != nil || ups == nil:
		return nil, []error{errorf("%s: upstreams: want an array of upstreams; got %s", label, jsonKind(raw))}
	case len(ups) == 0:
		return nil, []error{errorf("%s: upstreams: want at least one upstream; got an empty array", label)}
	case len(ups) > MaxGatewayUpstreams:
		return nil, []error{errorf("%s: upstreams: want at most %d upstreams; got %d", label, MaxGatewayUpstreams, len(ups))}
	}
	return ups, nil
}

// gatewayUpstream reads upstream j of n, raw, of the gateway resource at label, over the resource's
// Values rv: its name, and its own keys over rv, read by the same parsers and checks as a direct
// resource's upstream, HTTP or stdio (ADR-0036 §14).
func (c *Config) gatewayUpstream(rv *Values, settings map[string]Setting, path, label string, j, n int, raw json.RawMessage, readFile readFileFunc) (*Upstream, []error) {
	at := fmt.Sprintf("%s: upstream %d of %d", label, j+1, n)
	order, entry, reason := jsonObject(raw)
	if reason != "" {
		return nil, []error{errorf("%s: want a JSON object; got %s", at, reason)}
	}
	var errs []error
	name, err := upstreamName(at, entry)
	if err != nil {
		errs = append(errs, err)
	} else {
		at = label + ": upstream " + name
	}
	for _, k := range order {
		s, isSetting := settingOrEnvKey(settings, k)
		switch {
		case k == "name" || permissionKeys[k]:
		case isSetting && s.level() == levelUpstream:
		case isSetting || resourceOwnKeys[k] || gatewayOwnKeys[k]:
			errs = append(errs, errorf("%s: %s is the resource's key, not an upstream's: give it once, on the resource (ADR-0036 §1)", at, k))
		default:
			errs = append(errs, unknownKey(at, k, gatewayKnown(settings, levelUpstream), settings))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	uv := &Values{order: rv.order, byKey: maps.Clone(rv.byKey), resource: rv.resource, environ: rv.environ}
	for _, val := range uv.byKey {
		switch s := val.Setting; {
		case s.resourceKey() && s.level() == levelUpstream:
			uv.byKey[s.Name] = Value{Setting: s, Given: val.Given, Source: val.Source, From: at + ": " + s.ResourceKey()}
		case s.AtResource: // the resource's, read once there (gatewayStdio), never as an HTTP upstream's off-mode setting
			uv.byKey[s.Name] = Value{Setting: s, Given: NewOpaque(s.Default), Source: SourceDefault, From: val.From}
		}
	}
	if errs = readKeys(uv, at, path, order, entry, settings, readFile); len(errs) > 0 {
		return nil, errs
	}
	if errs = parseSecretKinds(uv); len(errs) > 0 {
		return nil, errs
	}
	u := &Upstream{Name: name, Resource: rv.resource, values: uv, secretFiles: uv.SecretFiles()}
	u.Permissions, errs = upstreamPermissions(at, entry)
	errs = append(errs, c.upstreamSettings(u, uv)...)
	return u, append(errs, c.refusedWithoutAuth(uv, func(s Setting) bool { return s.level() == levelUpstream })...)
}

// upstreamName reads a gateway upstream's name: 1 to 64 characters of lowercase letters, digits and
// single hyphens, none leading or trailing (ADR-0036 §23, the draft group-name rule). It holds
// neither _ nor +, the prefixes' separators (§6), and names the upstream in refusals, logs, the
// audit and metrics.
func upstreamName(label string, entry map[string]json.RawMessage) (string, error) {
	want := gatewayNameWant("weather")
	raw, ok := entry["name"]
	if !ok {
		return "", errorf("%s: name: want %s; got none", label, want)
	}
	var name string
	if json.Unmarshal(raw, &name) != nil {
		return "", errorf("%s: name: want %s; got %s", label, want, jsonKind(raw))
	}
	if err := gatewayName(label+": name", name, "weather"); err != nil {
		return "", err
	}
	return name, nil
}

// gatewayName refuses name, at label, unless it is a gateway name (gatewayNameReason): an upstream's, a
// caller set's or a toolset's, as defined or as a rule names it; example is the refusal's such-as. A
// refused name is shown by its length only, so a pasted secret or a control character never reaches
// the refusal.
func gatewayName(label, name, example string) error {
	if reason := gatewayNameReason(name); reason != "" {
		return refusedFormAs(label, Setting{shape: asGivenShape}, whole, name, gatewayNameWant(example), reason)
	}
	return nil
}

// gatewayNameWant is what a gateway name is, as a refusal says: an upstream's, a caller set's or a
// toolset's (gatewayNameReason), with example as its such-as.
func gatewayNameWant(example string) string {
	return "a name of 1 to 64 characters a to z, 0 to 9 and single hyphens, none first or last, such as " + example
}

// gatewayNameReason says why name is not a gateway name: an upstream's (upstreamName), a caller set's or a
// toolset's; "" when it is one.
func gatewayNameReason(name string) string {
	reason := ""
	switch {
	case name == "":
		reason = "it is empty"
	case len(name) > maxUpstreamName:
		reason = fmt.Sprintf("it is %d characters long", len(name))
	case strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "":
		reason = "it has a character other than a to z, 0 to 9 and -"
	case strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-"):
		reason = "it starts or ends with -"
	case strings.Contains(name, "--"):
		reason = "it has two hyphens in a row"
	case logging.ShownSecretKind(name) != "":
		reason = "it looks like " + logging.ShownSecretKind(name)
	}
	return reason
}
