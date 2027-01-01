package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/registration"
)

// Resource is one protected resource (ADR-0035): its name, the path it is mounted at, and the fields
// its per-resource settings (Setting.PerResource) fill, as Config's fields of the same names are
// filled from the flat settings. Every other setting is the proxy's, on Config. Name is "" for the
// one resource of the flat settings, which has no name of its own (no audit field, no metric label);
// a resource of the resources file always has one.
type Resource struct {
	Name, Path string

	// Scope is advertised in the resource's metadata and 401 challenges; ScopeDescription words it on
	// the consent page (ADR-0010 §4); ResourceName and ResourceDocumentation are its metadata's.
	Scope, ScopeDescription, ResourceName, ResourceDocumentation string

	// Upstream is the MCP server the resource fronts, and what each request to it carries: a resource
	// in direct mode's one upstream; zero in gateway mode.
	Upstream Upstream

	// Gateway are the upstreams of a resource in gateway mode (ADR-0036 §1), in the file's order, each
	// with a name; empty in direct mode.
	Gateway []Upstream

	// StdioMaxProcessesPerResource caps the live processes of the resource's stdio upstreams, all of a
	// gateway's together (ADR-0036 §14), below the proxy's Config.StdioMaxProcesses; 0 sets no cap of
	// its own.
	StdioMaxProcessesPerResource int

	// Gate is the resource's own gate rule lists (ADR-0035 §6), which a user must pass as well as the
	// proxy's gate; empty for the flat settings' resource, and for one that adds no rules.
	Gate GateRules

	// AddOns are a gateway resource's merged-view add-ons, in order (ADR-0036 §22): AddOnGroups or
	// none.
	AddOns []string

	// Permissions are a gateway resource's tool permissions, compiled from its upstreams' rules over
	// the file's caller sets (ADR-0036 §4); nil when no upstream has a rule.
	Permissions *permission.Rules

	// AppCallers are the caller sets of app-only callers a gateway resource's gate admits (its
	// gate-app-callers, ADR-0036 §7 as amended), each defined in Config.Callers and holding app-roles;
	// empty for every other resource, where an app-only token gets 403.
	AppCallers []string

	// settings are the resource's keys as the resources file gives them, or their defaults, in
	// registry order, for --print-config and the startup log; empty for the flat settings' resource:
	// Config.Values has those.
	settings []Value

	values *Values // the resource's keys over the proxy's own settings; nil for the flat settings' resource
}

// Upstream is one upstream (CONTEXT.md): the MCP server a resource fronts, HTTP or stdio, and what
// byward sends it: the operator's credential, the identity assertion and a downstream token (ADR-0035
// §11). Its fields are filled from the per-resource settings of the same names.
type Upstream struct {
	// Name is the upstream's own name in its resource; "" for a resource's one upstream, which every
	// resource has. Resource is the name of the resource it serves: "" for the flat settings' resource.
	// Loading sets it from Resource.Name; a Config built by hand for a named resource sets it too, or
	// the upstream is taken for the flat settings' (upstreamID, metrics, audit).
	Name, Resource string

	URL *url.URL // nil for a stdio upstream
	// HeaderTimeout bounds the wait for the HTTP upstream's response headers.
	HeaderTimeout time.Duration
	// Credential is the operator's header value for the HTTP upstream, sent in
	// CredentialHeader (ADR-0016 §7); "" when there is none. Never logged.
	Credential, CredentialHeader string
	// StripHeaders are the operator's extra request headers the relay removes, canonical.
	StripHeaders []string
	// TLSClientCertFile is the file of the client certificate, its chain and its key the relay
	// presents to an https upstream; TLSCAFile is the CA bundle it trusts that upstream with instead
	// of the system roots (#189). "" for none.
	TLSClientCertFile, TLSCAFile string
	// A stdio upstream (ADR-0003): its argv and the operator env of its processes (a secret setting's
	// values: the proxy puts none in an error or a log, though the upstream's own stderr is logged as
	// written).
	Command []string
	Env     map[string]string
	// StdioStreamIdleTimeout lets the stdio caps evict a process held only by quiet streams; 0 never.
	StdioStreamIdleTimeout time.Duration
	// StdioRequestTimeout bounds the wait for a stdio upstream to read a request and send its first answer.
	StdioRequestTimeout time.Duration
	// StdioIsolation is auto, on or off: whether each stdio upstream process is confined with
	// Landlock (ADR-0003 as amended for #182). StdioIsolationPaths are the operator's extra paths.
	// StdioIsolationFileMetadata is refuse or allow: whether an isolated process may change file
	// metadata (#1183).
	StdioIsolation             string
	StdioIsolationPaths        []IsolationPath
	StdioIsolationFileMetadata string

	// The identity assertion (ADR-0016): the header that carries it and the optional claims it asserts
	// (a subset of AssertionClaimNames). AssertionUnverifiedEmail asserts an opted-in email the IdP
	// does not vouch for, too; IdentityHeaders also sends the user in the plain IdentityHeaderNames
	// headers (ADR-0016 §5).
	AssertionHeader                           string
	AssertionClaims                           []string
	AssertionUnverifiedEmail, IdentityHeaders bool

	// OBOScopes are the downstream API's scopes: Entra's On-Behalf-Of (ADR-0017), where empty means
	// off, or the token exchange's (ADR-0033). OBOAudience is the token exchange's audience, set only
	// with an oidc IdP, where it turns the exchange on. OBOHeader carries the downstream token to the
	// HTTP upstream; OBOHeaderValue is its form, bearer (Bearer <token>) or bare (the token alone, for
	// an upstream that adds Bearer itself, #827).
	OBOScopes                              []string
	OBOAudience, OBOHeader, OBOHeaderValue string

	// Permissions are a gateway upstream's toolsets and tool-permission rules as the file gives them
	// (ADR-0036 §4, §24); zero for an upstream without rules, and for a direct resource's.
	Permissions permission.Upstream

	// values are the upstream's settings over the proxy's own, as ValuesOfUpstream gives them;
	// secretFiles the files its secrets were read from. Both are empty for the flat settings'
	// resource's upstream: Config.Values has those.
	values      *Values
	secretFiles []SecretFile
}

// Label names the upstream in a session's upstream ID: its resource and its own name, such as
// "resource a, upstream weather"; "" for the flat settings' resource's one upstream. Sessions are
// sealed with it, so a changed label refuses every session a client holds.
func (u *Upstream) Label() string {
	var parts []string
	if u.Resource != "" {
		parts = append(parts, "resource "+u.Resource)
	}
	if u.Name != "" {
		parts = append(parts, "upstream "+u.Name)
	}
	return strings.Join(parts, ", ")
}

// AssertsUnverifiedEmail reports whether the upstream's identity assertion carries an email the IdP
// has not verified: BYWARD_ASSERTION_UNVERIFIED_EMAIL counts only beside the email claim.
func (u *Upstream) AssertsUnverifiedEmail() bool {
	return u.AssertionUnverifiedEmail && slices.Contains(u.AssertionClaims, "email")
}

// DownstreamTokens reports whether the upstream gets a downstream token: Entra's On-Behalf-Of
// (scopes) or an oidc IdP's token exchange (an audience).
func (u *Upstream) DownstreamTokens() bool { return len(u.OBOScopes) > 0 || u.OBOAudience != "" }

// UsersOnly are the names of r's gateway upstreams an app-only caller never reaches, in the file's
// order: those that get a downstream token, which acts for a user (ADR-0036 §7). The gateway hides
// them (servesApps), check --offline names them, and the effective access gives apps nothing there.
func (r *Resource) UsersOnly() []string {
	var out []string
	for i := range r.Gateway {
		if r.Gateway[i].DownstreamTokens() {
			out = append(out, r.Gateway[i].Name)
		}
	}
	return out
}

// Upstreams yields each upstream with the resource it serves, in the resources' order: a direct
// resource's one (ADR-0035 §11), then each of a gateway resource's in its order (ADR-0036 §1).
func (c *Config) Upstreams() iter.Seq2[*Resource, *Upstream] {
	return func(yield func(*Resource, *Upstream) bool) {
		for i := range c.Resources {
			r := &c.Resources[i]
			for _, u := range r.Upstreams() {
				if !yield(r, u) {
					return
				}
			}
		}
	}
}

// Upstreams are r's upstreams: a direct resource's one, or a gateway resource's in their order.
func (r *Resource) Upstreams() []*Upstream {
	if !r.IsGateway() {
		return []*Upstream{&r.Upstream}
	}
	us := make([]*Upstream, len(r.Gateway))
	for j := range r.Gateway {
		us[j] = &r.Gateway[j]
	}
	return us
}

// IsGateway reports whether r is in gateway mode (ADR-0036 §1): it has upstreams of its own names.
func (r *Resource) IsGateway() bool { return len(r.Gateway) > 0 }

// ValuesOf are the Values r's settings were read from, which name them as the operator gave them:
// the resource's keys over the proxy's own settings, or c's for the flat settings' resource.
func (c *Config) ValuesOf(r *Resource) *Values {
	if r.values != nil {
		return r.values
	}
	return c.Values
}

// ValuesOfUpstream are the Values u's settings were read from, which name them as the operator gave
// them, as ValuesOf does for a resource.
func (c *Config) ValuesOfUpstream(u *Upstream) *Values {
	if u.values != nil {
		return u.values
	}
	return c.Values
}

// URL is r's resource URL: the public URL's origin and r's path (ADR-0035 §3). For the flat
// settings' resource it is the public URL.
func (c *Config) URL(r *Resource) *url.URL {
	u := *c.PublicURL
	if r.Path != u.Path { // the flat resource's URL is the public URL, as written
		u.Path, u.RawPath = r.Path, ""
	}
	return &u
}

// Named is how a warning names the setting called name: its variable, as for the flat settings,
// or, in a resource's Values (Config.ValuesOf), the resources file's name, the resource and the key
// (ADR-0035 §2).
func (v *Values) Named(name string) string {
	if val := v.valueOf(name); v != nil && v.resource != "" && val.From != "" {
		return val.From
	}
	return lookup(name).Env()
}

// SourceResource is a value given as a key of a resource in the resources file.
const SourceResource Source = "resources-file"

// Limits of the resources file (security invariant 14).
const (
	maxResourcesFileBytes = 1 << 20
	maxResources          = 100
	maxResourceName       = 32
	maxResourcePath       = 256
)

// ReservedPaths are the paths byward serves itself, on the public listener or the internal one: a
// resource's path may not equal or sit under one (ADR-0035 §3). /callback covers every IdP's
// callback, /assets the stylesheet, /.well-known the metadata and the JWKS, /doctor what doctor
// reads from the internal listener (#1004).
var ReservedPaths = []string{"/.well-known", "/authorize", "/consent", "/assets", "/callback", "/token", "/revoke", "/register", "/metrics", "/livez", "/readyz", "/doctor"}

// resourceFileKeys are the keys of the resources file's top level.
var resourceFileKeys = map[string]bool{"resources": true, "callers": true, "$schema": true}

// resourceOwnKeys are a resource's keys that are not settings: its name and its path (ADR-0035 §3).
var resourceOwnKeys = map[string]bool{"name": true, "path": true}

// ResourceKey is the key a per-resource setting takes in a resource of the resources file: its name,
// or a secret's file flag (ADR-0035 §2). A FromEnv secret may instead be given by its EnvKey, which
// names an environment variable (ADR-0036 §2); never inline.
func (s Setting) ResourceKey() string {
	if s.Secret() {
		return s.FileFlag()
	}
	return s.Name
}

// resourceKey reports whether a resource of the resources file gives s as its key: a per-resource
// setting, or a gate rule list that narrows the proxy's (ADR-0035 §6).
func (s Setting) resourceKey() bool { return s.PerResource || s.NarrowedPerResource }

// resourceKeys are v's effective values of resource keys whose level at accepts: the keys
// --print-config and the startup lines show for a resource.
func (v *Values) resourceKeys(at func(level) bool) []Value {
	var shown []Value
	for _, val := range v.Effective() {
		if val.Setting.resourceKey() && at(val.Setting.level()) {
			shown = append(shown, val)
		}
	}
	return shown
}

// is reports whether other is l, for resourceKeys.
func (l level) is(other level) bool { return l == other }

// resourceSettings are the settings a resource gives as its keys, by their key: the per-resource
// ones and the gate rule lists that narrow the proxy's (ADR-0035 §6).
func resourceSettings() map[string]Setting {
	keys := map[string]Setting{}
	for _, s := range registry {
		if s.resourceKey() {
			keys[s.ResourceKey()] = s
		}
	}
	return keys
}

// resourceEnvSettings are the FromEnv secrets a resource may give by its EnvKey, by that key (ADR-0036
// §2): the variable it names holds the secret.
func resourceEnvSettings() map[string]Setting {
	keys := map[string]Setting{}
	for _, s := range registry {
		if s.PerResource && s.FromEnv {
			keys[s.EnvKey()] = s
		}
	}
	return keys
}

// resources reads the resources file into c.Resources (ADR-0035 §2, §3). It runs only with the file
// set, once the proxy's own settings are read: it refuses every per-resource setting given as a flag
// or variable, and app-only callers; then it reads each resource's settings by the same parsers and
// checks as the proxy's own, and checks the proxy's upstream-mode settings against every resource.
func (c *Config) resources(v *Values, readFile readFileFunc) []error {
	fileName := v.NameAsGiven("resources-file")
	var errs []error
	for _, val := range v.Effective() {
		if val.Setting.PerResource && val.Source != SourceDefault && (v.command == nil || val.Setting.Name != commandSetting) { // a command after -- is refused below, in its own terms
			where := "of a resource in the file"
			if val.Setting.level() == levelUpstream {
				where = "of a resource in the file, or of an upstream in a gateway resource"
			}
			errs = append(errs, errorf("%s is set, but with %s each resource sets it for itself: give it as the key %s %s, and remove it here",
				val.nameAsGiven(), fileName, val.Setting.ResourceKey(), where))
		}
	}
	if v.command != nil {
		errs = append(errs, errorf("the command after -- is set, but with %s each resource sets its own upstream: give it as the key %s of a resource in the file",
			fileName, lookup(commandSetting).ResourceKey()))
	}
	path := parseText(v.value("resources-file"))
	if err := absolute(v, "resources-file", path); err != nil {
		return append(errs, err)
	}
	c.ResourcesFile = path
	entries, callers, err := readResourcesFile(fileName, path, readFile)
	if err != nil {
		return append(errs, err)
	}
	if callers != nil {
		var cErrs []error
		c.Callers, cErrs = c.callerSets(v, fileName, callers)
		errs = append(errs, cErrs...)
	}
	seenName, seenPath := map[string]bool{}, map[string]bool{}
	for i, raw := range entries {
		r, rErrs := c.resource(v, fileName, path, i, len(entries), raw, readFile)
		errs = append(errs, rErrs...)
		if r == nil {
			continue
		}
		label := resourceLabel(fileName, r.Name)
		switch {
		case seenName[r.Name]:
			errs = append(errs, errorf("%s: name: want a name no other resource has; got %s again", label, r.Name))
		case seenPath[r.Path]:
			errs = append(errs, errorf("%s: path: want a path no other resource has; got %s again", label, r.Path))
		}
		seenName[r.Name], seenPath[r.Path] = true, true
		if len(rErrs) > 0 {
			continue
		}
		c.Resources = append(c.Resources, *r)
	}
	if len(errs) > 0 {
		return errs
	}
	if errs = c.resolvePermissions(v, fileName); len(errs) > 0 {
		return errs
	}
	if c.AppTokens == "entra" && !slices.ContainsFunc(c.Resources, func(r Resource) bool { return len(r.AppCallers) > 0 }) {
		return []error{errorf("%s=entra, but no resource in %s names app-only callers, so none could call: name a caller set with app-roles in a gateway resource's %s, or set %s=off (ADR-0036 §7)",
			v.NameAsGiven("app-tokens"), fileName, appCallersKey, v.NameAsGiven("app-tokens"))}
	}
	anyHTTP, anyAudience := false, false
	stdioName := "" // the first stdio upstream's resource's
	for r, u := range c.Upstreams() {
		anyHTTP = anyHTTP || u.URL != nil
		if stdioName == "" && u.Command != nil {
			stdioName = r.Name
		}
		anyAudience = anyAudience || u.OBOAudience != ""
	}
	if stdioName != "" && c.NoAuth {
		c.Relaxations = append(c.Relaxations, "stdio upstream without authentication: anyone who can reach the proxy starts upstream processes, bounded only by "+
			v.NameAsGiven("stdio-max-processes")+", and every process runs as the same anonymous user")
	}
	return append(errs, c.modeAcrossResources(v, fileName, anyHTTP, stdioName, anyAudience)...)
}

// modeAcrossResources refuses each of the proxy's own settings that no resource can use: one for a
// stdio upstream when no resource is stdio, one for an HTTP upstream only when no resource is HTTP,
// and the token exchange's client when no resource exchanges a token. It also refuses a setting that
// no stdio upstream can run beside, one with a StdioHint of its own (the PostgreSQL store, ADR-0007
// §4), when any resource is stdio: stdioName names the first, "" when none is. A resource checks
// only its own keys for its mode (Values.refusedOffMode).
func (c *Config) modeAcrossResources(v *Values, fileName string, anyHTTP bool, stdioName string, anyAudience bool) []error {
	anyStdio := stdioName != ""
	var errs []error
	for _, val := range v.Effective() {
		s := val.Setting
		switch {
		case s.PerResource || val.Source == SourceDefault:
		case anyStdio && s.StdioHint != "" && s.StdioHint != httpOnlyRefusal:
			errs = append(errs, errorf("%s (resource %s in %s is stdio)", fmt.Sprintf(s.StdioHint, val.nameAsGiven()), stdioName, fileName))
		case s.Group == GroupStdioUpstream && !anyStdio:
			errs = append(errs, errorf("%s is set, but no resource in %s is stdio: it applies only to a stdio upstream; remove it", val.nameAsGiven(), fileName))
		case (s.Group == GroupHTTPUpstream || s.StdioHint != "") && !anyHTTP:
			errs = append(errs, errorf("%s is set, but no resource in %s is HTTP: it applies only to an HTTP upstream; remove it", val.nameAsGiven(), fileName))
		}
	}
	if !anyAudience && !c.NoAuth {
		for _, name := range []string{"obo-client-id", "obo-client-secret", "obo-client-key"} {
			if v.given(name) {
				errs = append(errs, errorf("%s is for the token exchange, which a resource's obo-audience turns on, and no resource in %s sets one: set it in a resource, or leave %s unset (ADR-0033 §4)",
					v.NameAsGiven(name), fileName, v.NameAsGiven(name)))
			}
		}
	}
	return errs
}

// readResourcesFile reads the resources file at path, named fileName, into its resources: a JSON
// object whose key resources holds an array of at least one and at most maxResources objects; and its
// callers, raw, nil when it has none (ADR-0036 §4). Nothing of the file is quoted in a refusal, and
// the file is named by its setting, never its path.
func readResourcesFile(fileName, path string, readFile readFileFunc) ([]json.RawMessage, json.RawMessage, error) {
	if readFile == nil {
		return nil, nil, errorf("%s: files are not available", fileName)
	}
	data, err := readFile(path)
	switch {
	// As readSecret refuses a secret's file, the second copy: an existing path is a path, refused
	// with why; any other is refused in the one format, never shown.
	case errors.Is(err, fs.ErrPermission):
		return nil, nil, errorf("%s: the file cannot be read by this process: permission denied; run byward as the file's owner (docker run --user), or chown it to the proxy's user, uid 65532 in the image (see docs/how-to/run-byward.md)", fileName)
	case errors.Is(err, syscall.EISDIR):
		return nil, nil, errorf("%s: the path names a directory, not a file; with docker run -v, a missing host file is created as a directory (see docs/how-to/run-byward.md)", fileName)
	case err != nil:
		return nil, nil, refusedFormAs(fileName, lookup("resources-file"), whole, path, "the path of the resources file, such as /etc/byward/resources.json", "it cannot be read: "+logging.FileError(err).Error())
	case len(data) > maxResourcesFileBytes:
		return nil, nil, errorf("%s: want a file of at most %d bytes; got %d bytes", fileName, maxResourcesFileBytes, len(data))
	}
	std, err := registration.StandardizeJSON(data) // comments and trailing commas (ADR-0036 §9)
	if err != nil {
		return nil, nil, errorf("%s: want JSON, with comments and trailing commas allowed; got a file that %s", fileName, err)
	}
	order, top, reason := jsonObject(std)
	if reason != "" {
		return nil, nil, errorf("%s: want a JSON object with the key resources; got a file where %s", fileName, reason)
	}
	var errs []error
	for _, k := range order {
		if !resourceFileKeys[k] {
			errs = append(errs, unknownKey(fileName, k, resourceFileKeys, nil))
		}
	}
	if len(errs) > 0 {
		return nil, nil, joinErrors(errs)
	}
	if raw, ok := top["$schema"]; ok { // an editor's pointer to the schema (ADR-0036 §9); not read
		var s string
		if json.Unmarshal(raw, &s) != nil || s == "" { // null and "" are refused, as for every key
			got := jsonKind(raw)
			if got == "a string" {
				got = "an empty string"
			}
			return nil, nil, errorf("%s: $schema: want a string, the schema's URL; got %s", fileName, got)
		}
	}
	var entries []json.RawMessage
	raw, ok := top["resources"]
	switch {
	case !ok:
		return nil, nil, errorf("%s: want a JSON object with the key resources; got one without it", fileName)
	case json.Unmarshal(raw, &entries) != nil || entries == nil:
		return nil, nil, errorf("%s: resources: want an array of resources; got %s", fileName, jsonKind(raw))
	case len(entries) == 0:
		return nil, nil, errorf("%s: resources: want at least one resource; got an empty array", fileName)
	case len(entries) > maxResources:
		return nil, nil, errorf("%s: resources: want at most %d resources; got %d", fileName, maxResources, len(entries))
	}
	return entries, top["callers"], nil
}

// resource reads entry i of n, raw, of the resources file at path into a Resource: its name and path,
// then its settings, as a copy of the proxy's Config and Values with every per-resource setting set
// from the entry or left at its default, never the proxy's value (ADR-0035 §2: nothing is inherited).
// A nil Resource has errors for its name, path or keys; one with errors has a valid name and path.
func (c *Config) resource(v *Values, fileName, path string, i, n int, raw json.RawMessage, readFile readFileFunc) (*Resource, []error) {
	label := fmt.Sprintf("%s: resource %d of %d", fileName, i+1, n)
	order, entry, reason := jsonObject(raw)
	if reason != "" {
		return nil, []error{errorf("%s: want a JSON object; got %s", label, reason)}
	}
	var errs []error
	name, err := resourceName(label, entry)
	if err != nil {
		errs = append(errs, err)
	} else {
		label = resourceLabel(fileName, name)
	}
	mount, err := resourcePath(label, entry)
	if err != nil {
		errs = append(errs, err)
	}
	if _, ok := entry["upstreams"]; ok {
		return c.gatewayResource(v, path, label, name, mount, order, entry, readFile, errs)
	}
	settings, envSettings := resourceSettings(), resourceEnvSettings()
	known := map[string]bool{}
	for k := range settings {
		known[k] = true
	}
	for k := range envSettings {
		known[k] = true
	}
	for k := range resourceOwnKeys {
		known[k] = true
	}
	for _, k := range order {
		switch {
		case known[k]:
		case permissionKeys[k]:
			errs = append(errs, errorf("%s: %s: tool permissions are for a resource in gateway mode, per upstream (ADR-0036 §4); give the resource upstreams, or remove it", label, k))
		case k == appCallersKey:
			errs = append(errs, errorf("%s: %s: app-only callers are served by a resource in gateway mode (ADR-0036 §7); run it as a gateway resource with one upstream, or remove it", label, k))
		case gatewayOwnKeys[k]:
			errs = append(errs, errorf("%s: %s is a key of a resource in gateway mode (ADR-0036 §1); give the resource upstreams, or remove it", label, k))
		case slices.ContainsFunc(registry, func(s Setting) bool { return s.Name == k && s.Group == GroupGate }):
			errs = append(errs, errorf("%s: %s is the proxy's own setting, not a resource's: a resource narrows the gate only with its rule lists (ADR-0035 §6), and one that gives none adds no rules; set %s instead", label, k, v.NameAsGiven(k)))
		default:
			errs = append(errs, unknownKey(label, k, known, settings))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	rv := &Values{order: v.order, byKey: map[string]Value{}, resource: name, environ: v.environ}
	for key, val := range v.byKey {
		if val.Setting.resourceKey() { // a gate rule list too: the resource's are its own, never the proxy's
			val = Value{Setting: val.Setting, Given: NewOpaque(val.Setting.Default), Source: SourceDefault, From: label + ": " + val.Setting.ResourceKey()}
		}
		rv.byKey[key] = val
	}
	errs = readKeys(rv, label, path, order, entry, settings, readFile)
	if len(errs) > 0 {
		return &Resource{Name: name, Path: mount}, errs
	}
	// A resource's checks read the proxy's IdP and other settings of its own from c, as the flat
	// checks do, and fill only r; two of them also read proxy-level settings into c, alike for every
	// resource: the stdio caps (upstream) and the exchange client (tokenExchange).
	// Every secret a resource's keys give is its upstream's (checkClassified), so the upstream lists the files.
	r := &Resource{Name: name, Path: mount, values: rv, settings: rv.resourceKeys(func(level) bool { return true }),
		Upstream: Upstream{Resource: name, values: rv, secretFiles: rv.SecretFiles()}}
	return r, c.resourceSettings(r, rv)
}

// readKeys reads the keys of entry, in order, that settings name into v, each at label: a setting's
// JSON form, and a secret from the file it names, relative to the resources file at path, read once
// the mode is known, so a refused one is never opened (#631). Other keys are left to the caller.
func readKeys(rv *Values, label, path string, order []string, entry map[string]json.RawMessage, settings map[string]Setting, readFile readFileFunc) []error {
	envSettings := resourceEnvSettings() // the caller has refused one at another level
	var errs []error
	var secrets, envKeys []string
	for _, k := range order {
		if s, ok := envSettings[k]; ok {
			if _, both := entry[s.ResourceKey()]; both { // exactly one source (ADR-0036 §2)
				errs = append(errs, bothSet(label+": "+s.ResourceKey(), label+": "+k))
				continue
			}
			envKeys = append(envKeys, k) // read once the mode is known, as a secret's file is
			continue
		}
		s, ok := settings[k]
		if !ok { // a key of the object itself, such as name or path
			continue
		}
		from := label + ": " + k
		if s.Secret() {
			secrets = append(secrets, k) // read once the mode is known, so a refused one is never opened (#631)
			continue
		}
		text, err := jsonForm(s, from, entry[k])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rv.byKey[s.Name] = Value{Setting: s, Given: NewOpaque(text), Source: SourceResource, From: from}
	}
	for _, k := range secrets {
		s, from := settings[k], label+": "+k
		var file string
		if json.Unmarshal(entry[k], &file) != nil || file == "" {
			errs = append(errs, refusedFormAs(from, s, whole, string(entry[k]), "the path of a file holding the secret, relative to the resources file's directory or absolute", "it is "+jsonKind(entry[k])))
			continue
		}
		if !filepath.IsAbs(file) { // as registration.resolve does for the static clients file
			file = filepath.Join(filepath.Dir(path), file)
		}
		val := Value{Setting: s, Given: NewOpaque(""), Source: SourceFile, Path: file, From: from}
		rv.byKey[s.Name] = val
		if rv.refusedOffMode(s.Name) {
			continue
		}
		secret, err := readSecret(readFile, s, file, from)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		val.Given = NewOpaque(secret)
		rv.byKey[s.Name] = val
	}
	for _, k := range envKeys {
		if err := rv.secretFromEnv(envSettings[k], label+": "+k, entry[k]); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// resourceSettings reads a resource's settings from its Values, by the same parsers and checks as
// the proxy's own (validate): only the resource's keys are checked for a secret's kind, and, without
// authentication, refused when they configure it.
func (c *Config) resourceSettings(r *Resource, v *Values) []error {
	errs := parseSecretKinds(v)
	if len(errs) > 0 {
		return errs
	}
	errs = append(c.resourceOwnSettings(r, v), c.upstreamSettings(&r.Upstream, v)...)
	errs = append(errs, c.resourceProcessCap(r, v)...)
	return append(errs, c.refusedWithoutAuth(v, nil)...)
}

// resourceOwnSettings reads the settings of r itself from v: its metadata, scope, consent wording and
// gate (levelResource).
func (c *Config) resourceOwnSettings(r *Resource, v *Values) []error {
	var errs []error
	var err error
	if r.ResourceName, err = parseName(v.value("resource-name"), "a name"); err != nil {
		errs = append(errs, err)
	}
	if r.Scope, err = parseScope(v.value("scope")); err != nil {
		errs = append(errs, err)
	}
	if r.ResourceDocumentation, err = parseResourceDocumentation(v.value("resource-documentation")); err != nil {
		errs = append(errs, err)
	}
	if !c.NoAuth {
		if r.ScopeDescription, err = parseScopeDescription(v.value("scope-description")); err != nil {
			errs = append(errs, err)
		}
		errs = append(errs, c.gateLists(v, &r.Gate)...)
	}
	return errs
}

// upstreamSettings reads the settings of upstream u from v: its mode, credential, identity
// assertion and downstream tokens (levelUpstream).
func (c *Config) upstreamSettings(u *Upstream, v *Values) []error {
	errs := c.upstream(u, v, false)
	if !c.NoAuth {
		errs = append(errs, c.assertion(u, v)...)
	}
	errs = append(errs, c.upstreamCredential(u, v)...)
	if !c.NoAuth {
		errs = append(errs, c.onBehalfOf(u, v)...)
	}
	return append(errs, c.headerClashes(u, v)...)
}

// refusedWithoutAuth refuses, without authentication, each key of v that configures it, of those
// only keeps (every key when only is nil): a second copy of checkNoAuth's loop, for a resource's or
// an upstream's own keys.
func (c *Config) refusedWithoutAuth(v *Values, only func(Setting) bool) []error {
	if !c.NoAuth {
		return nil
	}
	var errs []error
	for _, val := range v.Effective() {
		s := val.Setting
		if s.resourceKey() && (only == nil || only(s)) && s.Auth == ForAuth && val.Source != SourceDefault && !v.refusedOffMode(s.Name) {
			errs = append(errs, errorf("%s cannot be combined with %s: remove one of them", v.NameAsGiven("insecure-no-auth"), val.nameAsGiven()))
		}
	}
	return errs
}

// resourceName reads a resource's name: [a-z0-9-], 1 to maxResourceName characters (ADR-0035 §3).
// It names the resource in every refusal, the audit, logs and metrics, so it is shown once valid.
func resourceName(label string, entry map[string]json.RawMessage) (string, error) {
	const want = "a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph"
	raw, ok := entry["name"]
	if !ok {
		return "", errorf("%s: name: want %s; got none", label, want)
	}
	var name string
	if json.Unmarshal(raw, &name) != nil {
		return "", errorf("%s: name: want %s; got %s", label, want, jsonKind(raw))
	}
	reason := ""
	switch {
	case name == "":
	case len(name) > maxResourceName:
		reason = fmt.Sprintf("it is %d characters long", len(name))
	case strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "":
		reason = "it has a character other than a to z, 0 to 9 and -"
	case logging.ShownSecretKind(name) != "":
		reason = "it looks like " + logging.ShownSecretKind(name)
	}
	if name == "" || reason != "" {
		return "", refusedFormAs(label+": name", Setting{shape: asGivenShape}, whole, name, want, reason)
	}
	return name, nil
}

// resourcePath reads a resource's path (ADR-0035 §3): absolute, without a trailing slash, of
// segments of letters, digits, - . _ and ~ (no . or .. segment), and neither equal to nor under a
// path byward serves itself (ReservedPaths). It is one exact ServeMux pattern, so /mcp and /mcp/a
// may both be resources.
func resourcePath(label string, entry map[string]json.RawMessage) (string, error) {
	const want = "an absolute path without a trailing slash, such as /graph/mcp"
	raw, ok := entry["path"]
	if !ok {
		return "", errorf("%s: path: want %s; got none", label, want)
	}
	var p string
	if json.Unmarshal(raw, &p) != nil {
		return "", errorf("%s: path: want %s; got %s", label, want, jsonKind(raw))
	}
	if reason := resourcePathReason(p); p == "" || reason != "" {
		return "", refusedFormAs(label+": path", Setting{shape: asGivenShape}, whole, p, want, reason)
	}
	for _, r := range ReservedPaths {
		if p == r || strings.HasPrefix(p, r+"/") {
			return "", errorf("%s: path: want %s; got %s: byward serves %s itself; choose another path", label, want, p, r)
		}
	}
	return p, nil
}

// resourcePathReason says why p is not a resource's path by its form, or "".
func resourcePathReason(p string) string {
	switch {
	case p == "":
		return ""
	case len(p) > maxResourcePath:
		return fmt.Sprintf("it is %d characters long, more than %d", len(p), maxResourcePath)
	case !strings.HasPrefix(p, "/"):
		return "it does not start with /"
	case p == "/":
		return "it is /, the whole origin"
	case strings.HasSuffix(p, "/"):
		return "it ends in /"
	case logging.ShownSecretKind(p) != "":
		return "it looks like " + logging.ShownSecretKind(p)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch {
		case seg == "":
			return "it has an empty segment (//)"
		case seg == "." || seg == "..":
			return "it has a . or .. segment"
		case strings.Trim(seg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") != "":
			return "it has a character other than letters, digits, - . _ and ~"
		}
	}
	return ""
}

// jsonForm turns raw, the JSON value of a resource's key for the setting s, into the setting's text
// form, the one its flag or variable takes: a string as is; a JSON boolean for a Bool setting; the
// command's JSON array as is; for a list, an array of strings joined with its separator
// (jsonListSeparator), refusing an entry that holds the separator or white space at either end
// (ADR-0031 §3). "" and null are refused: the file has no use for "set to nothing" (#428). A refusal
// shows the value by its length only.
func jsonForm(s Setting, from string, raw json.RawMessage) (string, error) {
	sep, isList := jsonListSeparator(s)
	want := "a string"
	switch {
	case s.Bool:
		want = "true or false"
	case s.Name == commandSetting:
		want = `a JSON array of strings whose first element is the program, such as ["/usr/local/bin/server","--flag"]`
	case isList:
		want = fmt.Sprintf("an array of strings, none empty or holding %q or white space at either end", sep)
	}
	refused := func(reason string) error { return refusedFormAs(from, s, whole, string(raw), want, reason) }
	var str string
	var b bool
	var arr []string
	switch {
	case bytes.Equal(bytes.TrimSpace(raw), []byte("null")):
		return "", refused("it is null")
	case json.Unmarshal(raw, &str) == nil:
		switch {
		case s.Bool || isList || s.Name == commandSetting:
			return "", refused("it is a string")
		case str == "":
			return "", refused("it is an empty string")
		}
		return str, nil
	case json.Unmarshal(raw, &b) == nil:
		if !s.Bool {
			return "", refused("it is a boolean")
		}
		return fmt.Sprint(b), nil
	case json.Unmarshal(raw, &arr) == nil:
		switch {
		case s.Name == commandSetting:
			return string(raw), nil
		case !isList:
			return "", refused("it is an array")
		case len(arr) == 0:
			return "", refused("it is an empty array")
		}
		for j, e := range arr {
			if e == "" || strings.Contains(e, sep) || strings.TrimSpace(e) != e {
				return "", refusedFormAs(from, s, entry{i: j, of: len(arr)}, e, want, "it is empty, holds the separator or has white space at an end")
			}
		}
		return strings.Join(arr, sep), nil
	}
	return "", refused("it is " + jsonKind(raw))
}

// jsonListSeparator is the separator a list setting's entries are joined with, from a JSON array: a
// comma for a list shape, a space for the scope list obo-scopes; ok is false for a setting that is no
// list.
func jsonListSeparator(s Setting) (sep string, ok bool) {
	switch {
	case s.IsList():
		return ",", true
	case s.Name == "obo-scopes":
		return " ", true
	}
	return "", false
}

// jsonKind names the kind of a JSON value, for a refusal that shows nothing of it.
func jsonKind(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return "a value that is not JSON"
	}
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "a boolean"
	case float64:
		return "a number"
	case string:
		return "a string"
	case []any:
		return "an array"
	}
	return "an object"
}

// jsonObject reads raw as one JSON object, its keys in order. reason, when not "", says why it is
// not one, completing "got …": it is not valid JSON, not an object, holds a key twice (which
// encoding/json would read as the last, in silence) or has data after it. Nothing of raw is quoted.
func jsonObject(raw []byte) (order []string, values map[string]json.RawMessage, reason string) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, "a value that is not a JSON object"
	}
	values = map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, nil, "JSON that does not parse"
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil, "JSON that does not parse"
		}
		if _, dup := values[k]; dup {
			return nil, nil, "an object that holds a key twice"
		}
		values[k] = v
		order = append(order, k)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, nil, "JSON that does not parse"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, "data after the JSON object"
	}
	return order, values, ""
}

// secretFromEnv reads the FromEnv secret s of a resource from the environment variable its EnvKey
// names, given at from as raw (ADR-0036 §2). The variable's name is checked for its form and never
// shown in a refusal, as a secret pasted in its place would be: only a variable that is set is named,
// by SecretsFromEnvironment. A secret refused for the upstream mode that is off is not read (#631).
func (v *Values) secretFromEnv(s Setting, from string, raw json.RawMessage) error {
	const want = "the name of an environment variable holding the secret, such as GRAPH_TOKEN"
	var name string
	switch err := json.Unmarshal(raw, &name); {
	case err == nil && name == "" && string(raw) != "null":
		return errorf("%s: want %s; got nothing", from, want)
	case err != nil || name == "":
		return errorf("%s: want %s; got %s", from, want, jsonKind(raw))
	}
	switch {
	case !validVariableName(name):
		return errorf("%s: want %s; got a name that is not one (not shown): a variable name is letters, digits and _, not starting with a digit", from, want)
	case strings.HasPrefix(name, envPrefix):
		return errorf("%s: want %s; got a %s variable (not shown), which is one of byward's own settings: give the secret its own variable", from, want, envPrefix)
	}
	val := Value{Setting: s, Given: NewOpaque(""), Source: SourceEnv, From: from, Variable: name}
	v.byKey[s.Name] = val
	if v.refusedOffMode(s.Name) {
		return nil
	}
	secret, ok := v.environ[name]
	if !ok {
		return errorf("%s: the variable it names is not set (its name is not shown)", from)
	}
	val.Given = NewOpaque(secretText(secret)) // emptySecret refuses a blank one
	v.byKey[s.Name] = val
	return nil
}

// validVariableName reports whether name has the form shells accept for a variable's name: ASCII
// letters, digits and _, not starting with a digit.
func validVariableName(name string) bool {
	for i, c := range name {
		letter := c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return name != ""
}

// unknownKey refuses key, which the object at label does not take, without showing it, since a value
// may be pasted where a key belongs, as flagHint does for a flag: the secret's file key when key is a
// per-resource secret's own name, else the nearest key when it is near enough to trust.
func unknownKey(label, key string, known map[string]bool, settings map[string]Setting) error {
	hint := ""
	for _, s := range settings {
		switch {
		case !s.Secret() || s.Name != key:
		case s.FromEnv:
			hint = " (secrets come from a file or a variable: did you mean " + s.ResourceKey() + " or " + s.EnvKey() + "?)"
		default:
			hint = " (secrets come from a file: did you mean " + s.ResourceKey() + "?)"
		}
	}
	if hint == "" {
		if s := suggest(key, known); s != "" && distance(key, s) <= len(key)/3 {
			hint = " (did you mean " + s + "?)"
		}
	}
	return errorf("%s: want keys it takes; got an unknown key %s%s", label, notShown(key), hint)
}

// parseScopeDescription reads scope-description: wording for the consent page, at most 200 characters.
func parseScopeDescription(val Value) (string, error) { return parseWording(val, 200) }

// SecretFiles lists the files secrets were read from: the proxy's own, then each upstream's
// (Values.SecretFiles). The server checks their permissions, and keeps a stdio upstream process
// out of them.
func (c *Config) SecretFiles() []SecretFile {
	var files []SecretFile
	if v := c.Values; v != nil { // nil only in a Config built by hand
		for _, n := range v.order {
			if val := v.byKey[n]; val.Source == SourceFile && (v.resource == "" || !val.Setting.PerResource) {
				files = append(files, SecretFile{From: val.From, Path: val.Path})
			}
		}
	}
	for _, u := range c.Upstreams() {
		files = append(files, u.secretFiles...)
	}
	return files
}

// inTerms is text, fixed advice that names per-resource settings by their variables, in the terms of
// these Values: for a resource's, each per-resource setting's variable becomes its key in the file,
// longest first, so BYWARD_UPSTREAM_ENV_FILE is not read as BYWARD_UPSTREAM_ENV.
func (v *Values) inTerms(text string) string {
	if v == nil || v.resource == "" {
		return text
	}
	var pairs []string
	for _, s := range registry {
		if s.PerResource {
			pairs = append(pairs, s.EnvToSet(), s.ResourceKey())
			if s.Secret() {
				pairs = append(pairs, s.Env(), s.ResourceKey())
			}
		}
	}
	// strings.NewReplacer compares the old strings in argument order at each position: longest first.
	for i := 0; i < len(pairs); i += 2 {
		for j := i + 2; j < len(pairs); j += 2 {
			if len(pairs[j]) > len(pairs[i]) {
				pairs[i], pairs[i+1], pairs[j], pairs[j+1] = pairs[j], pairs[j+1], pairs[i], pairs[i+1]
			}
		}
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// ShownSetting is one line of --print-config and of the startup log: a setting as the operator gave
// it, its value as its shape shows it (Value.Display), and where it came from.
type ShownSetting struct{ Name, Value, Source string }

// Shown is every setting's line: the proxy's own in registry order, then, with a resources file, each
// resource's path and keys, named by the file, the resource and the key (ADR-0035 §2). Without a file
// it is the flat settings' lines as before; with one, the flat per-resource settings, refused there,
// are left out.
func (c *Config) Shown() []ShownSetting {
	var out []ShownSetting
	for _, v := range c.Values.Effective() {
		if c.ResourcesFile == "" || !v.Setting.PerResource {
			out = append(out, ShownSetting{v.Setting.Env(), v.Display(), string(v.Source)})
		}
	}
	if c.ResourcesFile == "" {
		return out
	}
	file := c.Values.NameAsGiven("resources-file")
	for _, r := range c.Resources {
		out = append(out, ShownSetting{resourceLabel(file, r.Name) + ": path", r.Path, string(SourceResource)})
		for _, v := range r.settings {
			out = append(out, ShownSetting{v.nameAsGiven(), v.Display(), string(v.Source)})
		}
	}
	return out
}

// resourceLabel names resource name of the resources file named file, as every refusal and listing
// does: "BYWARD_RESOURCES_FILE: resource graph".
func resourceLabel(file, name string) string { return file + ": resource " + name }

// ResourceLabel names r as the resources file's refusals do, for the server's own.
func (c *Config) ResourceLabel(r *Resource) string {
	return resourceLabel(c.Values.NameAsGiven("resources-file"), r.Name)
}
