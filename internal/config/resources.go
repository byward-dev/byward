package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/logging"
)

// Resource is one protected resource (ADR-0035): its name, the path it is mounted at, and the fields
// its per-resource settings (Setting.PerResource) fill, as Config's fields of the same names are
// filled from the flat settings. Every other setting is the proxy's, on Config. Name is "" for the
// one resource of the flat settings, which has no name of its own (no audit field, no metric label);
// a resource of the resources file always has one.
type Resource struct {
	Name, Path string

	UpstreamURL                                  *url.URL // nil for a stdio upstream
	UpstreamHeaderTimeout                        time.Duration
	UpstreamCredential, UpstreamCredentialHeader string
	UpstreamStripHeaders                         []string
	UpstreamCommand                              []string
	UpstreamEnv                                  map[string]string
	StdioStreamIdleTimeout, StdioRequestTimeout  time.Duration
	StdioIsolation                               string
	StdioIsolationPaths                          []IsolationPath

	Scope, ScopeDescription, ResourceName, ResourceDocumentation string

	AssertionHeader                           string
	AssertionClaims                           []string
	AssertionUnverifiedEmail, IdentityHeaders bool

	OBOScopes                              []string
	OBOAudience, OBOHeader, OBOHeaderValue string

	// Settings are the resource's keys as the resources file gives them, or their defaults, in
	// registry order, for --print-config and the startup log; SecretFiles the files its secrets were
	// read from. Both are empty for the flat settings' resource: Config.Values has those.
	Settings    []Value
	SecretFiles []SecretFile

	values *Values // the resource's keys over the proxy's own settings; nil for the flat settings' resource
}

// resourceOf is the Resource called name at path, its fields copied from c, whose per-resource fields
// were filled from v: the flat settings, or one resource's keys over the proxy's own settings.
func resourceOf(name, path string, c *Config, v *Values) Resource {
	r := Resource{Name: name, Path: path,
		UpstreamURL: c.UpstreamURL, UpstreamHeaderTimeout: c.UpstreamHeaderTimeout,
		UpstreamCredential: c.UpstreamCredential, UpstreamCredentialHeader: c.UpstreamCredentialHeader,
		UpstreamStripHeaders: c.UpstreamStripHeaders, UpstreamCommand: c.UpstreamCommand, UpstreamEnv: c.UpstreamEnv,
		StdioStreamIdleTimeout: c.StdioStreamIdleTimeout, StdioRequestTimeout: c.StdioRequestTimeout,
		StdioIsolation: c.StdioIsolation, StdioIsolationPaths: c.StdioIsolationPaths,
		Scope: c.Scope, ScopeDescription: c.ScopeDescription, ResourceName: c.ResourceName, ResourceDocumentation: c.ResourceDocumentation,
		AssertionHeader: c.AssertionHeader, AssertionClaims: c.AssertionClaims,
		AssertionUnverifiedEmail: c.AssertionUnverifiedEmail, IdentityHeaders: c.IdentityHeaders,
		OBOScopes: c.OBOScopes, OBOAudience: c.OBOAudience, OBOHeader: c.OBOHeader, OBOHeaderValue: c.OBOHeaderValue}
	if v.resource != "" {
		for _, val := range v.Effective() {
			if val.Setting.PerResource {
				r.Settings = append(r.Settings, val)
			}
		}
		r.SecretFiles = v.SecretFiles()
		r.values = v
	}
	return r
}

// Named is how a warning names the setting called name: its variable, as for the flat settings,
// or, in a resource's Views, the resources file's name, the resource and the key (ADR-0035 §2).
func (v *Values) Named(name string) string {
	if val := v.valueOf(name); v != nil && v.resource != "" && val.From != "" {
		return val.From
	}
	return lookup(name).Env()
}

// Views are c as each resource's upstream sees it, for check --offline: c itself for the flat
// settings (or a Config built by hand, which has no Resources), else per resource of the file c with
// that resource's fields, its settings named as its keys. Temporary, with Config's own per-resource
// fields: #860 removes both, and the server takes a Resource.
func (c *Config) Views() []*Config {
	if c.DefaultResource != nil || len(c.Resources) == 0 {
		return []*Config{c}
	}
	views := make([]*Config, 0, len(c.Resources))
	for _, r := range c.Resources {
		views = append(views, c.view(r))
	}
	return views
}

// view is c with r's per-resource fields and r's settings (Views).
func (c *Config) view(r Resource) *Config {
	v := *c
	v.UpstreamURL, v.UpstreamHeaderTimeout = r.UpstreamURL, r.UpstreamHeaderTimeout
	v.UpstreamCredential, v.UpstreamCredentialHeader = r.UpstreamCredential, r.UpstreamCredentialHeader
	v.UpstreamStripHeaders, v.UpstreamCommand, v.UpstreamEnv = r.UpstreamStripHeaders, r.UpstreamCommand, r.UpstreamEnv
	v.StdioStreamIdleTimeout, v.StdioRequestTimeout = r.StdioStreamIdleTimeout, r.StdioRequestTimeout
	v.StdioIsolation, v.StdioIsolationPaths = r.StdioIsolation, r.StdioIsolationPaths
	v.Scope, v.ScopeDescription, v.ResourceName, v.ResourceDocumentation = r.Scope, r.ScopeDescription, r.ResourceName, r.ResourceDocumentation
	v.AssertionHeader, v.AssertionClaims = r.AssertionHeader, r.AssertionClaims
	v.AssertionUnverifiedEmail, v.IdentityHeaders = r.AssertionUnverifiedEmail, r.IdentityHeaders
	v.OBOScopes, v.OBOAudience, v.OBOHeader, v.OBOHeaderValue = r.OBOScopes, r.OBOAudience, r.OBOHeader, r.OBOHeaderValue
	if r.values != nil {
		v.Values = r.values
	}
	return &v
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
// callback, /assets the stylesheet, /.well-known the metadata and the JWKS.
var ReservedPaths = []string{"/.well-known", "/authorize", "/consent", "/assets", "/callback", "/token", "/revoke", "/register", "/metrics", "/livez", "/readyz"}

// resourceFileKeys are the keys of the resources file's top level.
var resourceFileKeys = map[string]bool{"resources": true}

// resourceOwnKeys are a resource's keys that are not settings: its name and its path (ADR-0035 §3).
var resourceOwnKeys = map[string]bool{"name": true, "path": true}

// ResourceKey is the key a per-resource setting takes in a resource of the resources file: its name,
// or a secret's file flag, since a secret is given only by its file (ADR-0035 §2).
func (s Setting) ResourceKey() string {
	if s.Secret() {
		return s.FileFlag()
	}
	return s.Name
}

// resourceSettings are the per-resource settings, by their key in a resource.
func resourceSettings() map[string]Setting {
	keys := map[string]Setting{}
	for _, s := range registry {
		if s.PerResource {
			keys[s.ResourceKey()] = s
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
			errs = append(errs, errorf("%s is set, but with %s each resource sets it for itself: give it as the key %s of a resource in the file, and remove it here",
				val.nameAsGiven(), fileName, val.Setting.ResourceKey()))
		}
	}
	if v.command != nil {
		errs = append(errs, errorf("the command after -- is set, but with %s each resource sets its own upstream: give it as the key %s of a resource in the file",
			fileName, lookup(commandSetting).ResourceKey()))
	}
	if v.isSet("app-tokens") && parseText(v.value("app-tokens")) != "off" {
		errs = append(errs, errorf("%s is set, but app-only callers are not served beside %s yet (ADR-0035 §8): leave %s off",
			v.NameAsGiven("app-tokens"), fileName, v.NameAsGiven("app-tokens")))
	}
	path := parseText(v.value("resources-file"))
	if err := absolute(v, "resources-file", path); err != nil {
		return append(errs, err)
	}
	c.ResourcesFile = path
	entries, err := readResourcesFile(fileName, path, readFile)
	if err != nil {
		return append(errs, err)
	}
	seenName, seenPath := map[string]bool{}, map[string]bool{}
	anyHTTP, anyStdio, anyAudience := false, false, false
	for i, raw := range entries {
		r, rErrs := c.resource(v, fileName, path, i, len(entries), raw, readFile)
		errs = append(errs, rErrs...)
		if r == nil {
			continue
		}
		label := fileName + ": resource " + r.Name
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
		anyHTTP = anyHTTP || r.UpstreamURL != nil
		anyStdio = anyStdio || r.UpstreamCommand != nil
		anyAudience = anyAudience || r.OBOAudience != ""
		c.Resources = append(c.Resources, *r)
	}
	if len(errs) > 0 {
		return errs
	}
	if anyStdio && c.NoAuth {
		c.Relaxations = append(c.Relaxations, "stdio upstream without authentication: anyone who can reach the proxy starts upstream processes, bounded only by "+
			v.NameAsGiven("stdio-max-processes")+", and every process runs as the same anonymous user")
	}
	return append(errs, c.modeAcrossResources(v, fileName, anyHTTP, anyStdio, anyAudience)...)
}

// modeAcrossResources refuses each of the proxy's own settings that no resource can use: one for a
// stdio upstream when no resource is stdio, one for an HTTP upstream only when no resource is HTTP,
// and the token exchange's client when no resource exchanges a token. A resource checks only its own
// keys for its mode (Values.refusedOffMode).
func (c *Config) modeAcrossResources(v *Values, fileName string, anyHTTP, anyStdio, anyAudience bool) []error {
	var errs []error
	for _, val := range v.Effective() {
		s := val.Setting
		switch {
		case s.PerResource || val.Source == SourceDefault:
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
// object whose one key, resources, holds an array of at least one and at most maxResources objects.
// Nothing of the file is quoted in a refusal, and the file is named by its setting, never its path.
func readResourcesFile(fileName, path string, readFile readFileFunc) ([]json.RawMessage, error) {
	if readFile == nil {
		return nil, errorf("%s: files are not available", fileName)
	}
	data, err := readFile(path)
	switch {
	// As readSecret refuses a secret's file, the second copy: an existing path is a path, refused
	// with why; any other is refused in the one format, never shown.
	case errors.Is(err, fs.ErrPermission):
		return nil, errorf("%s: the file cannot be read by this process: permission denied; run byward as the file's owner (docker run --user), or chown it to the proxy's user, uid 65532 in the image (see docs/how-to/run-byward.md)", fileName)
	case errors.Is(err, syscall.EISDIR):
		return nil, errorf("%s: the path names a directory, not a file; with docker run -v, a missing host file is created as a directory (see docs/how-to/run-byward.md)", fileName)
	case err != nil:
		return nil, refusedFormAs(fileName, lookup("resources-file"), whole, path, "the path of the resources file, such as /etc/byward/resources.json", "it cannot be read: "+logging.FileError(err).Error())
	case len(data) > maxResourcesFileBytes:
		return nil, errorf("%s: want a file of at most %d bytes; got %d bytes", fileName, maxResourcesFileBytes, len(data))
	}
	order, top, reason := jsonObject(data)
	if reason != "" {
		return nil, errorf("%s: want a JSON object with the key resources; got a file where %s", fileName, reason)
	}
	var errs []error
	for _, k := range order {
		if !resourceFileKeys[k] {
			errs = append(errs, unknownKey(fileName, k, resourceFileKeys, nil))
		}
	}
	if len(errs) > 0 {
		return nil, joinErrors(errs)
	}
	var entries []json.RawMessage
	raw, ok := top["resources"]
	switch {
	case !ok:
		return nil, errorf("%s: want a JSON object with the key resources; got one without it", fileName)
	case json.Unmarshal(raw, &entries) != nil || entries == nil:
		return nil, errorf("%s: resources: want an array of resources; got %s", fileName, jsonKind(raw))
	case len(entries) == 0:
		return nil, errorf("%s: resources: want at least one resource; got an empty array", fileName)
	case len(entries) > maxResources:
		return nil, errorf("%s: resources: want at most %d resources; got %d", fileName, maxResources, len(entries))
	}
	return entries, nil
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
		label = fileName + ": resource " + name
	}
	mount, err := resourcePath(label, entry)
	if err != nil {
		errs = append(errs, err)
	}
	settings := resourceSettings()
	known := map[string]bool{}
	for k := range settings {
		known[k] = true
	}
	for k := range resourceOwnKeys {
		known[k] = true
	}
	for _, k := range order {
		if !known[k] {
			errs = append(errs, unknownKey(label, k, known, settings))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	rv := &Values{order: v.order, byKey: map[string]Value{}, resource: name}
	for key, val := range v.byKey {
		if val.Setting.PerResource {
			val = Value{Setting: val.Setting, Given: NewOpaque(val.Setting.Default), Source: SourceDefault, From: label + ": " + val.Setting.ResourceKey()}
		}
		rv.byKey[key] = val
	}
	var secrets []string
	for _, k := range order {
		s, ok := settings[k]
		if !ok { // name or path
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
	if len(errs) > 0 {
		return &Resource{Name: name, Path: mount}, errs
	}
	// The resource's checks run on a copy of the proxy's Config, so they read its IdP and other
	// settings of its own as the flat checks do; only the per-resource fields are kept.
	rc := *c
	rc.Values = rv
	errs = rc.resourceSettings(rv)
	r := resourceOf(name, mount, &rc, rv)
	// Two of the proxy's own settings are read by a resource's checks, as the flat checks read them:
	// the stdio caps by a stdio upstream's (upstream), the exchange client by the token exchange's
	// (tokenExchange). Every resource reads them alike; keep them on the proxy's Config
	// (TestAOneEntryFileKeepsTheProxysOwnSettingsAsTheFlatSettingsDo).
	if rc.UpstreamCommand != nil {
		c.StdioMaxProcesses, c.StdioMaxPerUser = rc.StdioMaxProcesses, rc.StdioMaxPerUser
	}
	c.OBOClientID, c.OBOClientSecret, c.OBOClientKey, c.OBOClientKeyID, c.OBOClientKeyAlg = rc.OBOClientID, rc.OBOClientSecret, rc.OBOClientKey, rc.OBOClientKeyID, rc.OBOClientKeyAlg
	return &r, errs
}

// resourceSettings reads a resource's settings from its Values, by the same parsers and checks as
// the proxy's own (validate): only the resource's keys are checked for a secret's kind, and, without
// authentication, refused when they configure it.
func (c *Config) resourceSettings(v *Values) []error {
	errs := parseSecretKinds(v)
	if len(errs) > 0 {
		return errs
	}
	var err error
	c.ResourceName = parseText(v.value("resource-name"))
	if c.Scope, err = parseScope(v.value("scope")); err != nil {
		errs = append(errs, err)
	}
	if c.ResourceDocumentation, err = parseResourceDocumentation(v.value("resource-documentation")); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, c.upstream(v, false)...)
	if c.NoAuth {
		// A second copy of checkNoAuth's loop, for a resource's own keys.
		for _, val := range v.Effective() {
			if val.Setting.PerResource && val.Setting.Auth == ForAuth && val.Source != SourceDefault && !v.refusedOffMode(val.Setting.Name) {
				errs = append(errs, errorf("%s cannot be combined with %s: remove one of them", v.NameAsGiven("insecure-no-auth"), val.nameAsGiven()))
			}
		}
	} else {
		if c.ScopeDescription, err = parseScopeDescription(v.value("scope-description")); err != nil {
			errs = append(errs, err)
		}
		errs = append(errs, c.assertion(v)...)
	}
	errs = append(errs, c.upstreamCredential(v)...)
	if !c.NoAuth {
		errs = append(errs, c.onBehalfOf(v)...)
	}
	return append(errs, c.headerClashes()...)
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

// unknownKey refuses key, which the object at label does not take, without showing it, since a value
// may be pasted where a key belongs, as flagHint does for a flag: the secret's file key when key is a
// per-resource secret's own name, else the nearest key when it is near enough to trust.
func unknownKey(label, key string, known map[string]bool, settings map[string]Setting) error {
	hint := ""
	for _, s := range settings {
		if s.Secret() && s.Name == key {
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

// SecretFiles lists the files secrets were read from: the proxy's own, then each resource's
// (Values.SecretFiles). The server checks their permissions, and keeps a stdio upstream process
// out of them. It is the same list from c and from each of c's Views: a resource's Values hold the
// proxy's own settings too, and only its own per-resource ones.
func (c *Config) SecretFiles() []SecretFile {
	var files []SecretFile
	if v := c.Values; v != nil { // nil only in a Config built by hand
		for _, n := range v.order {
			if val := v.byKey[n]; val.Source == SourceFile && (v.resource == "" || !val.Setting.PerResource) {
				files = append(files, SecretFile{From: val.From, Path: val.Path})
			}
		}
	}
	for _, r := range c.Resources {
		files = append(files, r.SecretFiles...)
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
		out = append(out, ShownSetting{file + ": resource " + r.Name + ": path", r.Path, string(SourceResource)})
		for _, v := range r.Settings {
			out = append(out, ShownSetting{v.nameAsGiven(), v.Display(), string(v.Source)})
		}
	}
	return out
}
