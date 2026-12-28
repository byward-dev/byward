package config

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/permission"
)

// accessEntry says whether a setting or resources-file key is part of the effective access
// (permission.Grant: its IdP condition, gate lists, target, what the upstream is sent, or rules) or
// never changes it, and why. from and to are a sample change that shows it: settings, one per line,
// loaded over the setting's readContextOf (or ctx); or, with file, resources files loaded by
// loadAccess over ctx's env, or else BYWARD_GATE_ROLES=Admin,User. A credential, key or
// certificate file has no sample: the reason says why.
type accessEntry struct {
	access   bool
	reason   string
	from, to string
	file     bool
	ctx      *readContext
}

// The reason every client registration setting never changes access (#1059).
const registrationNever = "which clients may register is out of scope; every client still needs a user who passes the gate and consents"

// accessWalk classifies every setting of the groups that say who signs in, what the gate and the
// app gate admit, and what an upstream is told, every per-resource setting, and every resources-file
// key, by name in two tables (#1059): an app-only caller set's keys are named as the app gate's
// settings. TestEverySettingAndResourcesFileKeyIsClassifiedForAccess walks the registry and the
// schema against them.
func accessWalk() (settings, keys map[string]accessEntry) {
	const t1, t2 = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-0000000000a9"
	oidc := &readContext{env: slices.Clone(oidcBase), files: oidcFiles}
	google := &readContext{env: googleEnv(), files: oidcFiles}
	exchange := &readContext{env: append(slices.Clone(oidcBase), "BYWARD_OBO_SCOPES=downstream-api", "BYWARD_OBO_AUDIENCE=downstream"), files: oidcFiles}
	const obo = "BYWARD_OBO_SCOPES=api://00000000-0000-0000-0000-0000000000a3/read"
	file := func(access bool, reason, from, to string) accessEntry {
		return accessEntry{access: access, reason: reason, from: from, to: to, file: true}
	}
	rules := permissionsFile(okCallers, okRules)
	// edit is base with old, which must be in it, replaced by new.
	edit := func(base, old, new string) string {
		if !strings.Contains(base, old) {
			panic("accessWalk: no " + old + " in the sample file")
		}
		return strings.Replace(base, old, new, 1)
	}
	// apps is #975's app caller sets; its samples load over its own settings.
	apps := accessFiles["app caller sets at two gateway resources, beside a direct one"]
	appFile := func(reason, old, new string) accessEntry {
		return accessEntry{access: true, reason: reason, from: apps.file, to: edit(apps.file, old, new), file: true, ctx: &readContext{env: apps.env}}
	}
	credential := func(of string) accessEntry {
		return accessEntry{reason: "a credential byward proves itself with as " + of + "; which one it proves is its own setting's"}
	}
	settings = map[string]accessEntry{
		// Who signs in: the IdP condition.
		"idp":                            {access: true, reason: "another IdP", ctx: oidc, to: "BYWARD_IDP=oidc"},
		"entra-tenant":                   {access: true, reason: "the tenant users sign in at", to: "BYWARD_ENTRA_TENANT=" + t2},
		"entra-client-id":                {access: true, reason: "the app registration whose app roles the gate reads", to: "BYWARD_ENTRA_CLIENT_ID=" + t2},
		"entra-client-secret":            credential("the Entra app"),
		"entra-client-certificate":       credential("the Entra app"),
		"entra-federated-token-file":     credential("the Entra app"),
		"entra-client-secret-expires-at": {reason: "only when byward warns that the secret expires", to: "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT=2027-11-06"},
		"oidc-issuer":                    {access: true, reason: "another IdP", to: "BYWARD_OIDC_ISSUER=https://other.example.com/realms/acme"},
		"oidc-client-id":                 {access: true, reason: "the client whose roles the gate reads", to: "BYWARD_OIDC_CLIENT_ID=other"},
		"oidc-client-secret":             credential("the OIDC client"),
		"oidc-client-key":                credential("the OIDC client"),
		"oidc-client-key-alg":            {reason: "how the client key signs; which client it proves is oidc-client-id's", to: "BYWARD_OIDC_CLIENT_KEY_ALG=PS256"},
		"oidc-client-key-id":             {reason: "the client key's name at the IdP; which client it proves is oidc-client-id's", to: "BYWARD_OIDC_CLIENT_KEY_ID=other"},
		"oidc-scopes":                    {access: true, reason: "a scope may decide which claims arrive and shapes the token byward exchanges: fail closed, unverified per IdP", to: "BYWARD_OIDC_SCOPES=groups"},
		"oidc-audience":                  {access: true, reason: "the subject token byward exchanges (#1045)", to: "BYWARD_OIDC_AUDIENCE=https://api.example.com"},
		"oidc-subject-claim":             {access: true, reason: "re-keys every user (#1045)", to: "BYWARD_OIDC_SUBJECT_CLAIM=email"},
		"oidc-roles-claim":               {access: true, reason: "the claim the gate and the rules read roles from", to: "BYWARD_OIDC_ROLES_CLAIM=realm_roles"},
		"oidc-groups-claim":              {access: true, reason: "the claim the gate and the rules read groups from", to: "BYWARD_OIDC_GROUPS_CLAIM=teams"},
		"oidc-name":                      {reason: "the IdP's name on the consent page", to: "BYWARD_OIDC_NAME=Acme SSO"},
		"id-jag":                         {access: true, reason: "another way in, whose token may come from another issuer (ADR-0034 §2)", ctx: oidc, to: "BYWARD_ID_JAG=true"},
		"insecure-no-auth": {access: true, reason: "every grant goes to anyone; config refuses an IdP beside it, so no sample loads both " +
			"(TestAWidenedGrantIsAlwaysNewAndANarrowedOneNever's row \"to anyone, authentication off\", and TestCheckWithoutAuthenticationGivesEveryNameToAnyone)"},
		"dev": {reason: "relaxes how other settings may be written (a loopback http issuer, an inline secret, a plaintext store); what they say is compared by their own entries",
			to: "BYWARD_DEV=true"},

		// What the gate and the app gate admit.
		"gate-tenants":        {access: true, reason: "a gate list", from: "BYWARD_GATE_TENANTS=" + t2, to: "BYWARD_GATE_TENANTS="},
		"gate-roles":          {access: true, reason: "a gate list", from: "BYWARD_GATE_ROLES=Admin", to: "BYWARD_GATE_ROLES=Admin,User"},
		"gate-groups":         {access: true, reason: "a gate list", ctx: oidc, from: "BYWARD_GATE_GROUPS=a", to: "BYWARD_GATE_GROUPS=a,b"},
		"gate-email-domains":  {access: true, reason: "a gate list", ctx: oidc, from: "BYWARD_GATE_EMAIL_DOMAINS=a.example", to: "BYWARD_GATE_EMAIL_DOMAINS=a.example,b.example"},
		"gate-hosted-domains": {access: true, reason: "a gate list", ctx: google, from: "BYWARD_GATE_HOSTED_DOMAINS=a.example", to: "BYWARD_GATE_HOSTED_DOMAINS=a.example,b.example"},
		"gate-allow-empty":    {reason: "lets an empty gate start; the gate's lists are compared by their own entries", from: "BYWARD_GATE_ROLES=Admin", to: "BYWARD_GATE_ALLOW_EMPTY=true"},
		"app-tokens":          {access: true, reason: "admits app-only callers", ctx: &readContext{env: slices.Clone(base), files: baseFiles}, to: "BYWARD_APP_TOKENS=entra\nBYWARD_APP_ROLES=r"},
		"app-roles":           {access: true, reason: "an app gate list", to: "BYWARD_APP_ROLES=r,s"},
		"app-client-ids":      {access: true, reason: "an app gate list", from: "BYWARD_APP_CLIENT_IDS=" + t1, to: "BYWARD_APP_CLIENT_IDS=" + t1 + "," + t2},

		// Which clients may register.
		"static-clients-file": {reason: registrationNever + "; a file of clients, so no sample"},
		"dcr":                 {reason: registrationNever, to: "BYWARD_DCR=false"},
		"client-denylist":     {reason: registrationNever, to: "BYWARD_CLIENT_DENYLIST=https://evil.example/client"},
		"cimd":                {reason: registrationNever, to: "BYWARD_CIMD=false"},
		"cimd-trusted-hosts":  {reason: registrationNever, to: "BYWARD_CIMD_TRUSTED_HOSTS=apps.example.com"},
		"cimd-allowed-hosts":  {reason: registrationNever, to: "BYWARD_CIMD_ALLOWED_HOSTS=apps.example.com"},

		// What an upstream is sent about each caller: new disclosure to the upstream.
		"assertion-keys-dir":         {reason: "the keys the assertion is signed with; what it says is assertion-claims'; a directory of keys, so no sample"},
		"assertion-header":           {reason: "which header carries the assertion, not what it says", to: "BYWARD_ASSERTION_HEADER=X-Assert"},
		"assertion-claims":           {access: true, reason: "the claims the assertion tells the upstream", to: "BYWARD_ASSERTION_CLAIMS=roles,email"},
		"assertion-unverified-email": {access: true, reason: "an email the IdP does not vouch for, told the upstream", from: "BYWARD_ASSERTION_CLAIMS=roles,email", to: "BYWARD_ASSERTION_UNVERIFIED_EMAIL=true"},
		"identity-headers":           {access: true, reason: "the user told the upstream in plain headers too", to: "BYWARD_IDENTITY_HEADERS=true"},
		"obo-scopes":                 {access: true, reason: "what a downstream token grants", to: obo},
		"obo-audience":               {access: true, reason: "what a downstream token is for", from: "BYWARD_OBO_AUDIENCE=downstream", to: "BYWARD_OBO_AUDIENCE=other"},
		"obo-client-id":              {access: true, reason: "the client the exchange grants to", ctx: exchange, to: "BYWARD_OBO_CLIENT_ID=exchanger\nBYWARD_OBO_CLIENT_SECRET_FILE=/run/secrets/oidc"},
		"obo-client-secret":          credential("the exchange client"),
		"obo-client-key":             credential("the exchange client"),
		"obo-client-key-alg":         {reason: "how the exchange client's key signs; which client it proves is obo-client-id's; needs a key, so no sample"},
		"obo-client-key-id":          {reason: "the exchange client key's name at the IdP; which client it proves is obo-client-id's; needs a key, so no sample"},
		"obo-header":                 {reason: "which header carries the downstream token, not what it grants", from: obo, to: "BYWARD_OBO_HEADER=X-Down"},
		"obo-header-value":           {reason: "the downstream token's form in its header, not what it grants", from: obo, to: "BYWARD_OBO_HEADER_VALUE=bare"},

		// Where a resource's upstream is, and how it is reached.
		"upstream-url":                     {access: true, reason: "the server a name reaches (Grant.Target)", to: "BYWARD_UPSTREAM_URL=http://other:9000/mcp"},
		"upstream-command":                 {access: true, reason: "the server a name reaches (Grant.Target)", from: `BYWARD_UPSTREAM_COMMAND=["/bin/x"]`, to: `BYWARD_UPSTREAM_COMMAND=["/bin/other"]`},
		"upstream-header-timeout":          {reason: "how long byward waits", to: "BYWARD_UPSTREAM_HEADER_TIMEOUT=10s"},
		"upstream-credential":              {reason: "the operator's credential, the same for every caller, so it tells the upstream nothing about one; a secret, so no sample"},
		"upstream-credential-header":       {reason: "which header carries the operator's credential", from: "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Key", to: "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Other"},
		"upstream-strip-headers":           {reason: "more of the client's own headers removed; byward's own are removed from every request regardless", to: "BYWARD_UPSTREAM_STRIP_HEADERS=X-Extra"},
		"upstream-tls-client-cert":         {reason: "the certificate byward proves itself to the upstream with; a file, so no sample"},
		"upstream-tls-ca-file":             {reason: "the CAs byward trusts the same upstream with; a file, so no sample"},
		"upstream-env":                     {reason: "the operator's environment for the stdio upstream, the same for every caller; a secret, so no sample"},
		"stdio-max-processes-per-resource": {reason: "a cap on processes", to: "BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE=3"},
		"stdio-stream-idle-timeout":        {reason: "when a quiet process may be evicted", to: "BYWARD_STDIO_STREAM_IDLE_TIMEOUT=1m"},
		"stdio-request-timeout":            {reason: "how long byward waits", to: "BYWARD_STDIO_REQUEST_TIMEOUT=1m"},
		"stdio-isolation":                  {reason: "what the process may read on the host, not who reaches its tools", to: "BYWARD_STDIO_ISOLATION=off"},
		"stdio-isolation-paths":            {reason: "what the process may read on the host, not who reaches its tools", to: "BYWARD_STDIO_ISOLATION_PATHS=/tmp"},
		"stdio-isolation-file-metadata":    {reason: "what the process may change on the host, not who reaches its tools", to: "BYWARD_STDIO_ISOLATION_FILE_METADATA=allow"},
		"scope":                            {reason: "the scope name clients are told to ask for", to: "BYWARD_SCOPE=tools"},
		"resource-name":                    {reason: "the resource's name in its metadata", to: "BYWARD_RESOURCE_NAME=Acme tools"},
		"resource-documentation":           {reason: "a link in its metadata", to: "BYWARD_RESOURCE_DOCUMENTATION=https://docs.example.com"},
		"scope-description":                {reason: "the consent page's wording", to: "BYWARD_SCOPE_DESCRIPTION=Acme tools"},
	}
	keys = map[string]accessEntry{
		"$schema":   file(false, "an editor's, which byward does not read", rules, `{"$schema": "https://example.com/s.json", `+strings.TrimPrefix(rules, "{")),
		"name":      file(true, "the resource, or the upstream, a grant is of", rules, edit(rules, `"name": "b"`, `"name": "c"`)),
		"path":      file(false, "where the resource is served, not who reaches it", rules, edit(rules, `"path": "/mcp"`, `"path": "/tools"`)),
		"upstreams": file(true, "the upstreams a resource reaches", rules, edit(rules, `{"name": "b", "upstream-url": "http://b:9000/mcp"}`, `{"name": "b", "upstream-url": "http://b:9000/mcp"}, {"name": "c", "upstream-url": "http://c:9000/mcp"}`)),
		// merged is the only view yet: when the search view is built, the sample must turn it on.
		"tools-view":       file(false, "how tools/list names the tools, not which", rules, edit(rules, `"path": "/mcp",`, `"path": "/mcp", "tools-view": "merged",`)),
		"merged-addons":    file(false, "how a client that opts in finds the tools, never which: a group holds only listed tools", rules, edit(rules, `"path": "/mcp",`, `"path": "/mcp", "merged-addons": ["groups"],`)),
		"callers":          file(true, "the caller sets a rule allows", rules, edit(rules, `"prompts": [{"callers": ["admins"]`, `"prompts": [{"callers": ["admins", "staff"]`)),
		"roles":            file(true, "a caller set's roles", rules, edit(rules, `"admins": {"roles": ["Admin"]}`, `"admins": {"roles": ["Admin", "User"]}`)),
		"groups":           file(true, "a caller set's groups", rules, edit(rules, `0000000000AB"]`, `0000000000AB", "00000000-0000-0000-0000-0000000000CD"]`)),
		"app-roles":        appFile("an app caller set's app roles", `"bots": {"app-roles": ["Robot"]}`, `"bots": {"app-roles": ["Robot", "Droid"]}`),
		"app-client-ids":   appFile("the clients an app caller set narrows to", `, "app-client-ids": ["`+accessApp+`"]`, ``),
		"gate-app-callers": appFile("the app caller sets a gate admits", `"gate-app-callers": ["bots"],`, `"gate-app-callers": ["bots", "ci"],`),
		"toolsets":         file(true, "the names a toolset gives", rules, edit(rules, `["list", "get"]`, `["list", "get", "put"]`)),
		"tools":            file(true, "an upstream's tool rules", rules, edit(rules, `"tools": [{"callers": ["staff"]`, `"tools": [{"callers": ["staff", "spare"]`)),
		"prompts":          file(true, "an upstream's prompt rules", rules, edit(rules, `"allow": ["summary"]`, `"allow": ["*"]`)),
		"resources":        file(true, "an upstream's resource rules", rules, edit(rules, `"allow": ["file:///a"]`, `"allow": ["file:///a", "file:///b"]`)),
		"allow":            file(true, "the names a rule allows", rules, edit(rules, `"allow": ["summary"]`, `"allow": ["summary", "draft"]`)),
	}
	return settings, keys
}

// accessGroups are the groups whose every setting accessWalk classifies: who signs in, what the gate
// and the app gate admit, which clients register, what an upstream is told, and the development
// switches. outOfAccessScope are the others, with why their settings that are not per resource
// never change who reaches a tool; every per-resource setting is classified wherever its group is.
var (
	accessGroups     = []Group{GroupIdP, GroupEntra, GroupOIDC, GroupGate, GroupAppOnly, GroupClientRegistration, GroupIdentity, GroupDownstreamTokens, GroupDevelopment}
	outOfAccessScope = map[Group]string{
		GroupEndpoint:      "where byward listens and how clients reach it",
		GroupHTTPUpstream:  "all per resource",
		GroupStdioUpstream: "process caps across resources",
		GroupKeysAndStore:  "where byward keeps its keys and state",
		GroupOperations:    "logs, listeners, rate limits and how long tokens last, not who holds them",
		GroupConsent:       "the consent page's wording",
	}
)

// inAccessScope reports whether accessWalk must classify s.
func inAccessScope(s Setting) bool {
	return s.PerResource || slices.Contains(accessGroups, s.Group)
}

// Every settings group is in the walk's scope or out of it with a reason, so a new group is decided
// before its settings can change access unclassified (#1059).
func TestEverySettingsGroupIsInOrOutOfTheAccessWalk(t *testing.T) {
	for _, g := range groups {
		reason, out := outOfAccessScope[g]
		if in := slices.Contains(accessGroups, g); in == out || (out && reason == "") {
			t.Errorf("group %q: put it in accessGroups, or in outOfAccessScope with why its settings never change access", g)
		}
	}
	for _, s := range registry { // the reason outOfAccessScope gives the HTTP upstream's group
		if s.Group == GroupHTTPUpstream && !s.PerResource {
			t.Errorf("setting %s is an HTTP upstream's but not per resource, so the walk skips it: classify its group's settings again", s.Name)
		}
	}
	if len(accessGroups)+len(outOfAccessScope) != len(groups) {
		t.Errorf("%d groups in scope and %d out, of %d", len(accessGroups), len(outOfAccessScope), len(groups))
	}
}

// resourcesFileKeys are every key the resources file's schema names, at any depth, but those that
// stand for a setting (its resource key, or its -env key), which the registry walk covers.
func resourcesFileKeys(t *testing.T) []string {
	t.Helper()
	var schema any
	if err := json.Unmarshal([]byte(resourcesSchema()), &schema); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, sub := range v {
				if props, ok := sub.(map[string]any); ok && k == "properties" {
					for name := range props {
						keys[name] = true
					}
				}
				walk(sub)
			}
		case []any:
			for _, sub := range v {
				walk(sub)
			}
		}
	}
	walk(schema)
	for key := range resourceSettings() {
		delete(keys, key)
	}
	for key := range resourceEnvSettings() {
		delete(keys, key)
	}
	return slices.Sorted(maps.Keys(keys))
}

// Every setting that could say who reaches a tool, or what its upstream learns about them, and every
// resources-file key, is classified as part of the effective access or as never changing it, and
// its sample change shows it: an access entry's change is new access to --no-new-access, and a never
// entry's changes nothing at all (#1059). A new setting or key fails here, by name, until it is
// classified, and an entry that names nothing is stale.
func TestEverySettingAndResourcesFileKeyIsClassifiedForAccess(t *testing.T) {
	settings, keys := accessWalk()
	want := map[string]Setting{}
	for _, s := range registry {
		if inAccessScope(s) {
			want[s.Name] = s
		}
	}
	fileKeys := resourcesFileKeys(t)
	for _, table := range []struct {
		of      string
		entries map[string]accessEntry
		names   []string
	}{
		{"setting", settings, slices.Collect(maps.Keys(want))},
		{"resources-file key", keys, fileKeys},
	} {
		for _, name := range table.names {
			if _, ok := table.entries[name]; !ok {
				t.Errorf("%s %s: classify it in accessWalk, as access (and make Access read it) or never, with a reason", table.of, name)
			}
		}
		for name, e := range table.entries {
			if !slices.Contains(table.names, name) {
				t.Errorf("accessWalk's %s %s names no %s in scope: remove it", table.of, name, table.of)
			}
			if e.reason == "" {
				t.Errorf("accessWalk's %s %s gives no reason", table.of, name)
			}
			if e.to == "" {
				continue
			}
			t.Run(table.of+" "+name, func(t *testing.T) {
				before, after := loadSample(t, e, want[name])
				added, removed := permission.Added(before.Access(), after.Access()), permission.Removed(before.Access(), after.Access())
				switch {
				case e.access && len(added) == 0:
					t.Errorf("classified access, but its sample adds nothing to the effective access")
				case !e.access && (len(added) > 0 || len(removed) > 0):
					t.Errorf("classified never, but its sample changes the effective access: added %+v, removed %+v", added, removed)
				}
			})
		}
	}
}

// loadSample loads e's sample change: before is the setting's context with from, after with to
// over it (or the two resources files).
func loadSample(t *testing.T, e accessEntry, s Setting) (before, after *Config) {
	t.Helper()
	load := func(lines string) *Config {
		t.Helper()
		var c *Config
		var err error
		if e.file {
			env := []string{"BYWARD_GATE_ROLES=Admin,User"}
			if e.ctx != nil {
				env = e.ctx.env
			}
			c, err = loadAccess(t, lines, env)
		} else {
			ctx := readContextOf(s)
			if e.ctx != nil {
				ctx = *e.ctx
			}
			var settings []string
			if lines != "" {
				settings = strings.Split(lines, "\n")
			}
			c, _, err = Load(ctx.args, append(slices.Clone(ctx.env), settings...), ctx.files)
		}
		if err != nil {
			t.Fatalf("the sample does not load: %v", err)
		}
		return c
	}
	if e.file {
		return load(e.from), load(e.to)
	}
	return load(e.from), load(strings.TrimPrefix(e.from+"\n"+e.to, "\n"))
}
