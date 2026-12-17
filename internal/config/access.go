package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/permission"
)

// Access is the effective access the configuration gives (ADR-0036 §4, §24 point 6): for each
// resource, who may reach which tool, prompt and resource of each upstream, by caller set, with the
// IdP's and the gate's conditions every caller meets first. `byward check --offline` prints it, and
// `--diff` compares it.
func (c *Config) Access() []permission.Grant {
	rs := make([]permission.Resource, len(c.Resources))
	for i := range c.Resources {
		r := &c.Resources[i]
		rs[i] = permission.Resource{Name: r.Name, Rules: r.Permissions, Callers: c.callers(r), Targets: map[string]string{}, Sends: map[string]string{}}
		if !r.IsGateway() {
			rs[i].Targets[""], rs[i].Sends[""] = c.shownTarget(&r.Upstream), c.sends(&r.Upstream)
			continue
		}
		rs[i].Upstreams = make([]string, len(r.Gateway))
		for j := range r.Gateway {
			u := &r.Gateway[j]
			rs[i].Upstreams[j] = u.Name
			rs[i].Targets[u.Name], rs[i].Sends[u.Name] = c.shownTarget(u), c.sends(u)
		}
		rs[i].UsersOnly = map[string]bool{}
		for _, n := range r.UsersOnly() {
			rs[i].UsersOnly[n] = true
		}
	}
	return permission.Access(rs)
}

// shownTarget is the server u reaches as --print-config shows it (permission.Grant.Target): an HTTP
// upstream's URL through its shape, a stdio upstream's command as its program and how many arguments.
func (c *Config) shownTarget(u *Upstream) string {
	if u.URL != nil {
		return c.ShownUpstreamURL(u)
	}
	return c.ValuesOfUpstream(u).display("upstream-command")
}

// sends is what byward sends u about its callers besides the request (permission.Grant.Sends), the
// same on every grant of u, an app-only caller's too, which gets no downstream token:
// an HTTP upstream's identity assertion with the claims it opted into, and the identity headers; and a
// downstream token, by what decides what it grants: its scopes and, from an oidc IdP's token
// exchange, its audience and the client that asks for it (#1059). Lists are sorted, so a reordering
// is nothing new. Nothing with authentication off, where no caller is known.
func (c *Config) sends(u *Upstream) string {
	if c.NoAuth {
		return ""
	}
	sorted := func(vs []string, sep string) string { return strings.Join(slices.Sorted(slices.Values(vs)), sep) }
	var out []string
	if u.URL != nil { // a stdio upstream gets the user in its environment, never an assertion (ADR-0016 §6)
		a := fmt.Sprintf("assertion claims=%q", sorted(u.AssertionClaims, ","))
		if u.AssertionUnverifiedEmail && slices.Contains(u.AssertionClaims, "email") { // only beside email, as assertedClaims (internal/server) reads it
			a += " unverified-email"
		}
		out = append(out, a)
		if u.IdentityHeaders {
			out = append(out, "identity-headers")
		}
	}
	switch {
	case !u.DownstreamTokens():
	case c.IdP == "entra": // On-Behalf-Of, by the sign-in app registration (the idp condition's client)
		out = append(out, fmt.Sprintf("downstream-token scopes=%q", sorted(u.OBOScopes, " ")))
	default:
		client := c.OBOClientID
		if client == "" { // the sign-in client exchanges, as the oidc adapter does (internal/idp/oidc/exchange.go)
			client = c.OIDCClientID
		}
		out = append(out, fmt.Sprintf("downstream-token audience=%q scopes=%q client=%q", u.OBOAudience, sorted(u.OBOScopes, " "), client))
	}
	return strings.Join(out, "; ")
}

// callers are who reaches r before any rule (permission.Callers): with authentication off, anyone;
// otherwise a user who signs in at the IdP and passes the proxy's gate and r's, and, with app-only
// tokens on, an app that passes the app gate: the flat settings' one, or beside a resources file
// r's, by any caller set its gate-app-callers names, within the proxy's and r's tenants (the
// server's resourceAppValidator, a second copy).
func (c *Config) callers(r *Resource) permission.Callers {
	if c.NoAuth {
		return permission.Callers{Anyone: true}
	}
	entra := c.IdP == "entra"
	idp := c.idpConditions(entra)
	cond := func(kind, from string, values []string) []permission.Condition {
		if len(values) == 0 {
			return nil
		}
		return []permission.Condition{permission.NewCondition(kind, from, values, entra)}
	}
	user := append([]permission.Condition{}, idp...)
	for _, g := range []struct {
		from  string
		rules GateRules
	}{
		{"gate", GateRules{Tenants: c.GateTenants, Roles: c.GateRoles, Groups: c.GateGroups, EmailDomains: c.GateEmailDomains, HostedDomains: c.GateHostedDomains}},
		{"resource gate", r.Gate},
	} {
		user = append(user, cond(permission.CondTenants, g.from, g.rules.Tenants)...)
		user = append(user, cond(permission.CondRoles, g.from, g.rules.Roles)...)
		user = append(user, cond(permission.CondGroups, g.from, g.rules.Groups)...)
		user = append(user, cond(permission.CondEmailDomains, g.from, g.rules.EmailDomains)...)
		user = append(user, cond(permission.CondHostedDomains, g.from, g.rules.HostedDomains)...)
	}
	callers := permission.Callers{Users: true, User: user}
	if c.AppTokens != "entra" {
		return callers
	}
	app := func(set, from string, roles, clientIDs, tenants []string) permission.AppGate {
		conds := append(append(append(append([]permission.Condition{}, idp...),
			cond(permission.CondAppRoles, from, roles)...),
			cond(permission.CondAppClientIDs, from, clientIDs)...),
			cond(permission.CondTenants, "gate", c.GateTenants)...)
		return permission.AppGate{CallerSet: set, Conditions: append(conds, cond(permission.CondTenants, "resource gate", tenants)...)}
	}
	if c.ResourcesFile == "" { // the flat app gate (gate.NewApp)
		callers.Apps = []permission.AppGate{app("", "app gate", c.AppRoles, c.AppClientIDs, nil)}
		return callers
	}
	for _, n := range r.AppCallers {
		s := c.Callers[n]
		callers.Apps = append(callers.Apps, app(n, "caller set "+n, s.AppRoles, s.AppClientIDs, r.Gate.Tenants))
	}
	return callers
}

// idpConditions are what signing in at the IdP itself requires: the IdP, and with Entra the
// configured tenant (always one tenant's ID). A changed issuer, client, or claims roles and groups
// are read from, is a new IdP: an app role, and a client role, belong to one app registration or
// client, so --diff never reads a role of one as the role of another. So is a changed subject claim,
// which re-keys every user so that one user's sessions, grants and revoke-user may apply to another,
// and a changed audience, which changes the subject token byward exchanges for downstream tokens and
// so what the IdP's exchange policy grants, which no offline check can see (#1045). Each field is
// labelled, the two settings by their names, so --diff shows which one changed, and quoted (%q), so
// that no field's text can stand for another's: a claim name may hold spaces, and a subject claim
// of `sub oidc-audience=x` must not read as the audience x. ID-JAG redemption is another
// way in, whose token may come from another issuer (the okta preset's org server, ADR-0034 §2), so
// turning it on or off is a new IdP too. So are the sign-in scopes, sorted: at some IdPs a scope
// decides which claims arrive, which the gate and the rules read, and the token they shape is the one
// byward exchanges; per IdP this is unverified, so any change fails closed (#1059).
func (c *Config) idpConditions(entra bool) []permission.Condition {
	jag := ""
	if c.IDJAG {
		jag = " id-jag"
	}
	if entra {
		return []permission.Condition{permission.NewCondition(permission.CondIdP, "idp", []string{fmt.Sprintf("idp=%q client=%q", "entra", c.EntraClientID) + jag}, true),
			permission.NewCondition(permission.CondTenants, "idp", []string{c.EntraTenant}, true)}
	}
	id := fmt.Sprintf("idp=%q issuer=%q client=%q roles=%q groups=%q oidc-subject-claim=%q",
		c.IdP, c.OIDCIssuer, c.OIDCClientID, c.OIDCRolesClaim, c.OIDCGroupsClaim, c.OIDCSubjectClaim)
	if c.OIDCAudience != "" {
		id += fmt.Sprintf(" oidc-audience=%q", c.OIDCAudience)
	}
	if len(c.OIDCScopes) > 0 {
		id += fmt.Sprintf(" oidc-scopes=%q", strings.Join(slices.Sorted(slices.Values(c.OIDCScopes)), " "))
	}
	id += jag
	return []permission.Condition{permission.NewCondition(permission.CondIdP, "idp", []string{id}, false)}
}

// AccessPointers are --print-config's line per resource that points to `byward check --offline` for
// its effective access, so that it has one printer (ADR-0036 §24 point 6, as amended). Each is shaped
// as a setting's line, labelled as the resource's own lines are.
func (c *Config) AccessPointers() []ShownSetting {
	label := c.Values.NameAsGiven("public-url")
	out := make([]ShownSetting, len(c.Resources))
	for i := range c.Resources {
		if c.ResourcesFile != "" {
			label = c.ResourceLabel(&c.Resources[i])
		}
		out[i] = ShownSetting{label + ": access", "see byward check --offline, which prints who may reach each tool, prompt and resource", "check"}
	}
	return out
}
