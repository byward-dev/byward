package config

import (
	"fmt"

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
		rs[i] = permission.Resource{Name: r.Name, Rules: r.Permissions, Callers: c.callers(r), Targets: map[string]string{}}
		if !r.IsGateway() {
			rs[i].Targets[""] = c.shownTarget(&r.Upstream)
			continue
		}
		rs[i].Upstreams = make([]string, len(r.Gateway))
		for j := range r.Gateway {
			u := &r.Gateway[j]
			rs[i].Upstreams[j] = u.Name
			rs[i].Targets[u.Name] = c.shownTarget(u)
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

// callers are who reaches r before any rule (permission.Callers): with authentication off, anyone;
// otherwise a user who signs in at the IdP and passes the proxy's gate and r's, and, with app-only
// tokens on, an app that passes the app gate.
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
	if c.AppTokens == "entra" { // the app gate (gate.NewApp): app roles, client IDs, and the gate's tenants
		callers.Apps = true
		callers.App = append(append(append(append([]permission.Condition{}, idp...),
			cond(permission.CondAppRoles, "app gate", c.AppRoles)...),
			cond(permission.CondAppClientIDs, "app gate", c.AppClientIDs)...),
			cond(permission.CondTenants, "gate", c.GateTenants)...)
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
// turning it on or off is a new IdP too.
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
