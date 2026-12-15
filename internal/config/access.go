package config

import (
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
		rs[i] = permission.Resource{Name: r.Name, Rules: r.Permissions, Callers: c.callers(r)}
		if r.IsGateway() {
			rs[i].Upstreams = make([]string, len(r.Gateway))
			for j := range r.Gateway {
				rs[i].Upstreams[j] = r.Gateway[j].Name
			}
		}
	}
	return permission.Access(rs)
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
// configured tenant unless it is multi-tenant. A changed issuer, or the claims roles and groups are
// read from, is a new IdP, so --diff never reads a role of one as the role of another.
func (c *Config) idpConditions(entra bool) []permission.Condition {
	if entra {
		conds := []permission.Condition{permission.NewCondition(permission.CondIdP, "idp", []string{"entra"}, true)}
		if c.EntraTenant != "organizations" {
			conds = append(conds, permission.NewCondition(permission.CondTenants, "idp", []string{c.EntraTenant}, true))
		}
		return conds
	}
	id := c.IdP + " " + c.OIDCIssuer + " roles=" + c.OIDCRolesClaim + " groups=" + c.OIDCGroupsClaim
	return []permission.Condition{permission.NewCondition(permission.CondIdP, "idp", []string{id}, false)}
}
