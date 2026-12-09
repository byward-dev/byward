package config

// GateRules are the access gate's rule lists (ADR-0015 §1): the proxy's own on Config, and a
// resource's on Resource, which narrow the proxy's for that resource (ADR-0035 §6).
type GateRules struct {
	Tenants, Roles, Groups, EmailDomains, HostedDomains []string
}

// gate reads the proxy's access gate (ADR-0015): its rule lists and gate-allow-empty.
func (c *Config) gate(v *Values) []error {
	var rules GateRules
	errs := c.gateLists(v, &rules)
	c.GateTenants, c.GateRoles, c.GateGroups, c.GateEmailDomains, c.GateHostedDomains = rules.Tenants, rules.Roles, rules.Groups, rules.EmailDomains, rules.HostedDomains
	var err error
	if c.GateAllowEmpty, err = v.boolean("gate-allow-empty"); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// gateLists reads the gate's rule lists from v into dst, the proxy's or a resource's, and checks each
// entry for the IdP, so a refused entry is refused here, by its place and length, never shown (#495);
// gate.New and gate.NewResource check them again when the broker is wired, as a backstop that names no
// entry.
func (c *Config) gateLists(v *Values, dst *GateRules) []error {
	entra := c.IdP == "entra"
	roles, groups := names("role names"), names("group names")
	if entra {
		roles, groups = appRoleValues, guidsOf("group object IDs")
	}
	var errs []error
	for _, l := range []struct {
		name  string
		dst   *[]string
		check entryCheck
	}{
		{"gate-tenants", &dst.Tenants, guidsOf("tenant IDs")},
		{"gate-roles", &dst.Roles, roles},
		{"gate-groups", &dst.Groups, groups},
		{"gate-email-domains", &dst.EmailDomains, domainNames},
		{"gate-hosted-domains", &dst.HostedDomains, domainNames},
	} {
		list, listErrs := parseChecked(v.value(l.name), l.check)
		*l.dst = list
		errs = append(errs, listErrs...)
	}
	return errs
}
