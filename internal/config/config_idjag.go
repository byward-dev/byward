package config

// idJAG reads the ID-JAG redemption (ADR-0034): off by default. It needs an OIDC IdP, as Entra issues
// no ID-JAGs (§2), whose user key is sub, the claim an ID-JAG names its user with (§8).
func (c *Config) idJAG(v *Values) []error {
	named := v.NameAsGiven
	var err error
	if c.IDJAG, err = v.boolean("id-jag"); err != nil {
		return []error{err}
	}
	switch {
	case !c.IDJAG:
		return nil
	case c.IdP == "entra":
		return []error{errorf("%s cannot be used with %s=entra: Entra issues no ID-JAGs (ADR-0034 §2); remove it, or use an OIDC IdP", named("id-jag"), named("idp"))}
	case c.OIDCSubjectClaim != "" && c.OIDCSubjectClaim != "sub":
		return []error{errorf("%s cannot be used with %s=%s: an ID-JAG names its user by sub, the user key it needs (ADR-0034 §8); remove %s, or set %s=sub",
			named("id-jag"), named("oidc-subject-claim"), c.OIDCSubjectClaim, named("id-jag"), named("oidc-subject-claim"))}
	}
	return nil
}
