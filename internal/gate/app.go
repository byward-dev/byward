package gate

import (
	"errors"
	"strings"

	"github.com/byward-dev/byward/internal/idp"
)

// AppRules are the operator's allowlists for app-only callers (ADR-0022 §4). Roles is required: an
// app-only token says only that a service principal of the tenant got it, so tid and oid alone
// would admit every service principal there.
type AppRules struct {
	// Roles are app roles on our app; the caller needs at least one.
	Roles []string
	// ClientIDs, when set, are the callers' application (client) IDs allowed (azp).
	ClientIDs []string
	// Tenants, when set, are the tenants allowed, as for users.
	Tenants []string
}

// RuleClient is an app-only caller whose client ID is not in the allowlist.
const RuleClient = "client"

// Fields naming the app rule lists in configuration errors.
const (
	FieldAppRoles     = "app roles"
	FieldAppClientIDs = "app client IDs"
)

// AppSet is one set of app-only callers a gateway resource admits (ADR-0036 §7 as amended): Roles is
// required, as AppRules.Roles is; ClientIDs, when set, narrow it.
type AppSet struct {
	Roles, ClientIDs []string
}

// AppGate admits app-only callers. Unlike the user gate it runs on every MCP request, since an
// app-only caller has no grant to check it once for.
type AppGate struct {
	sets    []appSet
	tenants []map[string]bool // each list given must hold the caller's tenant
}

type appSet struct{ roles, clients map[string]bool }

// NewApp validates r, the flat settings' one set; an empty role list is an error, so the proxy does
// not start.
func NewApp(r AppRules) (*AppGate, error) {
	return NewAppSets([]AppSet{{Roles: r.Roles, ClientIDs: r.ClientIDs}}, r.Tenants)
}

// NewAppSets validates a gateway resource's app gate: a caller passes every tenant list given (the
// proxy's, then the resource's narrowing, invariant 25) and any one of sets. With no set it admits
// nobody, so every app-only token gets 403 at the resource. A set with no role is an error.
func NewAppSets(sets []AppSet, tenants ...[]string) (*AppGate, error) {
	g := &AppGate{}
	var errs []error
	for _, s := range sets {
		var as appSet
		var err error
		if len(s.Roles) == 0 {
			errs = append(errs, fieldErr(FieldAppRoles, "at least one is required for app-only callers, or every service principal in the tenant could call (ADR-0022 §4)"))
		} else if as.roles, err = names(FieldAppRoles, s.Roles); err != nil {
			errs = append(errs, err)
		}
		if as.clients, err = guids(FieldAppClientIDs, s.ClientIDs); err != nil {
			errs = append(errs, err)
		}
		g.sets = append(g.sets, as)
	}
	for _, t := range tenants {
		if len(t) == 0 {
			continue
		}
		m, err := guids(FieldTenants, t)
		if err != nil {
			errs = append(errs, err)
		}
		g.tenants = append(g.tenants, m)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return g, nil
}

// Allow checks one app-only caller. A refusal is a *Denied naming the rule only: the tenant, else the
// first set's own refusal (its client, then its role), or role when there is no set.
func (g *AppGate) Allow(a idp.App) error {
	for _, t := range g.tenants {
		if !t[strings.ToLower(a.Tenant)] {
			return &Denied{Rule: RuleTenant}
		}
	}
	refused := RuleRole
	for i, s := range g.sets {
		rule := s.refuses(a)
		if rule == "" {
			return nil
		}
		if i == 0 {
			refused = rule
		}
	}
	return &Denied{Rule: refused}
}

// refuses is the rule s refuses a by, or "" when s admits it.
func (s appSet) refuses(a idp.App) string {
	switch {
	case len(s.clients) > 0 && !s.clients[strings.ToLower(a.ClientID)]:
		return RuleClient
	case !anyIn(s.roles, a.Roles):
		return RuleRole
	}
	return ""
}
