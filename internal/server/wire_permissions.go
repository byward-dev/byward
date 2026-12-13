package server

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/resource"
)

// SPIKE (#907): tool permissions (ADR-0036 §§4, 24), compiled with the access gate, so check
// --offline refuses what startup refuses.

// permissionKey keys a gateway upstream's compiled permissions: its resource's name and its own.
func permissionKey(res, upstream string) string { return res + "\x00" + upstream }

// toolPermissions compiles the caller sets and every gateway upstream's rules for the IdP. A set no
// rule uses is a warning (§4).
func toolPermissions(cfg *config.Config, idpKind string) (map[string]*gate.Permissions, []Warning, error) {
	sets := make(map[string]gate.CallerRules, len(cfg.Callers))
	for name, s := range cfg.Callers {
		sets[name] = gate.CallerRules(s)
	}
	where := cfg.Values.NameAsGiven("resources-file")
	cs, err := gate.NewCallerSets(sets, gate.Options{IdP: idpKind, Tenant: cfg.EntraTenant})
	if err != nil {
		return nil, nil, fmt.Errorf("%s: callers: %w", where, err)
	}
	out := map[string]*gate.Permissions{}
	var errs []error
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		for j := range r.Gateway {
			up := &r.Gateway[j]
			p, err := cs.Permissions(up.Name, upstreamRules(up.Permissions))
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: resource %s: %w", where, r.Name, err))
				continue
			}
			out[permissionKey(r.Name, up.Name)] = p
		}
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	var w []Warning
	for _, name := range cs.Unused() {
		w = append(w, Warning{Message: fmt.Sprintf("%s: callers: caller set %s is used by no rule", where, name)})
	}
	return out, w, nil
}

func upstreamRules(p config.Permissions) gate.UpstreamRules {
	rules := func(in []config.PermissionRule) []gate.Rule {
		out := make([]gate.Rule, len(in))
		for i, r := range in {
			out[i] = gate.Rule(r)
		}
		return out
	}
	return gate.UpstreamRules{Tools: rules(p.Tools), Prompts: rules(p.Prompts), Resources: rules(p.Resources), Toolsets: p.Toolsets}
}

// callerOf is the caller of r as tool permissions read it (§11): the proxy token's roles and groups,
// or an app-only token's app roles and client ID. A request without an identity has no claims, so
// only an upstream with no rules serves it.
func callerOf(r *http.Request) gate.Caller {
	id, ok := resource.IdentityFrom(r.Context())
	if !ok {
		return gate.Caller{}
	}
	return gate.Caller{App: id.PrincipalType == resource.PrincipalClient, Roles: id.Roles, Groups: id.Groups, ClientID: id.ClientID}
}
