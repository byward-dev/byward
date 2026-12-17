package server

import (
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/apptoken"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/resource"
)

// appValidator is the app-only path (ADR-0022): the IdP adapter's verifier, the app gate g on every
// request, and revoke-user's cut-offs.
func appValidator(parts *authParts, g apptoken.Gate, deny *denylist.List, o Observability) (resource.Validator, error) {
	return apptoken.New(apptoken.Config{Verifier: parts.idp.appTokens, Gate: g, Deny: deny, IdP: parts.idp.name, Count: o.Metrics.AppToken, Now: time.Now})
}

// wireAppTokens is the validator for app-only tokens (ADR-0022), nil while they are off so a JWT
// reaches no validator.
func wireAppTokens(w *wiring, deny *denylist.List) (resource.Validator, error) {
	if w.parts.appGate == nil {
		return nil, nil
	}
	app, err := appValidator(w.parts, w.parts.appGate, deny, w.o)
	if err != nil {
		return nil, err
	}
	w.log.Info("app-only tokens", "reason", "accepting Entra app-only tokens with app roles "+strings.Join(w.cfg.AppRoles, ", ")+" (ADR-0022)")
	return app, nil
}

// resourceAppValidator is resource r's validator for app-only tokens beside a resources file
// (ADR-0036 §7 as amended), nil while they are off. Every app-only token reaches it, never only
// those r names: an app-only token's audience is the proxy's app, the same at every resource, so
// r's gate is what keeps an app named at one resource out of another, with 403. A resource whose
// gate-app-callers names no set, a direct one included, admits no app.
func resourceAppValidator(w *wiring, r *config.Resource, deny *denylist.List) (resource.Validator, error) {
	if w.cfg.AppTokens != "entra" {
		return nil, nil
	}
	sets := make([]gate.AppSet, len(r.AppCallers))
	for i, n := range r.AppCallers {
		s := w.cfg.Callers[n]
		sets[i] = gate.AppSet{Roles: s.AppRoles, ClientIDs: s.AppClientIDs}
	}
	g, err := gate.NewAppSets(sets, w.cfg.GateTenants, r.Gate.Tenants)
	if err != nil {
		return nil, gateError(w.cfg, err)
	}
	if len(sets) > 0 {
		w.log.Info("app-only tokens", "resource", r.Name, "reason", "accepting Entra app-only tokens of caller sets "+strings.Join(r.AppCallers, ", ")+" (ADR-0036 §7)")
	}
	return appValidator(w.parts, g, deny, w.o)
}
