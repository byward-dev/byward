package server

import (
	"errors"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gate"
)

// gateSettings maps gate rule lists to the settings that fill them, by name; config names each as the
// operator gave it (#623).
var gateSettings = map[string]string{
	gate.FieldTenants:       "gate-tenants",
	gate.FieldRoles:         "gate-roles",
	gate.FieldGroups:        "gate-groups",
	gate.FieldEmailDomains:  "gate-email-domains",
	gate.FieldHostedDomains: "gate-hosted-domains",
	gate.FieldAllowEmpty:    "gate-allow-empty",
	gate.FieldAppRoles:      "app-roles",
	gate.FieldAppClientIDs:  "app-client-ids",
}

// resourceGates are each resource's access gate, by its URL: global narrowed by the resource's own
// rules (ADR-0035 §6), or global itself for a resource that gives none. A rule list refused for the
// IdP is named by its resource and key.
func resourceGates(cfg *config.Config, global *gate.Gate, o gate.Options) (map[string]*gate.Gate, error) {
	gates := make(map[string]*gate.Gate, len(cfg.Resources))
	var errs []error
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		own, err := gate.NewResource(gate.Rules(r.Gate), o) // a list on one side only fails to compile
		if err != nil {
			errs = append(errs, namedGateError(cfg.ValuesOf(r).NameAsGiven, err))
			continue
		}
		gates[cfg.URL(r).String()] = global.And(own)
	}
	return gates, errors.Join(errs...)
}

// gateResources are a resources file's resources as the proxy's gate sees them (gate.Options.Resources):
// whether each adds rules of its own. Nil for the flat settings, whose one resource has the proxy's gate.
func gateResources(cfg *config.Config) []gate.Resource {
	if cfg.DefaultResource != nil {
		return nil
	}
	out := make([]gate.Resource, len(cfg.Resources))
	for i, r := range cfg.Resources {
		out[i] = gate.Resource{Name: r.Name, Narrowed: !gate.Rules(r.Gate).Empty()}
	}
	return out
}

// googleEmailWarnings are, with Google, the email domain lists that alone stand for a company (#1297). A
// personal Google Account can have a verified address at any domain, and Google is authoritative only
// for gmail.com and for accounts with an hd claim, so its ID token guide says to check hd instead
// (developers.google.com/identity/openid-connect/openid-connect, "An ID token's payload", 2026-12-30).
// Google is the google preset, or plain oidc with Google's issuer, which has no hosted domains to set:
// its fix is the preset. The issuer is compared as given, since discovery refuses any other spelling.
// The proxy's list is named alone when it is at fault: hosted domains beside it cover every resource.
// A resource whose own list is only gmail.com lets in no company's address, so it is not at fault.
func googleEmailWarnings(cfg *config.Config) []Warning {
	plain := cfg.IdP == "oidc" && cfg.OIDCIssuer == config.OIDCDefaultIssuers["google"]
	if cfg.IdP != "google" && !plain || len(cfg.GateHostedDomains) > 0 {
		return nil
	}
	gmail := func(d string) bool { return strings.EqualFold(d, "gmail.com") }
	company := func(domains []string) bool {
		return slices.ContainsFunc(domains, func(d string) bool { return !gmail(d) })
	}
	warning := func(v *config.Values, domains []string) Warning {
		fix := "set " + v.Named("gate-hosted-domains") + " to the company's Google Workspace domain (docs/how-to/google.md)"
		if slices.ContainsFunc(domains, gmail) {
			fix = "give the company and the Gmail users a resource or a byward each, and set only the company's hosted domains, to its Google Workspace domain: they would refuse every Gmail user (docs/how-to/google.md)"
		}
		if plain {
			fix = "register the redirect URI " + config.RedirectURL(cfg.PublicURL, "google") + " at Google, then switch to " + cfg.Values.Named("idp") + "=google and " + fix
		}
		return Warning{Message: "an email domain does not limit Google sign-in to a company's Workspace accounts: a personal Google Account can have a verified address there",
			Setting: v.Named("gate-email-domains"), Fix: fix}
	}
	var w []Warning
	for i := range cfg.Resources {
		switch r := &cfg.Resources[i]; {
		case len(r.Gate.HostedDomains) > 0, len(r.Gate.EmailDomains) > 0 && !company(r.Gate.EmailDomains):
		case company(cfg.GateEmailDomains):
			return []Warning{warning(cfg.Values, cfg.GateEmailDomains)}
		case company(r.Gate.EmailDomains):
			w = append(w, warning(cfg.ValuesOf(r), r.Gate.EmailDomains))
		}
	}
	return w
}

// gateError names the setting at fault for each invalid gate rule list, as the operator gave it.
func gateError(cfg *config.Config, err error) error {
	return namedGateError(cfg.Values.NameAsGiven, err)
}

// namedGateError names the setting at fault for each invalid gate rule list by name, which gives a
// setting as the operator gave it.
func namedGateError(name func(setting string) string, err error) error {
	errs := []error{err}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs = j.Unwrap()
	}
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		var fe *gate.FieldError
		if errors.As(e, &fe) && gateSettings[fe.Field] != "" {
			msgs = append(msgs, name(gateSettings[fe.Field])+": "+fe.Msg)
			continue
		}
		msgs = append(msgs, "access gate: "+e.Error())
	}
	return errors.New(strings.Join(msgs, "; "))
}
